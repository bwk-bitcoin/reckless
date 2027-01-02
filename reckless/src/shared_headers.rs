//! The validated header chains: one per Electrum server, followed for every account on it.
//!
//! bwk never starts nor stops a store an account was handed: [`HeaderLink`] does, from the
//! first account connected to the last. A chain opened stays in memory until Reckless quits,
//! idle while nobody is connected.

use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, MutexGuard,
    },
};

use bitcoin::hashes::{sha256, Hash};
use bwk::{
    bwk_electrum::{
        header_store::{HeaderStore, StartError},
        notification::{Notification, ValidationFailure},
    },
    persist::{
        backend::{noop::NoopBackend, PersistenceBackend},
        PersistError, HEADERS_STORE_KEY,
    },
};

use crate::{
    account_storage::{header_backend, remove_headers},
    config::{certificate_check, parse_electrum_url, Config},
};

static CHAINS: Mutex<BTreeMap<Key, Arc<Chain>>> = Mutex::new(BTreeMap::new());

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    data_dir: PathBuf,
    network: bitcoin::Network,
    /// None without a usable url: its chain stays empty, and is not saved.
    server: Option<Server>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Server {
    host: String,
    port: u16,
    verify_certificate: bool,
}

struct Chain {
    store: Arc<HeaderStore>,
    server: Option<Server>,
    /// The accounts connected.
    links: Mutex<usize>,
    /// Counts its starts. Held while it connects, unlike `links`: leaving never waits.
    start: Mutex<u64>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl Key {
    fn of(config: &Config) -> Self {
        let server = match parse_electrum_url(&config.electrum_url) {
            (Some(host), Some(port)) => Some(Server {
                host,
                port,
                verify_certificate: config.verify_certificate,
            }),
            _ => None,
        };
        Self {
            data_dir: config.data_dir.clone(),
            network: config.network.into(),
            server,
        }
    }

    /// The directory of its rows.
    fn directory(&self, server: &Server) -> String {
        let Server {
            host,
            port,
            verify_certificate,
        } = server;
        let name = format!("{}|{host}|{port}|{verify_certificate}", self.network);
        sha256::Hash::hash(name.as_bytes()).to_string()
    }

    fn open(&self, config: &Config) -> Result<Arc<HeaderStore>, PersistError> {
        let load = |backend| {
            HeaderStore::try_from_backend(self.network, backend, config.header_checkpoint())
        };
        let Some(server) = &self.server else {
            let backend: Arc<dyn PersistenceBackend> = Arc::new(NoopBackend);
            return load(backend);
        };
        let directory = self.directory(server);
        let backend = header_backend(self.data_dir.clone(), &directory)?;
        let loaded = load(backend.clone());
        let Err(error) = &loaded else {
            return loaded;
        };
        if let Err(PersistError::Io(_)) = backend.get_rows(HEADERS_STORE_KEY) {
            // Out of reach, a locked state for one: nothing says they are damaged.
            return loaded;
        }
        // Nothing to save there: the server sends them again.
        log::warn!("saved headers dropped: {error}");
        remove_headers(self.data_dir.clone(), &directory)?;
        load(header_backend(self.data_dir.clone(), &directory)?)
    }
}

impl Chain {
    fn of(config: &Config) -> Result<Arc<Self>, PersistError> {
        let key = Key::of(config);
        let mut chains = lock(&CHAINS);
        if let Some(chain) = chains.get(&key) {
            return Ok(chain.clone());
        }
        let chain = Arc::new(Self {
            store: key.open(config)?,
            server: key.server.clone(),
            links: Mutex::new(0),
            start: Mutex::new(0),
        });
        chains.insert(key, chain.clone());
        Ok(chain)
    }

    /// Connects to `server`, unless another account did since the start `left`: a dead
    /// connection is not always visible, so the one an account lost is not trusted.
    fn start(&self, server: &Server, left: u64) -> Result<u64, StartError> {
        let mut start = lock(&self.start);
        if *start == left || !self.store.running() {
            self.store.restart(
                server.host.clone(),
                server.port,
                certificate_check(server.verify_certificate),
            )?;
            *start += 1;
        }
        Ok(*start)
    }
}

/// An account's share of the chain of its server.
pub(crate) struct HeaderLink {
    chain: Arc<Chain>,
    connected: Arc<AtomicBool>,
    /// The start of the chain it last connected on, 0 for none.
    start: u64,
}

impl HeaderLink {
    /// Connects nothing. `left` is the start() of the link this one replaces, 0 for none.
    pub(crate) fn open(config: &Config, left: u64) -> Result<Self, StartError> {
        Ok(Self {
            chain: Chain::of(config)?,
            connected: Arc::default(),
            start: left,
        })
    }

    pub(crate) fn store(&self) -> Arc<HeaderStore> {
        self.chain.store.clone()
    }

    pub(crate) fn start(&self) -> u64 {
        self.start
    }

    /// Whether the account is connected, for what reads its notifications.
    pub(crate) fn connected(&self) -> Arc<AtomicBool> {
        self.connected.clone()
    }

    pub(crate) fn is_running(&self) -> bool {
        self.connected.load(Ordering::SeqCst) && self.chain.store.running()
    }

    /// Blocks while it connects. Does nothing without a server.
    pub(crate) fn connect(&mut self) -> Result<(), StartError> {
        if self.is_running() {
            return Ok(());
        }
        let Some(server) = &self.chain.server else {
            return Ok(());
        };
        if !self.connected.swap(true, Ordering::SeqCst) {
            *lock(&self.chain.links) += 1;
        }
        match self.chain.start(server, self.start) {
            Ok(start) => {
                self.start = start;
                Ok(())
            }
            Err(error) => {
                self.disconnect();
                Err(error)
            }
        }
    }

    pub(crate) fn disconnect(&mut self) {
        if !self.connected.swap(false, Ordering::SeqCst) {
            return;
        }
        let mut links = lock(&self.chain.links);
        *links -= 1;
        if *links == 0 {
            self.chain.store.stop();
        }
    }
}

impl Drop for HeaderLink {
    fn drop(&mut self) {
        self.disconnect();
    }
}

/// Whether `notification` is for an account `connected` or not: a chain tells its failures to
/// all those opened on its server.
pub(crate) fn concerns(connected: &AtomicBool, notification: &Notification) -> bool {
    let failure = matches!(
        notification,
        Notification::MerkleFetchStopped
            | Notification::ValidationFailed(ValidationFailure::HeaderStore(_))
    );
    !failure || connected.load(Ordering::SeqCst)
}

#[cfg(test)]
mod tests {
    use std::{
        net::TcpListener,
        sync::{atomic::AtomicBool, Arc},
    };

    use bwk::{bwk_electrum::notification::Notification, persist::HEADERS_STORE_KEY};
    use temp_dir::TempDir;

    use crate::{
        account_storage::header_backend,
        config::Config,
        ffi::Network,
        shared_headers::{concerns, HeaderLink, Key},
        state_crypt,
    };

    fn config(dir: &TempDir, plugin: &str, url: &str) -> Config {
        let mut config = Config::new(
            format!("headers-{plugin}"),
            Network::Regtest,
            String::new(),
            String::new(),
            url.into(),
            None,
        );
        config.plugin_id = plugin.into();
        config.data_dir = dir.path().to_path_buf();
        config
    }

    fn link(config: &Config, left: u64) -> HeaderLink {
        HeaderLink::open(config, left).expect("header link")
    }

    #[test]
    fn accounts_on_one_server_share_its_chain() {
        state_crypt::unlock_for_tests();
        let dir = TempDir::new().expect("data directory");
        let url = "ssl://127.0.0.1:50002";
        let sp = link(&config(&dir, "sp", url), 0);
        let multikey = link(&config(&dir, "musig", url), 0);
        assert!(
            Arc::ptr_eq(&sp.store(), &multikey.store()),
            "one chain for both account types"
        );

        let mut unchecked = config(&dir, "sp", url);
        unchecked.verify_certificate = false;
        let mut signet = config(&dir, "sp", url);
        signet.network = Network::Signet;
        for (other, why) in [
            (config(&dir, "sp", "ssl://127.0.0.1:50003"), "port"),
            (config(&dir, "sp", "tcp://127.0.0.1:50002"), "protocol"),
            (config(&dir, "sp", ""), "no server"),
            (unchecked, "certificate check"),
            (signet, "network"),
        ] {
            assert!(
                !Arc::ptr_eq(&sp.store(), &link(&other, 0).store()),
                "another chain: {why}"
            );
        }
    }

    #[test]
    fn the_chain_runs_from_the_first_account_connected_to_the_last() {
        state_crypt::unlock_for_tests();
        let dir = TempDir::new().expect("data directory");
        // Accepts the connections, and never answers.
        let server = TcpListener::bind("127.0.0.1:0").expect("local server");
        let port = server.local_addr().expect("local address").port();
        let config = config(&dir, "sp", &format!("tcp://127.0.0.1:{port}"));
        let mut first = link(&config, 0);
        let mut second = link(&config, 0);
        first.connect().expect("the first connects");
        assert!(
            first.is_running() && !second.is_running(),
            "one account connected"
        );
        second.connect().expect("the second connects");
        assert_eq!(
            (first.start(), second.start()),
            (1, 1),
            "the second starts nothing"
        );

        first.disconnect();
        first.disconnect();
        assert!(second.is_running(), "the other account is still connected");

        let mut back = link(&config, first.start());
        back.connect().expect("it reconnects");
        assert_eq!(back.start(), 2, "on a new connection, its own was lost");
        let mut after = link(&config, second.start());
        after.connect().expect("the other reconnects");
        assert_eq!(after.start(), 2, "on the one opened since");

        drop(second);
        drop(back);
        assert!(after.is_running(), "one account left");
        let store = after.store();
        drop(after);
        assert!(!store.running(), "the last one stops it");
    }

    #[test]
    fn a_server_out_of_reach_leaves_the_account_offline() {
        state_crypt::unlock_for_tests();
        let dir = TempDir::new().expect("data directory");
        let mut link = link(&config(&dir, "sp", "tcp://127.0.0.1:1"), 0);
        assert!(link.connect().is_err(), "nothing listens there");
        assert!(!link.is_running(), "and the account is not connected");
        assert_eq!(link.start(), 0, "the chain never started");
    }

    #[test]
    fn damaged_headers_are_dropped() {
        state_crypt::unlock_for_tests();
        let dir = TempDir::new().expect("data directory");
        let config = config(&dir, "sp", "tcp://127.0.0.1:50001");
        let key = Key::of(&config);
        let server = key.server.clone().expect("a server");
        let backend =
            header_backend(dir.path().to_path_buf(), &key.directory(&server)).expect("backend");
        backend
            .put_row(HEADERS_STORE_KEY, "0", &[1, 2, 3])
            .expect("a row that is no header");

        let link = link(&config, 0);

        assert_eq!(link.store().tip(), None, "the chain starts over");
        assert!(
            backend
                .get_rows(HEADERS_STORE_KEY)
                .expect("saved rows")
                .is_empty(),
            "and so does its file"
        );
    }

    #[test]
    fn an_account_offline_is_not_told_the_chain_failed() {
        let [offline, connected] = [false, true].map(AtomicBool::new);
        assert!(!concerns(&offline, &Notification::MerkleFetchStopped));
        assert!(concerns(&connected, &Notification::MerkleFetchStopped));
        assert!(
            concerns(&offline, &Notification::ChainChanged),
            "its coins still mature"
        );
    }
}
