//! Downloads of the store: the list of plugins and their bundles.

use std::{io::Read, time::Duration};

use ureq::{
    tls::{TlsConfig, TlsProvider},
    Agent,
};

use crate::index::check_url;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const TIMEOUT: Duration = Duration::from_secs(600);

/// The file at `url`, at most `limit` bytes. HTTPS only, redirects included, but for a
/// `local` store.
pub fn get(url: &str, limit: u64, local: bool) -> Result<Vec<u8>, String> {
    check_url(url, local)?;
    let agent: Agent = Agent::config_builder()
        .timeout_connect(Some(CONNECT_TIMEOUT))
        .timeout_global(Some(TIMEOUT))
        .https_only(!local)
        .user_agent("reckless")
        // Never taken by default, the only one built.
        .tls_config(
            TlsConfig::builder()
                .provider(TlsProvider::NativeTls)
                .build(),
        )
        .build()
        .into();
    let mut response = agent.get(url).call().map_err(|e| format!("{url}: {e}"))?;
    let mut bytes = Vec::new();
    response
        .body_mut()
        .as_reader()
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{url}: {e}"))?;
    if bytes.len() as u64 > limit {
        return Err(format!("{url}: over {limit} bytes"));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };

    use crate::download::get;

    /// Serves `body` once, and answers its address.
    fn serve(body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("an address");
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("a client");
            let mut request = [0; 1024];
            let _ = stream.read(&mut request).expect("a request");
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .expect("an answer");
        });
        format!("http://{address}/list")
    }

    #[test]
    fn a_file_over_the_limit_is_refused() {
        assert_eq!(get(&serve("12345"), 5, true), Ok(b"12345".to_vec()));
        let error = get(&serve("123456"), 5, true).expect_err("one byte too many");
        assert!(error.ends_with("over 5 bytes"), "{error}");
    }

    #[test]
    fn only_a_local_store_is_read_without_https() {
        let error = get("http://127.0.0.1:9/list", 5, false).expect_err("no HTTPS");
        assert!(error.contains("is not https://"), "{error}");
        let error = get("http://example.com/list", 5, true).expect_err("not this machine");
        assert!(error.contains("is not https://"), "{error}");
    }
}
