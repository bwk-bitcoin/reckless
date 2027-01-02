//! Shared transaction snapshots. Store guards are dropped before Electrum I/O.

use std::collections::{BTreeMap, BTreeSet};

use bitcoin::{Address, Network, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use bwk::bwk_electrum::{
    client::{Client, Error as ClientError},
    label_store::LabelKey,
    scanner::ElectrumScanner,
};

use crate::{
    account_storage::Factory,
    config::{certificate_check, parse_electrum_url},
    ffi::{AccountTxids, RustTx, RustTxDetails, RustTxIo},
};

pub(crate) fn edit_scanner_label(
    scanner: &ElectrumScanner,
    key: LabelKey,
    label: String,
) -> Result<(), String> {
    crate::services::edit_store_label(scanner.label_store(), key, label)
}

impl Default for crate::ffi::Network {
    fn default() -> Self {
        Self::Regtest
    }
}

pub(crate) struct TxSnapshot {
    pub network: Network,
    pub transactions: BTreeMap<Txid, Transaction>,
    pub prevouts: BTreeMap<OutPoint, TxOut>,
    pub owned_scripts: BTreeSet<ScriptBuf>,
    pub history: Vec<RustTx>,
    pub tip: Option<u32>,
}

impl TxSnapshot {
    pub fn new(network: Network, history: Vec<RustTx>, tip: Option<u32>) -> Self {
        Self {
            network,
            transactions: BTreeMap::new(),
            prevouts: BTreeMap::new(),
            owned_scripts: BTreeSet::new(),
            history,
            tip,
        }
    }

    pub fn add_scanner(&mut self, scanner: &ElectrumScanner) {
        for entry in scanner.tx_history() {
            self.transactions.insert(entry.txid(), entry.tx().clone());
        }
        for entry in scanner.address_entries() {
            self.owned_scripts
                .insert(entry.address.assume_checked().script_pubkey());
        }
        for (outpoint, coin) in scanner.coins() {
            let output = TxOut {
                value: bitcoin::Amount::from_sat(coin.amount_sat()),
                script_pubkey: coin.spk(),
            };
            self.owned_scripts.insert(output.script_pubkey.clone());
            self.prevouts.insert(outpoint, output);
        }
    }

    pub fn update_history_fees(&mut self) {
        for summary in &mut self.history {
            let Some(tx) = summary
                .txid
                .parse()
                .ok()
                .and_then(|txid: Txid| self.transactions.get(&txid))
            else {
                continue;
            };
            if tx.is_coinbase() {
                continue;
            }
            let inputs: Option<u64> = tx.input.iter().try_fold(0_u64, |total, input| {
                let output = self.prevouts.get(&input.previous_output).or_else(|| {
                    self.transactions
                        .get(&input.previous_output.txid)
                        .and_then(|previous| {
                            previous.output.get(input.previous_output.vout as usize)
                        })
                })?;
                total.checked_add(output.value.to_sat())
            });
            let outputs = tx.output.iter().try_fold(0_u64, |total, output| {
                total.checked_add(output.value.to_sat())
            });
            if let Some(fee) = inputs
                .zip(outputs)
                .and_then(|(inputs, outputs)| inputs.checked_sub(outputs))
            {
                summary.fee = fee;
                summary.fee_known = true;
            }
        }
    }

    fn io(&self, index: usize, outpoint: OutPoint, output: Option<&TxOut>) -> RustTxIo {
        let mut io = RustTxIo {
            index: index as u32,
            outpoint: outpoint.to_string(),
            ..RustTxIo::default()
        };
        if let Some(output) = output {
            io.value = output.value.to_sat();
            io.value_known = true;
            io.script = hex::encode(output.script_pubkey.as_bytes());
            io.address = match Address::from_script(&output.script_pubkey, self.network) {
                Ok(address) => address.to_string(),
                Err(_) => String::new(), // OP_RETURN and non-address scripts keep their script.
            };
            io.is_mine = self.owned_scripts.contains(&output.script_pubkey);
            io.ownership_known = true;
        }
        io
    }

    pub fn details(
        mut self,
        txid: &str,
        endpoint: &str,
        verify: bool,
        allow_network: bool,
    ) -> Result<RustTxDetails, String> {
        let txid: Txid = txid.parse().map_err(|e| format!("Invalid txid: {e}"))?;
        let mut client = None;
        if !self.transactions.contains_key(&txid) && allow_network {
            let tx = fetch_transaction(&mut client, endpoint, verify, txid)?;
            self.transactions.insert(txid, tx);
        }
        let tx =
            self.transactions.get(&txid).cloned().ok_or_else(|| {
                "Transaction is not stored and cannot be fetched offline".to_string()
            })?;
        let warning = self.resolve_prevouts(&tx, &mut client, endpoint, verify, allow_network);
        self.build_details(tx, warning)
    }

    /// The details of each of `txids`, in their order. Only the transactions of `related`,
    /// the account's, and those funding them are read. One neither the account nor `factory`
    /// holds is fetched from `server`, as are those funding an account's transaction asked
    /// for, over one connection for all, and kept in `factory`. An input amount still
    /// unknown is left so.
    pub fn transactions(
        mut self,
        txids: &[String],
        related: &BTreeSet<Txid>,
        mut server: Option<TxServer>,
        factory: &Factory,
    ) -> Vec<Result<RustTxDetails, String>> {
        match factory.fetched_transactions() {
            Ok(stored) => {
                for tx in stored {
                    self.transactions.entry(tx.compute_txid()).or_insert(tx);
                }
            }
            Err(error) => log::error!("fetched transactions not read: {error}"),
        }
        let funding: BTreeSet<Txid> = self.spent_by(related).map(|spent| spent.txid).collect();
        let wanted: Vec<_> = txids
            .iter()
            .map(|id| {
                let txid = id.parse().map_err(|e| format!("Invalid txid: {e}"))?;
                if !related.contains(&txid) && !funding.contains(&txid) {
                    return Err(format!("{txid} is not a transaction of this account"));
                }
                Ok(txid)
            })
            .collect();
        let asked: BTreeSet<Txid> = wanted.iter().flatten().copied().collect();
        let errors = self.complete(asked.clone(), &mut server, factory);
        // One level only: what funds a funding transaction is not looked up.
        let own = asked.intersection(related).copied().collect();
        let unknown = self
            .spent_by(&own)
            .filter(|spent| !self.prevouts.contains_key(spent))
            .map(|spent| spent.txid)
            .collect();
        for (txid, error) in self.complete(unknown, &mut server, factory) {
            log::warn!("funding transaction {txid} not fetched: {error}");
        }
        wanted
            .into_iter()
            .map(|txid| {
                let txid = txid?;
                let tx = self.transactions.get(&txid).cloned().ok_or_else(|| {
                    errors.get(&txid).cloned().unwrap_or_else(|| {
                        "Transaction is not stored and cannot be fetched offline".into()
                    })
                })?;
                let warning = self.resolve_prevouts(&tx, &mut None, "", false, false);
                self.build_details(tx, warning)
            })
            .collect()
    }

    /// The outputs those of `txids` the snapshot holds spend.
    fn spent_by<'a>(&'a self, txids: &'a BTreeSet<Txid>) -> impl Iterator<Item = OutPoint> + 'a {
        txids
            .iter()
            .filter_map(|txid| self.transactions.get(txid))
            .flat_map(|tx| &tx.input)
            .map(|input| input.previous_output)
            .filter(|spent| !spent.is_null())
    }

    /// Fetches those of `txids` the snapshot lacks, answering why one could not be.
    fn complete(
        &mut self,
        mut txids: BTreeSet<Txid>,
        server: &mut Option<TxServer>,
        factory: &Factory,
    ) -> BTreeMap<Txid, String> {
        txids.retain(|txid| !self.transactions.contains_key(txid));
        let Some(server) = server.as_mut().filter(|_| !txids.is_empty()) else {
            return BTreeMap::new();
        };
        let (fetched, errors) = server.fetch(&txids);
        if let Err(error) = factory.keep_transactions(&fetched) {
            log::error!("fetched transactions not saved: {error}");
        }
        for tx in fetched {
            self.transactions.insert(tx.compute_txid(), tx);
        }
        errors
    }

    fn resolve_prevouts(
        &mut self,
        tx: &Transaction,
        client: &mut Option<Client>,
        endpoint: &str,
        verify: bool,
        allow_network: bool,
    ) -> String {
        let mut warning = String::new();
        for input in &tx.input {
            let outpoint = input.previous_output;
            if outpoint.is_null() || self.prevouts.contains_key(&outpoint) {
                continue;
            }
            if !self.transactions.contains_key(&outpoint.txid) && allow_network {
                let result = fetch_transaction(client, endpoint, verify, outpoint.txid);
                match result {
                    Ok(previous) => {
                        self.transactions.insert(outpoint.txid, previous);
                    }
                    Err(error) => {
                        warning = error;
                    }
                }
            }
            if let Some(output) = self
                .transactions
                .get(&outpoint.txid)
                .and_then(|previous| previous.output.get(outpoint.vout as usize))
            {
                self.prevouts.insert(outpoint, output.clone());
            }
        }
        warning
    }

    fn build_details(&self, tx: Transaction, mut warning: String) -> Result<RustTxDetails, String> {
        let txid = tx.compute_txid();
        let inputs: Vec<_> = tx
            .input
            .iter()
            .enumerate()
            .map(|(index, input)| {
                self.io(
                    index,
                    input.previous_output,
                    self.prevouts.get(&input.previous_output),
                )
            })
            .collect();
        let outputs: Vec<_> = tx
            .output
            .iter()
            .enumerate()
            .map(|(index, output)| self.io(index, OutPoint::new(txid, index as u32), Some(output)))
            .collect();
        let input_total_known = !tx.is_coinbase() && inputs.iter().all(|input| input.value_known);
        let input_total = if input_total_known {
            io_total(&inputs)?
        } else {
            0
        };
        let output_total = io_total(&outputs)?;
        let mut fee = if input_total_known {
            Some(
                input_total
                    .checked_sub(output_total)
                    .ok_or("Input total is lower than output total")?,
            )
        } else {
            None
        };
        if !input_total_known && warning.is_empty() {
            warning = "Some input values are unavailable".into();
        }
        let mut summary = self
            .history
            .iter()
            .find(|entry| entry.txid == txid.to_string())
            .cloned()
            .unwrap_or_else(|| RustTx {
                txid: txid.to_string(),
                status: "unknown".into(),
                ..RustTx::default()
            });
        summarize_ownership(&mut summary, &inputs, &outputs);
        if fee.is_none() && summary.fee_known {
            fee = Some(summary.fee);
        }
        summary.fee_known = fee.is_some();
        summary.fee = fee.unwrap_or(0);
        Ok(RustTxDetails {
            is_ok: true,
            warning,
            tx: summary,
            network: self.network.into(),
            version: tx.version.0,
            lock_time: tx.lock_time.to_consensus_u32(),
            weight: tx.weight().to_wu(),
            vsize: tx.vsize() as u64,
            inputs,
            outputs,
            input_total,
            input_total_known,
            output_total,
            fee: fee.unwrap_or(0),
            fee_known: fee.is_some(),
            fee_rate: fee.map_or(0.0, |fee| fee as f64 / tx.vsize() as f64),
            chain_tip: self.tip.unwrap_or(0),
            chain_tip_known: self.tip.is_some(),
            ..RustTxDetails::default()
        })
    }
}

/// The Electrum server a transaction the account does not hold is fetched from.
pub(crate) struct TxServer<'a> {
    endpoint: &'a str,
    verify: bool,
    /// Opened by the first fetch, then kept, as why it failed.
    client: Option<Result<Client, String>>,
}

impl<'a> TxServer<'a> {
    pub fn new(endpoint: &'a str, verify: bool) -> Self {
        Self {
            endpoint,
            verify,
            client: None,
        }
    }

    /// Fetches `txids` over one connection, with why each of the others was not. A failed
    /// connection ends it for all those left, and for the next fetches.
    fn fetch(&mut self, txids: &BTreeSet<Txid>) -> (Vec<Transaction>, BTreeMap<Txid, String>) {
        let mut fetched = Vec::new();
        let mut errors = BTreeMap::new();
        let (endpoint, verify) = (self.endpoint, self.verify);
        let client = self.client.get_or_insert_with(|| connect(endpoint, verify));
        for txid in txids {
            let result = match client {
                Ok(connected) => connected.get_tx(*txid),
                Err(error) => {
                    errors.insert(*txid, error.clone());
                    continue;
                }
            };
            match result.map_err(|e| (format!("Cannot fetch transaction {txid}: {e}"), e)) {
                Ok(tx) => match check_txid(&tx, *txid) {
                    Ok(()) => fetched.push(tx),
                    Err(error) => {
                        errors.insert(*txid, error);
                    }
                },
                Err((error, cause)) => {
                    if matches!(cause, ClientError::Transport(_)) {
                        *client = Err(error.clone());
                    }
                    errors.insert(*txid, error);
                }
            }
        }
        (fetched, errors)
    }
}

fn connect(endpoint: &str, verify: bool) -> Result<Client, String> {
    let (Some(host), Some(port)) = parse_electrum_url(endpoint) else {
        return Err("No usable Electrum endpoint".into());
    };
    Client::new(&host, port, certificate_check(verify)).map_err(|e| e.to_string())
}

fn check_txid(tx: &Transaction, expected: Txid) -> Result<(), String> {
    if tx.compute_txid() != expected {
        return Err(format!(
            "Electrum returned the wrong transaction for {expected}"
        ));
    }
    Ok(())
}

fn fetch_transaction(
    client: &mut Option<Client>,
    endpoint: &str,
    verify: bool,
    txid: Txid,
) -> Result<Transaction, String> {
    if client.is_none() {
        *client = Some(connect(endpoint, verify)?);
    }
    let tx = client
        .as_mut()
        .ok_or("Electrum client was not initialized")?
        .get_tx(txid)
        .map_err(|e| format!("Cannot fetch transaction {txid}: {e}"))?;
    check_txid(&tx, txid)?;
    Ok(tx)
}

fn io_total(ios: &[RustTxIo]) -> Result<u64, String> {
    ios.iter()
        .try_fold(0_u64, |total, io| total.checked_add(io.value))
        .ok_or_else(|| "Transaction amount total overflows".into())
}

pub(crate) fn details_result(result: Result<RustTxDetails, String>) -> RustTxDetails {
    match result {
        Ok(details) => details,
        Err(error) => RustTxDetails {
            error,
            ..RustTxDetails::default()
        },
    }
}

/// The details of `count` transactions, all failed when their account could not be read.
pub(crate) fn batch_result(
    details: Result<Vec<Result<RustTxDetails, String>>, String>,
    count: usize,
) -> Vec<RustTxDetails> {
    details
        .unwrap_or_else(|error| vec![Err(error); count])
        .into_iter()
        .map(details_result)
        .collect()
}

impl From<Result<BTreeSet<Txid>, String>> for AccountTxids {
    fn from(result: Result<BTreeSet<Txid>, String>) -> Self {
        let error = result.as_ref().err().cloned().unwrap_or_default();
        Self {
            is_ok: result.is_ok(),
            error,
            txids: result
                .unwrap_or_default()
                .iter()
                .map(ToString::to_string)
                .collect(),
        }
    }
}

fn summarize_ownership(summary: &mut RustTx, inputs: &[RustTxIo], outputs: &[RustTxIo]) {
    if summary.amount_known
        || inputs
            .iter()
            .any(|io| !io.value_known || !io.ownership_known)
    {
        return;
    }
    let owned_in: u64 = inputs
        .iter()
        .filter(|io| io.is_mine)
        .map(|io| io.value)
        .sum();
    let owned_out: u64 = outputs
        .iter()
        .filter(|io| io.is_mine)
        .map(|io| io.value)
        .sum();
    if owned_in == 0 && owned_out == 0 {
        return;
    }
    summary.direction = match (
        owned_in,
        owned_out > owned_in,
        outputs.iter().all(|io| io.is_mine),
    ) {
        (0, _, _) | (_, true, _) => "incoming",
        (_, _, true) => "self",
        _ => "outgoing",
    }
    .into();
    summary.amount = owned_in.abs_diff(owned_out);
    summary.amount_known = true;
}

pub(crate) fn apply_scanner_labels(
    details: &mut RustTxDetails,
    scanner: &ElectrumScanner,
) -> Result<(), String> {
    let labels = scanner.label_store().lock().map_err(|e| e.to_string())?;
    for io in details.inputs.iter_mut().chain(details.outputs.iter_mut()) {
        let outpoint = io.outpoint.parse::<OutPoint>().map_err(|e| e.to_string())?;
        if let Some(label) = labels.outpoint(outpoint) {
            io.label = label;
        }
    }
    let txid = details.tx.txid.parse::<Txid>().map_err(|e| e.to_string())?;
    if let Some(label) = labels.transaction(txid) {
        details.tx.label = label;
    }
    Ok(())
}

pub fn test_and_save_endpoint(
    account_name: String,
    server: crate::ffi::BackendServer,
    url: String,
    verify_certificate: bool,
) -> crate::ffi::EndpointResult {
    let result = (|| {
        let mut config = crate::config::Config::from_file(account_name)
            .map_err(|e| (crate::ffi::BackendErrorKind::Storage, e.to_string()))?;
        if server == crate::ffi::BackendServer::Blindbit
            && config.plugin_id == crate::musig::MUSIG_PLUGIN_ID
        {
            return Err((
                crate::ffi::BackendErrorKind::InvalidInput,
                "This account has no BlindBit endpoint".into(),
            ));
        }
        let url = crate::services::tested_url(server, url, verify_certificate, config.network)?;
        if server == crate::ffi::BackendServer::Electrum {
            config.set_electrum_url(url.clone());
            config.set_verify_certificate(verify_certificate);
        } else {
            config.set_blindbit_url(url.clone());
        }
        config
            .write_file()
            .map_err(|e| (crate::ffi::BackendErrorKind::Storage, e))?;
        Ok(crate::ffi::EndpointResult {
            connection_pending: false,
            kind: crate::ffi::BackendErrorKind::None,
            is_ok: true,
            saved: true,
            error: String::new(),
            url,
            verify_certificate: config.verify_certificate,
        })
    })();
    match result {
        Ok(result) => result,
        Err((kind, error)) => crate::ffi::EndpointResult {
            kind,
            error,
            ..crate::ffi::EndpointResult::default()
        },
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeSet,
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        sync::Arc,
        thread,
        time::Duration,
    };

    use bitcoin::{
        absolute::LockTime, consensus::encode::serialize_hex, hashes::Hash, transaction::Version,
        Amount, Network, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid, WPubkeyHash, Witness,
    };
    use bwk::bwk_electrum::coin_store::{Payment, PaymentStatus, PaymentType};

    use temp_dir::TempDir;

    use crate::{
        account::rust_txs,
        account_storage::Factory,
        config::Config,
        ffi::RustTx,
        state_crypt,
        tx_details::{TxServer, TxSnapshot},
    };

    fn funding() -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([1; 20])),
            }],
        }
    }

    fn spend() -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::from_height(123).expect("valid height"),
            input: vec![TxIn {
                previous_output: OutPoint::new(funding().compute_txid(), 0),
                witness: Witness::from_slice(&[&[7; 64]]),
                ..TxIn::default()
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(60_000),
                    script_pubkey: funding().output[0].script_pubkey.clone(),
                },
                TxOut {
                    value: Amount::from_sat(30_000),
                    script_pubkey: ScriptBuf::new_op_return([1, 2]),
                },
            ],
        }
    }

    fn snapshot(include_funding: bool) -> TxSnapshot {
        let tx = spend();
        let mut snapshot = TxSnapshot::new(
            Network::Regtest,
            vec![RustTx {
                txid: tx.compute_txid().to_string(),
                direction: "outgoing".into(),
                timestamp: 1_700_000_123,
                height: 120,
                label: "Payment".into(),
                status: "verified".into(),
                ..RustTx::default()
            }],
            Some(125),
        );
        snapshot.transactions.insert(tx.compute_txid(), tx.clone());
        if include_funding {
            snapshot
                .transactions
                .insert(funding().compute_txid(), funding());
        }
        snapshot
            .owned_scripts
            .insert(funding().output[0].script_pubkey.clone());
        snapshot
    }

    #[test]
    fn details_keep_real_metadata_and_exact_flow() {
        let tx = spend();
        let details = snapshot(true)
            .details(&tx.compute_txid().to_string(), "", true, false)
            .expect("stored details");
        assert_eq!(details.version, 2, "actual version");
        assert_eq!(details.lock_time, 123, "actual locktime");
        assert_eq!(details.weight, tx.weight().to_wu(), "includes real witness");
        assert_eq!(details.vsize, tx.vsize() as u64, "actual virtual size");
        assert_eq!(details.tx.timestamp, 1_700_000_123, "confirming timestamp");
        assert_eq!(details.tx.label, "Payment", "history label");
        assert_eq!(details.tx.status, "verified", "actual verification status");
        assert!(details.chain_tip_known, "stored chain tip available");
        assert_eq!(details.chain_tip, 125, "real chain tip");
        assert!(
            details.input_total_known && details.fee_known,
            "funding is stored"
        );
        assert_eq!(details.input_total, 100_000, "exact input sum");
        assert_eq!(details.output_total, 90_000, "exact output sum");
        assert_eq!(details.fee, 10_000, "exact transaction fee");
        assert_eq!(
            details.fee_rate,
            10_000.0 / tx.vsize() as f64,
            "actual fee rate"
        );
        assert_eq!(
            details.inputs[0].outpoint,
            tx.input[0].previous_output.to_string(),
            "input outpoint"
        );
        assert!(details.inputs[0].is_mine, "stored funding is owned");
        assert!(details.outputs[0].is_mine, "known change script is owned");
        assert_eq!(details.outputs[1].index, 1, "actual vout index");
        assert!(!details.outputs[1].is_mine, "OP_RETURN is not owned");
        assert!(
            details.outputs[1].address.is_empty(),
            "no fabricated address for OP_RETURN"
        );
        assert_eq!(
            details.outputs[1].script,
            hex::encode(tx.output[1].script_pubkey.as_bytes()),
            "actual script"
        );
    }

    #[test]
    fn offline_missing_prevouts_keep_amount_and_fee_unknown() {
        let details = snapshot(false)
            .details(
                &spend().compute_txid().to_string(),
                "not a server",
                true,
                false,
            )
            .expect("known transaction remains displayable offline");
        assert!(
            !details.input_total_known && !details.fee_known,
            "missing funding is not zero-valued funding"
        );
        assert!(
            !details.inputs[0].value_known,
            "input value is explicitly unknown"
        );
        assert!(
            details.inputs[0].address.is_empty() && details.inputs[0].script.is_empty(),
            "no invented prevout"
        );
        assert!(
            !details.warning.is_empty(),
            "partial details explain unavailable data"
        );
        assert_eq!(
            details.output_total, 90_000,
            "known output total remains exact"
        );
    }

    #[test]
    fn saved_funding_resolves_without_fetching() {
        let mut snapshot = snapshot(false);
        snapshot.prevouts.insert(
            spend().input[0].previous_output,
            funding().output[0].clone(),
        );
        let details = snapshot
            .details(
                &spend().compute_txid().to_string(),
                "not a server",
                true,
                true,
            )
            .expect("saved PSBT funding avoids a network request");
        assert!(details.fee_known, "PSBT prevout provides the exact fee");
        assert_eq!(details.fee, 10_000, "PSBT funding fee");
    }

    /// Answers the handshake every connection starts with.
    fn answer_version(reader: &mut impl BufRead, stream: &mut impl Write) {
        let mut request = String::new();
        reader.read_line(&mut request).expect("handshake request");
        let request: serde_json::Value = serde_json::from_str(&request).expect("JSON request");
        assert_eq!(request["method"], "server.version", "the first request");
        let response =
            serde_json::json!({"jsonrpc": "2.0", "id": request["id"], "result": ["test", "1.4"]});
        writeln!(stream, "{response}").expect("send the version");
    }

    fn prevout_server(wrong_tx: bool) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("isolated local server");
        let endpoint = listener.local_addr().expect("server address").to_string();
        let thread = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("client connects");
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("read timeout");
            let mut reader = BufReader::new(stream.try_clone().expect("clone socket"));
            answer_version(&mut reader, &mut stream);
            let mut request = String::new();
            reader.read_line(&mut request).expect("get_tx request");
            let request: serde_json::Value = serde_json::from_str(&request).expect("JSON request");
            assert_eq!(
                request["method"], "blockchain.transaction.get",
                "real Electrum get_tx API"
            );
            assert_eq!(
                request["params"][0],
                funding().compute_txid().to_string(),
                "requested missing prevout tx"
            );
            let tx = if wrong_tx { spend() } else { funding() };
            let response = serde_json::json!({"jsonrpc":"2.0", "id":request["id"], "result":serialize_hex(&tx)});
            writeln!(stream, "{response}").expect("send raw transaction");
        });
        (endpoint, thread)
    }

    #[test]
    fn missing_prevout_is_fetched_and_wrong_transaction_is_refused() {
        for wrong_tx in [false, true] {
            let (endpoint, server) = prevout_server(wrong_tx);
            let details = snapshot(false)
                .details(&spend().compute_txid().to_string(), &endpoint, true, true)
                .expect("transaction remains displayable");
            server.join().expect("local server finished");
            assert_eq!(
                details.fee_known, !wrong_tx,
                "fee availability for wrong_tx={wrong_tx}"
            );
            if wrong_tx {
                assert!(
                    details.warning.contains("wrong transaction"),
                    "wrong response is reported: {}",
                    details.warning
                );
            } else {
                assert_eq!(details.fee, 10_000, "fetched exact fee");
            }
        }
    }

    /// Answers `requests` transaction requests on one connection: `funding()`, and an error
    /// for any other.
    fn transaction_server(requests: usize) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("isolated local server");
        let endpoint = listener.local_addr().expect("server address").to_string();
        let thread = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("client connects");
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("read timeout");
            let mut reader = BufReader::new(stream.try_clone().expect("clone socket"));
            answer_version(&mut reader, &mut stream);
            let mut lines = reader.lines();
            for _ in 0..requests {
                let line = lines.next().expect("a request").expect("read request");
                let request: serde_json::Value = serde_json::from_str(&line).expect("JSON request");
                let mut response = serde_json::json!({"jsonrpc": "2.0", "id": request["id"]});
                if request["params"][0] == funding().compute_txid().to_string() {
                    response["result"] = serialize_hex(&funding()).into();
                } else {
                    response["error"] = serde_json::json!({"code": 2, "message": "unknown"});
                }
                writeln!(stream, "{response}").expect("send answer");
            }
        });
        (endpoint, thread)
    }

    fn account_factory(directory: &TempDir) -> Arc<Factory> {
        state_crypt::unlock_for_tests();
        let mut config = Config::new(
            "fetched".into(),
            crate::ffi::Network::Regtest,
            String::new(),
            String::new(),
            String::new(),
            None,
        );
        config.plugin_id = "musig".into();
        config.data_dir = directory.path().into();
        Factory::open(&config).expect("account storage")
    }

    #[test]
    fn missing_transactions_are_fetched_over_one_connection_and_kept() {
        let directory = TempDir::new().expect("isolated account");
        let factory = account_factory(&directory);
        let held = spend().compute_txid();
        let fetched = funding().compute_txid();
        let unknown = Txid::from_byte_array([9; 32]);
        let unrelated = Txid::from_byte_array([10; 32]);
        let related = BTreeSet::from([held, fetched, unknown]);
        let wanted = [held, fetched, unknown, unrelated].map(|txid| txid.to_string());

        let (endpoint, server) = transaction_server(2);
        let answers = snapshot(false).transactions(
            &wanted,
            &related,
            Some(TxServer::new(&endpoint, true)),
            &factory,
        );
        server.join().expect("one connection, two requests");
        let txids: Vec<_> = answers
            .iter()
            .map(|answer| answer.as_ref().ok().map(|details| details.tx.txid.clone()))
            .collect();
        assert_eq!(
            txids,
            [
                Some(held.to_string()),
                Some(fetched.to_string()),
                None,
                None
            ],
            "held and fetched ones answer, in the order asked"
        );
        assert!(
            answers[3]
                .as_ref()
                .is_err_and(|error| error.contains("not a transaction of this account")),
            "one of another account is refused without a request"
        );

        let offline = snapshot(false).transactions(&wanted[1..3], &related, None, &factory);
        assert!(offline[0].is_ok(), "fetched once: kept for the next time");
        assert!(
            offline[1]
                .as_ref()
                .is_err_and(|error| error.contains("offline")),
            "one not held is refused offline"
        );
    }

    #[test]
    fn the_funding_of_a_payment_is_fetched_once_and_answered() {
        let directory = TempDir::new().expect("isolated account");
        let factory = account_factory(&directory);
        let payment = spend().compute_txid();
        let source = funding().compute_txid();
        let unrelated = Txid::from_byte_array([10; 32]);
        let related = BTreeSet::from([payment]);
        let ask = |txids: &[Txid], server: Option<TxServer>| {
            let txids: Vec<_> = txids.iter().map(ToString::to_string).collect();
            snapshot(false).transactions(&txids, &related, server, &factory)
        };

        let offline = ask(&[payment, source], None);
        let details = offline[0].as_ref().expect("the payment is held");
        assert!(
            !details.inputs[0].value_known && !details.fee_known,
            "its funding is not known offline"
        );
        assert!(
            offline[1]
                .as_ref()
                .is_err_and(|error| error.contains("offline")),
            "the funding transaction is one to ask, not held yet"
        );

        let (endpoint, server) = transaction_server(1);
        let online = ask(&[payment, unrelated], Some(TxServer::new(&endpoint, true)));
        server.join().expect("one request");
        let details = online[0].as_ref().expect("the payment");
        assert_eq!(
            (details.inputs[0].value, details.fee_known, details.fee),
            (100_000, true, 10_000),
            "the input amount and the fee are told"
        );
        assert!(!details.inputs[0].address.is_empty(), "and the address");
        assert!(online[1].is_err(), "any other transaction is refused");

        let kept = ask(&[payment, source], None);
        assert!(
            kept[0].as_ref().is_ok_and(|details| details.fee_known),
            "fetched once: kept for the next time"
        );
        let details = kept[1].as_ref().expect("the funding transaction");
        assert_eq!(
            (details.tx.txid.clone(), details.output_total),
            (source.to_string(), 100_000),
            "a funding transaction is answered in full"
        );
    }

    #[test]
    fn missing_transaction_and_invalid_id_are_errors() {
        for id in ["bad-id".to_string(), funding().compute_txid().to_string()] {
            assert!(
                snapshot(false).details(&id, "", true, false).is_err(),
                "no invented transaction for {id}"
            );
        }
    }

    #[test]
    fn history_keeps_self_labels_timestamps_and_unconfirmed_first() {
        let payments = vec![
            Payment {
                txid: "self".into(),
                payment_type: PaymentType::ToSelf,
                status: PaymentStatus::Verified,
                amount: 100,
                label: "Consolidation".into(),
                height: Some(12),
                timestamp: Some(1_700_000_000),
            },
            Payment {
                txid: "incoming".into(),
                payment_type: PaymentType::Receive,
                status: PaymentStatus::Unconfirmed,
                amount: 200,
                label: String::new(),
                height: None,
                timestamp: None,
            },
        ];
        let history = rust_txs(payments);
        assert_eq!(
            history[0].txid, "incoming",
            "unconfirmed precedes confirmed"
        );
        assert_eq!(history[0].timestamp, 0, "no fabricated mempool date");
        assert_eq!(history[1].direction, "self", "self is not outgoing");
        assert_eq!(history[1].label, "Consolidation", "actual history label");
        assert_eq!(history[1].timestamp, 1_700_000_000, "real confirming time");
        assert!(
            !history[1].fee_known,
            "payment summary does not invent a zero fee"
        );
    }
}
