//! The PSBTs a silent payment account saves. The one open to sign is kept as it is signed: a
//! failure to save it never keeps the transaction from being signed or sent.

use std::collections::BTreeSet;

use bitcoin::{consensus::encode::serialize_hex, Transaction};

use crate::{
    account::Account,
    backup_state::BackupPsbt,
    external_input::keep_told,
    ffi::{
        MusigSpendLeaf, SavedPsbtAttemptState, SavedPsbtEntry, SavedPsbtImport, SavedPsbtList,
        SavedPsbtMutation, SavedPsbtRecord, SavedPsbtRestore, TransactionTemplate,
    },
    psbt_identity::{parse_hex, view, PsbtIdentity},
    psbt_transfer::decode_psbt_text,
    saved_psbt::{self, apply_chain_state, frozen_entry, mutation_error, KnownTx, SavedPsbtStore},
    signing_wallets::retire_nonces,
    sp_signing::{self, Progress},
};

pub(crate) const ANOTHER_TRANSACTION: &str = "The PSBT is of another transaction";

const FINALIZED: &str = "This transaction is already saved and finalized";

/// What the account knows of the chain, for the state of its saved PSBTs.
struct ChainState {
    history: Vec<KnownTx>,
    /// The outpoints of its spent coins.
    spent: BTreeSet<String>,
}

impl Account {
    fn chain_state(&self) -> ChainState {
        ChainState {
            history: self.known_txs(),
            spent: self
                .coins()
                .into_iter()
                .filter(|coin| coin.spent)
                .map(|coin| coin.outpoint)
                .collect(),
        }
    }

    pub fn saved_psbts(&self, include_confirmed: bool) -> SavedPsbtList {
        let chain = self.chain_state();
        saved_psbt::listed(self.saved_store(), include_confirmed, |record| {
            saved_entry(record, &chain)
        })
    }

    pub fn restore_saved_psbt(&self, id: &str) -> SavedPsbtRestore {
        let chain = self.chain_state();
        saved_psbt::restored(self.saved_store(), id, |record| saved_entry(record, &chain))
    }

    pub fn label_saved_psbt(&self, id: &str, label: String) -> SavedPsbtMutation {
        self.saved_store()
            .and_then(|mut store| store.label(id, label))
            .unwrap_or_else(mutation_error)
    }

    pub fn delete_saved_psbt(&self, id: &str) -> SavedPsbtMutation {
        let mut open = self.open_psbt();
        let deleted = self
            .saved_store()
            .and_then(|mut store| store.delete(id))
            .unwrap_or_else(mutation_error);
        if deleted.is_ok && open.as_deref() == Some(id) {
            *open = None;
        }
        deleted
    }

    pub fn retry_saved_psbts(&self) -> SavedPsbtMutation {
        saved_psbt::retried(self.saved_store())
    }

    pub fn take_changed_psbts(&self) -> Vec<String> {
        saved_psbt::changed_ids(self.saved_store())
    }

    pub fn saved_psbt_error(&self) -> String {
        match self.saved_store() {
            Ok(store) => store.error(),
            Err(error) => error,
        }
    }

    /// See the bridge declaration.
    pub fn activate_saved_psbt(&self, id: &str) -> SavedPsbtRestore {
        let restored = self.restore_saved_psbt(id);
        if restored.is_ok {
            *self.open_psbt() = Some(id.to_string());
        }
        restored
    }

    /// See the bridge declaration.
    pub fn close_saved_psbt(&self) {
        *self.open_psbt() = None;
    }

    /// See the bridge declaration.
    pub fn start_saved_psbt(
        &self,
        tx_template: TransactionTemplate,
        psbt: &[u8],
    ) -> SavedPsbtRestore {
        match self.started(tx_template, psbt) {
            Ok(id) => self.activate_saved_psbt(&id),
            Err(error) => {
                log::error!("start_saved_psbt: {error}");
                SavedPsbtRestore {
                    error,
                    ..SavedPsbtRestore::default()
                }
            }
        }
    }

    /// The id of the saved PSBT of `psbt`, a PSBTv2 of `tx_template`: the one its transaction
    /// already has, with the signatures it got, when it spends every coin the same way.
    fn started(&self, tx_template: TransactionTemplate, psbt: &[u8]) -> Result<String, String> {
        let psbt_v2_hex = hex::encode(psbt);
        let identity = PsbtIdentity::read(&psbt_v2_hex)?;
        let mut store = self.saved_store()?;
        let saved = store.of_transaction(&identity).cloned();
        let mutation = match saved {
            Some(record) if !record.finalized_tx_hex.is_empty() => return Ok(record.id),
            Some(record) if same_paths(&record.tx_template, &tx_template) => {
                store.describe(&record.id, tx_template)?
            }
            Some(record) => store.replace(
                &record.id,
                tx_template,
                MusigSpendLeaf::default(),
                Vec::new(),
                psbt_v2_hex,
            )?,
            None => create(&mut store, tx_template, psbt_v2_hex)?,
        };
        Ok(mutation.record_id)
    }

    /// See the bridge declaration.
    pub fn import_psbt(&self, text: &[u8]) -> SavedPsbtImport {
        self.imported(text).unwrap_or_else(import_error)
    }

    /// See the bridge declaration.
    pub fn merge_psbt(&self, id: &str, text: &[u8]) -> SavedPsbtImport {
        self.merged(id, text).unwrap_or_else(import_error)
    }

    /// See the bridge declaration.
    pub fn overwrite_psbt(&self, id: &str, psbt_v2_hex: &str) -> SavedPsbtImport {
        self.overwritten(id, psbt_v2_hex)
            .unwrap_or_else(import_error)
    }

    fn imported(&self, text: &[u8]) -> Result<SavedPsbtImport, String> {
        let psbt = decode_psbt_text(text)?;
        let identity = PsbtIdentity::of(&psbt)?;
        let saved = self
            .saved_store()?
            .of_transaction(&identity)
            .map(|record| record.id.clone());
        if let Some(id) = saved {
            return self.merged(&id, text);
        }
        let tx_template = self.stated_template(&psbt)?;
        let spent = self
            .coins()
            .into_iter()
            .find(|coin| coin.spent && tx_template.input_outpoints.contains(&coin.outpoint));
        if let Some(coin) = spent {
            return Err(format!(
                "The PSBT spends {}, a coin already spent",
                coin.outpoint
            ));
        }
        let psbt = psbt.serialize().map_err(|e| format!("{e:?}"))?;
        let saved = create(&mut *self.saved_store()?, tx_template, hex::encode(psbt))?;
        Ok(import(saved, &identity, false))
    }

    /// Merges the PSBT `text` holds into the saved PSBT `id`, of the same transaction.
    fn merged(&self, id: &str, text: &[u8]) -> Result<SavedPsbtImport, String> {
        let identity = PsbtIdentity::of(&decode_psbt_text(text)?)?;
        let mut store = self.saved_store()?;
        let record = store.get(id)?.clone();
        if !PsbtIdentity::read(&record.current_psbt_v2_hex)?.same_transaction(&identity) {
            return Err(ANOTHER_TRANSACTION.into());
        }
        if !record.finalized_tx_hex.is_empty() {
            return Err(FINALIZED.into());
        }
        let merged = hex::encode(sp_signing::merge(
            &record.tx_template,
            &current_psbt(&record)?,
            text,
        )?);
        let saved = store.update(&record.id, &merged)?;
        Ok(import(saved, &PsbtIdentity::read(&merged)?, true))
    }

    fn overwritten(&self, id: &str, psbt_v2_hex: &str) -> Result<SavedPsbtImport, String> {
        let psbt = parse_hex(psbt_v2_hex)?;
        // Held so that the saved PSBT is not opened to sign meanwhile.
        let open = self.open_psbt();
        let previous = self.saved_store()?.replaceable(id, open.as_deref())?;
        let mut tx_template = self.stated_template(&psbt)?;
        keep_told(&mut tx_template, &view(&psbt)?, &previous)?;
        let saved = self.saved_store()?.replace_written(
            id,
            tx_template,
            MusigSpendLeaf::default(),
            Vec::new(),
            psbt_v2_hex.trim().to_lowercase(),
        )?;
        self.retire_nonces_of(&previous);
        Ok(import(saved, &PsbtIdentity::of(&psbt)?, false))
    }

    /// Retires the nonces the other wallets `record` spends coins of took for it, another PSBT
    /// being saved in its place.
    fn retire_nonces_of(&self, record: &SavedPsbtRecord) {
        let wallets = parse_hex(&record.current_psbt_v2_hex)
            .and_then(|psbt| sp_signing::wallets_of(&record.tx_template, &psbt))
            .unwrap_or_default();
        retire_nonces(
            self.network(),
            wallets.iter().map(|wallet| wallet.descriptor.as_str()),
            &record.current_psbt_v2_hex,
        );
    }

    /// See the bridge declaration.
    pub fn set_psbt_template(
        &self,
        replaced: &str,
        tx_template: TransactionTemplate,
    ) -> SavedPsbtImport {
        self.templated(replaced, tx_template)
            .unwrap_or_else(import_error)
    }

    fn templated(
        &self,
        replaced: &str,
        tx_template: TransactionTemplate,
    ) -> Result<SavedPsbtImport, String> {
        // Held so that the replaced PSBT is not opened to sign meanwhile.
        let open = self.open_psbt();
        let previous = if replaced.is_empty() {
            None
        } else {
            Some(self.saved_store()?.replaceable(replaced, open.as_deref())?)
        };
        let crafted = if tx_template.input_outpoints.is_empty() {
            self.select_transaction_coins(tx_template)
        } else {
            self.craft_transaction(tx_template)
        };
        if !crafted.complete {
            return Err(crafted.error);
        }
        let tx_template = crafted.transaction;
        let unsigned = self.finalize_transaction(tx_template.clone());
        if !unsigned.is_ok {
            return Err(unsigned.error);
        }
        let psbt_v2_hex = hex::encode(&unsigned.psbt);
        let identity = PsbtIdentity::read(&psbt_v2_hex)?;
        let mut store = self.saved_store()?;
        let same = store.of_transaction(&identity).cloned();
        let saved = match (previous, same) {
            (Some(previous), same) if same.as_ref().is_none_or(|same| same.id == previous.id) => {
                let saved = store.replace_written(
                    &previous.id,
                    tx_template,
                    MusigSpendLeaf::default(),
                    Vec::new(),
                    psbt_v2_hex,
                )?;
                self.retire_nonces_of(&previous);
                saved
            }
            (None, None) => create(&mut store, tx_template, psbt_v2_hex)?,
            // The change address is always the same: two equal templates make one transaction.
            (None, Some(same))
                if same.finalized_tx_hex.is_empty()
                    && same_paths(&same.tx_template, &tx_template) =>
            {
                let saved = SavedPsbtMutation {
                    is_ok: true,
                    error: String::new(),
                    save_error: store.error(),
                    record_id: same.id,
                };
                return Ok(import(
                    saved,
                    &PsbtIdentity::read(&same.current_psbt_v2_hex)?,
                    true,
                ));
            }
            _ => return Err("This transaction is already saved".into()),
        };
        Ok(import(saved, &identity, false))
    }

    /// The id of the saved PSBT open to sign when `psbt` is of its transaction.
    fn open_record(&self, psbt: &[u8]) -> Option<String> {
        let id = self.open_psbt().clone()?;
        let store = self.saved_store().ok()?;
        let saved = PsbtIdentity::read(&store.get(&id).ok()?.current_psbt_v2_hex).ok()?;
        let signed = PsbtIdentity::read(&hex::encode(psbt)).ok()?;
        saved.same_transaction(&signed).then_some(id)
    }

    /// `psbt`, a PSBTv2 of `tx_template`, with what `answer` adds: merged into the saved PSBT
    /// open to sign, which may have got more meanwhile.
    pub(crate) fn merge_open(
        &self,
        tx_template: &TransactionTemplate,
        psbt: &[u8],
        answer: &[u8],
    ) -> Result<Vec<u8>, String> {
        let Some(id) = self.open_record(psbt) else {
            return sp_signing::merge(tx_template, psbt, answer);
        };
        let mut store = self.saved_store()?;
        let current = current_psbt(store.get(&id)?)?;
        let merged = sp_signing::merge(tx_template, &current, answer)?;
        if merged != current {
            if let Err(error) = store.update(&id, &hex::encode(&merged)) {
                log::error!("signing progress not saved: {error}");
            }
        }
        Ok(merged)
    }

    /// Saves `psbt` as what the saved PSBT open to sign got.
    pub(crate) fn keep_signed(&self, psbt: &[u8]) {
        let Some(id) = self.open_record(psbt) else {
            return;
        };
        let saved = self
            .saved_store()
            .and_then(|mut store| store.update(&id, &hex::encode(psbt)));
        if let Err(error) = saved {
            log::error!("signatures not saved: {error}");
        }
    }

    /// Saves `tx`, finalized from the PSBTv2 `signed`, in the saved PSBT open to sign.
    pub(crate) fn keep_finalized(&self, signed: &[u8], tx: &Transaction) {
        let Some(id) = self.open_record(signed) else {
            return;
        };
        let saved = sp_signing::finalized(signed, tx).and_then(|psbt| {
            self.saved_store()?
                .finalized(&id, &hex::encode(psbt), &serialize_hex(tx))
        });
        if let Err(error) = saved {
            log::error!("finalized transaction not saved: {error}");
        }
    }

    /// Marks the saved PSBT of `tx`, sent to the network, broadcast, and labels its recipients
    /// with the descriptions it was given.
    pub(crate) fn keep_broadcast(&self, tx: &Transaction) -> Result<(), String> {
        let (sent, error) = self.saved_store().and_then(|mut store| {
            let sent = store.broadcast(tx.compute_txid())?;
            Ok((sent, store.error()))
        })?;
        for record in sent {
            let labels = current_psbt(&record).and_then(|psbt| {
                sp_signing::recipient_labels(&record.tx_template, &psbt, tx, self.network().into())
            });
            let labels = labels.unwrap_or_else(|error| {
                log::error!("the recipients are not labelled: {error}");
                Vec::new()
            });
            for label in labels {
                let labelled = self.set_label(label.kind, label.id, label.text);
                if !labelled.is_ok {
                    log::error!("label a recipient: {}", labelled.error);
                }
            }
        }
        if error.is_empty() {
            Ok(())
        } else {
            Err(error)
        }
    }

    /// Saves `psbt`, one a backup holds.
    pub(crate) fn restore_psbt(&self, psbt: &BackupPsbt) -> Result<(), String> {
        match psbt {
            BackupPsbt::Saved(record) => self.saved_store()?.restore((**record).clone()),
            BackupPsbt::Foreign(bytes) => {
                let imported = self.imported(bytes)?;
                if imported.save_error.is_empty() {
                    Ok(())
                } else {
                    Err(imported.save_error)
                }
            }
        }
    }
}

fn current_psbt(record: &SavedPsbtRecord) -> Result<Vec<u8>, String> {
    hex::decode(&record.current_psbt_v2_hex).map_err(|e| format!("Invalid PSBT hex: {e}"))
}

fn create(
    store: &mut SavedPsbtStore,
    tx_template: TransactionTemplate,
    psbt_v2_hex: String,
) -> Result<SavedPsbtMutation, String> {
    store.create(
        tx_template,
        MusigSpendLeaf::default(),
        Vec::new(),
        psbt_v2_hex,
    )
}

/// Whether two templates of one transaction spend the coins of other accounts through the same
/// spend paths.
fn same_paths(one: &TransactionTemplate, other: &TransactionTemplate) -> bool {
    let paths = |template: &TransactionTemplate| -> BTreeSet<(String, String)> {
        template
            .external_inputs
            .iter()
            .map(|input| (input.outpoint.clone(), input.variant.path_id.clone()))
            .collect()
    };
    paths(one) == paths(other)
}

fn import(saved: SavedPsbtMutation, identity: &PsbtIdentity, merged: bool) -> SavedPsbtImport {
    SavedPsbtImport {
        is_ok: true,
        error: String::new(),
        save_error: saved.save_error,
        record_id: saved.record_id,
        txid: identity.id().to_string(),
        merged,
    }
}

pub(crate) fn import_error(error: String) -> SavedPsbtImport {
    SavedPsbtImport {
        error,
        ..SavedPsbtImport::default()
    }
}

fn saved_entry(record: &SavedPsbtRecord, chain: &ChainState) -> Result<SavedPsbtEntry, String> {
    let mut entry = frozen_entry(record)?;
    let progress = sp_signing::progress(
        &record.tx_template,
        &current_psbt(record)?,
        !record.finalized_tx_hex.is_empty(),
    );
    // A plugin may save fields no signature is read from: that PSBT alone tells it.
    let (progress, unreadable) = match progress {
        Ok(progress) => (progress, String::new()),
        Err(error) => (Progress::default(), error),
    };
    entry.signatures_required = progress.required;
    entry.signatures_complete = progress.complete;
    entry.signatures_known = progress.known;
    entry.own_signed = progress.own;
    entry.attempts.push(SavedPsbtAttemptState {
        attempt_id: record.attempt_id,
        active: true,
        signatures_complete: progress.complete,
    });
    apply_chain_state(&mut entry, &chain.history, |outpoint| {
        chain.spent.contains(outpoint)
    });
    if !unreadable.is_empty() {
        entry.warning = unreadable;
    }
    Ok(entry)
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        absolute::LockTime, consensus::encode::deserialize_hex, hashes::Hash, transaction::Version,
        Address, Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid,
    };
    use bwk_sp::bwk_tx::bwk_psbt::{Output as PsbtOutput, PsbtV2};
    use temp_dir::TempDir;

    use crate::{
        account::{new_account_offline, Account},
        account_backup::RestoredState,
        backup_state::{psbts_object, saved_for_backup, BackupPsbt},
        config::Config,
        ffi::{
            LabelKind, Network, Output, RustExternalInput, SavedPsbtEntry, SavedPsbtRecord,
            SpSignRequest, TransactionTemplate, TxResult,
        },
        psbt_identity::parse_hex,
        sp_signing::tests::{add_foreign_fields, hot_answer, wallet_coin, Holder, FIRST, SECOND},
        state_crypt,
    };

    const FUNDING: u64 = 100_000;
    const SENT: u64 = 40_000;
    const FEE: u64 = 1000;
    /// More answers than any of these transactions needs.
    const MAX_ANSWERS: usize = 8;

    struct Wallet {
        _directory: TempDir,
        config: Config,
        account: Box<Account>,
        key: Holder,
        /// Its one coin, on its taproot sub-account.
        coin: String,
    }

    impl Wallet {
        fn funded() -> Self {
            state_crypt::unlock_for_tests();
            let directory = TempDir::new().expect("isolated account");
            let mut key = Holder::new(FIRST);
            let taproot = format!("tr({}/<0;1>/*)", key.account_key);
            key.knows(&taproot);
            let mut config = Config::new(
                "silent".into(),
                Network::Regtest,
                key.sp_descriptor.to_string(),
                "http://127.0.0.1:1".into(),
                "127.0.0.1:2".into(),
                None,
            );
            config.data_dir = directory.path().into();
            config.taproot_descriptor = taproot;
            config.write_file().expect("SP config");
            let account = open(&config);
            let received = account.new_receive_address("taproot");
            assert!(received.is_ok, "address: {}", received.error);
            let address: Address<_> = received.address.address.parse().expect("address");
            let funding = Transaction {
                version: Version::TWO,
                lock_time: LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::new(Txid::from_byte_array([77; 32]), 0),
                    ..TxIn::default()
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(FUNDING),
                    script_pubkey: address.assume_checked().script_pubkey(),
                }],
            };
            account.record_tx(&funding);
            Self {
                _directory: directory,
                config,
                account,
                key,
                coin: OutPoint::new(funding.compute_txid(), 0).to_string(),
            }
        }

        fn reopen(&mut self) {
            assert_eq!(self.account.shutdown_backend(), "", "the account closes");
            self.account = open(&self.config);
        }

        /// A payment to its own silent payment address, from its coin.
        fn payment(&self) -> TransactionTemplate {
            TransactionTemplate {
                outputs: vec![Output {
                    address: self.account.sp_address(),
                    amount: SENT,
                    label: "coffee".into(),
                    max: false,
                }],
                fee: FEE,
                fee_rate: 0.0,
                input_outpoints: vec![self.coin.clone()],
                external_inputs: Vec::new(),
            }
        }

        fn entries(&self) -> Vec<SavedPsbtEntry> {
            let list = self.account.saved_psbts(true);
            assert!(list.is_ok, "saved PSBTs: {}", list.error);
            list.entries
        }

        /// The one saved PSBT.
        fn entry(&self) -> SavedPsbtEntry {
            let mut entries = self.entries();
            assert_eq!(entries.len(), 1, "a single record");
            entries.remove(0)
        }

        /// What its key answers when asked to sign the whole of `entry`.
        fn signed(&self, entry: &SavedPsbtEntry) -> Vec<u8> {
            hot_answer(
                &self.key,
                &SpSignRequest {
                    psbt_v2_hex: entry.record.current_psbt_v2_hex.clone(),
                    ..SpSignRequest::default()
                },
            )
        }

        fn changed(&self) -> Vec<String> {
            self.account.take_changed_psbts()
        }

        /// The saved PSBT `id`.
        fn saved(&self, id: &str) -> SavedPsbtEntry {
            let found = self.account.restore_saved_psbt(id);
            assert!(found.is_ok, "saved PSBT {id}: {}", found.error);
            found.entry
        }

        /// Its payment, signed and saved: the id of it.
        fn signed_draft(&self) -> String {
            let added = self.account.set_psbt_template("", self.payment());
            assert!(added.is_ok, "added: {}", added.error);
            let signed = self.signed(&self.saved(&added.record_id));
            let merged = self.account.merge_psbt(&added.record_id, &signed);
            assert!(merged.is_ok, "signed: {}", merged.error);
            self.changed();
            added.record_id
        }

        /// The transaction the saved PSBT `id` is finalized in, or why it is not.
        fn finalized(&self, id: &str) -> TxResult {
            let opened = self.account.activate_saved_psbt(id);
            assert!(opened.is_ok, "opened: {}", opened.error);
            let record = opened.entry.record;
            let psbt = hex::decode(&record.current_psbt_v2_hex).expect("PSBT hex");
            let result = self.account.finalize_psbt(&record.tx_template, &psbt);
            self.account.close_saved_psbt();
            result
        }
    }

    fn psbt_of(entry: &SavedPsbtEntry) -> PsbtV2 {
        parse_hex(&entry.record.current_psbt_v2_hex).expect("saved PSBT")
    }

    fn hex_of(psbt: &PsbtV2) -> String {
        hex::encode(psbt.serialize().expect("PSBTv2"))
    }

    fn open(config: &Config) -> Box<Account> {
        let account = new_account_offline(config);
        assert!(account.is_ok(), "open: {}", account.get_error());
        account
    }

    #[test]
    fn a_draft_is_signed_and_sent_after_a_restart() {
        let mut wallet = Wallet::funded();
        assert!(wallet.entries().is_empty(), "no PSBT file yet");
        let added = wallet.account.set_psbt_template("", wallet.payment());
        assert!(added.is_ok, "added: {}", added.error);
        assert_eq!(added.save_error, "", "saved");
        let id = added.record_id.clone();
        assert_eq!(wallet.changed(), [id.clone()], "told by its id");

        wallet.reopen();
        let draft = wallet.entry();
        assert_eq!(
            (&draft.record.id, &draft.txid),
            (&id, &added.txid),
            "the same draft after a restart"
        );
        assert_eq!(
            (draft.signatures_complete, draft.signatures_required),
            (0, 1),
            "one key to sign"
        );
        assert_eq!(
            draft.output_total,
            FUNDING - FEE,
            "the recipient and the silent payment change"
        );

        let signed = wallet.signed(&draft);
        let merged = wallet.account.merge_psbt(&id, &signed);
        assert!(merged.is_ok, "signed copy: {}", merged.error);
        assert!(merged.merged, "it joins its draft");
        assert!(merged.txid != added.txid, "the txid is known at last");
        assert_eq!(
            wallet.changed(),
            [id.clone()],
            "told once, whatever its txid was"
        );
        let entry = wallet.entry();
        assert_eq!(entry.signatures_complete, 1, "its signature is in");

        let opened = wallet.account.activate_saved_psbt(&entry.record.id);
        assert!(opened.is_ok, "opened: {}", opened.error);
        let psbt = hex::decode(&entry.record.current_psbt_v2_hex).expect("PSBT hex");
        let result = wallet
            .account
            .finalize_psbt(&entry.record.tx_template, &psbt);
        assert!(result.is_ok, "finalized: {}", result.error);
        let tx: Transaction = deserialize_hex(&result.value).expect("transaction");
        assert_eq!(tx.compute_txid().to_string(), merged.txid, "its real txid");
        wallet.account.close_saved_psbt();
        wallet.reopen();
        let entry = wallet.entry();
        assert_eq!(
            entry.record.finalized_tx_hex, result.value,
            "the finalized transaction is saved"
        );
        let current = &entry.record.current_psbt_v2_hex;
        for refused in [
            wallet.account.set_psbt_template(&id, wallet.payment()),
            wallet.account.overwrite_psbt(&id, current),
        ] {
            assert!(
                !refused.is_ok && refused.error.contains("already finalized"),
                "a finalized transaction does not change: {}",
                refused.error
            );
        }

        wallet
            .account
            .keep_broadcast(&tx)
            .expect("the record is marked sent");
        assert!(wallet.entry().record.broadcast, "broadcast");
        let labels: Vec<_> = wallet
            .account
            .labels()
            .labels
            .into_iter()
            .filter(|label| label.kind == LabelKind::Outpoint)
            .collect();
        assert_eq!(labels.len(), 1, "one description, one label");
        assert!(
            labels[0].id.starts_with(&merged.txid) && labels[0].text == "coffee",
            "the output of the recipient is labelled: {:?}",
            labels[0]
        );
    }

    #[test]
    fn a_replaced_draft_keeps_nothing_of_the_former_transaction() {
        let wallet = Wallet::funded();
        let added = wallet.account.set_psbt_template("", wallet.payment());
        assert!(added.is_ok, "added: {}", added.error);
        let again = wallet.account.set_psbt_template("", wallet.payment());
        assert!(
            again.is_ok && again.merged && again.record_id == added.record_id,
            "the same transaction is saved once: {}",
            again.error
        );
        let labelled = wallet
            .account
            .label_saved_psbt(&added.record_id, "rent".into());
        assert!(labelled.is_ok, "labelled: {}", labelled.error);
        let merged = wallet
            .account
            .merge_psbt(&added.record_id, &wallet.signed(&wallet.entry()));
        assert!(merged.is_ok, "signed: {}", merged.error);

        let mut template = wallet.payment();
        template.outputs[0].amount = SENT / 2;
        let unsigned = wallet.account.finalize_transaction(template.clone());
        assert!(unsigned.is_ok, "unsigned: {}", unsigned.error);
        let replaced = wallet
            .account
            .set_psbt_template(&added.record_id, template.clone());
        assert!(replaced.is_ok, "replaced: {}", replaced.error);
        assert!(!replaced.merged, "another transaction");
        let entry = wallet.entry();
        assert_eq!(entry.record.label, "rent", "the label stays");
        for psbt in [
            &entry.record.original_psbt_v2_hex,
            &entry.record.baseline_psbt_v2_hex,
            &entry.record.current_psbt_v2_hex,
        ] {
            assert_eq!(
                *psbt,
                hex::encode(&unsigned.psbt),
                "no share, proof, script or signature is left"
            );
        }

        let opened = wallet.account.activate_saved_psbt(&entry.record.id);
        assert!(opened.is_ok, "opened: {}", opened.error);
        let refused = wallet
            .account
            .set_psbt_template(&replaced.record_id, wallet.payment());
        assert!(
            !refused.is_ok && refused.error.contains("being signed"),
            "it does not change under who signs it: {}",
            refused.error
        );
        wallet.account.close_saved_psbt();
        let changed = wallet
            .account
            .set_psbt_template(&replaced.record_id, wallet.payment());
        assert!(changed.is_ok, "closed: {}", changed.error);
    }

    #[test]
    fn an_overwritten_psbt_is_the_new_one_under_its_id_and_its_copy_is_left_alone() {
        let mut wallet = Wallet::funded();
        let id = wallet.signed_draft();
        let labelled = wallet.account.label_saved_psbt(&id, "rent".into());
        assert!(labelled.is_ok, "labelled: {}", labelled.error);
        let former = wallet.saved(&id);
        let copy = SavedPsbtRecord {
            id: "copy".into(),
            ..former.record.clone()
        };
        wallet
            .account
            .restore_psbt(&BackupPsbt::Saved(Box::new(copy.clone())))
            .expect("a second PSBT of the transaction");
        wallet.changed();

        let mut psbt = psbt_of(&former);
        add_foreign_fields(&mut psbt);
        psbt.inputs[0].psbt.tap_key_sig = None;
        psbt.outputs[0].amount -= Amount::from_sat(FEE);
        psbt.outputs.push(PsbtOutput {
            amount: Amount::ZERO,
            script_pubkey: Some(ScriptBuf::new_op_return([1, 2, 0xab])),
            psbt: bitcoin::psbt::Output::default(),
        });
        let given = hex_of(&psbt);
        let saved = wallet.account.overwrite_psbt(&id, &given);
        assert!(saved.is_ok, "overwritten: {}", saved.error);
        assert_eq!((&saved.record_id, saved.merged), (&id, false));
        assert_ne!(saved.txid, former.txid, "another transaction");
        assert_eq!(
            wallet.account.take_changed_psbts(),
            [id.clone()],
            "one change"
        );

        wallet.reopen();
        assert_eq!(wallet.entries().len(), 2, "both are listed");
        let entry = wallet.saved(&id);
        for kept in [
            &entry.record.original_psbt_v2_hex,
            &entry.record.baseline_psbt_v2_hex,
            &entry.record.current_psbt_v2_hex,
        ] {
            assert_eq!(*kept, given, "byte for byte, nothing added nor kept");
        }
        assert_eq!(
            (
                entry.record.label.as_str(),
                entry.record.created_at,
                &entry.txid
            ),
            ("rent", former.record.created_at, &saved.txid),
            "its label and its creation date stay"
        );
        assert_eq!(
            entry.frozen_template.fee,
            2 * FEE,
            "the fee of the new transaction"
        );
        let outputs = &entry.frozen_template.outputs;
        assert!(
            outputs
                .iter()
                .any(|output| output.address == wallet.account.sp_address()
                    && output.label == "coffee"),
            "the recipient still paid keeps its description: {outputs:?}"
        );
        assert!(
            outputs
                .iter()
                .any(|output| output.address == "0102ab" && output.amount == 0),
            "the output with no address is told by its data: {outputs:?}"
        );
        assert_eq!(entry.signatures_complete, 0, "the signature is gone");
        assert_eq!(
            wallet.saved("copy").record.current_psbt_v2_hex,
            copy.current_psbt_v2_hex,
            "the other PSBT is untouched"
        );

        let refused = wallet
            .account
            .merge_psbt(&id, &wallet.signed(&wallet.saved("copy")));
        assert!(
            !refused.is_ok && refused.error.contains("another transaction"),
            "a signature of the former transaction is refused: {}",
            refused.error
        );
        let merged = wallet
            .account
            .merge_psbt(&id, &wallet.signed(&wallet.saved(&id)));
        assert!(merged.is_ok, "signed again: {}", merged.error);
        let result = wallet.finalized(&id);
        assert!(result.is_ok, "finalized: {}", result.error);
        let tx: Transaction = deserialize_hex(&result.value).expect("transaction");
        assert_eq!(
            tx.compute_txid().to_string(),
            saved.txid,
            "the one it was given"
        );
        assert!(
            wallet.saved("copy").record.finalized_tx_hex.is_empty(),
            "the other PSBT is not finalized with it"
        );
    }

    #[test]
    fn a_transaction_saved_twice_goes_on_in_its_newest_psbt() {
        let wallet = Wallet::funded();
        let id = wallet.signed_draft();
        let record = wallet.saved(&id).record;
        for (copy, created_at) in [("older", 1), ("newer", record.created_at + 1)] {
            wallet
                .account
                .restore_psbt(&BackupPsbt::Saved(Box::new(SavedPsbtRecord {
                    id: copy.into(),
                    created_at,
                    ..record.clone()
                })))
                .expect("another PSBT of the transaction");
        }
        let text = hex::decode(&record.current_psbt_v2_hex).expect("PSBT hex");
        assert_eq!(wallet.account.import_psbt(&text).record_id, "newer");
        let result = wallet.finalized("newer");
        assert!(result.is_ok, "finalized: {}", result.error);
        assert_eq!(
            wallet.account.import_psbt(&text).record_id,
            id,
            "the newest not finalized"
        );
    }

    #[test]
    fn a_refused_psbt_leaves_the_saved_one() {
        let wallet = Wallet::funded();
        let id = wallet.signed_draft();
        let record = wallet.saved(&id).record;
        let edited = |edit: &dyn Fn(&mut PsbtV2)| {
            let mut psbt = psbt_of(&wallet.saved(&id));
            edit(&mut psbt);
            hex_of(&psbt)
        };
        let plain = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output: Vec::new(),
        };
        let v0 = bitcoin::Psbt::from_unsigned_tx(plain).expect("PSBT");
        for (given, why, what) in [
            ("not hex".into(), "Invalid PSBT", "no PSBT"),
            (
                hex::encode(v0.serialize()),
                "Invalid PSBT",
                "a PSBT version 0",
            ),
            (
                edited(&|psbt| psbt.inputs[0].previous_output.vout += 1),
                "no coin of this account",
                "no coin of the account",
            ),
            (
                edited(&|psbt| psbt.outputs[0].amount = Amount::from_sat(2 * FUNDING)),
                "more than its inputs",
                "a negative fee",
            ),
            (
                edited(&|psbt| psbt.inputs[0].psbt.witness_utxo = None),
                "input values",
                "a fee that cannot be told",
            ),
            (
                edited(&|psbt| {
                    psbt.outputs.push(PsbtOutput {
                        amount: Amount::ZERO,
                        script_pubkey: Some(ScriptBuf::from_bytes(vec![0x51])),
                        psbt: bitcoin::psbt::Output::default(),
                    });
                }),
                "no address",
                "a script nothing names",
            ),
        ] {
            let refused = wallet.account.overwrite_psbt(&id, &given);
            assert!(
                !refused.is_ok && refused.error.contains(why),
                "{what}: {}",
                refused.error
            );
        }
        let current = &record.current_psbt_v2_hex;
        for unknown in ["", "00", wallet.saved(&id).txid.as_str()] {
            let refused = wallet.account.overwrite_psbt(unknown, current);
            assert!(
                !refused.is_ok && refused.error.contains("not found"),
                "'{unknown}' is no id: {}",
                refused.error
            );
        }
        assert!(
            wallet.account.activate_saved_psbt(&id).is_ok,
            "opened to sign"
        );
        let refused = wallet.account.overwrite_psbt(&id, current);
        assert!(
            !refused.is_ok && refused.error.contains("being signed"),
            "open to sign: {}",
            refused.error
        );
        assert!(wallet.changed().is_empty(), "nothing changed");
        assert_eq!(
            serde_json::to_value(wallet.saved(&id).record).expect("JSON"),
            serde_json::to_value(&record).expect("JSON"),
            "the same record"
        );
    }

    #[test]
    fn a_silent_payment_script_taken_out_is_derived_again() {
        let wallet = Wallet::funded();
        let id = wallet.signed_draft();
        let former = wallet.saved(&id);
        let mut psbt = psbt_of(&former);
        psbt.inputs[0].psbt.tap_key_sig = None;
        for output in &mut psbt.outputs {
            output.script_pubkey = None;
        }
        let saved = wallet.account.overwrite_psbt(&id, &hex_of(&psbt));
        assert!(saved.is_ok, "overwritten: {}", saved.error);
        assert_ne!(saved.txid, former.txid, "no txid without its scripts");
        let merged = wallet
            .account
            .merge_psbt(&id, &wallet.signed(&wallet.saved(&id)));
        assert!(merged.is_ok, "signed again: {}", merged.error);
        assert_eq!(merged.txid, former.txid, "the same scripts");
        let result = wallet.finalized(&id);
        assert!(result.is_ok, "finalized: {}", result.error);
    }

    #[test]
    fn a_stale_signature_is_told_when_finalizing() {
        let wallet = Wallet::funded();
        let id = wallet.signed_draft();
        let mut psbt = psbt_of(&wallet.saved(&id));
        psbt.outputs[0].amount -= Amount::from_sat(FEE);
        let saved = wallet.account.overwrite_psbt(&id, &hex_of(&psbt));
        assert!(saved.is_ok, "saved as it is: {}", saved.error);
        let refused = wallet.finalized(&id);
        assert!(
            !refused.is_ok && refused.error.contains("Failed to finalize"),
            "the signature is of another transaction: {}",
            refused.error
        );
        assert!(
            wallet.saved(&id).record.finalized_tx_hex.is_empty(),
            "nothing to send"
        );
    }

    #[test]
    fn a_template_the_account_cannot_pay_saves_nothing() {
        let wallet = Wallet::funded();
        let mut unknown = wallet.payment();
        unknown.input_outpoints = vec![OutPoint::new(Txid::all_zeros(), 0).to_string()];
        let mut nameless = wallet.payment();
        nameless.input_outpoints.clear();
        nameless.outputs.clear();
        let mut dear = wallet.payment();
        dear.input_outpoints.clear();
        dear.outputs[0].amount = 2 * FUNDING;
        let spending = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: wallet.coin.parse().expect("outpoint"),
                ..TxIn::default()
            }],
            output: Vec::new(),
        };
        for (template, what) in [
            (unknown, "an unknown input"),
            (nameless, "neither input nor output"),
            (dear, "more than the account holds"),
        ] {
            let refused = wallet.account.set_psbt_template("", template);
            assert!(!refused.is_ok && !refused.error.is_empty(), "{what}");
        }
        wallet.account.record_tx(&spending);
        let refused = wallet.account.set_psbt_template("", wallet.payment());
        assert!(!refused.is_ok && !refused.error.is_empty(), "a spent coin");
        let gone = wallet
            .account
            .set_psbt_template(&Txid::all_zeros().to_string(), wallet.payment());
        assert!(
            !gone.is_ok && gone.error.contains("not found"),
            "no such draft: {}",
            gone.error
        );
        assert!(wallet.entries().is_empty(), "nothing saved");
    }

    #[test]
    fn coins_go_together_in_the_change() {
        let wallet = Wallet::funded();
        let mut template = wallet.payment();
        template.outputs.clear();
        let added = wallet.account.set_psbt_template("", template);
        assert!(added.is_ok, "added: {}", added.error);
        let entry = wallet.entry();
        assert!(entry.frozen_template.outputs.is_empty(), "no recipient");
        assert_eq!(entry.output_total, FUNDING - FEE, "all but the fee");
    }

    #[test]
    fn a_started_signing_is_saved_and_goes_on_after_a_restart() {
        let mut wallet = Wallet::funded();
        let mut other = Holder::new(SECOND);
        let savings = format!("tr({}/<0;1>/*)", other.account_key);
        other.knows(&savings);
        let external = wallet_coin(&savings, 1);
        let mut template = wallet.payment();
        template.external_inputs.push(RustExternalInput {
            outpoint: external.outpoint.clone(),
            amount: external.value,
            account: "Savings".into(),
            variant: external.variants[0].clone(),
            registrations: Vec::new(),
        });
        let unsigned = wallet.account.finalize_transaction(template.clone());
        assert!(unsigned.is_ok, "unsigned: {}", unsigned.error);
        let started = wallet
            .account
            .start_saved_psbt(template.clone(), &unsigned.psbt);
        assert!(started.is_ok, "started: {}", started.error);
        assert_eq!(started.entry.signatures_required, 2, "a key per wallet");
        template.outputs[0].label = "lunch".into();
        let again = wallet
            .account
            .start_saved_psbt(template.clone(), &unsigned.psbt);
        assert!(again.is_ok, "started again: {}", again.error);
        assert_eq!(
            (
                again.entry.record.id.as_str(),
                again.entry.record.tx_template.outputs[0].label.as_str()
            ),
            (started.entry.record.id.as_str(), "lunch"),
            "one record, with the last description"
        );

        let mut psbt = unsigned.psbt;
        for _ in 0..MAX_ANSWERS {
            let state = wallet.account.signing_state(&template, &psbt);
            assert!(state.is_ok, "signing state: {}", state.error);
            let Some(request) = state.requests.first() else {
                break;
            };
            let own = wallet.key.fingerprint().to_string();
            let holder = if request.fingerprint.is_empty() || request.fingerprint == own {
                &wallet.key
            } else {
                &other
            };
            let answer = hot_answer(holder, request);
            let merged = wallet.account.merge_signed(&template, &psbt, &answer);
            assert!(merged.is_ok, "answer merged: {}", merged.error);
            // Closed after each answer: the next key goes on from what is saved.
            wallet.reopen();
            let entry = wallet.entry();
            psbt = hex::decode(&entry.record.current_psbt_v2_hex).expect("PSBT hex");
            assert_eq!(psbt, merged.psbt, "the answer is saved");
            let opened = wallet.account.activate_saved_psbt(&entry.record.id);
            assert!(opened.is_ok, "opened again: {}", opened.error);
        }
        assert_eq!(wallet.entry().signatures_complete, 2, "both keys signed");
        let result = wallet.account.finalize_psbt(&template, &psbt);
        assert!(result.is_ok, "finalized: {}", result.error);
        assert_eq!(wallet.entry().record.finalized_tx_hex, result.value);
    }

    #[test]
    fn an_answer_joins_what_the_open_psbt_got_meanwhile() {
        let wallet = Wallet::funded();
        let unsigned = wallet.account.finalize_transaction(wallet.payment());
        let started = wallet
            .account
            .start_saved_psbt(wallet.payment(), &unsigned.psbt);
        assert!(started.is_ok, "started: {}", started.error);
        let signed = wallet.signed(&started.entry);
        assert!(
            wallet
                .account
                .merge_psbt(&started.entry.record.id, &signed)
                .is_ok,
            "a plugin merges a signed copy"
        );
        let older = wallet
            .account
            .merge_signed(&wallet.payment(), &unsigned.psbt, &unsigned.psbt);
        assert!(older.is_ok, "an older copy adds nothing: {}", older.error);
        assert_eq!(
            hex::encode(&older.psbt),
            wallet.entry().record.current_psbt_v2_hex,
            "the signature is kept"
        );

        let deleted = wallet.account.delete_saved_psbt(&started.entry.record.id);
        assert!(deleted.is_ok, "deleted: {}", deleted.error);
        let alone = wallet
            .account
            .merge_signed(&wallet.payment(), &unsigned.psbt, &signed);
        assert!(
            alone.is_ok,
            "signing goes on with nothing saved: {}",
            alone.error
        );
        assert!(wallet.entries().is_empty(), "and saves nothing");
    }

    #[test]
    fn a_backup_brings_the_drafts_back() {
        let wallet = Wallet::funded();
        let added = wallet.account.set_psbt_template("", wallet.payment());
        assert!(added.is_ok, "added: {}", added.error);
        let records = saved_for_backup(&[wallet.entry().record]);
        assert_eq!(records.len(), 1, "the backup holds the draft");
        assert!(
            psbts_object(&records).expect("BIP139 PSBTs").is_empty(),
            "a v0 PSBT would lose its silent payment outputs"
        );

        // The same key, no coin found yet.
        let mut config = wallet.config.clone();
        config.account_name = "restored".into();
        config.write_file().expect("SP config");
        let account = open(&config);
        let state = RestoredState {
            psbts: records
                .into_iter()
                .map(|record| BackupPsbt::Saved(Box::new(record)))
                .collect(),
            ..RestoredState::default()
        };
        assert_eq!(account.restore_state(&state), Ok(0), "none is left out");
        let saved = account.saved_psbts(true);
        assert!(saved.is_ok, "restored: {}", saved.error);
        assert_eq!(
            saved
                .entries
                .iter()
                .map(|entry| (entry.record.id.as_str(), entry.txid.as_str()))
                .collect::<Vec<_>>(),
            [(added.record_id.as_str(), added.txid.as_str())],
            "the draft is back under its id"
        );
    }
}
