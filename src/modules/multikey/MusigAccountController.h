#pragma once

#include "account/ElectrumReconnect.h"
#include "host/ServiceAssembly.h"
#include "interfaces/backend/types.h"
#include "interfaces/keys.h"
#include "interfaces/types.h"
#include "modules/shared/AccountLifecycle.h"

#include <QByteArray>
#include <QHash>
#include <QList>
#include <QPointer>
#include <QSet>
#include <QString>
#include <QStringList>
#include <Qontrol>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <reckless.h>
#include <string>

class IKeys;
class MusigAccountWidget;

namespace account {
class AccountShell;
class ServiceContext;
} // namespace account

namespace backend {
class IBlockchain;
} // namespace backend

namespace musig {
class MusigServices;
} // namespace musig
class QThread;

// Owns the Rust account and the PSBT in flight. Drives MuSig2 as one
// keys()->sign() per round: Nonces, then PartialSigs, then finalize at Ready. On
// SignError::MusigSession requires an explicit restart before signing can continue.
class MusigAccountController : public AccountLifecycle {
    Q_OBJECT

public:
    enum class ElectrumState { Disconnected, Connecting, Connected, Disconnecting };

    MusigAccountController(const QString &account, MusigAccountWidget *widget);
    ~MusigAccountController() override;
    void init(const QString &account);
    void loadPanels();
    // The page the account's panels show in, null for none: the panels are built in it.
    void setShell(account::AccountShell *shell);
    [[nodiscard]] auto shell() const -> account::AccountShell *;
    [[nodiscard]] auto screen(const QString &screen) const -> std::optional<qontrol::Screen *>;
    auto getAccount() -> std::optional<rust::Box<MusigAccount>> &;
    auto network() -> Network override;
    // A new taproot address, the only kind it receives on. Empty on failure.
    auto newAddress() -> QString;
    auto getDescriptor() -> rust::String;
    // What a Multikey account's backup holds and what opens it.
    [[nodiscard]] static auto backupDescription() -> backend::BackupDescription;
    auto cosignerFingerprints() -> QStringList;
    // Electrum only.
    auto endpoints() -> QList<Endpoint> override;
    auto endpointUrl(Endpoint endpoint) -> QString override;
    [[nodiscard]] auto verifiesCertificate() const -> bool override;
    [[nodiscard]] auto isEndpointRunning(Endpoint endpoint) const -> bool override;
    // Electrum is running and no endpoint change is under way: a read may go online.
    [[nodiscard]] auto electrumUsable() const -> bool;
    // A signing request, a finalization, a reset or a broadcast runs.
    [[nodiscard]] auto endpointChangeRefusal() const -> QString override;
    // What Settings shows below the endpoints: the blockchain backend, the descriptor, the
    // cosigners and Delete.
    auto settingsExtras() -> QWidget *;
    // The module id of the blockchain backend chosen in Settings, empty for Electrum.
    [[nodiscard]] auto blockchainBackend() const -> QString;
    // The first block that can pay the account, a restored backup's: 0 when unknown.
    [[nodiscard]] auto birthdayHeight() const -> quint32;
    // The names typed for the account's spend paths, in the order review_policy() lists
    // them, empty for one that has none.
    [[nodiscard]] auto pathNames() const -> QStringList;
    // The name typed for the spend path each of `leaves` spends, empty when it has none.
    [[nodiscard]] auto pathNames(const rust::Vec<MusigSpendLeaf> &leaves) const -> QStringList;
    // A plugin is chosen as the blockchain backend but none supplies it: the services hold
    // no blockchain until it is installed or another backend is chosen.
    [[nodiscard]] auto blockchainBackendMissing() const -> bool;
    // Saves `module_id`, empty for Electrum, as the blockchain backend, then assembles the
    // services again over it, the old ones handed back. blockchainBackendFailed() answers a
    // refusal or a failed save.
    void chooseBlockchainBackend(const QString &module_id);
    // Whether Send lets a spend path still timelocked be picked, off until the user allows it.
    [[nodiscard]] auto lockedPathsAllowed() const -> bool;
    // Saves it, answered by lockedPathsSaved().
    void allowLockedPaths(bool allowed);
    // Whether Send lets each coin take its own spend path, off until the user allows it.
    [[nodiscard]] auto coinPathsAllowed() const -> bool;
    // Saves it, answered by coinPathsSaved().
    void allowCoinPaths(bool allowed);
    // Adds to `entries`, the keys in Keys by lowercase fingerprint, an entry holding its name
    // alone for each key of the policy not in Keys that has one, a restored backup's.
    void nameAbsentKeys(QHash<QString, KeyEntry> &entries);
    // The chosen blockchain backend plugin's service once assembled, null for Electrum or a
    // missing plugin.
    [[nodiscard]] auto blockchainBackendService() const -> backend::IBlockchain *;
    // The name of the chosen backend's plugin, its id when it is not installed.
    [[nodiscard]] auto blockchainBackendName() const -> QString;
    // The id of the chosen backend's plugin, on or not, empty for Electrum.
    [[nodiscard]] auto blockchainBackendPlugin() const -> QString;
    [[nodiscard]] auto services() const -> account::ServiceContext *;
    auto module() -> IModule * override;
    // stop() waits for the worker before it drops the account.
    void startWorker(QThread *worker) override;
    void requestEndpointTip(uint64_t req_id, Endpoint endpoint) override;
    void setEndpointConnected(uint64_t req_id, Endpoint endpoint, bool connected) override;
    auto electrumUrl() -> QString;
    [[nodiscard]] auto electrumState() const -> ElectrumState;
    [[nodiscard]] auto roundStatus() const -> MusigRoundStatus;
    [[nodiscard]] auto psbtInFlight() const -> QString;
    // The finalized transaction hex, empty until the PSBT in flight is finalized.
    // The keys asked to sign now, lowercased fingerprints.
    [[nodiscard]] auto signingKeys() const -> QSet<QString>;
    // The keys preparing a nonce-cache session now, lowercased fingerprints.
    [[nodiscard]] auto preparingKeys() const -> QSet<QString>;
    // Whether a nonce session was durably taken from cache for this attempt: Reset
    // exists from here on, even when the request it rode on failed afterward.
    [[nodiscard]] auto noncesAllocated() const -> bool;
    [[nodiscard]] auto isRestarting() const -> bool;
    [[nodiscard]] auto restartPending() const -> bool;
    [[nodiscard]] auto finalizedTx() const -> QString;
    // The fingerprints of the spend path the prepared transaction spends with, empty
    // with no transaction prepared.
    [[nodiscard]] auto spendSigners() const -> QStringList;
    // Those of spendSigners() with nothing left to sign.
    [[nodiscard]] auto signersDone() const -> QStringList;
    // How many signatures the spend paths need, and how many are in.
    [[nodiscard]] auto signaturesRequired() const -> int;
    [[nodiscard]] auto signaturesComplete() const -> int;
    // Whether every one of spendSigners() has to sign, no path taking some of its keys.
    [[nodiscard]] auto everySignerSigns() const -> bool;
    // The other wallets the prepared transaction spends coins of, each signed on its own.
    // A `wallet` below is 0 for the account's own, then their position from 1.
    [[nodiscard]] auto externalWallets() const -> const QList<MusigExternalWallet> &;
    // The name of the account of `wallet`.
    [[nodiscard]] auto walletName(int wallet) const -> QString;
    // Whether a key signs now for `wallet`: `fingerprint` is asked for one at a time.
    [[nodiscard]] auto signsFor(const QString &fingerprint, int wallet) const -> bool;
    // signingPlanReady() answers the id returned, 0 when there is nothing to sign now.
    auto requestSigningPlan() -> uint64_t;
    // Lists the spend paths of the coins at `outpoints` on a worker: spendLeavesListed()
    // answers the id returned, 0 when the account cannot be read now. `by_coin` lists those
    // of each coin too.
    auto requestSpendLeaves(const QStringList &outpoints, bool by_coin = false) -> uint64_t;
    [[nodiscard]] auto saveWarning() const -> QString;
    [[nodiscard]] auto activeRecordId() const -> QString;
    void listSavedPsbts(bool include_confirmed);
    void restoreSavedPsbt(const QString &id);
    void deleteSavedPsbt(const QString &id);
    void labelSavedPsbt(const QString &id, const QString &label);
    void retrySavedPsbts();
    // Saves the PSBT `text` holds (base64, or binary) ready to sign, or merges it into
    // the saved PSBT of its transaction; psbtImported() answers.
    void importSavedPsbt(const QByteArray &text);
    // For a plugin, beside the panels: psbtsRead() answers the first, with every saved PSBT,
    // and psbtSaved() the others, as IAccount tells them.
    void readPsbts(ReqId req_id);
    void addPsbt(ReqId req_id, const QByteArray &psbt);
    void mergePsbt(ReqId req_id, const QByteArray &psbt);
    void setPsbtTemplate(ReqId req_id, const QString &txid, const backend::TransactionTemplate &tx);

signals:
    // The account's coins and balance, polled after they may have changed.
    void updateCoins(SpendCoinsResult coins);
    void updateBalance(CoinState balance);
    // The read of pollCoins() answered, from its worker.
    void coinsPolled(SpendCoinsResult coins, CoinState balance);
    // The account's own plan, then those of externalWallets(), in their order.
    void signingPlanReady(uint64_t req_id, SigningPlan plan, QList<SigningPlan> external);
    void spendLeavesListed(uint64_t req_id, MusigSpendLeaves leaves);
    void electrumConnected(QString address);
    void electrumDisconnected();
    // The Electrum URL was saved.
    void electrumUrlChanged();
    void notificationReceived(uint64_t generation, Notification notif);
    // A prepared PSBT entered round 1.
    void prepared(QString psbt_v2_hex, QString txid);
    void sessionLoading();
    void prepareFailed(QString message);
    // exportTransaction() answered: the PSBTv2 restricted to its spend path, its change
    // registered.
    void transactionExported(QByteArray psbt);
    void exportFailed(QString message);
    void roundChanged(MusigRoundStatus status);
    void signingReset();
    void signingFailed(QString message, plugin::SignError kind);
    // The key `fingerprint` answered its request; roundChanged() follows.
    void signerAnswered(QString fingerprint);
    void signingCancelled();
    // Finalized at Ready.
    void transactionReady(QString tx_hex);
    // finalize_psbt failed at Ready.
    void finalizeFailed(QString message);
    void savedPsbtsListed(SavedPsbtList result);
    void savedPsbtRestored(SavedPsbtEntry entry);
    void savedPsbtsChanged();
    void saveWarningChanged(QString message);
    void savedPsbtFailed(QString message);
    void savedPsbtWarningChanged(QString message);
    void savedPsbtDeleteConfirmationNeeded(QString id);
    void psbtImported(SavedPsbtImport result);
    void psbtsRead(ReqId req_id, SavedPsbtList result);
    void psbtSaved(ReqId req_id, SavedPsbtImport result);
    // The saved PSBT of hex txid `txid` was created, changed or deleted.
    void psbtChanged(QString txid);
    void sessionCleared();
    // chooseBlockchainBackend() was refused or could not save: the backend is unchanged.
    void blockchainBackendFailed(QString message);
    // Answers allowLockedPaths(): why nothing changed, empty once saved.
    void lockedPathsSaved(QString error);
    // The same for allowCoinPaths().
    void coinPathsSaved(QString error);
    // The services were assembled again: blockchainBackendService() may have changed.
    void blockchainBackendChanged();

public slots:
    void loadPanel(const QString &name);
    void pollCoins();
    void onCoinsPolled(const SpendCoinsResult &coins, const CoinState &balance);
    void handleNotification(Notification notif);
    void onNotificationReceived(uint64_t generation, Notification notif);
    // A lost Electrum connection starts again.
    void onElectrumReconnect();
    // The reconnect gave up: the user is told, the connection stays down and a held back
    // reconnect is dropped.
    void onElectrumGaveUp(int losses);
    // A reconnect held back by a settings test or save runs.
    void onSettingsIdle();
    void stop();
    // Takes `psbt`, ITransaction::finalize() of the crafted `tx`, as the transaction in
    // flight: registers its change, restricts it to `spend`, the coins of `coin_paths` each
    // to its own path, and saves it before round 1.
    // A change index another adoption took refuses it: `tx` is to be crafted again. A change
    // past what a blockchain backend plugin watches is revealed to it first.
    void adoptTransaction(const backend::TransactionTemplate &tx, const MusigSpendLeaf &spend,
                          const rust::Vec<MusigCoinPath> &coin_paths, const QByteArray &psbt);
    // Hands `psbt`, ITransaction::finalize() of the crafted `tx`, out with no signing
    // session: registers its change and restricts it as above, saving nothing. A change
    // index another adoption or export took refuses it: `tx` is to be crafted again. A
    // change past what a blockchain backend plugin watches is revealed to it first.
    void exportTransaction(const backend::TransactionTemplate &tx, const MusigSpendLeaf &spend,
                           const rust::Vec<MusigCoinPath> &coin_paths, const QByteArray &psbt);
    // keys()->sign() with the key `fingerprint` alone, for the current round of `wallet` in
    // the PSBT in flight.
    void signRound(const QString &fingerprint, int wallet);
    // The same over the key's connected USB device, with no window: the caller shows
    // the wait.
    void signRoundOnDevice(const QString &fingerprint, int wallet);
    // Fills the key's nonce cache with one session, taking none for the transaction.
    void prepareNonces(const QString &fingerprint, int wallet);
    void cancelSigning();
    void restartRounds();
    void onKeysSigned(ReqId req_id, const QString &psbt_v2_hex);
    void onKeysError(std::optional<ReqId> req_id, const QString &message, plugin::SignError kind,
                     quint8 device_code);
    void onKeysCancelled(ReqId req_id);
    void onNoncesPrepared(ReqId req_id, const QString &fingerprint);
    void onWorkerFinished();
    void onEndpointFinished();
    void onAccountLoaded();
    void onRestartFinished();
    void onStorageFinished();
    void onSavedPsbtDeleteConfirmed(const QString &id);
    void onSavedPsbtDeleteCancelled(const QString &id);
    // The first funds read answered: the panels reading them are built.
    void onFundsAnswered();
    // A plugin was enabled or disabled: the services are assembled again when the chosen
    // blockchain backend came or went.
    void onEnabledPluginsChanged();
    void psbtClicked();
    void historyClicked();
    void coinsClicked();
    void sendClicked();
    void receiveClicked();
    void settingsClicked();

protected:
    // The key asked to sign and the wallet it signs for.
    struct SignTarget {
        QString fingerprint;
        int wallet = 0;
    };

    // What a key is asked to sign for a wallet.
    struct WalletRequest {
        QString psbt_v2_hex;
        // None for silent payment coins: Keys finds the one that spends them.
        QStringList descriptors;
        QString name;
    };

    friend class musig::MusigServices;

    // Broadcasts `transaction` through the storage queue, behind the saved progress writes,
    // then answers `done`. The finalized transaction in flight, once accepted, ends its
    // signing session. Refused (false, `done` never called) while a reset, a restart, an
    // endpoint change or another broadcast runs.
    auto startBroadcast(const QByteArray &transaction,
                        std::function<void(const backend::BroadcastResult &)> done) -> bool;
    // The blockchain backend plugin accepted the transaction of hex txid `txid`: its saved
    // transaction is marked broadcast, and the signing session it finalized ends.
    void recordBroadcast(const QString &txid);
    void startAcceptedWorker(QThread *worker);
    // Listens to the keys module and allocates the request of a round's signature, null
    // when no round can be signed now.
    // A request of `fingerprint`'s key allocated, null when none can be sent now (no
    // PSBT, or that key already asked). Every key may be asked at once.
    [[nodiscard]] auto beginSignRequest(const QString &fingerprint, int wallet)
        -> std::pair<IKeys *, ReqId>;
    [[nodiscard]] auto walletRequest(int wallet) -> WalletRequest;
    // Has Keys know the external wallets of the prepared transaction, so its keys and their
    // devices sign for them.
    void recordExternalWallets();
    void finalizeIfReady();
    // An account is loaded and no endpoint change, stop or deletion keeps it from preparing
    // a transaction.
    [[nodiscard]] auto preparable() const -> bool;
    // Answers `next` once the blockchain backend watches the change `psbt`, the PSBT of
    // `tx`, pays: at once when it does already or the account syncs from Electrum, after
    // revealing it otherwise; with the error that prevents it.
    void whenChangeWatched(const backend::TransactionTemplate &tx, const QByteArray &psbt,
                           const std::function<void(const QString &)> &next);
    // adoptTransaction() and exportTransaction() once the change is watched.
    void startAdoption(const backend::TransactionTemplate &tx, const MusigSpendLeaf &spend,
                       const rust::Vec<MusigCoinPath> &coin_paths, const QByteArray &psbt);
    void startExport(const backend::TransactionTemplate &tx, const MusigSpendLeaf &spend,
                     const rust::Vec<MusigCoinPath> &coin_paths, const QByteArray &psbt);
    // Writes `allowed` with `save`, then in `setting`, and answers with `answer`.
    void saveSetting(bool (*save)(rust::String, bool), bool &setting, bool allowed,
                     void (MusigAccountController::*answer)(QString));
    void retireSignRequests();
    // Re-reads the active attempt from Rust and refreshes everything that follows it.
    void refreshAttempt();
    void clearSigning();
    void enqueueStorage(std::function<void()> work, std::function<void()> done);
    void startStorage();
    void applyAttempt(const MusigAttemptSnapshot &snapshot);
    void setSaveWarning(const QString &message);
    void refreshActiveWarning();
    // An import or a merge is saved.
    void takeImport(const SavedPsbtImport &result);
    // Runs `save` on the storage thread: psbtSaved() answers.
    void savePsbt(ReqId req_id, std::function<SavedPsbtImport(const MusigAccount &)> save);
    // Saves `draft` once the blockchain backend watches its change.
    void saveDraft(ReqId req_id, const std::string &replaced, const PsbtDraft &draft);
    void completeSavedPsbtDeletion(const QString &id, const SavedPsbtMutation &result);
    void listenNotifications();
    // Assembles the account's services once: every one from Multikey, the blockchain from
    // the chosen backend.
    auto assembleServices() -> bool;
    // Every service from Multikey but the blockchain, from the chosen backend: a plugin's
    // is handed the account's watch, a missing one is the host's unsupported
    // implementation, never Electrum.
    auto serviceRequest() -> host::AssemblyRequest;
    // The module supplying the chosen blockchain backend, null for Electrum or when none
    // does.
    [[nodiscard]] auto backendModule() const -> IModule *;
    // The id of the plugin on whose module is `module_id`, empty when none is.
    [[nodiscard]] static auto pluginOf(const QString &module_id) -> QString;
    // The account's descriptor for the backend to watch, checksummed, with the time it was
    // created at when it records one. Unset when the descriptor does not parse.
    [[nodiscard]] auto accountWatch() const -> std::optional<backend::AccountWatch>;
    // Drops the panels and the services, then builds them again over the chosen backend.
    void reassemble();
    // The backend changed: Electrum disconnects for a plugin, and connects again once it is
    // chosen back.
    void followBlockchainBackend();
    // Probes the saved Electrum server, as the account opens, when Electrum is the chosen
    // backend and no connection runs.
    void probeChosenElectrum();
    void changeEndpoint(uint64_t req_id, Endpoint endpoint, bool connected, bool retry = false);
    void startEndpointChange();
    void loadAccount(const QString &name) override;
    void connectElectrum(bool retry) override;
    void electrumProbeFailed(bool retry, const EndpointResult &result) override;

private:
    MusigAccountWidget *m_widget = nullptr;
    QPointer<account::AccountShell> m_shell;
    musig::MusigServices *m_services = nullptr;
    std::optional<rust::Box<MusigAccount>> m_account = std::nullopt;
    QThread *m_notif_thread = nullptr;
    uint64_t m_notif_generation = 0;
    QList<QThread *> m_workers;
    // A coin read runs; the coins changed meanwhile, they are read again once it answers.
    bool m_polling = false;
    bool m_poll_again = false;
    ElectrumState m_electrum_state = ElectrumState::Disconnected;
    account::ElectrumReconnect *m_reconnect = new account::ElectrumReconnect(this);
    QString m_psbt_v2_hex;
    QString m_tx_hex;
    QString m_saved_record_id;
    QString m_save_warning;
    enum class DeletionState { Checking, AwaitingConfirmation, Deleting };
    QHash<QString, DeletionState> m_deletions;

    struct StorageWork {
        std::function<void()> work;
        std::function<void()> done;
    };

    std::deque<StorageWork> m_storage_queue;
    QThread *m_storage_thread = nullptr;
    // The saved PSBTs the running storage work changed, by txid.
    std::shared_ptr<rust::Vec<rust::String>> m_changed_psbts;
    bool m_finalizing = false;
    bool m_broadcast_pending = false;
    // The signers of the spend path of the prepared transaction.
    QStringList m_spend_signers;
    QStringList m_signers_done;
    int m_signatures_required = 0;
    int m_signatures_complete = 0;
    bool m_every_signer_signs = false;
    QList<MusigExternalWallet> m_external_wallets;
    // The PSBT in flight as the account's own keys are asked to sign it.
    QString m_request_psbt_v2_hex;
    // Sign requests in flight, each one key's, by request id. Answers are merged into
    // the PSBT as it is by then, so keys sign at once.
    QHash<ReqId, SignTarget> m_sign_reqs;
    // Nonce-cache preparations in flight, by request id.
    QHash<ReqId, SignTarget> m_prepare_reqs;
    QSet<ReqId> m_accepting_reqs;
    // A nonce session was durably taken from cache for this attempt.
    bool m_nonces_allocated = false;
    uint64_t m_next_plan_id = 0;
    uint64_t m_next_leaves_id = 0;
    QPointer<IKeys> m_signing_keys;
    bool m_resetting = false;
    std::shared_ptr<MusigAttemptSnapshot> m_restart_result;
    QString m_restart_source;
    bool m_restart_pending = false;
    std::uint64_t m_signing_generation = 0;
    std::uint64_t m_restart_generation = 0;
    bool m_init = false;
    bool m_panels_requested = false;
    std::shared_ptr<std::optional<rust::Box<MusigAccount>>> m_loading_account;
    bool m_stopping = false;
    bool m_stop_requested = false;
    std::shared_ptr<std::optional<rust::Box<MusigAccount>>> m_endpoint_account;
    std::shared_ptr<EndpointResult> m_endpoint_result;
    std::shared_ptr<bool> m_endpoint_replaced;
    Endpoint m_endpoint = Endpoint::Electrum;
    bool m_endpoint_busy = false;
    bool m_endpoint_retry = false;
    bool m_reconnect_pending = false;
    QList<Notification> m_endpoint_notifications;
    bool m_endpoint_connect = false;
    // The saved blockchain backend, a module id, empty for Electrum.
    QString m_blockchain_backend;
    // The id of its plugin, saved with it.
    QString m_backend_plugin;
    // The module the assembled blockchain comes from, null for Electrum or a missing one.
    QPointer<IModule> m_chain_module;
    bool m_backend_saving = false;
    bool m_allow_locked_paths = false;
    bool m_allow_coin_paths = false;
};
