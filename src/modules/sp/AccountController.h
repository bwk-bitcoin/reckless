#pragma once

#include "account/ElectrumReconnect.h"
#include "interfaces/backend/types.h"
#include "modules/shared/SavedPsbtAccount.h"

#include <QByteArray>
#include <QList>
#include <QPointer>
#include <QString>
#include <QThread>
#include <Qontrol>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <reckless.h>

class AccountWidget;

namespace account {
class AccountShell;
class ServiceContext;
} // namespace account

class AccountController : public SavedPsbtAccount {
    Q_OBJECT

public:
    AccountController(const QString &account, AccountWidget *widget);
    ~AccountController() override;
    auto init(const QString &account) -> void;
    [[nodiscard]] auto screen(const QString &screen) const
        -> std::optional<qontrol::Screen *> override;
    virtual auto loadPanels() -> void;
    // The page the account's panels show in, null for none: the panels are built in it.
    void setShell(account::AccountShell *shell);
    [[nodiscard]] auto shell() const -> account::AccountShell *;
    virtual auto getSpAddress() -> rust::String;
    auto network() -> Network override;
    virtual auto hasSegwit() -> bool;
    virtual auto hasTaproot() -> bool;
    virtual auto getDescriptor() -> rust::String;
    // What an SP account's backup holds and what opens it.
    [[nodiscard]] static auto backupDescription() -> backend::BackupDescription;
    // BlindBit, then Electrum.
    auto endpoints() -> QList<Endpoint> override;
    auto endpointUrl(Endpoint endpoint) -> QString override;
    [[nodiscard]] auto verifiesCertificate() const -> bool override;
    [[nodiscard]] auto isEndpointRunning(Endpoint endpoint) const -> bool override;
    // A read may go online: Electrum is running, or the account has no sub-account to connect
    // and only its saved server is known, and no endpoint change is under way.
    [[nodiscard]] auto electrumUsable() -> bool;
    // The account's service context, null for a mock account.
    [[nodiscard]] auto services() const -> account::ServiceContext *;
    auto module() -> IModule * override;
    [[nodiscard]] auto coins() const -> qontrol::Screen *;
    auto getAccount() -> std::optional<rust::Box<Account>> &;
    // stop() waits for the worker before it drops the account and before stopped()
    // lets the owner delete them.
    void startWorker(QThread *worker) override;
    void requestEndpointTip(uint64_t req_id, Endpoint endpoint) override;
    void setEndpointConnected(uint64_t req_id, Endpoint endpoint, bool connected) override;

    [[nodiscard]] auto activeRecordId() const -> QString override;
    void restoreSavedPsbt(const QString &id) override;
    void setPsbtTemplate(ReqId req_id, const QString &txid,
                         const backend::TransactionTemplate &tx) override;
    // For the signing step, on the storage thread. Nothing answers once closeSavedPsbt() or
    // another saved PSBT opened.
    // Saves `psbt`, the PSBTv2 of `tx`, as the one being signed: psbtStarted() answers with
    // the signatures its transaction already got.
    void startSavedPsbt(const backend::TransactionTemplate &tx, const QByteArray &psbt);
    // Adds the signatures of `answer` to `psbt`: signaturesMerged() answers.
    void mergeSigned(const backend::TransactionTemplate &tx, const QByteArray &psbt,
                     const QByteArray &answer);
    // Finalizes `psbt`, fully signed: signingFinalized() answers.
    void finalizeSigned(const backend::TransactionTemplate &tx, const QByteArray &psbt);
    // The signing step let go of its transaction, which stays saved.
    void closeSavedPsbt();
    // Broadcasts `transaction` through the storage queue, behind the saved progress writes,
    // then answers `done`. Refused (false, `done` never called) while the account stops or is
    // handed to an endpoint change.
    auto startBroadcast(const QByteArray &transaction,
                        std::function<void(const backend::BroadcastResult &)> done) -> bool;

signals:
    // Not saved, a failure still lets the transaction be signed.
    void psbtStarted(SavedPsbtRestore result);
    void signaturesMerged(SpMerge result);
    void signingFinalized(TxResult result);
    // The saved PSBT being signed got more signatures from elsewhere.
    void activePsbtChanged(SavedPsbtEntry entry);
    void activePsbtDeleted();
    // The account's coins and balance, polled after they may have changed.
    void updateCoins(SpendCoinsResult coins);
    void updateBalance(CoinState balance);
    // The read of pollCoins() or readCoins() answered, from its worker.
    void coinsPolled(SpendCoinsResult coins, CoinState balance);
    // A read of the coins starts: it serves the readCoins() asked before.
    void coinsReadStarted();
    void coinsRead(const SpendCoinsResult &coins, const CoinState &balance);
    // The account can't be read any more.
    void coinsReadRefused();
    void newAddress(rust::String addr);
    void waitingForBlocks(uint32_t tip_height);
    void scannerStateChanged(bool running);
    void electrumConnected(QString address);
    void electrumDisconnected();
    void notificationReceived(uint64_t generation, Notification notif);

public slots:
    auto loadPanel(const QString &name) -> void override;
    auto insertPanel(qontrol::Panel *panel) -> void;
    // Reads the coins and the balance, pushed once read.
    auto pollCoins() -> void;
    // Reads them for a request alone: coinsRead() answers, or coinsReadRefused().
    void readCoins();
    void onCoinsPolled(const SpendCoinsResult &coins, const CoinState &balance);
    auto handleNotification(Notification notif) -> void;
    void onNotificationReceived(uint64_t generation, Notification notif);
    auto stop() -> void;
    void onWorkerFinished();
    void onEndpointFinished();
    void onAccountLoaded();
    // A lost Electrum connection starts again.
    void onElectrumReconnect();
    // The reconnect gave up: the user is told, the connection stays down and a held back
    // reconnect is dropped.
    void onElectrumGaveUp(int losses);
    // A reconnect held back by a settings test or save runs.
    void onSettingsIdle();
    // The first funds read answered: the panels reading them are built.
    void onFundsAnswered();

    // Screen button actions
    auto historyClicked() -> void;
    auto coinsClicked() -> void;
    auto sendClicked() -> void;
    auto receiveClicked() -> void;
    auto settingsClicked() -> void;
    void psbtClicked();

    [[nodiscard]] auto etaSecs() const -> uint64_t;

protected:
    // Construct without FFI init, for a mock subclass (dummy data, no account).
    explicit AccountController(AccountWidget *widget);
    void listenNotifications();
    void changeEndpoint(uint64_t req_id, Endpoint endpoint, bool connected, bool retry = false,
                        bool startup = false);
    // Starts an endpoint change, an operation already begun or not, once the storage is idle.
    void startEndpointChange(uint64_t req_id, Endpoint endpoint, bool connected, bool retry,
                             bool startup);
    // Hands the account to the endpoint change started.
    void handOverAccount();
    [[nodiscard]] auto psbtWallet() const -> std::optional<PsbtWallet> override;
    void startAcceptedWorker(QThread *worker) override;
    void storageIdle() override;
    void savedPsbtDeleted(const QString &id) override;
    void activePsbtMerged() override;
    // Runs `work` on the storage thread, then `done` here unless the signing step let go of
    // its transaction meanwhile. False when there is no account to run it on.
    auto enqueueSigning(std::function<void(const Account &)> work, std::function<void()> done)
        -> bool;
    void loadAccount(const QString &name) override;
    void connectElectrum(bool retry) override;
    void electrumProbeFailed(bool retry, const EndpointResult &result) override;

private:
    AccountWidget *m_widget;
    QPointer<account::AccountShell> m_shell;
    account::ServiceContext *m_services = nullptr;
    std::optional<rust::Box<Account>> m_account = std::nullopt;
    QThread *m_notif_thread = nullptr;
    uint64_t m_notif_generation = 0;
    QList<QThread *> m_workers;
    rust::Box<SyncEstimator> m_estimator = new_sync_estimator();
    bool m_init = false;
    bool m_panels_requested = false;
    std::shared_ptr<std::optional<rust::Box<Account>>> m_loading_account;
    bool m_stopping = false;
    // A coin read runs; another was asked meanwhile, they are read again once it answers.
    bool m_polling = false;
    bool m_poll_again = false;
    // The next read is pushed by updateCoins() and updateBalance(); the one running is.
    bool m_push_wanted = false;
    bool m_pushing = false;
    bool m_scanner_running = false;
    bool m_electrum_running = false;
    account::ElectrumReconnect *m_reconnect = new account::ElectrumReconnect(this);
    int m_electrum_connected_count = 0;
    int m_electrum_expected_count = 0;
    std::shared_ptr<std::optional<rust::Box<Account>>> m_endpoint_account;
    std::shared_ptr<EndpointResult> m_endpoint_result;
    std::shared_ptr<bool> m_endpoint_replaced;
    Endpoint m_endpoint = Endpoint::Electrum;
    bool m_endpoint_busy = false;
    bool m_endpoint_connect = false;
    bool m_endpoint_retry = false;
    bool m_endpoint_startup = false;
    std::shared_ptr<BackendServer> m_endpoint_server;
    bool m_reconnect_pending = false;
    QList<Notification> m_endpoint_notifications;
    bool m_stop_requested = false;
    // The saved PSBT open in Send, empty for none, and how many times one was let go of.
    QString m_active_record;
    uint64_t m_signing_generation = 0;
};
