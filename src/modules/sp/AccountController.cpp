#include "AccountController.h"
#include "AccountWidget.h"
#include "AppController.h"
#include "SpModule.h"
#include "SpServices.h"
#include "SpSigning.h"
#include "account/AccountShell.h"
#include "account/Services.h"
#include "account/services/Conversions.h"
#include "account/services/ServiceContext.h"
#include "account/views/Send.h"
#include "catalog/feedback/MessageModal.h"
#include "i18n/Tr.h"
#include "metatypes.h"
#include "modules/shared/SavedPsbts.h"
#include <Qontrol>
#include <common.h>
#include <qlogging.h>
#include <string>
#include <utility>

using account::services::toQString;

// The widget owns the controller: deleting it on stopped() frees both.
AccountController::AccountController(const QString &account, AccountWidget *widget)
    : SavedPsbtAccount(widget) {
    m_widget = widget;
    // Before the account loads, so its services follow the load.
    m_services = new SpServices(account, this);
    init(account);
}

AccountController::AccountController(AccountWidget *widget) : SavedPsbtAccount(widget) {
    m_widget = widget;
}

auto AccountController::init(const QString &account) -> void {
    if (m_init)
        return;

    m_init = true;
    connect(m_reconnect, &account::ElectrumReconnect::reconnect, this,
            &AccountController::onElectrumReconnect, qontrol::UNIQUE);
    connect(m_reconnect, &account::ElectrumReconnect::gaveUp, this,
            &AccountController::onElectrumGaveUp, qontrol::UNIQUE);
    connect(this, &AccountLifecycle::settingsIdle, this, &AccountController::onSettingsIdle,
            qontrol::UNIQUE);

    // Take the notification receiver and spawn a blocking listener thread
    connect(this, &AccountController::notificationReceived, this,
            &AccountController::onNotificationReceived, qontrol::UNIQUE);
    connect(this, &AccountController::coinsPolled, this, &AccountController::onCoinsPolled,
            qontrol::UNIQUE);
    loadAccount(account);
}

void AccountController::loadAccount(const QString &name) {
    m_loading_account = std::make_shared<std::optional<rust::Box<Account>>>();
    auto *worker = accountLoadWorker(name, m_loading_account, ::new_account_offline);
    connect(worker, &QThread::finished, this, &AccountController::onAccountLoaded, qontrol::UNIQUE);
    startWorker(worker);
}

void AccountController::onAccountLoaded() {
    auto error = installLoadedConfig();
    m_account = std::move(*m_loading_account);
    m_loading_account = nullptr;
    auto failure = configFailure();
    if (m_account.has_value() && !m_account.value()->is_ok()) {
        failure = m_account.value()->load_failure();
        auto message = m_account.value()->get_error();
        error = QString::fromUtf8(message.data(), message.size());
    }
    if (endpointsStopping()) {
        finishAccountLoad(error);
        stop();
        return;
    }
    if (m_account.has_value() && m_account.value()->is_ok()) {
        m_electrum_expected_count = static_cast<int>(m_account.value()->sub_account_count());
        setAccountDescriptor(m_account.value()->descriptor());
        listenNotifications();
    }
    // Loaded first: the account supplies its services from here on.
    finishAccountLoad(error);
    if ((m_widget != nullptr || m_panels_requested) && hasAccountMetadata()) {
        loadPanels();
        pollCoins();
    }
    if (!error.isEmpty()) {
        for (auto endpoint : endpoints()) {
            reportEndpointFailure(endpoint, rust::String(error.toStdString()),
                                  BackendErrorKind::Other);
        }
    } else if (m_widget != nullptr && !endpointOperationsBusy()) {
        // Electrum connects at startup only for the sub-accounts, as the Rust startup does.
        if (m_electrum_expected_count > 0 && !endpointUrl(Endpoint::Electrum).isEmpty()) {
            probeElectrum(false);
        } else {
            changeEndpoint(0, Endpoint::Electrum, true, false, true);
        }
    }
    // Last: the controller may be gone once the window closes.
    if (m_widget != nullptr && failure != AccountLoadFailure::None) {
        warnLoadFailure(failure);
    }
}

AccountController::~AccountController() = default;

void AccountController::setShell(account::AccountShell *shell) {
    m_shell = shell;
}

auto AccountController::shell() const -> account::AccountShell * {
    return m_shell;
}

void AccountController::onFundsAnswered() {
    loadPanels();
}

void AccountController::listenNotifications() {
    auto receiver = m_account.value()->take_receiver();
    m_notif_thread =
        QThread::create([this, recv = std::move(receiver), generation = ++m_notif_generation]() {
            while (true) {
                auto poll = recv->recv();
                if (!poll->is_some()) {
                    break;
                }
                auto notif = poll->get_notification();
                emit notificationReceived(generation, notif);
            }
        });
    m_notif_thread->start();
}

// NOLINTNEXTLINE(readability-make-member-function-const)
auto AccountController::loadPanel(const QString &name) -> void {
    if (shell() != nullptr) {
        shell()->showPanel(name);
    }
}

// NOLINTNEXTLINE(readability-make-member-function-const)
auto AccountController::insertPanel(qontrol::Panel *panel) -> void {
    if (shell() == nullptr) {
        delete panel->screen();
        delete panel;
        return;
    }
    shell()->insertPanel(panel);
}

auto AccountController::screen(const QString &screen) const -> std::optional<qontrol::Screen *> {
    if (shell() == nullptr) {
        return std::nullopt;
    }
    return shell()->screen(screen);
}

auto AccountController::pollCoins() -> void {
    m_push_wanted = true;
    readCoins();
}

// On a worker: a sync holds the coins' lock while it derives addresses and saves. One read
// at a time, so a burst of notifications or requests costs one more read, not one each, and
// no answer is older than the last push.
void AccountController::readCoins() {
    if (m_polling) {
        m_poll_again = true;
        return;
    }
    if (m_stopping || endpointsStopping() || accountDeletionPending() ||
        (m_account.has_value() && !m_account.value()->is_ok())) {
        emit coinsReadRefused();
        return;
    }
    // Handed to an endpoint change: onEndpointFinished() reads them.
    if (!m_account.has_value()) {
        return;
    }
    m_polling = true;
    m_pushing = std::exchange(m_push_wanted, false);
    emit coinsReadStarted();
    startWorker(QThread::create([this, account = &*m_account.value()] {
        emit coinsPolled(account->spending_coins(), account->spendable_coins());
    }));
}

void AccountController::onCoinsPolled(const SpendCoinsResult &coins, const CoinState &balance) {
    m_polling = false;
    bool push = std::exchange(m_pushing, false);
    if (m_stopping || accountDeletionPending()) {
        emit coinsReadRefused();
    } else if (m_account.has_value()) {
        emit coinsRead(coins, balance);
    }
    // Handed to an endpoint change: onEndpointFinished() reads them again.
    if (m_stopping || !m_account.has_value()) {
        return;
    }
    if (push) {
        emit updateCoins(coins);
        emit updateBalance(balance);
        refreshActiveWarning();
    }
    if (std::exchange(m_poll_again, false)) {
        readCoins();
    }
}

auto AccountController::etaSecs() const -> uint64_t {
    return m_estimator->estimate_secs();
}

void AccountController::onNotificationReceived(uint64_t generation, Notification notif) {
    if (generation == m_notif_generation) {
        handleNotification(std::move(notif));
    }
}

auto AccountController::handleNotification(Notification notif) -> void {
    if (m_endpoint_busy || m_stopping) {
        if (m_endpoint_busy && !endpointsStopping()) {
            m_endpoint_notifications.append(notif);
        }
        return;
    }
    auto flag = notif.flag;

    switch (flag) {
    case NotificationFlag::ScanProgress: {
        m_estimator->update(notif.current, notif.end);
        emit scanProgress(notif.current, notif.end);
        break;
    }
    case NotificationFlag::NewOutput:
    case NotificationFlag::OutputSpent:
        pollCoins();
        break;
    case NotificationFlag::FailStartScanning:
        m_scanner_running = false;
        reportEndpointFailure(Endpoint::Blindbit, notif.payload, ::notification_error_kind(notif));
        finishEndpointConnection(Endpoint::Blindbit, false, notif.payload,
                                 ::notification_error_kind(notif));
        emit endpointStateChanged(Endpoint::Blindbit);
        break;
    case NotificationFlag::FailScan:
        reportEndpointFailure(Endpoint::Blindbit, notif.payload, ::notification_error_kind(notif));
        finishEndpointConnection(Endpoint::Blindbit, false, notif.payload,
                                 ::notification_error_kind(notif));
        break;
    case NotificationFlag::StartingScan:
        m_estimator->reset();
        break;
    case NotificationFlag::ScanStarted:
        m_scanner_running = true;
        clearEndpointFailure(Endpoint::Blindbit);
        finishEndpointConnection(Endpoint::Blindbit, true, rust::String(), BackendErrorKind::None);
        emit scannerStateChanged(true);
        emit endpointStateChanged(Endpoint::Blindbit);
        break;
    case NotificationFlag::StoppingScan:
        break;
    case NotificationFlag::ScanCompleted:
        break;
    case NotificationFlag::ScanStopped:
        m_scanner_running = false;
        finishEndpointConnection(Endpoint::Blindbit, false,
                                 rust::String(TR("endpoint-scanner-stopped").toStdString()),
                                 BackendErrorKind::Backend);
        m_estimator->reset();
        emit scannerStateChanged(false);
        emit endpointStateChanged(Endpoint::Blindbit);
        break;
    case NotificationFlag::WaitingForBlocks: {
        m_scanner_running = true;
        clearEndpointFailure(Endpoint::Blindbit);
        finishEndpointConnection(Endpoint::Blindbit, true, rust::String(), BackendErrorKind::None);
        emit scannerStateChanged(true);
        emit endpointStateChanged(Endpoint::Blindbit);
        emit waitingForBlocks(notif.current);
        break;
    }
    case NotificationFlag::NewBlocksDetected:
        break;
    case NotificationFlag::CoinUpdate:
    // A proof settled, which can name what spends a coin.
    case NotificationFlag::PaymentUpdated:
    case NotificationFlag::AddressTipChanged:
        pollCoins();
        break;
    case NotificationFlag::ElectrumStarted:
        break;
    case NotificationFlag::ElectrumConnected: {
        m_electrum_connected_count++;
        if (m_electrum_connected_count >= m_electrum_expected_count) {
            auto payload = QString::fromStdString(std::string(notif.payload.c_str()));
            m_electrum_running = true;
            clearEndpointFailure(Endpoint::Electrum);
            m_reconnect->connected();
            finishEndpointConnection(Endpoint::Electrum, true, rust::String(),
                                     BackendErrorKind::None);
            emit electrumConnected(payload);
            emit endpointStateChanged(Endpoint::Electrum);
        }
        break;
    }
    case NotificationFlag::ElectrumError:
        m_electrum_running = false;
        reportEndpointFailure(Endpoint::Electrum, notif.payload, ::notification_error_kind(notif));
        finishEndpointConnection(Endpoint::Electrum, false, notif.payload,
                                 ::notification_error_kind(notif));
        m_reconnect->lost();
        emit endpointStateChanged(Endpoint::Electrum);
        break;
    case NotificationFlag::ElectrumRefuted:
        m_reconnect->stopped();
        m_reconnect_pending = false;
        refuteEndpoint(Endpoint::Electrum, notif.payload);
        break;
    case NotificationFlag::BlindbitRefuted:
        refuteEndpoint(Endpoint::Blindbit, notif.payload);
        break;
    case NotificationFlag::SpendRefuted:
        warnSpendRefuted(notif.payload);
        break;
    case NotificationFlag::ElectrumStopped:
        finishEndpointConnection(Endpoint::Electrum, false,
                                 rust::String(TR("endpoint-electrum-stopped").toStdString()),
                                 BackendErrorKind::Electrum);
        m_electrum_connected_count--;
        if (m_electrum_connected_count <= 0) {
            m_electrum_connected_count = 0;
            m_electrum_running = false;
            m_reconnect->lost();
            emit electrumDisconnected();
            emit endpointStateChanged(Endpoint::Electrum);
        }
        break;
    default:
        break;
    }
}

auto AccountController::loadPanels() -> void {
    m_panels_requested = true;
    // The account supplies its services once loaded.
    if (shell() == nullptr || m_services == nullptr || accountLoading() || !hasAccountMetadata() ||
        !shell()->assemble(account::moduleServices(module(), m_services->account(),
                                                   account::services::toNetwork(network())))) {
        return;
    }
    shell()->openSettings(nullptr, false);
    if (shell()->fundsOpen() || !m_account.has_value() || !m_account.value()->is_ok()) {
        return;
    }
    // The views open on the account's funds, not on an empty read.
    if (!m_services->fundsKnown()) {
        connect(m_services, &account::ServiceContext::fundsAnswered, this,
                &AccountController::onFundsAnswered, qontrol::UNIQUE);
        return;
    }
    auto *send = shell()->openFunds(new SpSigning(this, shell()->services()), module());
    connect(this, &AccountController::savedPsbtWarningChanged, send,
            &account::view::Send::onSavedWarningChanged, qontrol::UNIQUE);
    insertPanel(new qontrol::Panel(new SavedPsbts(this, shell()->services()), "psbt"));
}

auto AccountController::historyClicked() -> void {
    this->loadPanel("history");
}

auto AccountController::coinsClicked() -> void {
    this->loadPanel("coins");
}

auto AccountController::sendClicked() -> void {
    this->loadPanel("send");
}

auto AccountController::receiveClicked() -> void {
    this->loadPanel("receive");
}

auto AccountController::settingsClicked() -> void {
    this->loadPanel("settings");
}

void AccountController::psbtClicked() {
    loadPanel("psbt");
}

auto AccountController::stop() -> void {
    stopEndpointOperations();
    if (m_endpoint_busy || accountLoading()) {
        m_stop_requested = true;
        return;
    }
    if (m_stopping) {
        return;
    }
    // Flush queued progress before the account is dropped.
    if (storageBusy()) {
        m_stop_requested = true;
        return;
    }
    m_stopping = true;
    ++m_notif_generation;
    m_reconnect->stopped();

    if (!m_account.has_value() && m_workers.isEmpty()) {
        // Nothing to tear down (mock controller or never initialized).
        onShutdownDrained({});
        return;
    }

    // Hand the account and the threads to a background thread so the GUI thread
    // never blocks. The workers use the account and the views: they end first.
    // Dropping the account disconnects the notification channel, which unblocks
    // the notification thread's recv(). Each thread is deleted only after the
    // wait, so none can be gone before the teardown waits on it, and stopped()
    // lets the owner delete the widget once everything is gone.
    auto account = std::move(m_account);
    m_account.reset();
    QThread *notif = m_notif_thread;
    m_notif_thread = nullptr;
    auto workers = std::move(m_workers);
    m_workers.clear();

    drainAccount(std::move(account), notif, workers);
}

void AccountController::startWorker(QThread *worker) {
    if (m_stopping || endpointsStopping() || accountDeletionPending()) {
        worker->deleteLater();
        return;
    }
    startAcceptedWorker(worker);
}

void AccountController::startAcceptedWorker(QThread *worker) {
    m_workers.append(worker);
    connect(worker, &QThread::finished, this, &AccountController::onWorkerFinished,
            qontrol::UNIQUE);
    worker->start();
}

// Once stop() took the workers, its teardown deletes them.
void AccountController::onWorkerFinished() {
    for (auto it = m_workers.begin(); it != m_workers.end();) {
        if ((*it)->isFinished()) {
            (*it)->deleteLater();
            it = m_workers.erase(it);
        } else {
            ++it;
        }
    }
}

// NOLINTNEXTLINE(readability-convert-member-functions-to-static)
auto AccountController::getSpAddress() -> rust::String {
    if (m_account.has_value()) {
        return m_account.value()->sp_address();
    }
    return rust::String("");
}

// NOLINTNEXTLINE(readability-convert-member-functions-to-static)
auto AccountController::network() -> Network {
    return accountConfig().get_network();
}

// NOLINTNEXTLINE(readability-convert-member-functions-to-static)
auto AccountController::hasSegwit() -> bool {
    return hasAccountMetadata() && !accountConfig().get_segwit_descriptor().empty();
}

// NOLINTNEXTLINE(readability-convert-member-functions-to-static)
auto AccountController::hasTaproot() -> bool {
    return hasAccountMetadata() && !accountConfig().get_taproot_descriptor().empty();
}

auto AccountController::backupDescription() -> backend::BackupDescription {
    return account::services::spBackupDescription();
}

auto AccountController::getDescriptor() -> rust::String {
    return accountDescriptor();
}

auto AccountController::endpoints() -> QList<Endpoint> {
    return {Endpoint::Blindbit, Endpoint::Electrum};
}

auto AccountController::verifiesCertificate() const -> bool {
    return savedEndpointVerify();
}

auto AccountController::endpointUrl(Endpoint endpoint) -> QString {
    return savedEndpointUrl(endpoint);
}

auto AccountController::isEndpointRunning(Endpoint endpoint) const -> bool {
    return !endpointsStopping() &&
           (endpoint == Endpoint::Blindbit ? m_scanner_running : m_electrum_running);
}

void AccountController::onElectrumReconnect() {
    if (endpointsStopping()) {
        return;
    }
    if (endpointOperationsBusy()) {
        m_reconnect_pending = true;
    } else if (m_account.has_value()) {
        m_reconnect_pending = false;
        probeElectrum(true);
    }
}

void AccountController::connectElectrum(bool retry) {
    if (retry && !m_reconnect->armed()) {
        return;
    }
    changeEndpoint(0, Endpoint::Electrum, true, retry, !retry);
}

// The account never left: only the reconnect follows a failed retry. At startup the
// failure is reported and the startup operation goes on, starting the scanner alone,
// unless a deletion started meanwhile.
void AccountController::electrumProbeFailed(bool retry, const EndpointResult &result) {
    if (!retry && !accountDeletionPending()) {
        m_reconnect->stopped();
        m_reconnect_pending = false;
        reportEndpointFailure(Endpoint::Electrum, result.error, result.kind);
        startEndpointChange(0, Endpoint::Blindbit, true, false, true);
        return;
    }
    finishEndpointOperation(result);
    if (retry) {
        m_reconnect->lost();
    }
    if (m_reconnect_pending && !endpointOperationsBusy()) {
        onElectrumReconnect();
    }
}

void AccountController::onSettingsIdle() {
    if (m_reconnect_pending && !endpointOperationsBusy()) {
        onElectrumReconnect();
    }
}

void AccountController::onElectrumGaveUp(int losses) {
    m_reconnect_pending = false;
    warnElectrumGaveUp(losses);
}

auto AccountController::module() -> IModule * {
    return SpModule::get();
}

auto AccountController::services() const -> account::ServiceContext * {
    return m_services;
}

auto AccountController::coins() const -> qontrol::Screen * {
    auto scr = screen("coins");
    if (scr.has_value()) {
        return scr.value();
    }
    return nullptr;
}

auto AccountController::getAccount() -> std::optional<rust::Box<Account>> & {
    return m_account;
}

auto AccountController::electrumUsable() -> bool {
    if (m_endpoint_busy || endpointsStopping()) {
        return false;
    }
    if (!hasSegwit() && !hasTaproot()) {
        return !savedEndpointUrl(Endpoint::Electrum).isEmpty();
    }
    return isEndpointRunning(Endpoint::Electrum);
}

void AccountController::requestEndpointTip(uint64_t req_id, Endpoint endpoint) {
    if (!m_account.has_value() || endpointOperationsBusy() || !isEndpointRunning(endpoint)) {
        ElectrumTipResult result;
        result.is_ok = false;
        result.error = rust::String(TR("endpoint-disconnected").toStdString());
        emit endpointTipReady(req_id, endpoint, result);
        return;
    }
    requestAccountEndpointTip(req_id, endpoint);
}

void AccountController::setEndpointConnected(uint64_t req_id, Endpoint endpoint, bool connected) {
    changeEndpoint(req_id, endpoint, connected);
}

void AccountController::changeEndpoint(uint64_t req_id, Endpoint endpoint, bool connected,
                                       bool retry, bool startup) {
    if (endpointOperationsBusy() || m_stopping || !m_account.has_value() ||
        !endpoints().contains(endpoint)) {
        EndpointResult result{};
        result.kind = BackendErrorKind::Other;
        result.is_ok = false;
        result.error = rust::String(TR("endpoint-unavailable").toStdString());
        if (endpointsStopping()) {
            result.error = rust::String(TR("account-stopping").toStdString());
        } else if (endpointOperationsBusy()) {
            result.error = rust::String(TR("endpoint-busy").toStdString());
        }
        emit endpointRequestFinished(req_id, endpoint, result);
        return;
    }
    startEndpointChange(req_id, endpoint, connected, retry, startup);
}

void AccountController::startEndpointChange(uint64_t req_id, Endpoint endpoint, bool connected,
                                            bool retry, bool startup) {
    m_endpoint_busy = true;
    m_endpoint_retry = retry;
    m_endpoint_startup = startup;
    m_endpoint_server = std::make_shared<BackendServer>(BackendServer::Electrum);
    m_endpoint_notifications.clear();
    m_endpoint = endpoint;
    m_endpoint_connect = connected;
    if (!connected) {
        m_reconnect->stopped();
        m_reconnect_pending = false;
    }
    beginEndpointOperation(req_id, endpoint,
                           connected ? EndpointOperation::Connecting
                                     : EndpointOperation::Disconnecting);
    if (!storageBusy()) {
        handOverAccount();
    }
}

void AccountController::handOverAccount() {
    m_endpoint_account = std::make_shared<std::optional<rust::Box<Account>>>(std::move(m_account));
    m_account.reset();
    m_endpoint_result = std::make_shared<EndpointResult>();
    m_endpoint_replaced = std::make_shared<bool>(false);
    auto workers = std::move(m_workers);
    m_workers.clear();
    auto *thread = endpointChangeWorker(
        m_endpoint_account, m_endpoint_result, m_endpoint_replaced, workers, m_notif_thread,
        [endpoint = m_endpoint, connected = m_endpoint_connect,
         startup = m_endpoint_startup](rust::Box<Account> account) {
            if (startup && endpoint == Endpoint::Electrum) {
                return ::sp_startup_endpoint_change(std::move(account));
            }
            return ::sp_endpoint_change(std::move(account),
                                        endpoint == Endpoint::Electrum ? BackendServer::Electrum
                                                                       : BackendServer::Blindbit,
                                        connected);
        },
        ::take_sp_endpoint_account, m_endpoint_server);
    connect(thread, &QThread::finished, this, &AccountController::onEndpointFinished,
            qontrol::UNIQUE);
    // Even while the account stops: stop() waits for the change to end.
    startAcceptedWorker(thread);
}

void AccountController::storageIdle() {
    // The last work may have started the change itself: it holds the account since.
    if (m_endpoint_busy && m_endpoint_account == nullptr) {
        handOverAccount();
    } else if (m_stop_requested) {
        stop();
    }
}

void AccountController::onEndpointFinished() {
    m_account = std::move(*m_endpoint_account);
    m_endpoint_account = nullptr;
    m_endpoint_busy = false;
    if (m_account.has_value() && m_account.value()->is_ok()) {
        m_electrum_expected_count = static_cast<int>(m_account.value()->sub_account_count());
        setAccountDescriptor(m_account.value()->descriptor());
        if (m_panels_requested) {
            loadPanels();
        }
        setSavedEndpoint(Endpoint::Blindbit, m_account.value()->blindbit_url(), true);
        setSavedEndpoint(Endpoint::Electrum, m_account.value()->electrum_url(),
                         m_account.value()->verify_certificate());
    }
    if (*m_endpoint_replaced) {
        if (!m_endpoint_retry) {
            m_reconnect->stopped();
            m_reconnect_pending = false;
        }
        m_notif_thread = nullptr;
        m_scanner_running = false;
        m_electrum_running = false;
        m_electrum_connected_count = 0;
        if (m_account.has_value() && m_account.value()->is_ok()) {
            listenNotifications();
        }
        emit scannerStateChanged(false);
        emit electrumDisconnected();
        emit endpointStateChanged(Endpoint::Blindbit);
        emit endpointStateChanged(Endpoint::Electrum);
    }
    if (m_endpoint_startup && !endpointsStopping()) {
        m_endpoint =
            *m_endpoint_server == BackendServer::Blindbit ? Endpoint::Blindbit : Endpoint::Electrum;
        beginEndpointOperation(0, m_endpoint, EndpointOperation::Connecting);
    }
    auto result = *m_endpoint_result;
    // BlindBit completes on scanner startup, not the other endpoint's Electrum handshake.
    if (m_endpoint == Endpoint::Blindbit) {
        result.connection_pending =
            result.is_ok && endpointOperation(m_endpoint) == EndpointOperation::Connecting;
    }
    auto notifications = std::move(m_endpoint_notifications);
    m_endpoint_notifications.clear();
    bool replaced = *m_endpoint_replaced;
    bool retry = m_endpoint_retry;
    finishEndpointOperation(result);
    if (retry && !result.is_ok && !endpointsStopping()) {
        m_reconnect->lost();
    }
    if (!replaced && !endpointsStopping()) {
        for (const auto &notification : notifications) {
            handleNotification(notification);
        }
    }
    pollCoins();
    if (m_stop_requested) {
        stop();
    } else if (m_reconnect_pending && !endpointOperationsBusy()) {
        onElectrumReconnect();
    }
}

// ===== Saved PSBTs =====

auto AccountController::activeRecordId() const -> QString {
    return m_active_record;
}

auto AccountController::psbtWallet() const -> std::optional<PsbtWallet> {
    if (!m_account.has_value()) {
        return std::nullopt;
    }
    return psbtWalletOf(*m_account.value());
}

auto AccountController::enqueueSigning(std::function<void(const Account &)> work,
                                       std::function<void()> done) -> bool {
    if (!m_account.has_value()) {
        return false;
    }
    const auto *account = &*m_account.value();
    auto warning = std::make_shared<QString>();
    return enqueueStorage(
        [account, warning, work = std::move(work)] {
            work(*account);
            *warning = toQString(account->saved_psbt_error());
        },
        [this, warning, generation = m_signing_generation, done = std::move(done)] {
            setSaveWarning(*warning);
            if (generation == m_signing_generation) {
                done();
            }
            emit savedPsbtsChanged();
        });
}

void AccountController::startSavedPsbt(const backend::TransactionTemplate &tx,
                                       const QByteArray &psbt) {
    auto result = std::make_shared<SavedPsbtRestore>();
    if (!enqueueSigning(
            [result, tx = account::services::toTemplate(tx), psbt](const Account &account) {
                *result = account.start_saved_psbt(tx, account::services::toSlice(psbt));
            },
            [this, result] {
                if (result->is_ok) {
                    m_active_record = toQString(result->entry.record.id);
                } else {
                    setSaveWarning(toQString(result->error));
                }
                emit psbtStarted(*result);
            })) {
        emit psbtStarted(*result);
    }
}

void AccountController::mergeSigned(const backend::TransactionTemplate &tx, const QByteArray &psbt,
                                    const QByteArray &answer) {
    auto result = std::make_shared<SpMerge>();
    if (!enqueueSigning(
            [result, tx = account::services::toTemplate(tx), psbt, answer](const Account &account) {
                *result = account.merge_signed(tx, account::services::toSlice(psbt),
                                               account::services::toSlice(answer));
            },
            [this, result] { emit signaturesMerged(*result); })) {
        result->error = rust::String(TR("send-no-account-loaded").toStdString());
        emit signaturesMerged(*result);
    }
}

void AccountController::finalizeSigned(const backend::TransactionTemplate &tx,
                                       const QByteArray &psbt) {
    auto result = std::make_shared<TxResult>();
    if (!enqueueSigning(
            [result, tx = account::services::toTemplate(tx), psbt](const Account &account) {
                *result = account.finalize_psbt(tx, account::services::toSlice(psbt));
            },
            [this, result] { emit signingFinalized(*result); })) {
        result->error = rust::String(TR("send-no-account-loaded").toStdString());
        emit signingFinalized(*result);
    }
}

void AccountController::closeSavedPsbt() {
    ++m_signing_generation;
    m_active_record.clear();
    if (m_account.has_value()) {
        enqueueStorage([account = &*m_account.value()] { account->close_saved_psbt(); }, [] {});
    }
}

void AccountController::restoreSavedPsbt(const QString &id) {
    auto result = std::make_shared<SavedPsbtRestore>();
    enqueueSigning([result, id = id.toStdString()](
                       const Account &account) { *result = account.activate_saved_psbt(id); },
                   [this, result, id] {
                       if (!result->is_ok) {
                           emit savedPsbtFailed(toQString(result->error));
                           return;
                       }
                       // What was asked for the transaction shown before answers nothing.
                       ++m_signing_generation;
                       m_active_record = id;
                       emit savedPsbtRestored(result->entry);
                       loadPanel("send");
                   });
}

void AccountController::savedPsbtDeleted(const QString &id) {
    if (id == m_active_record) {
        emit activePsbtDeleted();
    }
}

void AccountController::activePsbtMerged() {
    auto result = std::make_shared<SavedPsbtRestore>();
    enqueueSigning([result, id = m_active_record.toStdString()](
                       const Account &account) { *result = account.restore_saved_psbt(id); },
                   [this, result] {
                       if (result->is_ok) {
                           emit activePsbtChanged(result->entry);
                       }
                   });
}

void AccountController::setPsbtTemplate(ReqId req_id, const QString &txid,
                                        const backend::TransactionTemplate &tx) {
    if (!m_account.has_value()) {
        return;
    }
    savePsbt(req_id, [account = &*m_account.value(), replaced = txid.toStdString(),
                      tx = account::services::toTemplate(tx)] {
        return account->set_psbt_template(replaced, tx);
    });
}

auto AccountController::startBroadcast(const QByteArray &transaction,
                                       std::function<void(const backend::BroadcastResult &)> done)
    -> bool {
    if (!m_account.has_value()) {
        return false;
    }
    auto *account = &*m_account.value();
    auto result = std::make_shared<backend::BroadcastResult>();
    auto warning = std::make_shared<QString>();
    return enqueueStorage(
        [account, result, warning, transaction] {
            *result = account::services::toBroadcastResult(
                account->broadcast_report(account::services::toSlice(transaction)));
            *warning = toQString(account->saved_psbt_error());
        },
        [this, result, warning, done = std::move(done)] {
            setSaveWarning(*warning);
            emit savedPsbtsChanged();
            pollCoins();
            done(*result);
        });
}
