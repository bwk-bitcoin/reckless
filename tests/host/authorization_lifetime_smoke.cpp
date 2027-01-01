#include "authorization_lifetime_smoke.h"

#include "SpSigningProbe.h"
#include "access_async_smoke.h"
#include "host/PluginAccess.h"
#include "interfaces/account.h"
#include "interfaces/instance.h"

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QEvent>
#include <QEventLoop>
#include <QHash>
#include <QPointer>
#include <QThread>
#include <common.h>
#include <cstdio>
#include <functional>
#include <map>
#include <memory>
#include <utility>

#define private public
#include "account/TransactionJob.h"
#include "host/CallerHandles.h"
#include "host/Host.h"
#undef private

namespace smoke {
namespace {
void require(bool condition, const char *message) {
    if (!condition) {
        qFatal("authorization lifetime: %s", message);
    }
}

class CountingKeys final : public DeferredKeys {
public:
    void coordinate([[maybe_unused]] ReqId req_id,
                    [[maybe_unused]] const plugin::SigningRequest &request) override {
        ++coordinates;
    }

    int coordinates = 0;
};

class ClosingAccount final : public IAccount {
public:
    [[nodiscard]] auto implemented() const -> bool override {
        return true;
    }

    auto name() -> ReqId override {
        ++m_name_requests;
        if (m_driver != nullptr) {
            m_lock->hold();
            emit IAccount::name(1, QStringLiteral("held-first-reply"));
            emit IAccount::name(1, QStringLiteral("held-second-reply"));
            m_driver->start();
        }
        return 1;
    }

    void queueOnName(AppStateLock *lock, AuthorizationLifetimeDriver *driver) {
        m_lock = lock;
        m_driver = driver;
    }

    auto info() -> ReqId override {
        return 0;
    }

    auto coins() -> ReqId override {
        return 0;
    }

    auto balance() -> ReqId override {
        return 0;
    }

    auto newReceiveAddress() -> ReqId override {
        return 0;
    }

    auto newChangeAddress() -> ReqId override {
        return 0;
    }

    auto descriptors() -> ReqId override {
        return 0;
    }

    auto registrations() -> ReqId override {
        return 0;
    }

    auto transactionIds() -> ReqId override {
        return 0;
    }

    // Left unanswered.
    auto transaction([[maybe_unused]] const QString &txid) -> ReqId override {
        ++transactions;
        return TRANSACTION_REQUEST;
    }

    auto setLabel([[maybe_unused]] plugin::LabelKind kind, [[maybe_unused]] const QString &id,
                  [[maybe_unused]] const QString &text) -> ReqId override {
        ++labels;
        return LABEL_REQUEST;
    }

    auto savedPsbts() -> ReqId override {
        ++psbts;
        return PSBT_REQUEST;
    }

    auto savedPsbt([[maybe_unused]] const QString &id) -> ReqId override {
        ++psbts;
        return PSBT_REQUEST;
    }

    auto updatePsbt([[maybe_unused]] const QString &id, [[maybe_unused]] const QString &psbt_v2_hex,
                    [[maybe_unused]] bool overwrite) -> ReqId override {
        ++psbts;
        return PSBT_REQUEST;
    }

    auto addPsbt([[maybe_unused]] const QString &psbt_v2_hex) -> ReqId override {
        ++psbts;
        return PSBT_REQUEST;
    }

    auto setPsbtTemplate([[maybe_unused]] const QString &id,
                         [[maybe_unused]] const backend::TransactionTemplate &transaction)
        -> ReqId override {
        ++psbts;
        return PSBT_REQUEST;
    }

    auto openSpend([[maybe_unused]] const backend::TransactionTemplate &transaction)
        -> ReqId override {
        return SPEND_REQUEST;
    }

    auto openSpendPsbt([[maybe_unused]] const QString &psbt_v2_hex) -> ReqId override {
        ++psbts;
        return PSBT_REQUEST;
    }

    auto raw([[maybe_unused]] const QByteArray &request) -> ReqId override {
        return 0;
    }

    static constexpr ReqId TRANSACTION_REQUEST = 7;
    static constexpr ReqId LABEL_REQUEST = 8;
    static constexpr ReqId PSBT_REQUEST = 9;
    static constexpr ReqId SPEND_REQUEST = 10;
    int transactions = 0;
    int labels = 0;
    int psbts = 0;

    [[nodiscard]] auto nameRequests() const -> int {
        return m_name_requests;
    }

private:
    int m_name_requests = 0;
    AppStateLock *m_lock = nullptr;
    AuthorizationLifetimeDriver *m_driver = nullptr;
};

class ClosingInstance final : public IInstance {
public:
    explicit ClosingInstance(IAccount *account) : m_account(account) {
    }

    [[nodiscard]] auto id() const -> QString override {
        return QStringLiteral("authorization.close");
    }

    void stop() override {
    }

    auto account() -> IAccount * override {
        return m_account;
    }

    auto feed() -> IFeed * override {
        return nullptr;
    }

    auto signer() -> ISigner * override {
        return nullptr;
    }

    auto theme() -> IThemeProvider * override {
        return nullptr;
    }

private:
    IAccount *m_account;
};

void allowCapabilities(IModule *module) {
    auto known = HostImpl::caller(module);
    auto request = pluginaccess::request(known.pluginId, known.pluginHash);
    require(request.is_ok, "the external fixture reads its current epoch");
    request.access.account = PluginGrant::Allowed;
    request.access.keys = PluginGrant::Allowed;
    require(pluginaccess::save(request.access, request.storage_epoch).isEmpty(),
            "the external fixture has persisted Account and Keys grants");
}

void setAccountGrant(IModule *module, PluginGrant grant) {
    auto known = HostImpl::caller(module);
    auto request = pluginaccess::request(known.pluginId, known.pluginHash);
    require(request.is_ok, "the external fixture reads its current epoch");
    request.access.account = grant;
    require(pluginaccess::save(request.access, request.storage_epoch).isEmpty(),
            "the external fixture's Account grant is persisted");
}

void cancelKeysDuringAuthorization(HostImpl *host, IModule *module, bool coordinate) {
    CountingKeys target;
    host::KeysHandle handle(host, module, &target);
    auto request = handle.newRequest();
    AppStateLock lock;
    AuthorizationLifetimeDriver driver(
        host, module, &lock, AuthorizationLifetimeDriver::Action::CancelKeys, &handle, request);
    QObject::connect(&handle, &IKeys::cancelled, &driver, &AuthorizationLifetimeDriver::onCancelled,
                     qontrol::UNIQUE);
    lock.hold();
    driver.start();
    if (coordinate) {
        plugin::SigningRequest signing;
        signing.network = plugin::Network::Regtest;
        handle.coordinate(request, signing);
    } else {
        handle.sign(request, plugin::Network::Regtest, {}, {}, {}, {});
    }
    require(driver.acted() && driver.cancellations() == 1,
            "the accepted request was cancelled while permission I/O waited");
    require(target.coordinates == 0 && target.requests == 0,
            "coordinate and allowedTarget never submit the cancelled request");
}

void forwardPreparedNonces(HostImpl *host, IModule *module) {
    CountingKeys target;
    host::KeysHandle handle(host, module, &target);
    NoncesPreparedSpy spy;
    QObject::connect(&handle, &IKeys::noncesPrepared, &spy, &NoncesPreparedSpy::onNoncesPrepared,
                     qontrol::UNIQUE);
    auto request = handle.newRequest();
    auto fingerprint = QStringLiteral("aabbccdd");
    handle.prepareNonces(request, plugin::Network::Regtest, {}, {}, fingerprint);
    emit target.noncesPrepared(request, fingerprint);
    require(spy.count() == 1 && spy.request() == request && spy.fingerprint() == fingerprint,
            "the caller handle forwards the prepared nonces answer");
    emit target.noncesPrepared(request, fingerprint);
    require(spy.count() == 1, "a finished request is answered once");
}

// A caller gets the transactions it asked for alone, once each, and none without its grant.
void forwardTransactions(HostImpl *host, IModule *module) {
    ClosingAccount target;
    host::AccountHandle handle(host, module, module, &target);
    TransactionSpy spy;
    QObject::connect(&handle, qOverload<ReqId, plugin::TransactionDetails>(&IAccount::transaction),
                     &spy, &TransactionSpy::onTransaction, qontrol::UNIQUE);
    QObject::connect(&handle, &IAccount::error, &spy, &TransactionSpy::onError, qontrol::UNIQUE);
    plugin::TransactionDetails details{.txid = QStringLiteral("ab")};
    auto request = handle.transaction(details.txid);
    require(request == ClosingAccount::TRANSACTION_REQUEST && target.transactions == 1,
            "the request reaches the account");
    emit target.IAccount::transaction(request + 1, details);
    require(spy.ids().isEmpty(), "another caller's answer is not passed on");
    emit target.IAccount::transaction(request, details);
    emit target.IAccount::transaction(request, details);
    require(spy.ids() == QStringList{details.txid}, "its own is, once");

    handle.cancelRequest(handle.transaction(details.txid));
    emit target.IAccount::transaction(request, details);
    require(spy.ids().size() == 1, "a cancelled request is not answered");

    setAccountGrant(module, PluginGrant::Denied);
    require(handle.transaction(details.txid) == 0 && target.transactions == 2 &&
                spy.refusals() == 1,
            "a refused grant answers an error, the account is not asked");
    allowCapabilities(module);
}

void setExtraGrants(IModule *module, PluginGrant labels, PluginGrant psbts) {
    auto known = HostImpl::caller(module);
    auto request = pluginaccess::request(known.pluginId, known.pluginHash);
    require(request.is_ok, "the external fixture reads its current epoch");
    request.access.labels = labels;
    request.access.psbts = psbts;
    require(pluginaccess::save(request.access, request.storage_epoch).isEmpty(),
            "the external fixture's Labels and PSBTs grants are persisted");
}

// openSpend() is answered until it is closed, what becomes of the transaction saved only told
// with the PSBTs grant.
void openedSpendIsAnsweredUntilClosed(HostImpl *host, IModule *module) {
    const auto request = ClosingAccount::SPEND_REQUEST;
    const auto id = QStringLiteral("ab");
    for (bool allowed : {true, false}) {
        ClosingAccount target;
        host::AccountHandle handle(host, module, module, &target);
        TransactionSpy spy;
        QObject::connect(&handle, &IAccount::spendOpened, &spy, &TransactionSpy::onAnswered,
                         qontrol::UNIQUE);
        QObject::connect(&handle, &IAccount::spendSaved, &spy, &TransactionSpy::onSpendSaved,
                         qontrol::UNIQUE);
        QObject::connect(&handle, &IAccount::spendClosed, &spy, &TransactionSpy::onSpendClosed,
                         qontrol::UNIQUE);
        setExtraGrants(module, PluginGrant::Denied,
                       allowed ? PluginGrant::Allowed : PluginGrant::Denied);
        require(handle.openSpend({}) == request, "the Accounts grant alone opens a spend");
        emit target.spendSaved(request + 1, id);
        emit target.spendOpened(request);
        require(spy.answers() == 1 && spy.ids().isEmpty(), "the spend is told open");
        emit target.spendSaved(request, id);
        emit target.spendClosed(request, id, true);
        emit target.spendClosed(request, id, true);
        require(spy.ids() ==
                    (allowed ? QStringList{id, id + QStringLiteral(" signed")} : QStringList{}),
                "its transaction is told saved, then closed once, with the PSBTs grant only");
    }
}

// Accounts allowed, the labels and the PSBTs each still take their own grant.
void labelsAndPsbtsTakeTheirGrant(HostImpl *host, IModule *module) {
    ClosingAccount target;
    host::AccountHandle handle(host, module, module, &target);
    TransactionSpy spy;
    QObject::connect(&handle, &IAccount::error, &spy, &TransactionSpy::onError, qontrol::UNIQUE);
    QObject::connect(&handle, &IAccount::labelSaved, &spy, &TransactionSpy::onAnswered,
                     qontrol::UNIQUE);
    QObject::connect(&handle, &IAccount::psbtSaved, &spy, &TransactionSpy::onAnswered,
                     qontrol::UNIQUE);
    QObject::connect(&handle, &IAccount::psbtChanged, &spy, &TransactionSpy::onPsbtChanged,
                     qontrol::UNIQUE);
    const auto kind = plugin::LabelKind::Transaction;

    setExtraGrants(module, PluginGrant::Denied, PluginGrant::Denied);
    require(handle.setLabel(kind, QStringLiteral("ab"), QStringLiteral("rent")) == 0 &&
                handle.savedPsbts() == 0 && handle.savedPsbt(QStringLiteral("ab")) == 0 &&
                handle.updatePsbt(QStringLiteral("ab"), QStringLiteral("00"), false) == 0 &&
                handle.addPsbt(QStringLiteral("00")) == 0 &&
                handle.setPsbtTemplate(QString(), {}) == 0 &&
                handle.openSpendPsbt(QStringLiteral("00")) == 0,
            "the Accounts grant alone gives neither the labels nor the PSBTs");
    require(target.labels == 0 && target.psbts == 0 && spy.refusals() == 7,
            "the account is not asked, each refusal is told");

    setExtraGrants(module, PluginGrant::Allowed, PluginGrant::Denied);
    require(handle.setLabel(kind, QStringLiteral("ab"), QStringLiteral("rent")) ==
                    ClosingAccount::LABEL_REQUEST &&
                handle.savedPsbts() == 0,
            "the Labels grant gives the labels alone");
    emit target.labelSaved(ClosingAccount::LABEL_REQUEST);
    require(spy.answers() == 1, "the saved label is answered");
    emit target.psbtChanged(QStringLiteral("ab"));
    require(spy.ids().isEmpty(), "a changed PSBT is not told without the PSBTs grant");

    setExtraGrants(module, PluginGrant::Denied, PluginGrant::Allowed);
    QObject::connect(&handle, qOverload<ReqId, plugin::SavedPsbt>(&IAccount::savedPsbt), &spy,
                     &TransactionSpy::onSavedPsbt, qontrol::UNIQUE);
    require(handle.savedPsbt(QStringLiteral("ab")) == ClosingAccount::PSBT_REQUEST,
            "the PSBTs grant gives one");
    emit target.IAccount::savedPsbt(ClosingAccount::PSBT_REQUEST, {.id = QStringLiteral("one")});
    require(spy.ids() == QStringList{QStringLiteral("one")}, "which is answered");
    require(handle.updatePsbt(QStringLiteral("ab"), QStringLiteral("00"), true) ==
                ClosingAccount::PSBT_REQUEST,
            "and changes one");
    emit target.psbtChanged(QStringLiteral("ab"));
    require(spy.ids() == QStringList({QStringLiteral("one"), QStringLiteral("ab")}),
            "and tells the ones that change");
    setExtraGrants(module, PluginGrant::Denied, PluginGrant::Denied);
    emit target.psbtSaved(ClosingAccount::PSBT_REQUEST, QStringLiteral("ab"));
    require(spy.answers() == 1, "a grant withdrawn meanwhile withholds the answer");

    setExtraGrants(module, PluginGrant::Allowed, PluginGrant::Allowed);
    setAccountGrant(module, PluginGrant::Denied);
    require(handle.setLabel(kind, QStringLiteral("ab"), QString()) == 0 && handle.savedPsbts() == 0,
            "neither goes without the Accounts grant");
    allowCapabilities(module);
}

enum class AccountDelivery { Forward, Pushed, Replay };

void closeAccountDuringAuthorization(HostImpl *host, IModule *module, AccountDelivery delivery) {
    ClosingAccount target;
    ClosingInstance instance(&target);
    host->registerInstance(instance.id(), &instance, module);
    IAccount *account = nullptr;
    for (auto *candidate : host->instances(module)) {
        if (candidate->id() == instance.id()) {
            account = candidate->account();
        }
    }
    require(account != nullptr, "the real host owns the test account handle");
    QPointer<IAccount> alive(account);
    AppStateLock lock;
    AuthorizationLifetimeDriver driver(host, module, &lock,
                                       AuthorizationLifetimeDriver::Action::CloseAccount, account,
                                       0, instance.id());
    QObject::connect(account, qOverload<ReqId, QString>(&IAccount::name), &driver,
                     &AuthorizationLifetimeDriver::onName, qontrol::UNIQUE);
    if (delivery == AccountDelivery::Replay) {
        target.queueOnName(&lock, &driver);
    } else {
        lock.hold();
        driver.start();
    }
    if (delivery == AccountDelivery::Pushed) {
        emit target.IAccount::name(0, QStringLiteral("must-not-be-delivered"));
    } else {
        require(account->name() == 0, "a closed account forward is refused after the wait");
    }
    require(driver.acted() && alive == nullptr && driver.replies() == 0,
            "closing the real instance deletes its handle and suppresses the resumed reply");
    require(target.nameRequests() == (delivery == AccountDelivery::Replay ? 1 : 0) &&
                host->instanceOwner(instance.id()) == nullptr,
            "no new account request or replay is dispatched after close");
    require(host->callerFramesIdle(module), "the deleted account handle leaves no native frame");
}

void deleteFinishedJobDuringAuthorization(HostImpl *host, IModule *module) {
    host::TransactionsHandle handle(host, module);
    auto request = handle.newRequest();
    handle.m_allocated.remove(request);
    handle.m_pending.insert(request);
    handle.m_running = 1;
    plugin::SigningRequest invalid;
    invalid.network = static_cast<plugin::Network>(255);
    auto *job = new TransactionJob(request, TransactionJob::Operation::Finalize, invalid);
    QPointer<TransactionJob> alive(job);
    AppStateLock lock;
    AuthorizationLifetimeDriver driver(
        host, module, &lock, AuthorizationLifetimeDriver::Action::DeleteTransaction, job, request);
    QObject::connect(job, &QThread::finished, &handle, &host::TransactionsHandle::onFinished,
                     qontrol::UNIQUE);
    QObject::connect(job, &QThread::finished, job, &QObject::deleteLater, qontrol::UNIQUE);
    QObject::connect(&handle, &ITransactions::error, &driver,
                     &AuthorizationLifetimeDriver::onTransactionError, qontrol::UNIQUE);
    lock.hold();
    driver.start();
    job->start();
    QElapsedTimer deadline;
    deadline.start();
    while (driver.replies() == 0 && deadline.elapsed() < 5000) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        QThread::msleep(1);
    }
    require(driver.acted() && alive == nullptr && driver.replies() == 1,
            "the copied transaction result survives job deletion inside the permission wait");
}
} // namespace

AuthorizationLifetimeDriver::AuthorizationLifetimeDriver(HostImpl *host, IModule *module,
                                                         AppStateLock *lock, Action action,
                                                         QObject *target, ReqId request,
                                                         QString instance_id)
    : m_host(host),
      m_module(module),
      m_lock(lock),
      m_action(action),
      m_target(target),
      m_request(request),
      m_instance_id(std::move(instance_id)) {
    m_timer.setSingleShot(true);
    connect(&m_timer, &QTimer::timeout, this, &AuthorizationLifetimeDriver::onAct, qontrol::UNIQUE);
}

void AuthorizationLifetimeDriver::start() {
    m_timer.start(5);
}

void AuthorizationLifetimeDriver::onAct() {
    if (m_host->m_grant_waits.isEmpty()) {
        m_timer.start(5);
        return;
    }
    require(!m_host->callerFramesIdle(m_module),
            "the caller frame is pinned during the nested wait");
    m_acted = true;
    switch (m_action) {
    case Action::CancelKeys:
        dynamic_cast<IKeys *>(m_target.data())->cancelRequest(m_request);
        break;
    case Action::CloseAccount:
        m_host->removeInstance(m_instance_id);
        break;
    case Action::DeleteTransaction:
        if (m_target != nullptr) {
            require(qobject_cast<QThread *>(m_target.data())->isFinished(),
                    "the worker finished before deletion");
            // Deliver finished's queued deleteLater, then its deferred deletion, inside the wait.
            QCoreApplication::sendPostedEvents(m_target.data(), QEvent::MetaCall);
            if (m_target != nullptr) {
                QCoreApplication::sendPostedEvents(m_target.data(), QEvent::DeferredDelete);
            }
        }
        require(m_target == nullptr,
                "the production finished/deleteLater chain deletes the job before resume");
        break;
    }
    m_lock->release();
}

void AuthorizationLifetimeDriver::onCancelled(ReqId request) {
    require(request == m_request, "cancellation belongs to the submitted request");
    ++m_cancellations;
}

void AuthorizationLifetimeDriver::onName([[maybe_unused]] ReqId request,
                                         [[maybe_unused]] const QString &name) {
    ++m_replies;
}

void TransactionSpy::onTransaction([[maybe_unused]] ReqId request,
                                   const plugin::TransactionDetails &transaction) {
    m_ids.append(transaction.txid);
}

void TransactionSpy::onAnswered([[maybe_unused]] ReqId request) {
    ++m_answers;
}

void TransactionSpy::onSavedPsbt([[maybe_unused]] ReqId request, const plugin::SavedPsbt &psbt) {
    m_ids.append(psbt.id);
}

void TransactionSpy::onSpendSaved([[maybe_unused]] ReqId request, const QString &id) {
    m_ids.append(id);
}

void TransactionSpy::onSpendClosed([[maybe_unused]] ReqId request, const QString &id,
                                   bool own_signed) {
    m_ids.append(own_signed ? id + QStringLiteral(" signed") : id);
}

void TransactionSpy::onPsbtChanged(const QString &id) {
    m_ids.append(id);
}

void TransactionSpy::onError(std::optional<ReqId> request,
                             [[maybe_unused]] const QString &message) {
    if (!request.has_value()) {
        ++m_refusals;
    }
}

void NoncesPreparedSpy::onNoncesPrepared(ReqId request, const QString &fingerprint) {
    ++m_count;
    m_request = request;
    m_fingerprint = fingerprint;
}

void AuthorizationLifetimeDriver::onTransactionError(ReqId request, plugin::SpendError kind,
                                                     const QString &message) {
    require(request == m_request && kind == plugin::SpendError::InvalidRequest &&
                message == QStringLiteral("invalid public enum value"),
            "the exact transaction failure survives job deletion inside authorization");
    ++m_replies;
}

void authorizationLifetimeSmoke(HostImpl *host, IModule *module) {
    allowCapabilities(module);
    cancelKeysDuringAuthorization(host, module, true);
    std::fprintf(stdout, "Cancelled coordinate during authorization: OK\n");
    cancelKeysDuringAuthorization(host, module, false);
    std::fprintf(stdout, "Cancelled sign during authorization: OK\n");
    closeAccountDuringAuthorization(host, module, AccountDelivery::Forward);
    std::fprintf(stdout, "Closed account during forwarding: OK\n");
    closeAccountDuringAuthorization(host, module, AccountDelivery::Pushed);
    std::fprintf(stdout, "Closed account during reply authorization: OK\n");
    closeAccountDuringAuthorization(host, module, AccountDelivery::Replay);
    std::fprintf(stdout, "Closed account during synchronous reply replay: OK\n");
    deleteFinishedJobDuringAuthorization(host, module);
    std::fprintf(stdout, "Deleted transaction job during reply authorization: OK\n");
    forwardPreparedNonces(host, module);
    std::fprintf(stdout, "Forwarded prepared nonces through the caller handle: OK\n");
    forwardTransactions(host, module);
    std::fprintf(stdout, "Forwarded transactions through the caller handle: OK\n");
    labelsAndPsbtsTakeTheirGrant(host, module);
    openedSpendIsAnsweredUntilClosed(host, module);
    std::fprintf(stdout, "Labels and PSBTs behind their own grants: OK\n");
}
} // namespace smoke
