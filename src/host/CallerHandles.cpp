#include "CallerHandles.h"

#include "Host.h"
#include "account/Spending.h"
#include "account/TransactionJob.h"
#include "host/PluginGuard.h"
#include "i18n/Tr.h"

#include <QScopeGuard>
#include <Qontrol>
#include <common.h>

namespace host {

KeysHandle::KeysHandle(HostImpl *host, IModule *module, IKeys *target)
    : m_host(host),
      m_module(module),
      m_target(target) {
    connect(target, &QObject::destroyed, this, &KeysHandle::onTargetDestroyed, qontrol::UNIQUE);
    connect(target, &IKeys::coordinated, this, &KeysHandle::onCoordinated, qontrol::UNIQUE);
    connect(target, &IKeys::coordinationStarted, this, &KeysHandle::onCoordinationStarted,
            qontrol::UNIQUE);
    connect(target, &IKeys::attemptRetirement, this, &KeysHandle::onAttemptRetirement,
            qontrol::UNIQUE);
    connect(target, &IKeys::coordinationError, this, &KeysHandle::onCoordinationError,
            qontrol::UNIQUE);
    connect(target, &IKeys::signed_, this, &KeysHandle::onSigned, qontrol::UNIQUE);
    connect(target, &IKeys::noncesPrepared, this, &KeysHandle::onNoncesPrepared, qontrol::UNIQUE);
    connect(target, &IKeys::verified, this, &KeysHandle::onVerified, qontrol::UNIQUE);
    connect(target, &IKeys::spDescriptorReady, this, &KeysHandle::onSpDescriptorReady,
            qontrol::UNIQUE);
    connect(target, &IKeys::xpubReady, this, &KeysHandle::onXpubReady, qontrol::UNIQUE);
    connect(target, &IKeys::descriptorRegistered, this, &KeysHandle::onDescriptorRegistered,
            qontrol::UNIQUE);
    connect(target, &IKeys::registrationChecked, this, &KeysHandle::onRegistrationChecked,
            qontrol::UNIQUE);
    connect(target, &IKeys::error, this, &KeysHandle::onError, qontrol::UNIQUE);
    connect(target, &IKeys::cancelled, this, &KeysHandle::onCancelled, qontrol::UNIQUE);
    connect(target, &IKeys::exchange, this, &KeysHandle::onExchange, qontrol::UNIQUE);
    connect(target, &IKeys::descriptorUnregistered, this, &KeysHandle::onDescriptorUnregistered,
            qontrol::UNIQUE);
}

KeysHandle::~KeysHandle() {
    retire();
}

void KeysHandle::retire() {
    auto requests = m_requests;
    for (auto req : requests) {
        cancelRequest(req);
    }
    if (!m_retirement_jobs.empty()) {
        return;
    }
    for (const auto &request : m_attempts) {
        auto *job = new TransactionJob(0, TransactionJob::Operation::Release, request);
        m_retirement_jobs.insert(job);
        connect(job, &QThread::finished, this, &KeysHandle::onRetirementFinished, qontrol::UNIQUE);
        connect(job, &QThread::finished, job, &QObject::deleteLater, qontrol::UNIQUE);
        job->start();
    }
    m_target = nullptr;
}

void KeysHandle::release() {
    m_releasing = true;
    retire();
    if (m_retirement_jobs.empty() && m_attempts.empty()) {
        deleteLater();
    }
}

void KeysHandle::onRetirementFinished() {
    auto *job = dynamic_cast<TransactionJob *>(sender());
    if (job == nullptr || !m_retirement_jobs.remove(job)) {
        return;
    }
    const auto &result = job->result();
    onAttemptRetirement(job->sessionId(),
                        result.is_ok ? plugin::RetirementStatus::Retired
                                     : plugin::RetirementStatus::Failed,
                        QString::fromStdString(std::string(result.error)));
    if (m_releasing && m_retirement_jobs.empty() && m_attempts.empty()) {
        deleteLater();
    }
}

void KeysHandle::onCoordinationStarted(ReqId req_id, const plugin::SigningResult &prepared) {
    if (!m_requests.contains(req_id) || !m_coordination_requests.contains(req_id)) {
        return;
    }
    if (!prepared.sessionId.isEmpty() && !m_attempts.contains(prepared.sessionId)) {
        auto request = m_coordination_requests.value(req_id);
        request.psbtV2Hex = prepared.psbtV2Hex;
        request.sessionId = prepared.sessionId;
        m_attempts.insert(prepared.sessionId, request);
    }
    emit coordinationStarted(req_id, prepared);
}

void KeysHandle::onAttemptRetirement(const QString &session_id, plugin::RetirementStatus status,
                                     const QString &error) {
    if (!m_attempts.contains(session_id)) {
        return;
    }
    if (status == plugin::RetirementStatus::Retired) {
        m_attempts.remove(session_id);
    }
    if (status == plugin::RetirementStatus::Failed) {
        qCritical() << "MuSig attempt retirement failed; retaining valid snapshot for retry:"
                    << session_id << error;
    }
    emit attemptRetirement(session_id, status, error);
    if (m_releasing && m_retirement_jobs.empty() && m_attempts.empty()) {
        deleteLater();
    }
}

void KeysHandle::cancelRequest(ReqId req_id) {
    m_submitted.remove(req_id);
    m_coordination_requests.remove(req_id);
    if (!m_requests.remove(req_id) || m_target.isNull()) {
        return;
    }
    m_target->cancelRequest(req_id);
    emit cancelled(req_id);
}

void KeysHandle::coordinate(ReqId req_id, const plugin::SigningRequest &request) {
    if (m_submitted.contains(req_id)) {
        return;
    }
    if (!mine(req_id)) {
        emit coordinationError(req_id, plugin::SpendError::InvalidRequest,
                               QStringLiteral("request was not allocated by this caller"));
        return;
    }
    QPointer<KeysHandle> guard(this);
    m_submitted.insert(req_id);
    auto allowed = m_target != nullptr && m_host->allowed(m_module, Grant::Keys, true);
    if (guard == nullptr || !m_requests.contains(req_id)) {
        return;
    }
    if (m_target == nullptr || !allowed) {
        m_requests.remove(req_id);
        m_submitted.remove(req_id);
        emit coordinationError(req_id, plugin::SpendError::Permission,
                               QStringLiteral("keys unavailable or access denied"));
        return;
    }
    if (!account::validRequest(request)) {
        m_requests.remove(req_id);
        m_submitted.remove(req_id);
        emit coordinationError(req_id, plugin::SpendError::InvalidRequest,
                               QStringLiteral("invalid public enum value"));
        return;
    }
    CallerScope scope(m_target.data(), HostImpl::caller(m_module));
    auto metadata = m_target->keys(request.network);
    if (guard == nullptr || m_target == nullptr || !m_requests.contains(req_id)) {
        return;
    }
    if (!metadata.is_ok) {
        m_requests.remove(req_id);
        m_submitted.remove(req_id);
        emit coordinationError(req_id, plugin::SpendError::InvalidRequest, metadata.error);
        return;
    }
    setCaller(HostImpl::caller(m_module));
    m_coordination_requests.insert(req_id, request);
    m_target->coordinate(req_id, request);
}

void KeysHandle::onCoordinated(ReqId req_id, const plugin::SigningResult &result) {
    if (!m_requests.contains(req_id)) {
        return;
    }
    auto request = m_coordination_requests.take(req_id);
    if (request.stage == plugin::SigningStage::Release) {
        m_attempts.remove(request.sessionId);
    } else if (!result.sessionId.isEmpty()) {
        if (result.progress == plugin::SigningProgress::Complete) {
            m_attempts.remove(result.sessionId);
        } else {
            request.psbtV2Hex = result.psbtV2Hex;
            request.sessionId = result.sessionId;
            m_attempts.insert(result.sessionId, request);
        }
    }
    QPointer<KeysHandle> guard(this);
    auto allowed = m_host->allowed(m_module, Grant::Keys, false);
    if (guard == nullptr || !m_requests.remove(req_id)) {
        return;
    }
    m_submitted.remove(req_id);
    if (allowed) {
        emit coordinated(req_id, result);
    } else {
        retire();
        emit coordinationError(req_id, plugin::SpendError::Permission,
                               QStringLiteral("keys permission revoked"));
    }
}

void KeysHandle::onCoordinationError(ReqId req_id, plugin::SpendError kind,
                                     const QString &message) {
    m_submitted.remove(req_id);
    m_coordination_requests.remove(req_id);
    if (m_requests.remove(req_id)) {
        emit coordinationError(req_id, kind, message);
    }
}

TransactionsHandle::TransactionsHandle(HostImpl *host, IModule *module)
    : m_host(host),
      m_module(module) {
}

auto TransactionsHandle::newRequest() -> ReqId {
    if (m_retired) {
        return 0;
    }
    auto reqId = ++m_next_req_id;
    m_allocated.insert(reqId);
    return reqId;
}

void TransactionsHandle::cancelRequest(ReqId req_id) {
    auto allocated = m_allocated.remove(req_id);
    auto pending = m_pending.remove(req_id);
    if (allocated || pending) {
        emit cancelled(req_id);
    }
}

void TransactionsHandle::retire() {
    m_retired = true;
    auto requests = m_allocated | m_pending;
    for (auto reqId : requests) {
        cancelRequest(reqId);
    }
}

auto TransactionsHandle::begin(ReqId req_id) -> bool {
    if (m_pending.contains(req_id)) {
        return false;
    }
    if (m_retired || !m_allocated.remove(req_id)) {
        emit error(req_id, plugin::SpendError::InvalidRequest,
                   QStringLiteral("request is unknown or already submitted"));
        return false;
    }
    QPointer<TransactionsHandle> guard(this);
    m_pending.insert(req_id);
    auto allowed = m_host->allowed(m_module, Grant::Account, true);
    if (guard == nullptr || m_retired || !m_pending.contains(req_id)) {
        return false;
    }
    if (!allowed) {
        m_pending.remove(req_id);
        emit error(req_id, plugin::SpendError::Permission, QStringLiteral("account access denied"));
        return false;
    }
    return true;
}

void TransactionsHandle::finalize(ReqId req_id, const plugin::SigningRequest &request) {
    if (!begin(req_id)) {
        return;
    }
    auto *job = new TransactionJob(req_id, TransactionJob::Operation::Finalize, request);
    ++m_running;
    connect(job, &QThread::finished, this, &TransactionsHandle::onFinished, qontrol::UNIQUE);
    connect(job, &QThread::finished, job, &QObject::deleteLater, qontrol::UNIQUE);
    job->start();
}

void TransactionsHandle::broadcast(ReqId req_id, plugin::Network network, const QString &endpoint,
                                   const QString &tx_hex) {
    if (!begin(req_id)) {
        return;
    }
    plugin::SigningRequest request;
    request.network = network;
    auto *job =
        new TransactionJob(req_id, TransactionJob::Operation::Broadcast, request, endpoint, tx_hex);
    ++m_running;
    connect(job, &QThread::finished, this, &TransactionsHandle::onFinished, qontrol::UNIQUE);
    connect(job, &QThread::finished, job, &QObject::deleteLater, qontrol::UNIQUE);
    job->start();
}

void TransactionsHandle::onFinished() {
    auto *job = dynamic_cast<TransactionJob *>(sender());
    if (job == nullptr) {
        return;
    }
    --m_running;
    if (!m_pending.contains(job->requestId())) {
        return;
    }
    auto reqId = job->requestId();
    // Authorization can process the job's deferred deletion.
    auto operation = job->operation();
    auto result = job->result();
    QPointer<TransactionsHandle> guard(this);
    auto allowed = m_host->allowed(m_module, Grant::Account, false);
    if (guard == nullptr || !m_pending.remove(reqId)) {
        return;
    }
    if (!allowed) {
        emit error(reqId, plugin::SpendError::Permission,
                   QStringLiteral("account permission revoked"));
        return;
    }
    if (!result.is_ok) {
        emit error(reqId, account::toPublic<plugin::SpendError>(result.kind),
                   QString::fromStdString(std::string(result.error)));
    } else if (operation == TransactionJob::Operation::Broadcast) {
        emit broadcasted(reqId, QString::fromStdString(std::string(result.txid)));
    } else {
        emit finalized(reqId, QString::fromStdString(std::string(result.psbt_v2_hex)),
                       QString::fromStdString(std::string(result.tx_hex)),
                       QString::fromStdString(std::string(result.txid)));
    }
}

auto KeysHandle::allowedTarget(std::optional<ReqId> req_id, plugin::Network network) const
    -> IKeys * {
    auto *self = const_cast<KeysHandle *>(this);
    QPointer<KeysHandle> guard(self);
    if (req_id.has_value()) {
        if (m_submitted.contains(*req_id)) {
            return nullptr;
        }
        if (!mine(*req_id)) {
            emit self->error(req_id, QStringLiteral("request was not allocated by this caller"));
            return nullptr;
        }
        self->m_submitted.insert(*req_id);
    }
    if (!plugin::enumToWire(network).has_value()) {
        if (req_id.has_value()) {
            self->m_requests.remove(*req_id);
            self->m_submitted.remove(*req_id);
        }
        emit self->error(req_id, QStringLiteral("invalid network value"),
                         plugin::SignError::InvalidRequest);
        return nullptr;
    }
    if (m_target == nullptr) {
        if (req_id.has_value()) {
            emit self->error(req_id, TR("plugin-access-no-keys"));
        }
        return nullptr;
    }
    auto allowed = m_host->allowed(m_module, Grant::Keys, true);
    if (guard == nullptr || m_target == nullptr || (req_id.has_value() && !mine(*req_id))) {
        return nullptr;
    }
    if (!allowed) {
        if (req_id.has_value()) {
            emit self->error(req_id, TR("plugin-access-refused-keys"));
        }
        return nullptr;
    }
    if (req_id.has_value()) {
        CallerScope scope(m_target.data(), HostImpl::caller(m_module));
        auto metadata = m_target->keys(network);
        if (guard == nullptr || m_target == nullptr || !mine(*req_id)) {
            return nullptr;
        }
        if (!metadata.is_ok) {
            self->m_requests.remove(*req_id);
            self->m_submitted.remove(*req_id);
            emit self->error(req_id, metadata.error, metadata.kind);
            return nullptr;
        }
    }
    return m_target;
}

auto KeysHandle::mine(ReqId req_id) const -> bool {
    return m_requests.contains(req_id);
}

auto KeysHandle::finish(ReqId req_id) -> bool {
    if (!m_requests.contains(req_id)) {
        return false;
    }
    QPointer<KeysHandle> guard(this);
    auto allowed = m_host->allowed(m_module, Grant::Keys, false);
    if (guard == nullptr || !m_requests.remove(req_id)) {
        return false;
    }
    m_submitted.remove(req_id);
    if (!allowed) {
        emit error(req_id, QStringLiteral("keys permission revoked"));
        return false;
    }
    return true;
}

void KeysHandle::onTargetDestroyed() {
    auto requests = m_requests;
    for (auto reqId : requests) {
        if (m_coordination_requests.contains(reqId)) {
            emit coordinationError(reqId, plugin::SpendError::LostSession,
                                   QStringLiteral("keys service removed"));
        } else {
            emit error(reqId, QStringLiteral("keys service removed"),
                       plugin::SignError::MusigSession);
        }
    }
    m_requests.clear();
    m_coordination_requests.clear();
    m_submitted.clear();
    retire();
}

auto KeysHandle::readKeys(plugin::Network network) const -> KeyListResult {
    auto *target = allowedTarget(std::nullopt, network);
    if (target == nullptr) {
        return {.error = QStringLiteral("keys unavailable or access denied")};
    }
    CallerScope scope(target, HostImpl::caller(m_module));
    return target->keys(network);
}

auto KeysHandle::newRequest() -> ReqId {
    if (m_target == nullptr) {
        return 0;
    }
    ReqId reqId = m_target->newRequest();
    if (reqId != 0) {
        m_requests.insert(reqId);
    }
    return reqId;
}

void KeysHandle::sign(ReqId req_id, plugin::Network network, const QString &psbt_v2_hex,
                      const QStringList &descriptors, const QString &wallet_name,
                      const QString &fingerprint) {
    auto *target = allowedTarget(req_id, network);
    if (target == nullptr) {
        return;
    }
    CallerScope scope(target, HostImpl::caller(m_module));
    target->sign(req_id, network, psbt_v2_hex, descriptors, wallet_name, fingerprint);
}

void KeysHandle::signOnDevice(ReqId req_id, plugin::Network network, const QString &psbt_v2_hex,
                              const QString &descriptor, const QString &fingerprint) {
    auto *target = allowedTarget(req_id, network);
    if (target == nullptr) {
        return;
    }
    CallerScope scope(target, HostImpl::caller(m_module));
    target->signOnDevice(req_id, network, psbt_v2_hex, descriptor, fingerprint);
}

void KeysHandle::prepareNonces(ReqId req_id, plugin::Network network, const QString &psbt_v2_hex,
                               const QString &descriptor, const QString &fingerprint) {
    auto *target = allowedTarget(req_id, network);
    if (target == nullptr) {
        return;
    }
    CallerScope scope(target, HostImpl::caller(m_module));
    target->prepareNonces(req_id, network, psbt_v2_hex, descriptor, fingerprint);
}

void KeysHandle::verifyAddress(ReqId req_id, plugin::Network network, const QString &descriptor,
                               const QString &path, const QString &address,
                               const QString &fingerprint) {
    auto *target = allowedTarget(req_id, network);
    if (target == nullptr) {
        return;
    }
    CallerScope scope(target, HostImpl::caller(m_module));
    target->verifyAddress(req_id, network, descriptor, path, address, fingerprint);
}

void KeysHandle::verifyOnDevice(ReqId req_id, plugin::Network network, const QString &descriptor,
                                const QString &path, const QString &address,
                                const QString &fingerprint) {
    auto *target = allowedTarget(req_id, network);
    if (target == nullptr) {
        return;
    }
    CallerScope scope(target, HostImpl::caller(m_module));
    target->verifyOnDevice(req_id, network, descriptor, path, address, fingerprint);
}

void KeysHandle::spDescriptor(ReqId req_id, plugin::Network network, const QString &fingerprint) {
    auto *target = allowedTarget(req_id, network);
    if (target == nullptr) {
        return;
    }
    CallerScope scope(target, HostImpl::caller(m_module));
    target->spDescriptor(req_id, network, fingerprint);
}

void KeysHandle::xpub(ReqId req_id, plugin::Network network, const QString &fingerprint,
                      const QString &path) {
    auto *target = allowedTarget(req_id, network);
    if (target == nullptr) {
        return;
    }
    CallerScope scope(target, HostImpl::caller(m_module));
    target->xpub(req_id, network, fingerprint, path);
}

void KeysHandle::xpubOnDevice(ReqId req_id, plugin::Network network, const QString &fingerprint,
                              const QString &path) {
    auto *target = allowedTarget(req_id, network);
    if (target == nullptr) {
        return;
    }
    CallerScope scope(target, HostImpl::caller(m_module));
    target->xpubOnDevice(req_id, network, fingerprint, path);
}

auto KeysHandle::cachedXpub(plugin::Network network, const QString &fingerprint,
                            const QString &path) const -> QString {
    auto *target = allowedTarget(std::nullopt, network);
    if (target == nullptr) {
        return {};
    }
    CallerScope scope(target, HostImpl::caller(m_module));
    return target->cachedXpub(network, fingerprint, path);
}

auto KeysHandle::registrationHmac(plugin::Network network, const QString &fingerprint,
                                  const QString &descriptor) const -> QString {
    auto *target = allowedTarget(std::nullopt, network);
    if (target == nullptr) {
        return {};
    }
    CallerScope scope(target, HostImpl::caller(m_module));
    return target->registrationHmac(network, fingerprint, descriptor);
}

auto KeysHandle::storeRegistrationHmac(plugin::Network network, const QString &fingerprint,
                                       const QString &descriptor, const QString &hmac) -> bool {
    auto *target = allowedTarget(std::nullopt, network);
    if (target == nullptr) {
        return false;
    }
    CallerScope scope(target, HostImpl::caller(m_module));
    return target->storeRegistrationHmac(network, fingerprint, descriptor, hmac);
}

auto KeysHandle::registrations(plugin::Network network, const QString &descriptor) const
    -> QList<plugin::WalletRegistration> {
    auto *target = allowedTarget(std::nullopt, network);
    if (target == nullptr) {
        return {};
    }
    CallerScope scope(target, HostImpl::caller(m_module));
    return target->registrations(network, descriptor);
}

void KeysHandle::recordRegistrations(plugin::Network network,
                                     const QList<plugin::WalletRegistration> &registrations) {
    auto *target = allowedTarget(std::nullopt, network);
    if (target == nullptr) {
        return;
    }
    CallerScope scope(target, HostImpl::caller(m_module));
    target->recordRegistrations(network, registrations);
}

void KeysHandle::registerDescriptor(ReqId req_id, plugin::Network network,
                                    const QString &fingerprint, const QString &descriptor) {
    auto *target = allowedTarget(req_id, network);
    if (target == nullptr) {
        return;
    }
    CallerScope scope(target, HostImpl::caller(m_module));
    target->registerDescriptor(req_id, network, fingerprint, descriptor);
}

void KeysHandle::unregisterDescriptor(ReqId req_id, plugin::Network network,
                                      const QString &fingerprint, const QString &descriptor) {
    auto *target = allowedTarget(req_id, network);
    if (target == nullptr) {
        return;
    }
    CallerScope scope(target, HostImpl::caller(m_module));
    target->unregisterDescriptor(req_id, network, fingerprint, descriptor);
}

void KeysHandle::checkDescriptorRegistered(ReqId req_id, plugin::Network network,
                                           const QString &fingerprint, const QString &descriptor) {
    auto *target = allowedTarget(req_id, network);
    if (target == nullptr) {
        return;
    }
    CallerScope scope(target, HostImpl::caller(m_module));
    target->checkDescriptorRegistered(req_id, network, fingerprint, descriptor);
}

void KeysHandle::onSigned(ReqId req_id, const QString &psbt_v2_hex) {
    if (finish(req_id)) {
        emit signed_(req_id, psbt_v2_hex);
    }
}

void KeysHandle::onNoncesPrepared(ReqId req_id, const QString &fingerprint) {
    if (finish(req_id)) {
        emit noncesPrepared(req_id, fingerprint);
    }
}

void KeysHandle::onVerified(ReqId req_id, bool verified) {
    if (finish(req_id)) {
        emit IKeys::verified(req_id, verified);
    }
}

void KeysHandle::onSpDescriptorReady(ReqId req_id, const QString &descriptor,
                                     const QString &fingerprint) {
    if (finish(req_id)) {
        emit spDescriptorReady(req_id, descriptor, fingerprint);
    }
}

void KeysHandle::onXpubReady(ReqId req_id, const QString &xpub, const QString &fingerprint,
                             const QString &path) {
    if (finish(req_id)) {
        emit xpubReady(req_id, xpub, fingerprint, path);
    }
}

void KeysHandle::onDescriptorRegistered(ReqId req_id, const QString &fingerprint) {
    if (finish(req_id)) {
        emit descriptorRegistered(req_id, fingerprint);
    }
}

void KeysHandle::onDescriptorUnregistered(ReqId req_id, const QString &fingerprint) {
    if (finish(req_id)) {
        emit descriptorUnregistered(req_id, fingerprint);
    }
}

void KeysHandle::onRegistrationChecked(ReqId req_id, bool registered) {
    if (finish(req_id)) {
        emit registrationChecked(req_id, registered);
    }
}

void KeysHandle::onError(std::optional<ReqId> req_id, const QString &message,
                         plugin::SignError kind, quint8 device_code) {
    // A failure tied to no request goes to every caller allowed to use keys.
    QPointer<KeysHandle> guard(this);
    bool forMe =
        req_id.has_value() ? finish(*req_id) : m_host->allowed(m_module, Grant::Keys, false);
    if (guard != nullptr && forMe) {
        emit error(req_id, message, kind, device_code);
    }
}

// Only this caller's open request; the request stays open (ws-plaude/silent#134).
void KeysHandle::onExchange(ReqId req_id, const plugin::KeyExchange &exchange) {
    if (m_requests.contains(req_id) && m_host->allowed(m_module, Grant::Keys, false)) {
        emit IKeys::exchange(req_id, exchange);
    }
}

void KeysHandle::onCancelled(ReqId req_id) {
    if (finish(req_id)) {
        emit cancelled(req_id);
    }
}

namespace {
// What a caller without `grant` is told on an account.
auto refusal(Grant grant) -> QString {
    switch (grant) {
    case Grant::Labels:
        return TR("plugin-access-refused-labels");
    case Grant::Psbts:
        return TR("plugin-access-refused-psbts");
    case Grant::Account:
    case Grant::Keys:
        break;
    }
    return TR("plugin-access-refused-account");
}
} // namespace

AccountHandle::AccountHandle(HostImpl *host, IModule *module, IModule *owner, IAccount *target)
    : m_host(host),
      m_module(module),
      m_owner(owner),
      m_target(target) {
    connect(target, &QObject::destroyed, this, &AccountHandle::onAccountDestroyed, qontrol::UNIQUE);
    connect(target, &IAccount::cancelled, this, &AccountHandle::onAccountCancelled,
            qontrol::UNIQUE);
    connect(target, qOverload<ReqId, QString>(&IAccount::name), this, &AccountHandle::onName,
            qontrol::UNIQUE);
    connect(target, qOverload<ReqId, QMap<QString, QString>>(&IAccount::info), this,
            &AccountHandle::onInfo, qontrol::UNIQUE);
    connect(
        target,
        qOverload<ReqId, QList<plugin::Coin>, std::optional<plugin::ChainTip>>(&IAccount::coins),
        this, &AccountHandle::onCoins, qontrol::UNIQUE);
    connect(target, qOverload<ReqId, plugin::Balance>(&IAccount::balance), this,
            &AccountHandle::onBalance, qontrol::UNIQUE);
    connect(target, &IAccount::receiveAddress, this, &AccountHandle::onReceiveAddress,
            qontrol::UNIQUE);
    connect(target, &IAccount::changeAddress, this, &AccountHandle::onChangeAddress,
            qontrol::UNIQUE);
    connect(target, qOverload<ReqId, QStringList>(&IAccount::descriptors), this,
            &AccountHandle::onDescriptors, qontrol::UNIQUE);
    connect(target, qOverload<ReqId, QList<plugin::WalletRegistration>>(&IAccount::registrations),
            this, &AccountHandle::onRegistrations, qontrol::UNIQUE);
    connect(target, qOverload<ReqId, QStringList>(&IAccount::transactionIds), this,
            &AccountHandle::onTransactionIds, qontrol::UNIQUE);
    connect(target, qOverload<ReqId, plugin::TransactionDetails>(&IAccount::transaction), this,
            &AccountHandle::onTransaction, qontrol::UNIQUE);
    connect(target, qOverload<ReqId, QList<plugin::SavedPsbt>>(&IAccount::savedPsbts), this,
            &AccountHandle::onSavedPsbts, qontrol::UNIQUE);
    connect(target, qOverload<ReqId, plugin::SavedPsbt>(&IAccount::savedPsbt), this,
            &AccountHandle::onSavedPsbt, qontrol::UNIQUE);
    connect(target, &IAccount::psbtSaved, this, &AccountHandle::onPsbtSaved, qontrol::UNIQUE);
    connect(target, &IAccount::psbtChanged, this, &AccountHandle::onPsbtChanged, qontrol::UNIQUE);
    connect(target, &IAccount::labelSaved, this, &AccountHandle::onLabelSaved, qontrol::UNIQUE);
    connect(target, qOverload<ReqId, QByteArray>(&IAccount::raw), this, &AccountHandle::onRaw,
            qontrol::UNIQUE);
    connect(target, &IAccount::error, this, &AccountHandle::onError, qontrol::UNIQUE);
    connect(target, &IAccount::spendOpened, this, &AccountHandle::onSpendOpened, qontrol::UNIQUE);
    connect(target, &IAccount::spendSaved, this, &AccountHandle::onSpendSaved, qontrol::UNIQUE);
    connect(target, &IAccount::spendClosed, this, &AccountHandle::onSpendClosed, qontrol::UNIQUE);
}

bool AccountHandle::implemented() const {
    return m_target != nullptr && m_target->implemented();
}

AccountHandle::~AccountHandle() {
    for (auto reqId : m_requests.keys()) {
        cancelRequest(reqId);
    }
}

void AccountHandle::cancelRequest(ReqId req_id) {
    if (!m_requests.remove(req_id)) {
        return;
    }
    if (m_target != nullptr) {
        CallerScope scope(m_target.data(), HostImpl::caller(m_module));
        m_target->cancelRequest(req_id);
    }
    emit cancelled(req_id);
}

void AccountHandle::onAccountDestroyed() {
    auto requests = std::exchange(m_requests, {}).keys();
    m_held.clear();
    for (auto reqId : requests) {
        emit cancelled(reqId);
    }
}

void AccountHandle::onAccountCancelled(ReqId req_id) {
    relay(req_id, [this, req_id]() { emit cancelled(req_id); });
}

auto AccountHandle::forward(const std::function<ReqId(IAccount *)> &request, Grant grant) -> ReqId {
    m_host->enterFrame(m_owner);
    m_host->enterFrame(m_module);
    auto frame =
        qScopeGuard([host = QPointer<HostImpl>(m_host), owner = m_owner, caller = m_module] {
            if (host != nullptr) {
                host->leaveFrame(owner);
                host->leaveFrame(caller);
            }
        });
    if (m_target == nullptr) {
        emit error(std::nullopt, TR("plugin-access-no-account"));
        return 0;
    }
    QPointer<AccountHandle> guard(this);
    auto allowed = m_host->allowed(m_module, grant, true);
    if (guard == nullptr || m_target == nullptr) {
        return 0;
    }
    if (!allowed) {
        emit error(std::nullopt, refusal(grant));
        return 0;
    }
    ReqId reqId = 0;
    ++m_in_call;
    {
        CallerScope scope(m_target.data(), HostImpl::caller(m_module));
        reqId = guarded(m_target, [this, &request] { return request(m_target); });
    }
    if (guard == nullptr || m_target == nullptr) {
        return 0;
    }
    --m_in_call;
    if (reqId != 0) {
        m_requests.insert(reqId, grant);
    }
    if (m_in_call == 0) {
        auto held = std::exchange(m_held, {});
        for (const auto &[held_id, emit_answer, last] : held) {
            relay(held_id, emit_answer, Grant::Account, last);
            if (guard == nullptr || m_target == nullptr) {
                return 0;
            }
        }
    }
    return reqId;
}

void AccountHandle::relay(std::optional<ReqId> req_id, std::function<void()> emit_answer,
                          Grant pushed, bool last) {
    // Authorization runs an event loop: the account's emitting native stack stays mapped.
    m_host->enterFrame(m_owner);
    m_host->enterFrame(m_module);
    auto frame =
        qScopeGuard([host = QPointer<HostImpl>(m_host), owner = m_owner, caller = m_module] {
            if (host != nullptr) {
                host->leaveFrame(owner);
                host->leaveFrame(caller);
            }
        });
    QPointer<AccountHandle> guard(this);
    if (!req_id.has_value() || *req_id == 0) {
        auto allowed = m_host->allowed(m_module, pushed, false);
        if (guard != nullptr && m_target != nullptr && allowed) {
            emit_answer();
        }
        return;
    }
    if (m_in_call > 0) {
        m_held.append({req_id, std::move(emit_answer), last});
        return;
    }
    if (m_requests.contains(*req_id)) {
        auto grant = m_requests.value(*req_id);
        auto allowed = m_host->allowed(m_module, grant, false);
        if (guard == nullptr || m_target == nullptr || !m_requests.contains(*req_id)) {
            return;
        }
        if (last || !allowed) {
            m_requests.remove(*req_id);
        }
        if (allowed) {
            emit_answer();
        } else {
            emit error(req_id, refusal(grant));
        }
    }
}

ReqId AccountHandle::name() {
    return forward([](IAccount *account) { return account->name(); });
}

ReqId AccountHandle::info() {
    return forward([](IAccount *account) { return account->info(); });
}

ReqId AccountHandle::coins() {
    return forward([](IAccount *account) { return account->coins(); });
}

ReqId AccountHandle::balance() {
    return forward([](IAccount *account) { return account->balance(); });
}

ReqId AccountHandle::newReceiveAddress() {
    return forward([](IAccount *account) { return account->newReceiveAddress(); });
}

ReqId AccountHandle::newChangeAddress() {
    return forward([](IAccount *account) { return account->newChangeAddress(); });
}

ReqId AccountHandle::descriptors() {
    return forward([](IAccount *account) { return account->descriptors(); });
}

ReqId AccountHandle::transactionIds() {
    return forward([](IAccount *account) { return account->transactionIds(); });
}

ReqId AccountHandle::registrations() {
    return forward([](IAccount *account) { return account->registrations(); });
}

ReqId AccountHandle::transaction(const QString &txid) {
    return forward([&txid](IAccount *account) { return account->transaction(txid); });
}

ReqId AccountHandle::setLabel(plugin::LabelKind kind, const QString &id, const QString &text) {
    return forward(
        [kind, &id, &text](IAccount *account) { return account->setLabel(kind, id, text); },
        Grant::Labels);
}

ReqId AccountHandle::savedPsbts() {
    return forward([](IAccount *account) { return account->savedPsbts(); }, Grant::Psbts);
}

ReqId AccountHandle::addPsbt(const QString &psbt_v2_hex) {
    return forward([&psbt_v2_hex](IAccount *account) { return account->addPsbt(psbt_v2_hex); },
                   Grant::Psbts);
}

ReqId AccountHandle::setPsbtTemplate(const QString &id,
                                     const backend::TransactionTemplate &transaction) {
    return forward([&id, &transaction](
                       IAccount *account) { return account->setPsbtTemplate(id, transaction); },
                   Grant::Psbts);
}

ReqId AccountHandle::updatePsbt(const QString &id, const QString &psbt_v2_hex, bool overwrite) {
    return forward(
        [&id, &psbt_v2_hex, overwrite](IAccount *account) {
            return account->updatePsbt(id, psbt_v2_hex, overwrite);
        },
        Grant::Psbts);
}

ReqId AccountHandle::savedPsbt(const QString &id) {
    return forward([&id](IAccount *account) { return account->savedPsbt(id); }, Grant::Psbts);
}

ReqId AccountHandle::raw(const QByteArray &request) {
    return forward([&request](IAccount *account) { return account->raw(request); });
}

ReqId AccountHandle::openSpend(const backend::TransactionTemplate &transaction) {
    return forward([&transaction](IAccount *account) { return account->openSpend(transaction); });
}

ReqId AccountHandle::openSpendPsbt(const QString &psbt_v2_hex) {
    return forward(
        [&psbt_v2_hex](IAccount *account) { return account->openSpendPsbt(psbt_v2_hex); },
        Grant::Psbts);
}

void AccountHandle::onName(ReqId req_id, const QString &name) {
    relay(req_id, [this, req_id, name]() { emit IAccount::name(req_id, name); });
}

void AccountHandle::onInfo(ReqId req_id, const QMap<QString, QString> &info) {
    relay(req_id, [this, req_id, info]() { emit IAccount::info(req_id, info); });
}

void AccountHandle::onCoins(ReqId req_id, const QList<plugin::Coin> &coins,
                            const std::optional<plugin::ChainTip> &tip) {
    relay(req_id, [this, req_id, coins, tip]() { emit IAccount::coins(req_id, coins, tip); });
}

void AccountHandle::onBalance(ReqId req_id, plugin::Balance balance) {
    relay(req_id, [this, req_id, balance]() { emit IAccount::balance(req_id, balance); });
}

void AccountHandle::onReceiveAddress(ReqId req_id, const QString &address) {
    relay(req_id, [this, req_id, address]() { emit receiveAddress(req_id, address); });
}

void AccountHandle::onChangeAddress(ReqId req_id, const QString &address) {
    relay(req_id, [this, req_id, address]() { emit changeAddress(req_id, address); });
}

void AccountHandle::onDescriptors(ReqId req_id, const QStringList &descriptors) {
    relay(req_id,
          [this, req_id, descriptors]() { emit IAccount::descriptors(req_id, descriptors); });
}

void AccountHandle::onRegistrations(ReqId req_id,
                                    const QList<plugin::WalletRegistration> &registrations) {
    relay(req_id,
          [this, req_id, registrations]() { emit IAccount::registrations(req_id, registrations); });
}

void AccountHandle::onTransactionIds(ReqId req_id, const QStringList &txids) {
    relay(req_id, [this, req_id, txids]() { emit IAccount::transactionIds(req_id, txids); });
}

void AccountHandle::onTransaction(ReqId req_id, const plugin::TransactionDetails &transaction) {
    relay(req_id,
          [this, req_id, transaction]() { emit IAccount::transaction(req_id, transaction); });
}

void AccountHandle::onSavedPsbts(ReqId req_id, const QList<plugin::SavedPsbt> &psbts) {
    relay(req_id, [this, req_id, psbts]() { emit IAccount::savedPsbts(req_id, psbts); });
}

void AccountHandle::onSavedPsbt(ReqId req_id, const plugin::SavedPsbt &psbt) {
    relay(req_id, [this, req_id, psbt]() { emit IAccount::savedPsbt(req_id, psbt); });
}

void AccountHandle::onPsbtSaved(ReqId req_id, const QString &id) {
    relay(req_id, [this, req_id, id]() { emit psbtSaved(req_id, id); });
}

void AccountHandle::onPsbtChanged(const QString &id) {
    relay(std::nullopt, [this, id]() { emit psbtChanged(id); }, Grant::Psbts);
}

void AccountHandle::onLabelSaved(ReqId req_id) {
    relay(req_id, [this, req_id]() { emit labelSaved(req_id); });
}

void AccountHandle::onRaw(ReqId req_id, const QByteArray &response) {
    relay(req_id, [this, req_id, response]() { emit IAccount::raw(req_id, response); });
}

void AccountHandle::onError(std::optional<ReqId> req_id, const QString &message) {
    relay(req_id, [this, req_id, message]() { emit error(req_id, message); });
}

void AccountHandle::onSpendOpened(ReqId req_id) {
    relay(req_id, [this, req_id]() { emit spendOpened(req_id); }, Grant::Account, false);
}

void AccountHandle::onSpendSaved(ReqId req_id, const QString &id) {
    relaySpend(req_id, [this, req_id, id]() { emit spendSaved(req_id, id); }, false);
}

void AccountHandle::onSpendClosed(ReqId req_id, const QString &id, bool own_signed) {
    relaySpend(
        req_id, [this, req_id, id, own_signed]() { emit spendClosed(req_id, id, own_signed); },
        true);
}

void AccountHandle::relaySpend(ReqId req_id, std::function<void()> emit_answer, bool last) {
    relay(
        req_id,
        [this, emit_answer = std::move(emit_answer)]() {
            QPointer<AccountHandle> guard(this);
            auto allowed = m_host->allowed(m_module, Grant::Psbts, false);
            if (guard != nullptr && allowed) {
                emit_answer();
            }
        },
        Grant::Account, last);
}

InstanceHandle::InstanceHandle(HostImpl *host, IModule *module, IInstance *target)
    : m_host(host),
      m_module(module),
      m_target(target) {
}

QString InstanceHandle::id() const {
    return m_target->id();
}

auto InstanceHandle::owner() const -> IModule * {
    return m_host->instanceOwner(m_target->id());
}

void InstanceHandle::stop() {
    guarded(owner(), [this] { m_target->stop(); });
}

IAccount *InstanceHandle::account() {
    auto *account = guarded(owner(), [this] { return m_target->account(); });
    if (account == nullptr) {
        return nullptr;
    }
    if (m_account == nullptr) {
        m_account = std::make_unique<AccountHandle>(m_host, m_module, owner(), account);
    }
    return m_account.get();
}

IFeed *InstanceHandle::feed() {
    return guarded(owner(), [this] { return m_target->feed(); });
}

ISigner *InstanceHandle::signer() {
    return guarded(owner(), [this] { return m_target->signer(); });
}

IThemeProvider *InstanceHandle::theme() {
    return guarded(owner(), [this] { return m_target->theme(); });
}

} // namespace host
