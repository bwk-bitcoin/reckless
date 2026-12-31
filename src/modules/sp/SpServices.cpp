#include "modules/sp/SpServices.h"

#include "account/InterfaceEnums.h"
#include "account/services/Conversions.h"
#include "interfaces/host.h"
#include "interfaces/keys.h"
#include "modules/sp/SpModule.h"

#include <QDebug>
#include <common.h>

SpServices::SpServices(const QString &account, AccountController *controller)
    : AccountServices(account, controller) {
}

void SpServices::backup(backend::RequestId token) {
    auto *keys = Host::get()->keys(SpModule::get());
    auto key = ::validate_sp_descriptor_origin(owner()->getDescriptor());
    if (keys == nullptr || !key.is_ok) {
        AccountServices::backup(token);
        return;
    }
    auto network = account::toPublic<plugin::Network>(owner()->network());
    auto fingerprint = account::services::toQString(key.fingerprint);
    auto path = account::services::toQString(::sp_backup_key_path());
    if (!keys->cachedXpub(network, fingerprint, path).isEmpty()) {
        AccountServices::backup(token);
        return;
    }
    connect(keys, &IKeys::xpubReady, this, &SpServices::onKeyXpubReady, qontrol::UNIQUE);
    connect(keys, &IKeys::error, this, &SpServices::onKeyError, qontrol::UNIQUE);
    connect(keys, &IKeys::cancelled, this, &SpServices::onKeyCancelled, qontrol::UNIQUE);
    auto request = keys->newRequest();
    m_waiting.insert(request, token);
    keys->xpub(request, network, fingerprint, path);
}

void SpServices::onKeyXpubReady(ReqId req_id, [[maybe_unused]] const QString &xpub,
                                [[maybe_unused]] const QString &fingerprint,
                                [[maybe_unused]] const QString &path) {
    // Keys holds it now: the backup reads it there.
    backupAnswered(req_id);
}

void SpServices::onKeyError(std::optional<ReqId> req_id, const QString &message) {
    if (!req_id.has_value() || !m_waiting.contains(*req_id)) {
        return;
    }
    qWarning() << "backup: the key gave no xpub:" << message;
    backupAnswered(*req_id);
}

void SpServices::onKeyCancelled(ReqId req_id) {
    backupAnswered(req_id);
}

void SpServices::backupAnswered(ReqId req_id) {
    auto token = m_waiting.constFind(req_id);
    if (token == m_waiting.constEnd()) {
        return;
    }
    auto waiting = token.value();
    m_waiting.erase(token);
    AccountServices::backup(waiting);
}
