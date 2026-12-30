#include "modules/shared/AccountLabels.h"

#include "account/RequestId.h"
#include "account/services/ServiceContext.h"
#include "i18n/Tr.h"

#include <common.h>
#include <optional>

namespace {

// nullopt for a value no plugin should send.
auto labelKind(plugin::LabelKind kind) -> std::optional<backend::LabelKind> {
    switch (kind) {
    case plugin::LabelKind::Address:
        return backend::LabelKind::Address;
    case plugin::LabelKind::Outpoint:
        return backend::LabelKind::Outpoint;
    case plugin::LabelKind::Transaction:
        return backend::LabelKind::Transaction;
    }
    return std::nullopt;
}

} // namespace

AccountLabels::AccountLabels(account::ServiceContext *services, IAccount *account)
    : QObject(account),
      m_services(services),
      m_account(account) {
    connect(services, &account::ServiceContext::labelSaved, this, &AccountLabels::onSaved,
            qontrol::UNIQUE);
    connect(services, &account::ServiceContext::failed, this, &AccountLabels::onFailed,
            qontrol::UNIQUE);
}

void AccountLabels::set(ReqId req_id, plugin::LabelKind kind, const QString &id,
                        const QString &text) {
    auto known = labelKind(kind);
    if (!known.has_value()) {
        emit m_account->error(req_id, QStringLiteral("invalid label kind"));
        return;
    }
    if (m_services == nullptr) {
        emit m_account->error(req_id, TR("account-unavailable"));
        return;
    }
    auto token = account::nextRequestId();
    // Registered before the request: a refusal comes during the call.
    m_saving.insert(token, req_id);
    m_services->setLabel(token, {.kind = *known, .id = id}, text);
}

void AccountLabels::cancel(ReqId req_id) {
    m_saving.removeIf([req_id](const auto &entry) { return entry.value() == req_id; });
}

void AccountLabels::onSaved(backend::RequestId token) {
    if (auto reqId = m_saving.take(token); reqId != 0) {
        emit m_account->labelSaved(reqId);
    }
}

void AccountLabels::onFailed(backend::RequestId token, const QString &message) {
    if (auto reqId = m_saving.take(token); reqId != 0) {
        emit m_account->error(reqId, message);
    }
}
