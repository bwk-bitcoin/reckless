#include "modules/shared/AccountAddresses.h"

#include "account/RequestId.h"
#include "account/services/ServiceContext.h"
#include "i18n/Tr.h"

#include <Qontrol>
#include <common.h>

AccountAddresses::AccountAddresses(account::ServiceContext *services, IAccount *account)
    : QObject(account),
      m_services(services),
      m_account(account) {
    connect(services, &account::ServiceContext::addressCreated, this, &AccountAddresses::onCreated,
            qontrol::UNIQUE);
    connect(services, &account::ServiceContext::failed, this, &AccountAddresses::onFailed,
            qontrol::UNIQUE);
}

void AccountAddresses::askReceive(ReqId req_id, const QString &kind) {
    ask({.req_id = req_id}, kind);
}

void AccountAddresses::askChange(ReqId req_id, const QString &kind) {
    ask({.req_id = req_id, .change = true}, kind);
}

void AccountAddresses::ask(const Request &request, const QString &kind) {
    if (m_services == nullptr) {
        emit m_account->error(request.req_id, TR("account-unavailable"));
        return;
    }
    auto token = account::nextRequestId();
    // Registered before the request: a refusal comes during the call.
    m_asked.insert(token, request);
    m_services->newAddress(token, kind);
}

void AccountAddresses::cancel(ReqId req_id) {
    m_asked.removeIf([req_id](const auto &entry) { return entry.value().req_id == req_id; });
}

void AccountAddresses::onCreated(backend::RequestId token, const backend::Address &address) {
    auto request = m_asked.take(token);
    if (request.req_id == 0) {
        return;
    }
    if (request.change) {
        emit m_account->changeAddress(request.req_id, address.address);
    } else {
        emit m_account->receiveAddress(request.req_id, address.address);
    }
}

void AccountAddresses::onFailed(backend::RequestId token, const QString &message) {
    if (auto request = m_asked.take(token); request.req_id != 0) {
        emit m_account->error(request.req_id, message);
    }
}
