#pragma once

#include "interfaces/account.h"
#include "interfaces/backend/types.h"

#include <QHash>
#include <QObject>
#include <QPointer>
#include <QString>

namespace account {
class ServiceContext;
} // namespace account

// Answers IAccount::newReceiveAddress() and newChangeAddress() from a built-in account's own
// services, as the Receive view does: on a worker, or through the blockchain backend plugin.
class AccountAddresses final : public QObject {
    Q_OBJECT

public:
    // `account` emits the answers and owns this.
    AccountAddresses(account::ServiceContext *services, IAccount *account);

    // `kind` is a backend::AddressKind::kind of the account.
    void askReceive(ReqId req_id, const QString &kind);
    void askChange(ReqId req_id, const QString &kind);
    // Forgets the answer: the address is handed out all the same.
    void cancel(ReqId req_id);

public slots:
    void onCreated(backend::RequestId token, const backend::Address &address);
    void onFailed(backend::RequestId token, const QString &message);

private:
    struct Request {
        ReqId req_id = 0;
        bool change = false;
    };

    void ask(const Request &request, const QString &kind);

    QPointer<account::ServiceContext> m_services;
    IAccount *m_account;
    // The addresses being handed out, by the services' token.
    QHash<backend::RequestId, Request> m_asked;
};
