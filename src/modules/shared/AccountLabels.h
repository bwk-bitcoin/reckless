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

// Answers IAccount::setLabel() from a built-in account's own services, so that a label a
// plugin sets shows in the account's views as one set there does.
class AccountLabels final : public QObject {
    Q_OBJECT

public:
    // `account` emits the answers and owns this.
    AccountLabels(account::ServiceContext *services, IAccount *account);

    void set(ReqId req_id, plugin::LabelKind kind, const QString &id, const QString &text);
    // Forgets the answer: the label is saved all the same.
    void cancel(ReqId req_id);

public slots:
    void onSaved(backend::RequestId token);
    void onFailed(backend::RequestId token, const QString &message);

private:
    QPointer<account::ServiceContext> m_services;
    IAccount *m_account;
    // The labels being saved, by the services' token.
    QHash<backend::RequestId, ReqId> m_saving;
};
