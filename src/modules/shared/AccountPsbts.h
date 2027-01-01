#pragma once

#include "interfaces/account.h"
#include "interfaces/backend/types.h"

#include <QObject>
#include <QSet>
#include <QString>
#include <reckless.h>

class SavedPsbtAccount;

// Answers the requests of IAccount on the saved PSBTs from a built-in account's controller.
class AccountPsbts final : public QObject {
    Q_OBJECT

public:
    // `account` emits the answers and owns this.
    AccountPsbts(SavedPsbtAccount *controller, IAccount *account);

    void list(ReqId req_id);
    void add(ReqId req_id, const QString &psbt_v2_hex);
    void read(ReqId req_id, const QString &id);
    void update(ReqId req_id, const QString &id, const QString &psbt_v2_hex, bool overwrite);
    void setTemplate(ReqId req_id, const QString &id, const backend::TransactionTemplate &tx);
    // Forgets the answer: the PSBT is saved all the same.
    void cancel(ReqId req_id);

public slots:
    void onListed(ReqId req_id, const SavedPsbtList &result);
    void onSaved(ReqId req_id, const SavedPsbtImport &result);

protected:
    void answer(ReqId req_id, const SavedPsbtRestore &result);

private:
    SavedPsbtAccount *m_controller;
    IAccount *m_account;
    QSet<ReqId> m_requests;
};
