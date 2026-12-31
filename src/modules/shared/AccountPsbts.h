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
    void merge(ReqId req_id, const QString &psbt_v2_hex);
    void setTemplate(ReqId req_id, const QString &txid, const backend::TransactionTemplate &tx);
    // Forgets the answer: the PSBT is saved all the same.
    void cancel(ReqId req_id);

public slots:
    void onRead(ReqId req_id, const SavedPsbtList &result);
    void onSaved(ReqId req_id, const SavedPsbtImport &result);

private:
    SavedPsbtAccount *m_controller;
    IAccount *m_account;
    QSet<ReqId> m_requests;
};
