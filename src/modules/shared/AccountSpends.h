#pragma once

#include "interfaces/account.h"
#include "interfaces/backend/types.h"

#include <QByteArray>
#include <QList>
#include <QObject>
#include <QString>
#include <optional>
#include <reckless.h>

class SavedPsbtAccount;

namespace account::view {
class Send;
} // namespace account::view

// Answers IAccount::openSpend() and openSpendPsbt() over the Send panel of a built-in account,
// one request at a time.
class AccountSpends final : public QObject {
    Q_OBJECT

public:
    // `account` emits the answers and owns this.
    AccountSpends(SavedPsbtAccount *controller, IAccount *account);

    void open(ReqId req_id, const backend::TransactionTemplate &transaction);
    void openPsbt(ReqId req_id, const QString &psbt_v2_hex);
    // Nothing opens any more for it; what Send shows already stays.
    void cancel(ReqId req_id);

public slots:
    void onStart();
    void onPsbtSaved(ReqId req_id, const SavedPsbtImport &result);
    void onReplaceAccepted();
    // Also once the question is gone without an answer.
    void onReplaceRefused();
    void onPsbtRestored(const SavedPsbtEntry &entry);
    void onRestoreFailed(const QString &message);
    void onPsbtShown();
    void onSpendSaved(const QString &txid);
    void onStartedOver();
    // The transaction open to sign is no longer.
    void onReleased();

protected:
    // What a caller asked to open.
    struct Opening {
        ReqId reqId = 0;
        // The name of the plugin that asked.
        QString origin;
        backend::TransactionTemplate transaction;
        // Opened in place of `transaction` when set, then its saved record and txid.
        QByteArray psbt;
        QString record;
        QString txid;
        // onStart() took it: one it replaced leaves a second call behind.
        bool started = false;
    };

    // The saved PSBT Send holds for the requests that opened it.
    struct Shown {
        QList<ReqId> requests;
        QString record;
        QString txid;
    };

    void start(Opening opening);
    // Hears what becomes of what `panel` shows.
    void watch(account::view::Send *panel);
    void holdShown(ReqId req_id, const QString &record, const QString &txid);
    // Asks the user first when Send holds a payment being entered.
    void askReplace();
    void show();
    void showSend();
    void fail(const QString &error);
    // Ends the request underway.
    auto take() -> Opening;
    [[nodiscard]] auto send() const -> account::view::Send *;

private:
    SavedPsbtAccount *m_controller;
    IAccount *m_account;
    std::optional<Opening> m_opening;
    // The question to the user, compared only: it deletes itself.
    const QObject *m_question = nullptr;
    // The request whose template Send shows, 0 for none.
    ReqId m_filled = 0;
    Shown m_shown;
};
