#pragma once

#include "account/services/ServiceContext.h"
#include "interfaces/account.h"
#include "interfaces/backend/types.h"
#include "modules/shared/AccountLifecycle.h"

#include <QList>
#include <QObject>
#include <QPointer>
#include <QString>
#include <functional>
#include <memory>
#include <optional>
#include <reckless.h>
#include <utility>

// `details` as IAccount::transaction() answers them, with the account's own `labels` where
// they carry none.
auto publicDetails(const backend::TransactionDetails &details, const QList<backend::Label> &labels)
    -> plugin::TransactionDetails;

// Answers IAccount::transaction() and transactionIds() from a built-in account, whose own
// server gives the transactions it does not hold. One worker at a time reads what was asked
// for meanwhile, a batch over one connection, so that many requests open neither a thread
// nor a connection each.
class AccountTransactions final : public QObject {
    Q_OBJECT

public:
    // Reads of the account, run on a worker.
    struct Source {
        std::function<rust::Vec<RustTxDetails>(rust::Vec<rust::String>)> details;
        std::function<AccountTxids()> txids;
    };

    // `account` emits the answers and owns this. `Controller` holds a Rust account.
    template <typename Controller>
    AccountTransactions(Controller *controller, IAccount *account)
        : QObject(account),
          m_account(account),
          m_controller(controller),
          m_services(controller->services()),
          m_source([controller] { return sourceOf(controller); }) {
    }

    void fetch(ReqId req_id, const QString &txid);
    void list(ReqId req_id);
    // Forgets a request not being read yet.
    void cancel(ReqId req_id);

public slots:
    void onWorkerFinished();

protected:
    void readNext();
    void refuse();

    // Unset while the account cannot be read. Online only while its Electrum server can be asked.
    template <typename Controller>
    static auto sourceOf(Controller *controller) -> std::optional<Source> {
        auto &account = controller->getAccount();
        if (controller->accountLoading() || controller->endpointsStopping() ||
            controller->accountDeletionPending() || !account.has_value() ||
            !account.value()->is_ok()) {
            return std::nullopt;
        }
        auto *wallet = &*account.value();
        return Source{.details =
                          [wallet, online = controller->electrumUsable()](auto txids) {
                              return wallet->transactions(std::move(txids), online);
                          },
                      .txids = [wallet] { return wallet->transaction_ids(); }};
    }

private:
    struct Wanted {
        ReqId req_id = 0;
        QString txid;
    };

    struct Answer {
        rust::Vec<RustTxDetails> details;
        std::optional<AccountTxids> txids;
    };

    IAccount *m_account;
    QPointer<AccountLifecycle> m_controller;
    QPointer<account::ServiceContext> m_services;
    std::function<std::optional<Source>()> m_source;
    QList<Wanted> m_wanted;
    QList<ReqId> m_listing;
    // What the worker reads, `m_answer` null while none runs.
    QList<Wanted> m_reading;
    QList<ReqId> m_listed;
    std::shared_ptr<Answer> m_answer;
};
