#pragma once

#include "interfaces/account.h"

#include <QList>
#include <QObject>
#include <Qontrol>
#include <common.h>
#include <reckless.h>

// Answers IAccount::coins() and balance() from the reads of a built-in account's controller,
// on its workers: a sync holds the coins' lock. The requests made during a read share the
// next one.
class AccountCoins final : public QObject {
    Q_OBJECT

public:
    // `account` emits the answers and owns this.
    template <typename Controller>
    AccountCoins(Controller *controller, IAccount *account) : QObject(account),
                                                              m_account(account) {
        connect(this, &AccountCoins::readNeeded, controller, &Controller::readCoins,
                qontrol::UNIQUE);
        connect(controller, &Controller::coinsReadStarted, this, &AccountCoins::onReadStarted,
                qontrol::UNIQUE);
        connect(controller, &Controller::coinsRead, this, &AccountCoins::onRead, qontrol::UNIQUE);
        connect(controller, &Controller::coinsReadRefused, this, &AccountCoins::onRefused,
                qontrol::UNIQUE);
    }

    void askCoins(ReqId req_id);
    void askBalance(ReqId req_id);
    // Forgets the answer.
    void cancel(ReqId req_id);

signals:
    void readNeeded();
    void coinsReady(ReqId req_id, const SpendCoinsResult &coins);
    void balanceReady(ReqId req_id, const CoinState &balance);

public slots:
    void onReadStarted();
    void onRead(const SpendCoinsResult &coins, const CoinState &balance);
    // The account can't be read any more.
    void onRefused();

private:
    struct Request {
        ReqId req_id = 0;
        bool balance = false;
    };

    void ask(const Request &request);

    IAccount *m_account;
    // The requests no read serves yet, then those of the read running.
    QList<Request> m_wanted;
    QList<Request> m_reading;
};
