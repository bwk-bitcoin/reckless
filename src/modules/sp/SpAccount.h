#pragma once

#include "interfaces/account.h"

#include <QObject>
#include <reckless.h>

class AccountController;
class AccountTransactions;

class SpAccount final : public IAccount {
    Q_OBJECT

public:
    explicit SpAccount(AccountController *controller);

    [[nodiscard]] bool implemented() const override;
    ReqId name() override;
    ReqId info() override;
    ReqId coins() override;
    ReqId balance() override;
    ReqId newReceiveAddress() override;
    ReqId newChangeAddress() override;
    ReqId descriptor() override;
    ReqId transactionIds() override;
    ReqId transaction(const QString &txid) override;
    void cancelRequest(ReqId req_id) override;
    ReqId raw(const QByteArray &request) override;

private slots:
    void onControllerCoinsUpdate(const SpendCoinsResult &coins);
    void onControllerBalanceUpdate(const CoinState &balance);

protected:
    bool accountReady(ReqId req_id);

private:
    ReqId nextReqId();
    void emitCoins(ReqId req_id, const SpendCoinsResult &result);
    void emitBalance(ReqId req_id, const CoinState &state);

    AccountController *m_controller = nullptr;
    AccountTransactions *m_transactions = nullptr;
    ReqId m_next_req_id = 0;
};
