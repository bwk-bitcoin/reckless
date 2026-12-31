#pragma once

#include "interfaces/account.h"

#include <QObject>
#include <reckless.h>

class AccountController;
class AccountLabels;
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
    ReqId descriptors() override;
    ReqId registrations() override;
    ReqId transactionIds() override;
    ReqId transaction(const QString &txid) override;
    ReqId setLabel(plugin::LabelKind kind, const QString &id, const QString &text) override;
    ReqId savedPsbts() override;
    ReqId addPsbt(const QString &psbt_v2_hex) override;
    ReqId updatePsbt(const QString &psbt_v2_hex) override;
    ReqId setPsbtTemplate(const QString &txid,
                          const backend::TransactionTemplate &transaction) override;
    void cancelRequest(ReqId req_id) override;
    ReqId raw(const QByteArray &request) override;

private slots:
    void onControllerCoinsUpdate(const SpendCoinsResult &coins);
    void onControllerBalanceUpdate(const CoinState &balance);

protected:
    bool accountReady(ReqId req_id);

private:
    ReqId nextReqId();
    // Answers a request on the saved PSBTs, which an SP account has none of.
    ReqId refusePsbt();
    void emitCoins(ReqId req_id, const SpendCoinsResult &result);
    void emitBalance(ReqId req_id, const CoinState &state);

    AccountController *m_controller = nullptr;
    AccountTransactions *m_transactions = nullptr;
    AccountLabels *m_labels = nullptr;
    ReqId m_next_req_id = 0;
};
