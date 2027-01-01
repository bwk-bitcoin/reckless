#pragma once

#include "interfaces/account.h"

#include <QObject>
#include <reckless.h>

class AccountController;
class AccountAddresses;
class AccountCoins;
class AccountLabels;
class AccountPsbts;
class AccountSpends;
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
    ReqId updatePsbt(const QString &id, const QString &psbt_v2_hex, bool overwrite) override;
    ReqId setPsbtTemplate(const QString &id,
                          const backend::TransactionTemplate &transaction) override;
    ReqId savedPsbt(const QString &id) override;
    void cancelRequest(ReqId req_id) override;
    ReqId raw(const QByteArray &request) override;
    ReqId openSpend(const backend::TransactionTemplate &transaction) override;
    ReqId openSpendPsbt(const QString &psbt_v2_hex) override;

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
    AccountCoins *m_coins = nullptr;
    AccountAddresses *m_addresses = nullptr;
    AccountTransactions *m_transactions = nullptr;
    AccountLabels *m_labels = nullptr;
    AccountPsbts *m_psbts = nullptr;
    AccountSpends *m_spends = nullptr;
    ReqId m_next_req_id = 0;
};
