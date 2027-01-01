#pragma once

#include "interfaces/account.h"
#include "interfaces/backend/types.h"

#include <QByteArray>
#include <QHash>
#include <reckless.h>

class AccountAddresses;
class AccountCoins;
class AccountLabels;
class AccountPsbts;
class AccountSpends;
class AccountTransactions;
class MusigAccountController;

// The IAccount, named apart from the Rust opaque ::MusigAccount.
class MusigAccountAdapter final : public IAccount {
    Q_OBJECT

public:
    explicit MusigAccountAdapter(MusigAccountController *controller);
    [[nodiscard]] auto implemented() const -> bool override;
    auto name() -> ReqId override;
    auto info() -> ReqId override;
    auto coins() -> ReqId override;
    auto balance() -> ReqId override;
    auto newReceiveAddress() -> ReqId override;
    auto newChangeAddress() -> ReqId override;
    auto descriptors() -> ReqId override;
    auto registrations() -> ReqId override;
    // Syncing from a blockchain backend plugin, both answer what that plugin knows.
    auto transactionIds() -> ReqId override;
    auto transaction(const QString &txid) -> ReqId override;
    auto setLabel(plugin::LabelKind kind, const QString &id, const QString &text) -> ReqId override;
    auto savedPsbts() -> ReqId override;
    auto addPsbt(const QString &psbt_v2_hex) -> ReqId override;
    auto updatePsbt(const QString &id, const QString &psbt_v2_hex, bool overwrite)
        -> ReqId override;
    auto setPsbtTemplate(const QString &id, const backend::TransactionTemplate &transaction)
        -> ReqId override;
    auto savedPsbt(const QString &id) -> ReqId override;
    void cancelRequest(ReqId req_id) override;
    auto raw(const QByteArray &request) -> ReqId override;
    auto openSpend(const backend::TransactionTemplate &transaction) -> ReqId override;
    auto openSpendPsbt(const QString &psbt_v2_hex) -> ReqId override;

public slots:
    void onControllerCoinsUpdate(const SpendCoinsResult &coins);
    void onControllerBalanceUpdate(const CoinState &balance);
    void onChainTransaction(backend::RequestId request_id,
                            const backend::TransactionDetails &details);
    void onChainError(backend::RequestId request_id, const QString &message);
    // The transactions asked of the previous backend are refused.
    void onBackendChanged();

protected:
    auto accountReady(ReqId req_id) -> bool;
    auto nextReqId() -> ReqId;
    void emitCoins(ReqId req_id, const SpendCoinsResult &result);
    void emitBalance(ReqId req_id, const CoinState &state);

private:
    MusigAccountController *m_controller = nullptr;
    AccountCoins *m_coins = nullptr;
    AccountAddresses *m_addresses = nullptr;
    AccountTransactions *m_transactions = nullptr;
    AccountLabels *m_labels = nullptr;
    AccountPsbts *m_psbts = nullptr;
    AccountSpends *m_spends = nullptr;
    // The transactions asked of the blockchain backend plugin, by its request id.
    QHash<backend::RequestId, ReqId> m_chain_requests;
    ReqId m_next_req_id = 0;
};
