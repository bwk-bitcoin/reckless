#pragma once

#include "interfaces/account.h"

#include <QByteArray>
#include <reckless.h>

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
    auto descriptor() -> ReqId override;
    auto raw(const QByteArray &request) -> ReqId override;

public slots:
    void onControllerCoinsUpdate(const SpendCoinsResult &coins);
    void onControllerBalanceUpdate(const CoinState &balance);

protected:
    auto accountReady(ReqId req_id) -> bool;
    auto nextReqId() -> ReqId;
    void emitCoins(ReqId req_id, const SpendCoinsResult &result);
    void emitBalance(ReqId req_id, const CoinState &state);

private:
    MusigAccountController *m_controller = nullptr;
    ReqId m_next_req_id = 0;
};
