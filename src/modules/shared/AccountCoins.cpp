#include "modules/shared/AccountCoins.h"

#include "i18n/Tr.h"

#include <QPointer>
#include <utility>

void AccountCoins::askCoins(ReqId req_id) {
    ask({.req_id = req_id});
}

void AccountCoins::askBalance(ReqId req_id) {
    ask({.req_id = req_id, .balance = true});
}

void AccountCoins::ask(const Request &request) {
    m_wanted.append(request);
    emit readNeeded();
}

void AccountCoins::cancel(ReqId req_id) {
    auto asked = [req_id](const Request &request) { return request.req_id == req_id; };
    m_wanted.removeIf(asked);
    m_reading.removeIf(asked);
}

// ===== Slots =====

void AccountCoins::onReadStarted() {
    // Those of a read that an endpoint change dropped are still there.
    m_reading.append(std::exchange(m_wanted, {}));
}

void AccountCoins::onRead(const SpendCoinsResult &coins, const CoinState &balance) {
    QPointer<AccountCoins> guard(this);
    // Taken first: an answer may bring another request, and start its read.
    auto asked = std::exchange(m_reading, {});
    for (const auto &request : asked) {
        if (request.balance) {
            emit balanceReady(request.req_id, balance);
        } else {
            emit coinsReady(request.req_id, coins);
        }
        if (guard == nullptr) {
            return;
        }
    }
}

void AccountCoins::onRefused() {
    QPointer<AccountCoins> guard(this);
    auto refused = std::exchange(m_reading, {}) + std::exchange(m_wanted, {});
    for (const auto &request : refused) {
        emit m_account->error(request.req_id, TR("account-unavailable"));
        if (guard == nullptr) {
            return;
        }
    }
}
