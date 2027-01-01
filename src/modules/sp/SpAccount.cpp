#include "SpAccount.h"

#include "AccountController.h"
#include "SpModule.h"
#include "account/InterfaceEnums.h"
#include "account/SpendPaths.h"
#include "account/Spending.h"
#include "account/services/Conversions.h"
#include "account/services/ServiceContext.h"
#include "interfaces/host.h"
#include "interfaces/keys.h"
#include "modules/shared/AccountAddresses.h"
#include "modules/shared/AccountCoins.h"
#include "modules/shared/AccountLabels.h"
#include "modules/shared/AccountPsbts.h"
#include "modules/shared/AccountSpends.h"
#include "modules/shared/AccountTransactions.h"

#include <QHash>
#include <QMap>
#include <QString>
#include <common.h>
#include <optional>
#include <reckless.h>
#include <string>

namespace {
auto toQString(rust::String value) -> QString {
    return QString::fromStdString(std::string(value.c_str()));
}

} // namespace

SpAccount::SpAccount(AccountController *controller) : m_controller(controller) {
    if (m_controller != nullptr) {
        m_coins = new AccountCoins(m_controller, this);
        connect(m_coins, &AccountCoins::coinsReady, this, &SpAccount::emitCoins, qontrol::UNIQUE);
        connect(m_coins, &AccountCoins::balanceReady, this, &SpAccount::emitBalance,
                qontrol::UNIQUE);
        m_addresses = new AccountAddresses(m_controller->services(), this);
        m_transactions = new AccountTransactions(m_controller, this);
        m_labels = new AccountLabels(m_controller->services(), this);
        m_psbts = new AccountPsbts(m_controller, this);
        m_spends = new AccountSpends(m_controller, this);
        // The coins carry their labels.
        connect(m_controller->services(), &account::ServiceContext::labelsChanged, m_controller,
                &AccountController::pollCoins, qontrol::UNIQUE);
        connect(m_controller, &AccountController::updateCoins, this,
                &SpAccount::onControllerCoinsUpdate, qontrol::UNIQUE);
        connect(m_controller, &AccountController::updateBalance, this,
                &SpAccount::onControllerBalanceUpdate, qontrol::UNIQUE);
    }
}

bool SpAccount::implemented() const {
    return true;
}

ReqId SpAccount::name() {
    ReqId reqId = nextReqId();
    if (!accountReady(reqId)) {
        return reqId;
    }

    auto rustName = m_controller->getAccount().value()->name();
    emit IAccount::name(reqId, toQString(std::move(rustName)));
    return reqId;
}

ReqId SpAccount::info() {
    ReqId reqId = nextReqId();
    if (!accountReady(reqId)) {
        return reqId;
    }

    QMap<QString, QString> out;
    auto rustName = m_controller->getAccount().value()->name();
    out.insert(QStringLiteral("kind"), QStringLiteral("sp"));
    out.insert(QStringLiteral("displayName"), toQString(std::move(rustName)));
    emit IAccount::info(reqId, out);
    return reqId;
}

ReqId SpAccount::coins() {
    ReqId reqId = nextReqId();
    if (accountReady(reqId)) {
        m_coins->askCoins(reqId);
    }
    return reqId;
}

ReqId SpAccount::balance() {
    ReqId reqId = nextReqId();
    if (accountReady(reqId)) {
        m_coins->askBalance(reqId);
    }
    return reqId;
}

ReqId SpAccount::newReceiveAddress() {
    ReqId reqId = nextReqId();
    if (accountReady(reqId)) {
        m_addresses->askReceive(reqId, QStringLiteral("segwit"));
    }
    return reqId;
}

ReqId SpAccount::newChangeAddress() {
    ReqId reqId = nextReqId();
    if (accountReady(reqId)) {
        m_addresses->askChange(reqId, QStringLiteral("taproot"));
    }
    return reqId;
}

ReqId SpAccount::descriptors() {
    ReqId reqId = nextReqId();
    if (!accountReady(reqId)) {
        return reqId;
    }
    emit IAccount::descriptors(
        reqId, account::services::toQStrings(m_controller->getAccount().value()->descriptors()));
    return reqId;
}

ReqId SpAccount::transactionIds() {
    ReqId reqId = nextReqId();
    if (accountReady(reqId)) {
        m_transactions->list(reqId);
    }
    return reqId;
}

ReqId SpAccount::transaction(const QString &txid) {
    ReqId reqId = nextReqId();
    if (accountReady(reqId)) {
        m_transactions->fetch(reqId, txid);
    }
    return reqId;
}

ReqId SpAccount::setLabel(plugin::LabelKind kind, const QString &id, const QString &text) {
    ReqId reqId = nextReqId();
    if (accountReady(reqId)) {
        m_labels->set(reqId, kind, id, text);
    }
    return reqId;
}

ReqId SpAccount::registrations() {
    ReqId reqId = nextReqId();
    if (accountReady(reqId)) {
        emit IAccount::registrations(reqId, {});
    }
    return reqId;
}

ReqId SpAccount::savedPsbts() {
    ReqId reqId = nextReqId();
    if (accountReady(reqId)) {
        m_psbts->list(reqId);
    }
    return reqId;
}

ReqId SpAccount::addPsbt(const QString &psbt_v2_hex) {
    ReqId reqId = nextReqId();
    if (accountReady(reqId)) {
        m_psbts->add(reqId, psbt_v2_hex);
    }
    return reqId;
}

ReqId SpAccount::updatePsbt(const QString &id, const QString &psbt_v2_hex, bool overwrite) {
    ReqId reqId = nextReqId();
    if (accountReady(reqId)) {
        m_psbts->update(reqId, id, psbt_v2_hex, overwrite);
    }
    return reqId;
}

ReqId SpAccount::savedPsbt(const QString &id) {
    ReqId reqId = nextReqId();
    if (accountReady(reqId)) {
        m_psbts->read(reqId, id);
    }
    return reqId;
}

ReqId SpAccount::setPsbtTemplate(const QString &id,
                                 const backend::TransactionTemplate &transaction) {
    ReqId reqId = nextReqId();
    if (accountReady(reqId)) {
        m_psbts->setTemplate(reqId, id, transaction);
    }
    return reqId;
}

void SpAccount::cancelRequest(ReqId req_id) {
    if (m_transactions != nullptr) {
        m_coins->cancel(req_id);
        m_addresses->cancel(req_id);
        m_transactions->cancel(req_id);
        m_labels->cancel(req_id);
        m_psbts->cancel(req_id);
        m_spends->cancel(req_id);
    }
    IAccount::cancelRequest(req_id);
}

ReqId SpAccount::raw(const QByteArray &request) {
    Q_UNUSED(request);
    ReqId reqId = nextReqId();
    emit error(reqId, QStringLiteral("SP account raw() not implemented"));
    emit IAccount::raw(reqId, QByteArray());
    return reqId;
}

ReqId SpAccount::openSpend(const backend::TransactionTemplate &transaction) {
    ReqId reqId = nextReqId();
    if (accountReady(reqId)) {
        m_spends->open(reqId, transaction);
    }
    return reqId;
}

ReqId SpAccount::openSpendPsbt(const QString &psbt_v2_hex) {
    ReqId reqId = nextReqId();
    if (accountReady(reqId)) {
        m_spends->openPsbt(reqId, psbt_v2_hex);
    }
    return reqId;
}

void SpAccount::onControllerCoinsUpdate(const SpendCoinsResult &coins) {
    emitCoins(0, coins);
}

void SpAccount::onControllerBalanceUpdate(const CoinState &balance) {
    emitBalance(0, balance);
}

bool SpAccount::accountReady(ReqId req_id) {
    if (m_controller == nullptr || m_controller->accountDeletionPending() ||
        !m_controller->getAccount().has_value() || !m_controller->getAccount().value()->is_ok()) {
        emit error(req_id == 0 ? std::nullopt : std::optional<ReqId>(req_id),
                   QStringLiteral("SP account is unavailable"));
        return false;
    }
    return true;
}

ReqId SpAccount::nextReqId() {
    ++m_next_req_id;
    if (m_next_req_id == 0) {
        ++m_next_req_id;
    }
    return m_next_req_id;
}

void SpAccount::emitCoins(ReqId req_id, const SpendCoinsResult &result) {
    QList<plugin::Coin> out;
    if (!result.is_ok) {
        emit error(req_id == 0 ? std::nullopt : std::optional<ReqId>(req_id),
                   toQString(result.error));
        return;
    }
    out.reserve(static_cast<qsizetype>(result.coins.size()));
    for (const auto &coin : result.coins) {
        out.append(account::spendingCoin(coin));
    }
    QHash<QString, KeyEntry> entries;
    if (auto *keys = Host::get()->keys(SpModule::get()); keys != nullptr) {
        auto listed = keys->keys(account::toPublic<plugin::Network>(m_controller->network()));
        for (const auto &entry : listed.entries) {
            entries.insert(entry.fingerprint.toLower(), entry);
        }
    }
    account::namePaths(out, entries);
    emit IAccount::coins(req_id, out, account::chainTip(result));
}

void SpAccount::emitBalance(ReqId req_id, const CoinState &state) {
    plugin::Balance out{};
    out.confirmed = state.confirmed_balance;
    out.unconfirmed = state.unconfirmed_balance;
    emit IAccount::balance(req_id, out);
}
