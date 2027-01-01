#include "modules/multikey/MusigAccountAdapter.h"

#include "account/RequestId.h"
#include "account/SpendPaths.h"
#include "account/Spending.h"
#include "account/services/Conversions.h"
#include "account/services/ServiceContext.h"
#include "host/PluginGuard.h"
#include "i18n/Tr.h"
#include "interfaces/backend/blockchain.h"
#include "interfaces/host.h"
#include "interfaces/keys.h"
#include "modules/multikey/MusigAccountController.h"
#include "modules/multikey/MusigModule.h"
#include "modules/shared/AccountAddresses.h"
#include "modules/shared/AccountCoins.h"
#include "modules/shared/AccountLabels.h"
#include "modules/shared/AccountPsbts.h"
#include "modules/shared/AccountSpends.h"
#include "modules/shared/AccountTransactions.h"

#include <QList>
#include <QMap>
#include <QPointer>
#include <QSet>
#include <QString>
#include <Qontrol>
#include <common.h>
#include <optional>
#include <reckless.h>
#include <string>
#include <utility>

namespace {
auto toQString(const rust::String &value) -> QString {
    return QString::fromStdString(std::string(value));
}

// A push from the controller has no request: its error carries no id.
auto requestOf(ReqId req_id) -> std::optional<ReqId> {
    return req_id == 0 ? std::nullopt : std::optional<ReqId>(req_id);
}
} // namespace

MusigAccountAdapter::MusigAccountAdapter(MusigAccountController *controller)
    : m_controller(controller) {
    if (m_controller != nullptr) {
        m_coins = new AccountCoins(m_controller, this);
        connect(m_coins, &AccountCoins::coinsReady, this, &MusigAccountAdapter::emitCoins,
                qontrol::UNIQUE);
        connect(m_coins, &AccountCoins::balanceReady, this, &MusigAccountAdapter::emitBalance,
                qontrol::UNIQUE);
        m_addresses = new AccountAddresses(m_controller->services(), this);
        m_transactions = new AccountTransactions(m_controller, this);
        m_labels = new AccountLabels(m_controller->services(), this);
        m_psbts = new AccountPsbts(m_controller, this);
        m_spends = new AccountSpends(m_controller, this);
        // The coins carry their labels.
        connect(m_controller->services(), &account::ServiceContext::labelsChanged, m_controller,
                &MusigAccountController::pollCoins, qontrol::UNIQUE);
        connect(m_controller, &MusigAccountController::blockchainBackendChanged, this,
                &MusigAccountAdapter::onBackendChanged, qontrol::UNIQUE);
        connect(m_controller, &MusigAccountController::updateCoins, this,
                &MusigAccountAdapter::onControllerCoinsUpdate, qontrol::UNIQUE);
        connect(m_controller, &MusigAccountController::updateBalance, this,
                &MusigAccountAdapter::onControllerBalanceUpdate, qontrol::UNIQUE);
    }
}

auto MusigAccountAdapter::implemented() const -> bool {
    return true;
}

auto MusigAccountAdapter::name() -> ReqId {
    ReqId reqId = nextReqId();
    if (!accountReady(reqId)) {
        return reqId;
    }
    emit IAccount::name(reqId, toQString(m_controller->getAccount().value()->name()));
    return reqId;
}

auto MusigAccountAdapter::info() -> ReqId {
    ReqId reqId = nextReqId();
    if (!accountReady(reqId)) {
        return reqId;
    }
    QMap<QString, QString> out;
    out.insert(QStringLiteral("kind"), QStringLiteral("musig"));
    out.insert(QStringLiteral("displayName"),
               toQString(m_controller->getAccount().value()->name()));
    emit IAccount::info(reqId, out);
    return reqId;
}

auto MusigAccountAdapter::coins() -> ReqId {
    ReqId reqId = nextReqId();
    if (accountReady(reqId)) {
        m_coins->askCoins(reqId);
    }
    return reqId;
}

auto MusigAccountAdapter::balance() -> ReqId {
    ReqId reqId = nextReqId();
    if (accountReady(reqId)) {
        m_coins->askBalance(reqId);
    }
    return reqId;
}

auto MusigAccountAdapter::newReceiveAddress() -> ReqId {
    ReqId reqId = nextReqId();
    if (accountReady(reqId)) {
        m_addresses->askReceive(reqId, QStringLiteral("taproot"));
    }
    return reqId;
}

auto MusigAccountAdapter::newChangeAddress() -> ReqId {
    ReqId reqId = nextReqId();
    emit error(reqId, QStringLiteral("MuSig2 account has no change address request"));
    return reqId;
}

auto MusigAccountAdapter::descriptors() -> ReqId {
    ReqId reqId = nextReqId();
    if (!accountReady(reqId)) {
        return reqId;
    }
    emit IAccount::descriptors(reqId, {toQString(m_controller->getDescriptor())});
    return reqId;
}

auto MusigAccountAdapter::registrations() -> ReqId {
    ReqId reqId = nextReqId();
    if (!accountReady(reqId)) {
        return reqId;
    }
    auto *keys = Host::get()->keys(MusigModule::get());
    QList<plugin::WalletRegistration> known;
    if (keys != nullptr) {
        known = keys->registrations(account::toPublic<plugin::Network>(m_controller->network()),
                                    toQString(m_controller->getDescriptor()));
    }
    emit IAccount::registrations(reqId, known);
    return reqId;
}

auto MusigAccountAdapter::transactionIds() -> ReqId {
    ReqId reqId = nextReqId();
    if (!accountReady(reqId)) {
        return reqId;
    }
    auto *chain = m_controller->blockchainBackendService();
    if (chain == nullptr) {
        m_transactions->list(reqId);
        return reqId;
    }
    QSet<QString> txids;
    for (const auto &transaction : host::ask(chain, &backend::IBlockchain::history)) {
        txids.insert(transaction.txid);
    }
    for (const auto &output : host::ask(chain, &backend::IBlockchain::ownedOutputs)) {
        txids.insert(output.outpoint.section(':', 0, 0));
        if (!output.spentBy.isEmpty()) {
            txids.insert(output.spentBy);
        }
    }
    emit IAccount::transactionIds(reqId, txids.values());
    return reqId;
}

auto MusigAccountAdapter::transaction(const QString &txid) -> ReqId {
    ReqId reqId = nextReqId();
    if (!accountReady(reqId)) {
        return reqId;
    }
    auto *chain = m_controller->blockchainBackendService();
    if (chain == nullptr) {
        m_transactions->fetch(reqId, txid);
        return reqId;
    }
    connect(chain, &backend::IBlockchain::transactionDetailsFetched, this,
            &MusigAccountAdapter::onChainTransaction, qontrol::UNIQUE);
    connect(chain, &backend::IService::error, this, &MusigAccountAdapter::onChainError,
            qontrol::UNIQUE);
    auto request = account::nextRequestId();
    // Registered before the request: the answer may come during the call.
    m_chain_requests.insert(request, reqId);
    host::request(chain, &backend::IBlockchain::fetchTransactionDetails, request, txid);
    return reqId;
}

auto MusigAccountAdapter::setLabel(plugin::LabelKind kind, const QString &id, const QString &text)
    -> ReqId {
    ReqId reqId = nextReqId();
    if (accountReady(reqId)) {
        m_labels->set(reqId, kind, id, text);
    }
    return reqId;
}

auto MusigAccountAdapter::savedPsbts() -> ReqId {
    ReqId reqId = nextReqId();
    if (accountReady(reqId)) {
        m_psbts->list(reqId);
    }
    return reqId;
}

auto MusigAccountAdapter::addPsbt(const QString &psbt_v2_hex) -> ReqId {
    ReqId reqId = nextReqId();
    if (accountReady(reqId)) {
        m_psbts->add(reqId, psbt_v2_hex);
    }
    return reqId;
}

auto MusigAccountAdapter::setPsbtTemplate(const QString &id,
                                          const backend::TransactionTemplate &transaction)
    -> ReqId {
    ReqId reqId = nextReqId();
    if (accountReady(reqId)) {
        m_psbts->setTemplate(reqId, id, transaction);
    }
    return reqId;
}

auto MusigAccountAdapter::updatePsbt(const QString &id, const QString &psbt_v2_hex, bool overwrite)
    -> ReqId {
    ReqId reqId = nextReqId();
    if (accountReady(reqId)) {
        m_psbts->update(reqId, id, psbt_v2_hex, overwrite);
    }
    return reqId;
}

auto MusigAccountAdapter::savedPsbt(const QString &id) -> ReqId {
    ReqId reqId = nextReqId();
    if (accountReady(reqId)) {
        m_psbts->read(reqId, id);
    }
    return reqId;
}

void MusigAccountAdapter::cancelRequest(ReqId req_id) {
    if (m_transactions != nullptr) {
        m_coins->cancel(req_id);
        m_addresses->cancel(req_id);
        m_transactions->cancel(req_id);
        m_labels->cancel(req_id);
        m_psbts->cancel(req_id);
        m_spends->cancel(req_id);
    }
    m_chain_requests.removeIf([req_id](const auto &entry) { return entry.value() == req_id; });
    IAccount::cancelRequest(req_id);
}

auto MusigAccountAdapter::raw(const QByteArray &request) -> ReqId {
    Q_UNUSED(request);
    ReqId reqId = nextReqId();
    emit error(reqId, QStringLiteral("MuSig2 account raw() not implemented"));
    emit IAccount::raw(reqId, QByteArray());
    return reqId;
}

auto MusigAccountAdapter::openSpend(const backend::TransactionTemplate &transaction) -> ReqId {
    ReqId reqId = nextReqId();
    if (accountReady(reqId)) {
        m_spends->open(reqId, transaction);
    }
    return reqId;
}

auto MusigAccountAdapter::openSpendPsbt(const QString &psbt_v2_hex) -> ReqId {
    ReqId reqId = nextReqId();
    if (accountReady(reqId)) {
        m_spends->openPsbt(reqId, psbt_v2_hex);
    }
    return reqId;
}

void MusigAccountAdapter::onControllerCoinsUpdate(const SpendCoinsResult &coins) {
    emitCoins(0, coins);
}

void MusigAccountAdapter::onControllerBalanceUpdate(const CoinState &balance) {
    emitBalance(0, balance);
}

void MusigAccountAdapter::onChainTransaction(backend::RequestId request_id,
                                             const backend::TransactionDetails &details) {
    if (auto reqId = m_chain_requests.take(request_id); reqId != 0) {
        emit IAccount::transaction(reqId,
                                   publicDetails(details, m_controller->services()->labels()));
    }
}

void MusigAccountAdapter::onChainError(backend::RequestId request_id, const QString &message) {
    if (auto reqId = m_chain_requests.take(request_id); reqId != 0) {
        emit error(reqId, message);
    }
}

void MusigAccountAdapter::onBackendChanged() {
    QPointer<MusigAccountAdapter> guard(this);
    for (auto reqId : std::exchange(m_chain_requests, {})) {
        emit error(reqId, TR("musig-backend-changed"));
        if (guard == nullptr) {
            return;
        }
    }
}

auto MusigAccountAdapter::accountReady(ReqId req_id) -> bool {
    if (m_controller == nullptr || m_controller->accountDeletionPending() ||
        !m_controller->getAccount().has_value() || !m_controller->getAccount().value()->is_ok()) {
        emit error(requestOf(req_id), QStringLiteral("MuSig2 account is unavailable"));
        return false;
    }
    return true;
}

auto MusigAccountAdapter::nextReqId() -> ReqId {
    ++m_next_req_id;
    if (m_next_req_id == 0) {
        ++m_next_req_id;
    }
    return m_next_req_id;
}

void MusigAccountAdapter::emitCoins(ReqId req_id, const SpendCoinsResult &result) {
    QList<plugin::Coin> out;
    if (!result.is_ok) {
        emit error(requestOf(req_id), toQString(result.error));
        return;
    }
    out.reserve(static_cast<qsizetype>(result.coins.size()));
    for (const auto &coin : result.coins) {
        out.append(account::spendingCoin(coin));
    }
    account::namePaths(out, m_controller->keyEntries());
    emit IAccount::coins(req_id, out, account::chainTip(result));
}

void MusigAccountAdapter::emitBalance(ReqId req_id, const CoinState &state) {
    plugin::Balance out{};
    out.confirmed = state.confirmed_balance;
    out.unconfirmed = state.unconfirmed_balance;
    emit IAccount::balance(req_id, out);
}
