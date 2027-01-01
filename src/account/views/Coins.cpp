#include "account/views/Coins.h"

#include "account/Extensions.h"
#include "account/Labels.h"
#include "account/RequestId.h"
#include "account/Same.h"
#include "account/views/CoinDetails.h"
#include "catalog/BalanceHeader.h"
#include "catalog/display/TxIndicators.h"
#include "catalog/feedback/Notice.h"
#include "catalog/panels/home/CoinsTable.h"
#include "host/PluginGuard.h"
#include "i18n/Tr.h"
#include "interfaces/backend/account.h"
#include "interfaces/backend/blockchain.h"
#include "interfaces/backend/labels.h"
#include "views/utils.h"

#include <Qontrol>
#include <algorithm>
#include <common.h>
#include <utility>

namespace account::view {

namespace {

auto lockCount(const QList<PathLock> &paths) -> catalog::CoinLockCount {
    catalog::CoinLockCount count{.nextUnlock = nextUnlockText(paths)};
    for (const auto &path : paths) {
        count.total += path.timelocked ? 1 : 0;
        count.unlocked += path.timelocked && path.blocks == 0 ? 1 : 0;
    }
    return count;
}

} // namespace

Coins::Coins(const Services &services) : m_services(services) {
    init();
    doConnect();
    view();
    requestLocks();
}

void Coins::init() {
    m_balance = host::ask(m_services.blockchain, &backend::IBlockchain::balance);
    m_coins = readCoins();
    m_dates = readDates();
}

void Coins::doConnect() {
    // The row/input must return from its event before its widgets can be replaced.
    connect(this, &Coins::interactionFinished, this, &Coins::onInteractionFinished,
            Qt::ConnectionType(Qt::QueuedConnection | Qt::UniqueConnection));
    auto *blockchain = m_services.blockchain;
    connect(blockchain, &backend::IBlockchain::coinsChanged, this, &Coins::onFundsChanged,
            qontrol::UNIQUE);
    connect(blockchain, &backend::IBlockchain::balanceChanged, this, &Coins::onFundsChanged,
            qontrol::UNIQUE);
    connect(blockchain, &backend::IBlockchain::historyChanged, this, &Coins::onFundsChanged,
            qontrol::UNIQUE);
    connect(m_services.labels, &backend::ILabels::labelsChanged, this, &Coins::onFundsChanged,
            qontrol::UNIQUE);
    connect(m_services.labels, &backend::ILabels::saved, this, &Coins::onLabelSaved,
            qontrol::UNIQUE);
    connect(m_services.labels, &backend::IService::error, this, &Coins::onLabelError,
            qontrol::UNIQUE);
    // A provider without the extension answers error(): the coins show without timelocks.
    connect(m_services.account, &backend::IService::valueResult, this, &Coins::onValueResult,
            qontrol::UNIQUE);
    connect(m_services.account, &backend::IService::valueEvent, this, &Coins::onValueEvent,
            qontrol::UNIQUE);
}

void Coins::view() {
    m_balance_header = new catalog::BalanceHeader;

    m_notice = new catalog::Notice(catalog::Notice::Tone::Error);
    m_notice->setTitle(TR("coins-label-failed"));
    m_notice->setText(m_label_error);
    m_notice->setVisible(!m_label_error.isEmpty());

    m_table = new catalog::CoinsTable(m_compact, hasLocks());
    showFunds();
    connect(m_table.data(), &catalog::CoinsTable::rowClicked, this, &Coins::onRowClicked,
            qontrol::UNIQUE);
    connect(m_table.data(), &catalog::CoinsTable::labelEdited, this, &Coins::onCoinLabelEdited,
            qontrol::UNIQUE);
    connect(m_table.data(), &catalog::CoinsTable::interactionFinished, this,
            &Coins::interactionFinished, qontrol::UNIQUE);

    auto *mainLayout = (new qontrol::Column(this))
                           ->push(m_balance_header.data())
                           ->push(m_notice.data())
                           ->push(m_table.data());
    setScreenContent(this, m_main_widget, dashboard(TR("coins-title"), mainLayout));
}

void Coins::changeEvent(QEvent *event) {
    if (event->type() == QEvent::LanguageChange) {
        m_outdated = true;
        refresh();
    }
    qontrol::Screen::changeEvent(event);
}

void Coins::resizeEvent(QResizeEvent *event) {
    qontrol::Screen::resizeEvent(event);
    bool compact = catalog::compactDates(this);
    if (compact != m_compact) {
        m_compact = compact;
        m_outdated = true;
        refresh();
    }
}

auto Coins::readCoins() const -> QList<backend::Coin> {
    QList<backend::Coin> coins;
    for (const auto &coin : host::ask(m_services.blockchain, &backend::IBlockchain::coins)) {
        if (!coin.spent) {
            coins.append(coin);
        }
    }
    applyLabels(m_services, coins);
    std::ranges::stable_partition(
        coins, [](const backend::Coin &coin) { return !coin.height.has_value(); });
    return coins;
}

auto Coins::readDates() const -> QHash<QString, quint64> {
    QHash<QString, quint64> dates;
    for (const auto &tx : host::ask(m_services.blockchain, &backend::IBlockchain::history)) {
        if (tx.timestamp.has_value()) {
            dates.insert(tx.txid, *tx.timestamp);
        }
    }
    return dates;
}

void Coins::refresh() {
    if (isBusy()) {
        m_stale = true;
        return;
    }
    m_stale = false;
    // The locks have a column of their own.
    if (std::exchange(m_outdated, false) || m_table->showsLocks() != hasLocks()) {
        view();
    } else {
        showFunds();
    }
}

void Coins::showFunds() {
    m_balance_header->setConfirmed(m_balance.confirmed, m_balance.confirmedCount);
    m_balance_header->setUnconfirmed(m_balance.unconfirmed, m_balance.unconfirmedCount);
    QList<catalog::CoinRow> rows;
    for (const auto &coin : m_coins) {
        rows.append({.coin = coin,
                     .timestamp = m_dates.value(coin.outpoint.section(':', 0, 0)),
                     .locks = lockCount(m_locks.value(coin.outpoint))});
    }
    m_table->setCoins(rows);
}

auto Coins::hasLocks() const -> bool {
    return std::ranges::any_of(m_locks, hasTimelock);
}

auto Coins::isBusy() const -> bool {
    return m_details_open || (m_table != nullptr && m_table->isEditing());
}

void Coins::showLabelResult(const QString &error) {
    // In place: an account that is not available answers from the edit's own call.
    m_label_error = error;
    if (m_notice != nullptr) {
        m_notice->setText(m_label_error);
        m_notice->setVisible(!m_label_error.isEmpty());
    }
}

void Coins::requestLocks() {
    m_locks_request = nextRequestId();
    // The built-in providers answer during the call.
    host::request(m_services.account, &backend::IAccountBackend::value, m_locks_request,
                  extension::COIN_LOCKS, QJsonValue());
}

void Coins::applyLocks(const QJsonValue &answer) {
    auto locks = toCoinLocks(answer);
    if (locks != m_locks) {
        m_locks = std::move(locks);
        refresh();
    }
}

// ===== Slots =====

void Coins::onValueResult(backend::RequestId request_id, const QJsonValue &payload) {
    if (request_id == m_locks_request) {
        applyLocks(payload);
    }
}

void Coins::onValueEvent(const QString &operation, const QJsonValue &payload) {
    if (operation == extension::COIN_LOCKS) {
        applyLocks(payload);
    }
}

void Coins::onInteractionFinished() {
    if (m_stale) {
        refresh();
    }
}

void Coins::onFundsChanged() {
    auto balance = host::ask(m_services.blockchain, &backend::IBlockchain::balance);
    auto coins = readCoins();
    auto dates = readDates();
    if (same(coins, m_coins) && same(balance, m_balance) && dates == m_dates && !m_stale) {
        return;
    }
    m_balance = balance;
    m_coins = coins;
    m_dates = dates;
    refresh();
}

void Coins::onLabelSaved(backend::RequestId request_id) {
    if (m_label_requests.remove(request_id)) {
        showLabelResult({});
    }
}

void Coins::onLabelError(backend::RequestId request_id, const QString &message) {
    if (m_label_requests.remove(request_id)) {
        showLabelResult(message);
    }
}

void Coins::onRowClicked(const QString &outpoint) {
    // The clicked row stays while the details are open: refresh() waits on it.
    m_details_open = true;
    QPointer<Coins> self(this);
    showCoinDetails(m_services, outpoint);
    if (self != nullptr) {
        m_details_open = false;
        emit interactionFinished();
    }
}

void Coins::onCoinLabelEdited(const QString &outpoint, const QString &label) {
    auto requestId = nextRequestId();
    // Before the request: the answer may come during the call.
    m_label_requests.insert(requestId);
    m_services.labels->setLabel(requestId, {.kind = backend::LabelKind::Outpoint, .id = outpoint},
                                label);
}

} // namespace account::view
