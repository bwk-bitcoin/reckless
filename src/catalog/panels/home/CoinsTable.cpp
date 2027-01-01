#include "catalog/panels/home/CoinsTable.h"

#include "catalog/Button.h"
#include "catalog/display/Label.h"
#include "catalog/display/LockMark.h"
#include "catalog/display/TxIndicators.h"
#include "catalog/form/LabelCell.h"
#include "i18n/Tr.h"
#include "theme/Palette.h"

#include <QList>
#include <QStringList>
#include <QWidget>
#include <algorithm>
#include <utility>

namespace catalog {

namespace {

const int TYPE_W = 58; // the design's 4.4em at the body font
const int OUTPOINT_W = 175;
const int VALUE_W = 130;
const int LOCKS_W = 48; // "2/3" and its lock

auto shortenOutpoint(const QString &outpoint) -> QString {
    int colon = static_cast<int>(outpoint.lastIndexOf(':'));
    if (colon < 0) {
        return shortenHash(outpoint);
    }
    return shortenHash(outpoint.left(colon)) + outpoint.mid(colon);
}

auto lockCell(const CoinLockCount &locks) -> QWidget * {
    if (locks.total == 0) {
        return new QWidget;
    }
    auto *mark = new LockMark(locks.unlocked, locks.total);
    mark->setToolTip(locks.nextUnlock);
    return mark;
}

// Whether the rows `a` and `b`, of one coin, show the same.
auto sameRow(const CoinRow &a, const CoinRow &b) -> bool {
    return a.coin.origin == b.coin.origin && a.coin.label == b.coin.label &&
           a.coin.amount == b.coin.amount && a.coin.height == b.coin.height &&
           a.timestamp == b.timestamp && a.locks == b.locks;
}

} // namespace

CoinsTable::CoinsTable(bool compact, bool locks, QWidget *parent)
    : RowClickTable(parent),
      m_compact(compact),
      m_locks(locks) {
    setWindowed(true);
    addColumn({.title = TR("coins-type"), .width = TYPE_W});
    addColumn({.title = TR("coins-date"), .width = dateColumnWidth(compact)});
    addColumn({.title = TR("coins-outpoint"), .width = OUTPOINT_W});
    if (m_locks) {
        addColumn({.width = LOCKS_W, .icon = true});
    }
    addColumn({.title = TR("coins-label"), .grow = true});
    addColumn({.width = resolve(BtnWidth::Icon), .icon = true});
    addColumn({.title = TR("coins-value"),
               .width = VALUE_W,
               .alignment = Qt::AlignRight,
               .headerAlignment = Qt::AlignRight});
}

void CoinsTable::setCoins(const QList<CoinRow> &coins) {
    auto former = std::exchange(m_coins, coins);
    auto outpoint = [](const CoinRow &row) { return row.coin.outpoint; };
    if (!std::ranges::equal(former, m_coins, {}, outpoint, outpoint)) {
        QStringList ids;
        for (const auto &row : std::as_const(m_coins)) {
            ids.append(row.coin.outpoint);
        }
        setRowIds(ids);
        return;
    }
    for (int i = 0; i < m_coins.size(); ++i) {
        if (!sameRow(former[i], m_coins[i])) {
            updateRow(i);
        }
    }
}

auto CoinsTable::showsLocks() const -> bool {
    return m_locks;
}

auto CoinsTable::buildCells(int index) -> QList<QWidget *> {
    const auto &[coin, timestamp, locks] = m_coins[index];
    const QString &outpoint = coin.outpoint;

    auto *outpointLabel = new Label(shortenOutpoint(outpoint), LabelRole::Mono);
    outpointLabel->setProperty("tblmono", "secondary");
    outpointLabel->setToolTip(outpoint);

    auto *label = labelCell(outpoint, coin.label);
    QList<QWidget *> cells{new Label(coin.origin, LabelRole::Body),
                           dateStamp(timestamp, !coin.height.has_value(), m_compact),
                           outpointLabel};
    if (m_locks) {
        cells.append(lockCell(locks));
    }
    cells.append({label, label->takeEditButton(), amountLabel(coin.amount)});
    return clickable(outpoint, cells);
}

} // namespace catalog
