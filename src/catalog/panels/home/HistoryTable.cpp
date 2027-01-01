#include "catalog/panels/home/HistoryTable.h"

#include "catalog/Button.h"
#include "catalog/display/Label.h"
#include "catalog/display/TxIndicators.h"
#include "catalog/form/LabelCell.h"
#include "i18n/Tr.h"
#include "theme/Icon.h"
#include "theme/Palette.h"

#include <QLabel>
#include <QStringList>
#include <algorithm>
#include <utility>

namespace catalog {

namespace {

const int DIRECTION_W = 16;
const int DOTS_W = 13;
const int TXID_W = 175;
const int AMOUNT_W = 130;

// Whether the rows of `a` and `b`, one transaction, show the same.
auto sameRow(const backend::Transaction &a, const backend::Transaction &b) -> bool {
    return a.direction == b.direction && a.status == b.status && a.label == b.label &&
           a.amount == b.amount && a.height == b.height && a.timestamp == b.timestamp;
}

} // namespace

HistoryTable::HistoryTable(bool compact, QWidget *parent)
    : RowClickTable(parent),
      m_compact(compact) {
    setWindowed(true);
    addColumn({.width = DIRECTION_W, .icon = true});
    addColumn({.width = DOTS_W, .icon = true});
    addColumn({.title = TR("history-date"), .width = dateColumnWidth(compact)});
    addColumn({.title = TR("history-txid"), .width = TXID_W});
    addColumn({.title = TR("history-label"), .grow = true});
    addColumn({.width = resolve(BtnWidth::Icon), .icon = true});
    addColumn({.title = TR("history-amount"),
               .width = AMOUNT_W,
               .alignment = Qt::AlignRight,
               .headerAlignment = Qt::AlignRight});
}

void HistoryTable::setEntries(const QList<backend::Transaction> &entries) {
    auto former = std::exchange(m_entries, entries);
    if (!std::ranges::equal(former, m_entries, {}, &backend::Transaction::txid,
                            &backend::Transaction::txid)) {
        QStringList ids;
        for (const auto &tx : std::as_const(m_entries)) {
            ids.append(tx.txid);
        }
        setRowIds(ids);
        return;
    }
    for (int i = 0; i < m_entries.size(); ++i) {
        if (!sameRow(former[i], m_entries[i])) {
            updateRow(i);
        }
    }
}

void HistoryTable::setTip(uint32_t tip) {
    m_tip = tip;
    m_dots.removeIf([](const auto &dots) { return dots.value() == nullptr; });
    for (const auto &tx : std::as_const(m_entries)) {
        if (auto dots = m_dots.value(tx.txid); dots != nullptr) {
            dots->setConfirmations(
                txConfirmations(static_cast<uint32_t>(tx.height.value_or(0)), m_tip));
        }
    }
}

auto HistoryTable::confirmationIndicator(const backend::Transaction &tx) -> QWidget * {
    auto height = static_cast<uint32_t>(tx.height.value_or(0));
    const QString &status = tx.status;
    bool failed = status == QStringLiteral("verify-failed");
    if (failed || status == QStringLiteral("confirmed-unverified")) {
        auto *warning = new QLabel;
        warning->setPixmap(
            icon::alert(failed ? IconColor::Error : IconColor::Warning).pixmap(DOTS_W, DOTS_W));
        warning->setToolTip((failed ? TR("tx-status-verify-failed") : TR("tx-status-unverified"))
                                .arg(TR("tx-status-block").arg(height)));
        return warning;
    }
    auto *dots = new ConfirmDots(txConfirmations(height, m_tip));
    m_dots.insert(tx.txid, dots);
    return dots;
}

auto HistoryTable::buildCells(int index) -> QList<QWidget *> {
    const auto &tx = m_entries[index];
    const QString &txid = tx.txid;
    bool unconfirmed = !tx.height.has_value();

    auto *txidLabel = new Label(shortenHash(txid), LabelRole::Mono);
    txidLabel->setProperty("tblmono", "secondary");
    txidLabel->setToolTip(txid);

    auto *label = labelCell(txid, tx.label);
    return clickable(txid, {new DirectionIcon(txDirection(tx.direction)), confirmationIndicator(tx),
                            dateStamp(tx.timestamp.value_or(0), unconfirmed, m_compact), txidLabel,
                            label, label->takeEditButton(),
                            amountLabel(tx.amount.value_or(0), tx.amount.has_value())});
}

} // namespace catalog
