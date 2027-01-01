#pragma once

#include "catalog/panels/home/RowClickTable.h"
#include "interfaces/backend/types.h"

#include <QHash>
#include <QList>
#include <QPointer>
#include <QString>
#include <QWidget>
#include <cstdint>

namespace catalog {

class ConfirmDots;

// The History panel's transaction table: direction, confirmations, date, txid,
// editable label and amount. A row opens its transaction, keyed by txid.
class HistoryTable : public RowClickTable {
    Q_OBJECT

public:
    // `compact` dates drop the time.
    explicit HistoryTable(bool compact, QWidget *parent = nullptr);
    // The transactions shown. Those shown already keep their rows but for what changed.
    void setEntries(const QList<backend::Transaction> &entries);
    // Counts the confirmations, 0 when not known.
    void setTip(uint32_t tip);

protected:
    auto buildCells(int index) -> QList<QWidget *> override;
    auto confirmationIndicator(const backend::Transaction &tx) -> QWidget *;

private:
    bool m_compact = false;
    uint32_t m_tip = 0;
    QList<backend::Transaction> m_entries;
    // Those of the rows in view, by txid.
    QHash<QString, QPointer<ConfirmDots>> m_dots;
};

} // namespace catalog
