#pragma once

#include "catalog/panels/home/RowClickTable.h"
#include "interfaces/backend/types.h"

#include <QList>
#include <QString>
#include <QWidget>
#include <QtGlobal>

namespace catalog {

// The timelocked spend paths of a coin: how many are unlocked, of how many, and when the
// next one is.
struct CoinLockCount {
    int unlocked = 0;
    int total = 0;
    QString nextUnlock;

    auto operator==(const CoinLockCount &) const -> bool = default;
};

// What a row of the Coins table shows.
struct CoinRow {
    backend::Coin coin;
    // Dates the coin, 0 when not known.
    quint64 timestamp = 0;
    CoinLockCount locks;
};

// The Coins panel's table: type, date, outpoint, timelocks, editable label and value. A row
// opens the coin's details, keyed by outpoint.
class CoinsTable : public RowClickTable {
    Q_OBJECT

public:
    // `compact` dates drop the time. `locks` shows the column of the coins' timelocks.
    CoinsTable(bool compact, bool locks, QWidget *parent = nullptr);
    // The coins shown. Those shown already keep their rows but for what changed.
    void setCoins(const QList<CoinRow> &coins);
    [[nodiscard]] auto showsLocks() const -> bool;

protected:
    auto buildCells(int index) -> QList<QWidget *> override;

private:
    QList<CoinRow> m_coins;
    bool m_compact = false;
    bool m_locks = false;
};

} // namespace catalog
