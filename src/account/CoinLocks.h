#pragma once

#include <QHash>
#include <QJsonValue>
#include <QList>
#include <QString>
#include <QStringList>
#include <QtGlobal>
#include <optional>

// What extension::COIN_LOCKS answers, and how the views word it.
namespace account {

// One spend path of a coin.
struct PathLock {
    // Empty for a path without one.
    QString name;
    QStringList signers;
    int threshold = 0;
    bool timelocked = false;
    // Blocks after the coin confirms, 0 for none.
    quint32 relative = 0;
    // The first block height, 0 for none.
    quint32 absolute = 0;
    // Left before the path can spend the coin, 0 once it can, unset when not known.
    std::optional<quint32> blocks;

    auto operator==(const PathLock &other) const -> bool = default;
};

// The spend paths of each unspent coin, by txid:vout.
using CoinLocks = QHash<QString, QList<PathLock>>;

auto toCoinLocks(const QJsonValue &answer) -> CoinLocks;
auto hasTimelock(const QList<PathLock> &paths) -> bool;
// Who signs: "2 of 3: Alice, Bob, Carol", or the names alone when all of them do.
auto signersText(const PathLock &path) -> QString;
// "Available now", "Unlocks in 1,234 blocks, about 8 days".
auto lockText(const PathLock &path) -> QString;
// lockText() of the timelocked path that unlocks next, else of the first still locked, else
// of an unlocked one.
auto nextUnlockText(const QList<PathLock> &paths) -> QString;
// "1 block", "1,234 blocks".
auto blocksText(quint32 blocks) -> QString;
// About how long `blocks` last, at ten minutes a block.
auto blocksSpan(quint32 blocks) -> QString;

} // namespace account
