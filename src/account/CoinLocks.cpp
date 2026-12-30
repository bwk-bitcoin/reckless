#include "account/CoinLocks.h"

#include "i18n/Tr.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QLocale>
#include <algorithm>

namespace account {

namespace {

constexpr quint32 BLOCKS_PER_HOUR = 6;
constexpr quint32 HOURS_SHOWN_AS_HOURS = 48;
constexpr quint32 DAYS_SHOWN_AS_DAYS = 60;
constexpr quint32 DAYS_PER_MONTH = 30;
constexpr quint32 HOURS_PER_DAY = 24;

auto toHeight(const QJsonValue &value) -> quint32 {
    return static_cast<quint32>(value.toInteger());
}

auto toPath(const QJsonObject &object) -> PathLock {
    PathLock path{.name = object.value(QStringLiteral("name")).toString(),
                  .threshold = object.value(QStringLiteral("threshold")).toInt(),
                  .relative = toHeight(object.value(QStringLiteral("relative"))),
                  .absolute = toHeight(object.value(QStringLiteral("absolute")))};
    for (const auto &signer : object.value(QStringLiteral("signers")).toArray()) {
        path.signers.append(signer.toString());
    }
    return path;
}

// "1 block", "1,234 blocks".
auto blocksText(quint32 blocks) -> QString {
    return blocks == 1 ? TR("musig-count-block")
                       : TR("musig-count-blocks").arg(QLocale().toString(blocks));
}

// The first of `a` and `b` to unlock, one not known last.
auto unlocksBefore(const PathLock &a, const PathLock &b) -> bool {
    return a.blocks.has_value() && (!b.blocks.has_value() || *a.blocks < *b.blocks);
}

} // namespace

auto toCoinLocks(const QJsonValue &answer) -> CoinLocks {
    QList<PathLock> paths;
    for (const auto &path : answer[QStringLiteral("paths")].toArray()) {
        paths.append(toPath(path.toObject()));
    }
    CoinLocks locks;
    auto coins = answer[QStringLiteral("coins")].toObject();
    for (auto coin = coins.constBegin(); coin != coins.constEnd(); ++coin) {
        auto entries = coin.value().toArray();
        // A provider's answer that does not follow its own paths tells nothing of the coin.
        if (entries.size() != paths.size()) {
            continue;
        }
        auto coinPaths = paths;
        for (qsizetype i = 0; i < coinPaths.size(); ++i) {
            auto entry = entries.at(i).toObject();
            coinPaths[i].timelocked = entry.value(QStringLiteral("timelocked")).toBool();
            if (auto blocks = entry.value(QStringLiteral("blocks")); blocks.isDouble()) {
                coinPaths[i].blocks = toHeight(blocks);
            }
        }
        locks.insert(coin.key(), coinPaths);
    }
    return locks;
}

auto hasTimelock(const QList<PathLock> &paths) -> bool {
    return std::ranges::any_of(paths, &PathLock::timelocked);
}

auto signersText(const PathLock &path) -> QString {
    if (path.threshold >= path.signers.size()) {
        return path.signers.join(QStringLiteral(" + "));
    }
    return TR("musig-send-threshold")
        .arg(QString::number(path.threshold), QString::number(path.signers.size()),
             path.signers.join(QStringLiteral(", ")));
}

auto lockText(const PathLock &path) -> QString {
    if (path.blocks.has_value()) {
        return *path.blocks == 0
                   ? TR("coin-lock-open")
                   : TR("coin-lock-blocks").arg(blocksText(*path.blocks), blocksSpan(*path.blocks));
    }
    if (path.relative != 0 && path.absolute != 0) {
        return TR("coin-lock-after-confirm-and-height")
            .arg(blocksText(path.relative), QString::number(path.absolute));
    }
    if (path.relative != 0) {
        return TR("coin-lock-after-confirm").arg(blocksText(path.relative));
    }
    if (path.absolute != 0) {
        return TR("coin-lock-from-height").arg(path.absolute);
    }
    return TR("coin-lock-unknown");
}

auto nextUnlockText(const QList<PathLock> &paths) -> QString {
    std::optional<PathLock> next;
    for (const auto &path : paths) {
        if (path.timelocked && path.blocks != 0 &&
            (!next.has_value() || unlocksBefore(path, *next))) {
            next = path;
        }
    }
    return next.has_value() ? lockText(*next) : TR("coin-lock-open");
}

auto blocksSpan(quint32 blocks) -> QString {
    auto hours = blocks / BLOCKS_PER_HOUR;
    if (hours == 0) {
        return TR("musig-span-under-hour");
    }
    if (hours == 1) {
        return TR("musig-span-hour");
    }
    if (hours < HOURS_SHOWN_AS_HOURS) {
        return TR("musig-span-hours").arg(hours);
    }
    auto days = hours / HOURS_PER_DAY;
    if (days < DAYS_SHOWN_AS_DAYS) {
        return TR("musig-span-days").arg(days);
    }
    return TR("musig-span-months").arg(days / DAYS_PER_MONTH);
}

} // namespace account
