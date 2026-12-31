#include "account/SpendPaths.h"

#include "account/CoinLocks.h"
#include "account/services/Conversions.h"
#include "i18n/Tr.h"

#include <QDateTime>
#include <QLocale>
#include <QStringList>
#include <common.h>
#include <reckless.h>
#include <utility>

namespace account {

namespace {

constexpr quint64 SECONDS_PER_LOCK_UNIT = 512;
constexpr quint64 SECONDS_PER_BLOCK = 600;

auto lockText(const plugin::SpendLock &lock) -> QString {
    switch (lock.kind) {
    case plugin::SpendLockKind::None:
        break;
    case plugin::SpendLockKind::AbsoluteHeight:
        return TR("musig-send-from-height").arg(lock.value);
    case plugin::SpendLockKind::AbsoluteTime:
        return TR("path-from-date")
            .arg(QLocale().toString(QDateTime::fromSecsSinceEpoch(lock.value),
                                    QStringLiteral("d MMM yyyy, HH:mm")));
    case plugin::SpendLockKind::RelativeBlocks:
        return TR("path-after").arg(blocksText(lock.value));
    case plugin::SpendLockKind::RelativeTime512:
        return TR("path-after")
            .arg(blocksSpan(
                static_cast<quint32>(lock.value * SECONDS_PER_LOCK_UNIT / SECONDS_PER_BLOCK)));
    }
    return {};
}

auto needsText(const plugin::SpendVariant &path, const QHash<QString, KeyEntry> &keys) -> QString {
    QStringList needed;
    for (const auto &key : path.requiredKeys) {
        for (const auto &signer : ::key_signers(key.toStdString())) {
            auto fingerprint = services::toQString(signer);
            auto alias = keys.value(fingerprint.toLower()).alias;
            needed.append(alias.isEmpty() ? fingerprint : alias);
        }
    }
    if (!path.requiredPreimages.isEmpty()) {
        needed.append(TR("path-preimage"));
    }
    QStringList parts{needed.join(QStringLiteral(" + "))};
    parts.append(lockText(path.relativeLock));
    parts.append(lockText(path.absoluteLock));
    parts.removeAll(QString());
    return parts.join(QStringLiteral(", "));
}

} // namespace

void namePaths(QList<plugin::Coin> &coins, const QHash<QString, KeyEntry> &keys) {
    // The coins of one descriptor share their paths.
    QHash<QString, QString> needs;
    for (auto &coin : coins) {
        QHash<QString, int> uses;
        for (const auto &path : std::as_const(coin.variants)) {
            ++uses[path.display];
        }
        for (auto &path : coin.variants) {
            if (!path.display.isEmpty() && uses.value(path.display) == 1) {
                continue;
            }
            auto known = needs.constFind(path.pathId);
            if (known == needs.constEnd()) {
                known = needs.insert(path.pathId, needsText(path, keys));
            }
            path.display =
                path.display.isEmpty() ? *known : TR("musig-review-path").arg(path.display, *known);
        }
    }
}

} // namespace account
