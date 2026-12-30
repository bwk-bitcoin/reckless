#include "account/views/DetailLines.h"

#include "catalog/display/TxIndicators.h"
#include "i18n/Tr.h"
#include "theme/Palette.h"

#include <QLocale>
#include <Qontrol>
#include <cstdint>

namespace account {

using catalog::Label;
using catalog::LabelRole;
using catalog::LabelTone;

namespace {

// The statuses the account reports a transaction in.
const QString STATUS_UNCONFIRMED = QStringLiteral("unconfirmed");
const QString STATUS_CONFIRMED_UNVERIFIED = QStringLiteral("confirmed-unverified");
const QString STATUS_VERIFIED = QStringLiteral("verified");
const QString STATUS_VERIFY_FAILED = QStringLiteral("verify-failed");
const QString STATUS_BROADCAST = QStringLiteral("broadcast");
const QString STATUS_FINALIZED = QStringLiteral("finalized");
const QString STATUS_UNKNOWN = QStringLiteral("unknown");

auto blockText(uint32_t height, int confirmations) -> QString {
    if (confirmations < 1) {
        return TR("tx-status-block").arg(height);
    }
    return TR("tx-status-confirmed").arg(QLocale().toString(confirmations)).arg(height);
}

auto statusText(const QString &status, uint32_t height, int confirmations) -> QString {
    if (status == STATUS_UNCONFIRMED) {
        return TR("tx-status-mempool");
    }
    if (status == STATUS_BROADCAST) {
        return TR("tx-status-broadcast");
    }
    if (status == STATUS_FINALIZED) {
        return TR("tx-status-not-broadcast");
    }
    if (status == STATUS_UNKNOWN) {
        return TR("tx-status-not-in-history");
    }
    if (status == STATUS_VERIFIED) {
        return blockText(height, confirmations);
    }
    if (status == STATUS_CONFIRMED_UNVERIFIED) {
        return TR("tx-status-unverified").arg(blockText(height, confirmations));
    }
    if (status == STATUS_VERIFY_FAILED) {
        return TR("tx-status-verify-failed").arg(blockText(height, confirmations));
    }
    // A status this view does not know: shown as the account names it.
    return status;
}

} // namespace

auto secondary(const QString &text, LabelRole role) -> Label * {
    auto *label = new Label(text, role);
    label->setTone(LabelTone::Secondary);
    return label;
}

auto keyValue(const QString &name, QWidget *value) -> QWidget * {
    return (new qontrol::Row)
        ->spacing(resolve(Spacing::M))
        ->push(secondary(name))
        ->pushSpacer()
        ->push(value);
}

auto isUnconfirmed(const QString &status) -> bool {
    return status == STATUS_UNCONFIRMED || status == STATUS_BROADCAST;
}

void showStatus(const backend::Transaction &tx, quint32 tip, catalog::ConfirmDots *dots,
                Label *status) {
    auto height = static_cast<uint32_t>(tx.height.value_or(0));
    int confirmations = catalog::txConfirmations(height, tip);
    dots->setConfirmations(confirmations);
    dots->setVisible(tx.status == STATUS_VERIFIED && height > 0 && confirmations >= 1);
    auto tone = LabelTone::Default;
    if (tx.status == STATUS_VERIFY_FAILED) {
        tone = LabelTone::Error;
    } else if (tx.status == STATUS_CONFIRMED_UNVERIFIED) {
        tone = LabelTone::Warning;
    }
    status->setTone(tone);
    status->setText(statusText(tx.status, height, confirmations));
}

} // namespace account
