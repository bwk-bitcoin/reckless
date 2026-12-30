#include "utils.h"
#include "catalog/containers/Card.h"
#include "catalog/display/Label.h"
#include "i18n/Tr.h"
#include "views/BackendErrors.h"
#include "views/DashboardLayout.h"
#include <QHBoxLayout>
#include <QLocale>
#include <QVBoxLayout>
#include <Qontrol>

auto margin(QWidget *widget) -> QWidget * {
    return margin(widget, MARGIN);
}

auto margin(QWidget *widget, int margin) -> QWidget * {
    auto *col = (new qontrol::Column)->pushSpacer(margin)->push(widget)->pushSpacer(margin);
    auto *row = (new qontrol::Row)->pushSpacer(margin)->push(col)->pushSpacer(margin);
    return row;
}

auto dashboard(const QString &title, QWidget *widget, bool two_column, QWidget *title_right)
    -> QWidget * {
    return new DashboardLayout(title, widget, two_column, nullptr, title_right);
}

auto frame(QWidget *widget) -> QWidget * {
    auto *card = new catalog::Card;
    card->setContent(widget);
    return card;
}

void setScreenContent(QWidget *screen, QWidget *&main_widget, QWidget *content) {
    auto *outer = qobject_cast<QVBoxLayout *>(screen->layout());
    if (outer == nullptr) {
        outer = new QVBoxLayout(screen);
        outer->setContentsMargins(0, 0, 0, 0);
    }
    delete main_widget;
    main_widget = content;
    outer->addWidget(content, 1); // fill the screen
}

auto shortenOutpoint(const QString &outpoint) -> QString {
    int colonIdx = outpoint.lastIndexOf(':');
    if (colonIdx < 12) {
        return outpoint;
    }
    QString txid = outpoint.left(colonIdx);
    QString vout = outpoint.mid(colonIdx);
    return txid.left(6) + "..." + txid.right(6) + vout;
}

auto coinsCount(uint64_t count) -> QString {
    auto coinsStr = QLocale().toString(static_cast<qulonglong>(count));
    return TR("coins-count").arg(coinsStr);
}

auto mapBackendErrorSummary(BackendErrorKind kind) -> QString {
    switch (kind) {
    case BackendErrorKind::InputConflict:
        return TR("backend-error-input-conflict");
    case BackendErrorKind::AddressReuse:
        return TR("backend-error-address-reuse");
    case BackendErrorKind::Network:
        return TR("backend-error-network");
    case BackendErrorKind::Electrum:
        return TR("backend-error-electrum");
    case BackendErrorKind::Backend:
        return TR("backend-error-backend");
    case BackendErrorKind::Signing:
        return TR("backend-error-signing");
    case BackendErrorKind::Broadcast:
        return TR("backend-error-broadcast");
    case BackendErrorKind::Refuted:
        return TR("backend-error-refuted");
    default:
        return TR("backend-error-other");
    }
}

auto operationFailedSummary() -> QString {
    return mapBackendErrorSummary(BackendErrorKind::Other);
}

auto formatBackendErrorDetails(const QString &raw_error) -> QString {
    return TR("backend-error-details").arg(raw_error.trimmed());
}
