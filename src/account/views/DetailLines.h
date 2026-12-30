#pragma once

#include "catalog/display/Label.h"
#include "interfaces/backend/types.h"

#include <QString>
#include <QWidget>
#include <QtGlobal>

namespace catalog {
class ConfirmDots;
} // namespace catalog

// The lines the coin and the transaction details share.
namespace account {

auto secondary(const QString &text, catalog::LabelRole role = catalog::LabelRole::Body)
    -> catalog::Label *;
// A summary line: its name on the left, its value on the right.
auto keyValue(const QString &name, QWidget *value) -> QWidget *;
// Sent and not seen in a block yet.
auto isUnconfirmed(const QString &status) -> bool;
// Shows where `tx` stands with the chain at `tip` (0 when not known): the status as the
// account reports it, nothing inferred from the height alone.
void showStatus(const backend::Transaction &tx, quint32 tip, catalog::ConfirmDots *dots,
                catalog::Label *status);

} // namespace account
