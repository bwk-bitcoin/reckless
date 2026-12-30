#pragma once

#include "interfaces/backend/types.h"

#include <QList>

namespace backend {
class ILabels;
} // namespace backend

// Puts the account's labels on what its blockchain service reports without one: a
// blockchain backend from another provider than the labels knows none.
namespace account {

void applyLabels(const backend::ILabels &labels, QList<backend::Coin> &coins);
// A transaction without a label takes the one of its first labelled output in `coins`, the
// account's.
void applyLabels(const backend::ILabels &labels, const QList<backend::Coin> &coins,
                 QList<backend::Transaction> &history);
void applyLabels(const backend::ILabels &labels, backend::TransactionDetails &details);

} // namespace account
