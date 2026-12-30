#pragma once

#include "interfaces/backend/types.h"

#include <QList>

namespace backend {
class ILabels;
} // namespace backend

// Puts the account's labels on what its blockchain service reports without one: a
// blockchain backend from another provider than the labels knows none. An output without a
// label takes its address's, for display only (BIP329).
namespace account {

struct Services;

void applyLabels(const Services &services, QList<backend::Coin> &coins);
// A transaction without a label takes the one of its first labelled output in `coins`, the
// account's.
void applyLabels(const Services &services, const QList<backend::Coin> &coins,
                 QList<backend::Transaction> &history);
void applyLabels(const backend::ILabels &labels, backend::TransactionDetails &details);

} // namespace account
