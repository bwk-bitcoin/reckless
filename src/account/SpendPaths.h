#pragma once

#include "interfaces/keys.h"
#include "interfaces/types.h"

#include <QHash>
#include <QList>
#include <QString>

namespace account {

// Completes the display of the spend paths of `coins`: a path named by the user keeps its
// name, with its signers when another path of the coin has the same one. A path without a
// name says what it needs: "Alice + Bob, after 144 blocks". `keys` name the signers, by
// lowercase fingerprint.
void namePaths(QList<plugin::Coin> &coins, const QHash<QString, KeyEntry> &keys);

} // namespace account
