#pragma once

#include <optional>

#include <QString>

#include <interfaces/types.h>

class ISigner;

namespace keys::flow {

auto sameFingerprint(const QString &left, const QString &right) -> bool;
// The live device signer for `fingerprint`, and its host instance id.
auto liveDevice(const QString &fingerprint) -> std::optional<plugin::SignerEntry>;
auto liveDeviceById(const QString &instance_id) -> std::optional<plugin::SignerEntry>;
// Why `signer` may neither sign nor take part in a new account, empty when it may: a
// Ledger whose Bitcoin app is older than 2.6.0, its MuSig2 nonces being faulty.
auto outdatedLedger(ISigner *signer) -> QString;
// The same for the device connected for `fingerprint`, empty when none is.
auto outdatedLedger(const QString &fingerprint) -> QString;

} // namespace keys::flow
