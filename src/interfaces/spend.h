#pragma once

#include <QList>
#include <QString>
#include <QtGlobal>

#include <interfaces/enums.h>

namespace plugin {

struct SpendLock {
    SpendLockKind kind = SpendLockKind::None;
    quint32 value{};
};

struct SpendVariant {
    QString pathId;
    quint32 keychain{};
    quint32 derivationIndex{};
    // The name the user gave the path, else what it needs, in the app's language: "Alice +
    // Bob, after 144 blocks". For display only: pathId identifies the path.
    QString display;
    // PSBTv2, one input and no outputs. Merge maps with conflict detection, not combine().
    QString psbtV2Hex;
    QString descriptor;
    // Set instead of descriptor for SP; contains no scan secret.
    QString spSpendKey;
    QList<QString> requiredKeys;
    QList<QString> requiredPreimages;
    // Added WU over empty scriptSig/witness, including witness count; no base input/marker/flag.
    quint64 satisfactionWu{};
    SpendLock absoluteLock;
    SpendLock relativeLock;
    // Timelocks only, not coinbase maturity or signer availability.
    SpendMaturity maturity = SpendMaturity::Unknown;
    // Spendable in the block after the tip: timelocks, coinbase maturity and spent status.
    SpendAvailability availability = SpendAvailability::Unknown;
};

// How one signing device knows a wallet it registered.
struct DeviceRegistration {
    // Of the device's seed, 8 hex digits.
    QString fingerprint;
    // Over which it registered, each reading a proof of its own form: Usb or Qr.
    KeyRouteKind route = KeyRouteKind::Unknown;
    // Hex: what the device returned at registration and reads again to sign. Empty for a
    // device that gives none.
    QString proof;
    // The device keeps the wallet itself.
    bool stored{};
};

// A wallet as signing devices know it.
struct WalletRegistration {
    // The descriptor registered, as SpendVariant::descriptor spells it.
    QString descriptor;
    // The name it is registered under: a proof only holds for it.
    QString alias;
    // Empty when no device registered it.
    QList<DeviceRegistration> devices;
};

} // namespace plugin
