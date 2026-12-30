#pragma once

#include <QByteArray>
#include <QList>
#include <QMetaType>
#include <QString>
#include <QtGlobal>
#include <interfaces/backend/types.h>
#include <interfaces/enums.h>
#include <optional>

using ReqId = quint64;

class IModule;
class ISigner;

namespace plugin {

struct SpendLock {
    SpendLockKind kind = SpendLockKind::None;
    quint32 value{};
};

struct SpendVariant {
    QString pathId;
    quint32 keychain{};
    quint32 derivationIndex{};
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

// The validated chain tip a coins() answer was computed against: maturity holds for
// the block after it. Height, hash and MTP come from one view of the chain.
struct ChainTip {
    quint32 height{};
    // Block hash, hex in display order; empty when the account's blockchain backend plugin
    // reports the height alone.
    QString hash;
    // BIP113 median-time-past of the tip; absent when the account's header chain
    // does not hold the 11 blocks it is computed over, or its blockchain backend plugin
    // does not report it.
    std::optional<quint32> medianTimePast;
};

struct Coin {
    QString outpoint;
    quint64 value{};
    quint32 height{};
    QString label;
    bool spent{};
    QString accountType;
    Network network = Network::Bitcoin;
    SpendCoinStatus status = SpendCoinStatus::Unconfirmed;
    std::optional<quint64> confirmationHeight;
    QList<SpendVariant> variants;
    // Hex txid of the transaction spending the coin, confirmed or not. Empty while unspent,
    // or when the spender is unknown: an sp account whose scan only told the block of the
    // spend finds it through its Electrum server once connected.
    QString spentBy;
};

// One input or output of a transaction.
struct TransactionIo {
    // txid:vout, of the output an input spends or of the output itself.
    QString outpoint;
    // In satoshis, unset when unknown.
    std::optional<quint64> amount;
    // Empty when the script has none (OP_RETURN), or when unknown.
    QString address;
    // The label of `outpoint`, empty for none.
    QString label;
};

// A transaction an account saves while it is being signed.
struct SavedPsbt {
    // Hex.
    QString txid;
    // Empty for none.
    QString label;
    // With the signatures it holds by now.
    QString psbtV2Hex;
    // What it pays: its recipients, without the change, its inputs and its absolute fee.
    backend::TransactionTemplate transaction;
    // Every signature is in: it takes no change any more.
    bool finalized{};
    bool broadcast{};
};

// One transaction of an account.
struct TransactionDetails {
    // Hex.
    QString txid;
    // Of the block confirming it, unset while unconfirmed.
    std::optional<quint64> height;
    // Unix time of that block, in seconds, unset while unconfirmed or unknown.
    std::optional<quint64> timestamp;
    // In satoshis, unset when unknown.
    std::optional<quint64> fee;
    // The transaction's label, empty for none.
    QString label;
    // All of them, in transaction order.
    QList<TransactionIo> inputs;
    QList<TransactionIo> outputs;
};

struct SelectedInput {
    quint32 inputIndex{};
    Network network = Network::Bitcoin;
    SpendVariant variant;
};

struct SigningRequest {
    Network network = Network::Bitcoin;
    SigningStage stage = SigningStage::Signatures;
    QString psbtV2Hex;
    QList<SelectedInput> inputs;
    QString walletName;
    QString fingerprint;
    QString sessionId;
};

// One message of a keys call with a signing device (IKeys::exchange,
// ws-plaude/silent#134): a bipqr request Reckless showed, or a reply it read, as the
// whole message bytes before BBQR framing.
struct KeyExchange {
    ExchangeDirection direction = ExchangeDirection::Request;
    KeyRouteKind route = KeyRouteKind::Qr;
    QByteArray bytes;
    // A reply Reckless refused (another request's REQUEST_ID, a malformed answer, the
    // wrong kind) is false, `note` saying why. A device's own error reply decodes, so
    // it is accepted, its refusal coming through IKeys::error() as well.
    bool accepted = true;
    QString note;
};

struct SigningResult {
    QString psbtV2Hex;
    SigningProgress progress = SigningProgress::Partial;
    QString sessionId;
};

struct Balance {
    quint64 confirmed{};
    quint64 unconfirmed{};
};

// Whether a signer can be used right now. A device the host can see but cannot
// use still gets listed, so the user learns there is something to unlock or fix.
enum class SignerState {
    Ready,       // usable: fingerprint known, requests work
    Locked,      // seen, needs an unlock step (device pairing, PIN)
    Unsupported, // seen, unusable as-is: wrong network, app not open, too old
};

// One live signer. A fingerprint identifies a seed, not a device, so several
// entries can share one: instanceId says which entry this is, module says where
// it came from.
struct SignerEntry {
    QString instanceId; // unique across live instances; the identity
    IModule *module{};  // owning module; meta() names it, synchronously
    ISigner *signer{};  // routing handle for this session
};

// Who makes an IAccount or IKeys request. The host stamps it on every call that goes
// through the handles it gives a module (Host::instances(), Host::keys()).
struct Caller {
    QString moduleId; // the module's meta() "id"
    QString pluginId;
    // Loaded at run time from a plugin library, not linked into Reckless.
    bool external{};
    // The sha256 of the plugin library (hex), computed before it was loaded: a plugin
    // update gives a new one. Empty for an internal module.
    QString pluginHash;
};

// What a plugin may use: IAccount (every account), its setLabel() and its saved PSBTs
// (savedPsbts() to setPsbtTemplate()), both needing `account` too, IKeys, and its own storage
// (Host::storage). An internal module may use them all.
struct Access {
    bool account{};
    bool labels{};
    bool psbts{};
    bool keys{};
    bool state{};
};

// A confirmation a plugin asks the user for in Reckless's own modal
// (Host::createConfirmModal, ws-plaude/silent#127).
struct Confirmation {
    QString title;        // the modal's window title
    QString message;      // plain text, a few lines; wrapped, never read as rich text
    QString confirmLabel; // the confirm button, next to Reckless's Cancel
    bool destructive{};   // a destructive action's red button, else the accent one
};

} // namespace plugin

Q_DECLARE_METATYPE(plugin::Coin)
Q_DECLARE_METATYPE(plugin::Balance)
Q_DECLARE_METATYPE(plugin::TransactionDetails)
Q_DECLARE_METATYPE(QList<plugin::Coin>)
Q_DECLARE_METATYPE(std::optional<plugin::ChainTip>)
Q_DECLARE_METATYPE(std::optional<ReqId>)
Q_DECLARE_METATYPE(plugin::SavedPsbt)
Q_DECLARE_METATYPE(plugin::SignError)
Q_DECLARE_METATYPE(plugin::SigningResult)
Q_DECLARE_METATYPE(plugin::KeyExchange)
Q_DECLARE_METATYPE(plugin::RetirementStatus)
Q_DECLARE_METATYPE(plugin::SpendError)
