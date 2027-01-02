#pragma once

#include <array>
#include <cstdint>
#include <optional>

namespace plugin {

enum class Network : std::uint32_t { Bitcoin = 0, Testnet = 1, Signet = 2, Regtest = 3 };
enum class KeyRouteKind : std::uint32_t { Unknown = 0, Hot = 1, Usb = 2, Qr = 3, SdCard = 4 };
enum class SpendLockKind : std::uint32_t {
    None = 0,
    AbsoluteHeight = 1,
    AbsoluteTime = 2,
    RelativeBlocks = 3,
    RelativeTime512 = 4
};
enum class SpendMaturity : std::uint32_t { Mature = 0, Immature = 1, Unknown = 2 };
enum class SpendAvailability : std::uint32_t {
    Available = 0,
    Immature = 1,
    Unknown = 2,
    Spent = 3
};
enum class SpendCoinStatus : std::uint32_t {
    Unconfirmed = 0,
    ConfirmedUnverified = 1,
    Confirmed = 2,
    BeingSpent = 3,
    Spent = 4
};
enum class SigningStage : std::uint32_t {
    Signatures = 0,
    MusigNonces = 1,
    MusigSignatures = 2,
    SpContributions = 3,
    VerifySpContributions = 4,
    CompleteSpOutputs = 5,
    SpCompleteAndSign = 6,
    Release = 7
};
enum class SigningProgress : std::uint32_t { Partial = 0, StageComplete = 1, Complete = 2 };
enum class SpendError : std::uint32_t {
    Other = 0,
    Unsupported = 1,
    InvalidRequest = 2,
    Integrity = 3,
    LostSession = 4,
    Permission = 5,
    Cancelled = 6
};
// What a label is put on (IAccount::setLabel).
enum class LabelKind : std::uint32_t { Address = 0, Outpoint = 1, Transaction = 2 };
enum class RetirementStatus : std::uint32_t { Pending = 0, Retired = 1, Failed = 2 };
// MusigSession means Reckless lost the MuSig2 session; restart from round 1.
// DeviceRefused is the signing device's own refusal, with its bipqr error code
// (ws-plaude/silent#126): a device's 0x0C comes as DeviceRefused with code 0x0C.
enum class SignError : std::uint32_t {
    Other = 0,
    MusigSession = 1,
    InvalidRequest = 2,
    DeviceRefused = 3
};

// A step's outcome in a step trail (IStepTrailWidget::setStepState,
// ws-plaude/silent#133). Pending leaves the step to the current index: done before it.
enum class StepState : std::uint32_t { Pending = 0, Passed = 1, Failed = 2, Skipped = 3 };

// Which way a keys call's message went (IKeys::exchange, ws-plaude/silent#134).
enum class ExchangeDirection : std::uint32_t { Request = 0, Reply = 1 };

// The looks of the host's components (Host::createLabel(), createButton(), INoticeWidget).
// Name goes beside a value, Mono is for keys, addresses and digests. Icon is a square button
// of a toolbar, InlineIcon and Inline are the smaller ones of a row.
enum class TextRole : std::uint32_t {
    Body = 0,
    Title = 1,
    Heading = 2,
    Caption = 3,
    Name = 4,
    Mono = 5,
    Subheading = 6
};
enum class ButtonRole : std::uint32_t {
    Default = 0,
    Primary = 1,
    Destructive = 2,
    Icon = 3,
    InlineIcon = 4,
    Inline = 5
};
enum class NoticeTone : std::uint32_t { Info = 0, Success = 1, Warning = 2, Error = 3 };
// The colour of a label (Host::setLabelTone()) or of an icon (Host::icon()).
enum class Tone : std::uint32_t {
    Default = 0,
    Secondary = 1,
    Muted = 2,
    Accent = 3,
    Success = 4,
    Warning = 5,
    Error = 6
};
enum class IconName : std::uint32_t {
    Alert = 0,
    ArrowDown = 1,
    ArrowUp = 2,
    Check = 3,
    ChevronDown = 4,
    ChevronLeft = 5,
    ChevronRight = 6,
    Coins = 7,
    Copy = 8,
    Cross = 9,
    Download = 10,
    Folder = 11,
    Info = 12,
    Key = 13,
    Lock = 14,
    LockOpen = 15,
    Minus = 16,
    Pencil = 17,
    Plus = 18,
    Qr = 19,
    Redo = 20,
    Refresh = 21,
    Settings = 22,
    Trash = 23,
    Undo = 24,
    Upload = 25,
    Usb = 26
};

// The device's BIP-377 codes a DeviceRefused error carries (ENCODING.md): 0x01 to 0x0F,
// 0xFF for a vendor error. Only the ones Reckless itself acts on are named.
inline constexpr std::uint8_t DEVICE_USER_DECLINED = 0x01;
// Unknown or unregistered DESCRIPTOR_ALIAS: to an unregistration, the device no longer
// holds the wallet (ws-plaude/silent#130).
inline constexpr std::uint8_t DEVICE_ALIAS_UNKNOWN = 0x04;
inline constexpr std::uint8_t DEVICE_MUSIG_SESSION = 0x0C;
// Unsupported operation: to an unregistration, a device that keeps no registrations.
inline constexpr std::uint8_t DEVICE_UNSUPPORTED_OPERATION = 0x0E;

// Whether a sign error means the MuSig2 session is lost, whoever lost it: the caller
// restarts the attempt from round 1.
constexpr auto musigSessionLost(SignError kind, std::uint8_t device_code) -> bool {
    return kind == SignError::MusigSession ||
           (kind == SignError::DeviceRefused && device_code == DEVICE_MUSIG_SESSION);
}

namespace detail {
template <typename Enum> struct WireValues;

template <> struct WireValues<Network> {
    static constexpr std::array VALUES{Network::Bitcoin, Network::Testnet, Network::Signet,
                                       Network::Regtest};
};

template <> struct WireValues<KeyRouteKind> {
    static constexpr std::array VALUES{KeyRouteKind::Unknown, KeyRouteKind::Hot, KeyRouteKind::Usb,
                                       KeyRouteKind::Qr, KeyRouteKind::SdCard};
};

template <> struct WireValues<SpendLockKind> {
    static constexpr std::array VALUES{SpendLockKind::None, SpendLockKind::AbsoluteHeight,
                                       SpendLockKind::AbsoluteTime, SpendLockKind::RelativeBlocks,
                                       SpendLockKind::RelativeTime512};
};

template <> struct WireValues<SpendMaturity> {
    static constexpr std::array VALUES{SpendMaturity::Mature, SpendMaturity::Immature,
                                       SpendMaturity::Unknown};
};

template <> struct WireValues<SpendAvailability> {
    static constexpr std::array VALUES{SpendAvailability::Available, SpendAvailability::Immature,
                                       SpendAvailability::Unknown, SpendAvailability::Spent};
};

template <> struct WireValues<SpendCoinStatus> {
    static constexpr std::array VALUES{
        SpendCoinStatus::Unconfirmed, SpendCoinStatus::ConfirmedUnverified,
        SpendCoinStatus::Confirmed, SpendCoinStatus::BeingSpent, SpendCoinStatus::Spent};
};

template <> struct WireValues<SigningStage> {
    static constexpr std::array VALUES{SigningStage::Signatures,
                                       SigningStage::MusigNonces,
                                       SigningStage::MusigSignatures,
                                       SigningStage::SpContributions,
                                       SigningStage::VerifySpContributions,
                                       SigningStage::CompleteSpOutputs,
                                       SigningStage::SpCompleteAndSign,
                                       SigningStage::Release};
};

template <> struct WireValues<SigningProgress> {
    static constexpr std::array VALUES{SigningProgress::Partial, SigningProgress::StageComplete,
                                       SigningProgress::Complete};
};

template <> struct WireValues<SpendError> {
    static constexpr std::array VALUES{SpendError::Other,          SpendError::Unsupported,
                                       SpendError::InvalidRequest, SpendError::Integrity,
                                       SpendError::LostSession,    SpendError::Permission,
                                       SpendError::Cancelled};
};

template <> struct WireValues<RetirementStatus> {
    static constexpr std::array VALUES{RetirementStatus::Pending, RetirementStatus::Retired,
                                       RetirementStatus::Failed};
};

template <> struct WireValues<StepState> {
    static constexpr std::array VALUES{StepState::Pending, StepState::Passed, StepState::Failed,
                                       StepState::Skipped};
};

template <> struct WireValues<ExchangeDirection> {
    static constexpr std::array VALUES{ExchangeDirection::Request, ExchangeDirection::Reply};
};

template <> struct WireValues<SignError> {
    static constexpr std::array VALUES{SignError::Other, SignError::MusigSession,
                                       SignError::InvalidRequest, SignError::DeviceRefused};
};
} // namespace detail

// Wire values are unsigned integers, not enum object bytes. nullopt is a protocol error.
template <typename Enum> auto enumFromWire(std::uint32_t value) -> std::optional<Enum> {
    for (auto candidate : detail::WireValues<Enum>::VALUES) {
        if (static_cast<std::uint32_t>(candidate) == value) {
            return candidate;
        }
    }
    return std::nullopt;
}

template <typename Enum> auto enumToWire(Enum value) -> std::optional<std::uint32_t> {
    auto wire = static_cast<std::uint32_t>(value);
    if (!enumFromWire<Enum>(wire).has_value()) {
        return std::nullopt;
    }
    return wire;
}

} // namespace plugin
