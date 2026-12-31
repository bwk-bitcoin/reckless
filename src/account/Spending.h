#pragma once

#include "account/InterfaceEnums.h"
#include <algorithm>
#include <interfaces/types.h>
#include <optional>
#include <reckless.h>
#include <string>
#include <utility>

namespace account {

inline auto validVariant(const plugin::SpendVariant &variant) -> bool {
    return toBridge(variant.absoluteLock.kind).has_value() &&
           toBridge(variant.relativeLock.kind).has_value() &&
           toBridge(variant.maturity).has_value() && toBridge(variant.availability).has_value();
}

inline auto validRegistrations(const QList<plugin::WalletRegistration> &registrations) -> bool {
    return std::ranges::all_of(registrations, [](const plugin::WalletRegistration &wallet) {
        return std::ranges::all_of(wallet.devices, [](const plugin::DeviceRegistration &device) {
            return toBridge(device.route).has_value();
        });
    });
}

inline auto validRequest(const plugin::SigningRequest &request) -> bool {
    if (!toBridge(request.network).has_value() || !toBridge(request.stage).has_value() ||
        !validRegistrations(request.registrations)) {
        return false;
    }
    return std::ranges::all_of(request.inputs, [](const plugin::SelectedInput &input) {
        return toBridge(input.network).has_value() && validVariant(input.variant);
    });
}

inline auto validTemplate(const backend::TransactionTemplate &transaction) -> bool {
    return std::ranges::all_of(transaction.externalInputs, [](const backend::ExternalInput &input) {
        return validVariant(input.variant) && validRegistrations(input.registrations);
    });
}

// Call only after validVariant() has accepted all public enum values.
inline auto toRust(const plugin::SpendVariant &variant) -> RustSpendVariant {
    RustSpendVariant path;
    path.path_id = variant.pathId.toStdString();
    path.keychain = variant.keychain;
    path.derivation_index = variant.derivationIndex;
    path.display = variant.display.toStdString();
    path.psbt_v2_hex = variant.psbtV2Hex.toStdString();
    path.descriptor = variant.descriptor.toStdString();
    path.sp_spend_key = variant.spSpendKey.toStdString();
    path.satisfaction_wu = variant.satisfactionWu;
    path.absolute_lock = {.kind = *toBridge(variant.absoluteLock.kind),
                          .value = variant.absoluteLock.value};
    path.relative_lock = {.kind = *toBridge(variant.relativeLock.kind),
                          .value = variant.relativeLock.value};
    path.maturity = *toBridge(variant.maturity);
    path.availability = *toBridge(variant.availability);
    for (const auto &key : variant.requiredKeys) {
        path.required_keys.push_back(key.toStdString());
    }
    for (const auto &preimage : variant.requiredPreimages) {
        path.required_preimages.push_back(preimage.toStdString());
    }
    return path;
}

inline auto fromRust(const RustSpendVariant &variant) -> plugin::SpendVariant {
    plugin::SpendVariant path;
    path.pathId = QString::fromStdString(std::string(variant.path_id));
    path.keychain = variant.keychain;
    path.derivationIndex = variant.derivation_index;
    path.display = QString::fromStdString(std::string(variant.display));
    path.psbtV2Hex = QString::fromStdString(std::string(variant.psbt_v2_hex));
    path.descriptor = QString::fromStdString(std::string(variant.descriptor));
    path.spSpendKey = QString::fromStdString(std::string(variant.sp_spend_key));
    for (const auto &key : variant.required_keys) {
        path.requiredKeys.append(QString::fromStdString(std::string(key)));
    }
    for (const auto &preimage : variant.required_preimages) {
        path.requiredPreimages.append(QString::fromStdString(std::string(preimage)));
    }
    path.satisfactionWu = variant.satisfaction_wu;
    path.absoluteLock = {.kind = toPublic<plugin::SpendLockKind>(variant.absolute_lock.kind),
                         .value = variant.absolute_lock.value};
    path.relativeLock = {.kind = toPublic<plugin::SpendLockKind>(variant.relative_lock.kind),
                         .value = variant.relative_lock.value};
    path.maturity = toPublic<plugin::SpendMaturity>(variant.maturity);
    path.availability = toPublic<plugin::SpendAvailability>(variant.availability);
    return path;
}

// Call only after validRegistrations() has accepted all public enum values.
inline auto toRust(const QList<plugin::WalletRegistration> &registrations)
    -> rust::Vec<RustWalletRegistration> {
    rust::Vec<RustWalletRegistration> out;
    for (const auto &wallet : registrations) {
        rust::Vec<RustDeviceRegistration> devices;
        for (const auto &device : wallet.devices) {
            devices.push_back({.fingerprint = device.fingerprint.toStdString(),
                               .route = *toBridge(device.route),
                               .proof = device.proof.toStdString(),
                               .stored = device.stored});
        }
        out.push_back({.descriptor = wallet.descriptor.toStdString(),
                       .alias = wallet.alias.toStdString(),
                       .devices = std::move(devices)});
    }
    return out;
}

inline auto fromRust(const rust::Vec<RustWalletRegistration> &registrations)
    -> QList<plugin::WalletRegistration> {
    QList<plugin::WalletRegistration> out;
    for (const auto &wallet : registrations) {
        QList<plugin::DeviceRegistration> devices;
        for (const auto &device : wallet.devices) {
            devices.append({.fingerprint = QString::fromStdString(std::string(device.fingerprint)),
                            .route = toPublic<plugin::KeyRouteKind>(device.route),
                            .proof = QString::fromStdString(std::string(device.proof)),
                            .stored = device.stored});
        }
        out.append({.descriptor = QString::fromStdString(std::string(wallet.descriptor)),
                    .alias = QString::fromStdString(std::string(wallet.alias)),
                    .devices = devices});
    }
    return out;
}

// Call only after validRequest() has accepted all public enum values.
inline auto selectedInputs(const QList<plugin::SelectedInput> &inputs)
    -> rust::Vec<RustSelectedInput> {
    rust::Vec<RustSelectedInput> out;
    for (const auto &selected : inputs) {
        out.push_back({.input_index = selected.inputIndex,
                       .network = *toBridge(selected.network),
                       .variant = toRust(selected.variant)});
    }
    return out;
}

inline auto spendingCoin(const RustSpendCoin &coin) -> plugin::Coin {
    plugin::Coin out;
    out.outpoint = QString::fromStdString(std::string(coin.outpoint));
    out.accountType = QString::fromStdString(std::string(coin.account_type));
    out.network = toPublic<plugin::Network>(coin.network);
    out.value = coin.value;
    out.height = static_cast<quint32>(coin.height);
    if (coin.has_height) {
        out.confirmationHeight = coin.height;
    }
    out.label = QString::fromStdString(std::string(coin.label));
    out.status = toPublic<plugin::SpendCoinStatus>(coin.status);
    out.spentBy = QString::fromStdString(std::string(coin.spent_by));
    out.spent = coin.status == SpendCoinStatus::Spent || coin.status == SpendCoinStatus::BeingSpent;
    for (const auto &variant : coin.variants) {
        out.variants.append(fromRust(variant));
    }
    return out;
}

inline auto chainTip(const SpendCoinsResult &result) -> std::optional<plugin::ChainTip> {
    if (!result.has_tip) {
        return std::nullopt;
    }
    plugin::ChainTip tip;
    tip.height = result.tip.height;
    tip.hash = QString::fromStdString(std::string(result.tip.hash));
    if (result.tip.has_median_time_past) {
        tip.medianTimePast = result.tip.median_time_past;
    }
    return tip;
}

} // namespace account
