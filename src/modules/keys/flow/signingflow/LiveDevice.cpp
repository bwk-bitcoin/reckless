#include "LiveDevice.h"

#include "host/PluginGuard.h"
#include "i18n/Tr.h"
#include "interfaces/host.h"
#include "interfaces/signer.h"
#include "modules/hwi/HwiSigner.h"

#include <common.h>

namespace keys::flow {

auto sameFingerprint(const QString &left, const QString &right) -> bool {
    return QString::compare(left, right, Qt::CaseInsensitive) == 0;
}

auto liveDevice(const QString &fingerprint) -> std::optional<plugin::SignerEntry> {
    for (const auto &entry : Host::get()->signers()) {
        if (entry.signer != nullptr &&
            sameFingerprint(host::ask(entry.signer, &ISigner::fingerprint), fingerprint)) {
            return entry;
        }
    }
    return std::nullopt;
}

auto liveDeviceById(const QString &instance_id) -> std::optional<plugin::SignerEntry> {
    for (const auto &entry : Host::get()->signers()) {
        if (entry.signer != nullptr && entry.instanceId == instance_id) {
            return entry;
        }
    }
    return std::nullopt;
}

auto outdatedLedger(ISigner *signer) -> QString {
    auto *device = qobject_cast<HwiSigner *>(signer);
    // Only 2.6.0 and later give nonces ahead of any transaction.
    if (device == nullptr || device->state() != plugin::SignerState::Ready ||
        !HwiSigner::provesRegistrationByHmac(device->kind()) || device->cachesNonces()) {
        return {};
    }
    return TR("keys-ledger-app-outdated").arg(device->version());
}

auto outdatedLedger(const QString &fingerprint) -> QString {
    auto device = liveDevice(fingerprint);
    return device.has_value() ? outdatedLedger(device->signer) : QString();
}

} // namespace keys::flow
