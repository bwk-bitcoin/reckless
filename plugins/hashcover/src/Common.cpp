#include "Common.h"

namespace hashcover {

auto nextReqId() -> ReqId {
    static ReqId reqId = 0;
    ++reqId;
    if (reqId == 0) {
        ++reqId;
    }
    return reqId;
}

auto toRust(plugin::Network network) -> Network {
    switch (network) {
    case plugin::Network::Bitcoin:
        return Network::Bitcoin;
    case plugin::Network::Testnet:
        return Network::Testnet;
    case plugin::Network::Signet:
        return Network::Signet;
    case plugin::Network::Regtest:
        return Network::Regtest;
    }
    return Network::Bitcoin;
}

auto fromRust(Network network) -> plugin::Network {
    switch (network) {
    case Network::Bitcoin:
        return plugin::Network::Bitcoin;
    case Network::Testnet:
        return plugin::Network::Testnet;
    case Network::Signet:
        return plugin::Network::Signet;
    case Network::Regtest:
        return plugin::Network::Regtest;
    }
    return plugin::Network::Bitcoin;
}

auto networkName(plugin::Network network) -> QString {
    switch (network) {
    case plugin::Network::Bitcoin:
        return QStringLiteral("bitcoin");
    case plugin::Network::Testnet:
        return QStringLiteral("testnet");
    case plugin::Network::Signet:
        return QStringLiteral("signet");
    case plugin::Network::Regtest:
        return QStringLiteral("regtest");
    }
    return {};
}

auto toQString(const rust::String &text) -> QString {
    return QString::fromUtf8(text.data(), static_cast<qsizetype>(text.size()));
}

auto toRust(const QString &text) -> rust::String {
    return {text.toStdString()};
}

auto backupLabel(Backup backup) -> QString {
    switch (backup) {
    case Backup::None:
        return {};
    case Backup::MusigFails:
        return TR("backup-musig-fails");
    case Backup::Secp256k1Broken:
        return TR("backup-secp256k1-broken");
    case Backup::Both:
        return TR("backup-both");
    }
    return {};
}

auto formatBtc(quint64 sats) -> QString {
    return TR("btc-amount").arg(QString::number(static_cast<double>(sats) / 1e8, 'f', 8));
}

} // namespace hashcover
