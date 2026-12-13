#pragma once

#include <optional>

#include <QJsonObject>
#include <QList>
#include <QMap>
#include <QObject>
#include <QString>

#include "Common.h"

namespace hashcover {

class PluginStorage;

// A signer of the plugin's mr() wallets. The host's keys are not used: a QR signer
// speaks BIP-377 with the plugin, and a hot key is a mnemonic the plugin keeps.
struct SignerKey {
    enum class Kind : std::uint8_t { Qr, Hot };

    Kind kind = Kind::Qr;
    QString fingerprint;
    QString label;
    plugin::Network network = plugin::Network::Bitcoin;
    // At account_path() of `network`.
    QString xpub;
    // Qr: the BIP-377 capability bits it advertised, and what it said it is.
    quint32 capabilities = 0;
    QString vendor;
    QString model;
    // Qr: the wallets it registered, by account id, each with the proof of registration
    // it handed out, hex, empty when none.
    QMap<QString, QString> registrations;
    // Qr: a nonce cache session it issued (place_nonces()), unused yet, hex.
    QString nonceSession;
    // Hot: the mnemonic, in the plugin's private storage, encrypted by the host.
    QString mnemonic;

    [[nodiscard]] auto hasMusig() const -> bool;
    // Issues SHRINCS keys and signs mr() spends: bits 9 and 10.
    [[nodiscard]] auto signsMr() const -> bool;
    // Issues nonce cache sessions: bit 8.
    [[nodiscard]] auto hasNonceCache() const -> bool;
};

// The plugin's signers, in keys/ of its private storage, one file per key and network.
// GUI thread.
class KeyStore : public QObject {
    Q_OBJECT

public:
    explicit KeyStore(PluginStorage *storage);

    // Reads every key: loaded() once done.
    void load();
    [[nodiscard]] auto isLoaded() const -> bool;
    [[nodiscard]] auto keys(plugin::Network network) const -> QList<SignerKey>;
    [[nodiscard]] auto find(plugin::Network network, const QString &fingerprint) const
        -> std::optional<SignerKey>;
    // Adds or replaces the key of its fingerprint on its network.
    void add(const SignerKey &key);

signals:
    void loaded();
    void changed();
    void failed(QString error);

public slots:
    void onStorageDone(quint64 id, const QString &error, const QJsonObject &answer);

private:
    PluginStorage *m_storage = nullptr;
    QList<SignerKey> m_keys;
    quint64 m_list_id = 0;
    QList<quint64> m_read_ids;
    bool m_loaded = false;
};

} // namespace hashcover
