#include "KeyStore.h"

#include <algorithm>

#include <QJsonArray>
#include <QJsonDocument>

#include <Qontrol>
#include <common.h>

#include "PluginStorage.h"

namespace hashcover {

namespace {

constexpr const char *KEYS_DIR = "keys";
constexpr quint32 MUSIG2 = 1U << 7U;
constexpr quint32 NONCE_CACHE = 1U << 8U;
constexpr quint32 P2MR = 1U << 9U;
constexpr quint32 SHRINCS = 1U << 10U;

auto kindName(SignerKey::Kind kind) -> QString {
    return kind == SignerKey::Kind::Hot ? QStringLiteral("hot") : QStringLiteral("qr");
}

auto toJson(const SignerKey &key) -> QByteArray {
    QJsonObject object{
        {QStringLiteral("kind"), kindName(key.kind)},
        {QStringLiteral("fingerprint"), key.fingerprint},
        {QStringLiteral("label"), key.label},
        {QStringLiteral("network"), networkName(key.network)},
        {QStringLiteral("xpub"), key.xpub},
    };
    if (key.kind == SignerKey::Kind::Hot) {
        object.insert(QStringLiteral("mnemonic"), key.mnemonic);
    } else {
        object.insert(QStringLiteral("capabilities"), static_cast<qint64>(key.capabilities));
        object.insert(QStringLiteral("vendor"), key.vendor);
        object.insert(QStringLiteral("model"), key.model);
        QJsonObject registrations;
        for (auto it = key.registrations.cbegin(); it != key.registrations.cend(); ++it) {
            registrations.insert(it.key(), it.value());
        }
        object.insert(QStringLiteral("registrations"), registrations);
        object.insert(QStringLiteral("nonceSession"), key.nonceSession);
    }
    return QJsonDocument(object).toJson(QJsonDocument::Compact);
}

auto fromJson(const QByteArray &data) -> std::optional<SignerKey> {
    auto object = QJsonDocument::fromJson(data).object();
    SignerKey key;
    key.kind = object.value(QStringLiteral("kind")).toString() == QStringLiteral("hot")
                   ? SignerKey::Kind::Hot
                   : SignerKey::Kind::Qr;
    key.fingerprint = object.value(QStringLiteral("fingerprint")).toString();
    key.label = object.value(QStringLiteral("label")).toString();
    auto network = object.value(QStringLiteral("network")).toString();
    auto known = false;
    for (auto candidate : {plugin::Network::Bitcoin, plugin::Network::Testnet,
                           plugin::Network::Signet, plugin::Network::Regtest}) {
        if (networkName(candidate) == network) {
            key.network = candidate;
            known = true;
        }
    }
    key.xpub = object.value(QStringLiteral("xpub")).toString();
    key.mnemonic = object.value(QStringLiteral("mnemonic")).toString();
    key.capabilities =
        static_cast<quint32>(object.value(QStringLiteral("capabilities")).toInteger());
    key.vendor = object.value(QStringLiteral("vendor")).toString();
    key.model = object.value(QStringLiteral("model")).toString();
    auto registrations = object.value(QStringLiteral("registrations")).toObject();
    for (auto it = registrations.constBegin(); it != registrations.constEnd(); ++it) {
        key.registrations.insert(it.key(), it.value().toString());
    }
    key.nonceSession = object.value(QStringLiteral("nonceSession")).toString();
    if (!known || key.fingerprint.isEmpty() || key.xpub.isEmpty() ||
        (key.kind == SignerKey::Kind::Hot && key.mnemonic.isEmpty())) {
        return std::nullopt;
    }
    return key;
}

auto fileName(const SignerKey &key) -> QString {
    return QStringLiteral("%1/%2-%3.json")
        .arg(QString::fromLatin1(KEYS_DIR), networkName(key.network), key.fingerprint);
}

} // namespace

auto SignerKey::hasMusig() const -> bool {
    return kind == Kind::Hot || (capabilities & MUSIG2) != 0;
}

auto SignerKey::hasNonceCache() const -> bool {
    return kind == Kind::Qr && (capabilities & NONCE_CACHE) != 0;
}

auto SignerKey::signsMr() const -> bool {
    return kind == Kind::Hot || ((capabilities & P2MR) != 0 && (capabilities & SHRINCS) != 0);
}

KeyStore::KeyStore(PluginStorage *storage) : m_storage(storage) {
    connect(m_storage, &PluginStorage::done, this, &KeyStore::onStorageDone, qontrol::UNIQUE);
}

void KeyStore::load() {
    if (m_loaded || m_list_id != 0) {
        return;
    }
    m_list_id = m_storage->list(QString::fromLatin1(KEYS_DIR));
}

auto KeyStore::isLoaded() const -> bool {
    return m_loaded;
}

auto KeyStore::keys(plugin::Network network) const -> QList<SignerKey> {
    QList<SignerKey> keys;
    for (const auto &key : m_keys) {
        if (key.network == network) {
            keys.append(key);
        }
    }
    return keys;
}

auto KeyStore::find(plugin::Network network, const QString &fingerprint) const
    -> std::optional<SignerKey> {
    for (const auto &key : m_keys) {
        if (key.network == network && key.fingerprint == fingerprint) {
            return key;
        }
    }
    return std::nullopt;
}

void KeyStore::add(const SignerKey &key) {
    auto known = std::ranges::find_if(m_keys, [&key](const SignerKey &other) {
        return other.network == key.network && other.fingerprint == key.fingerprint;
    });
    if (known != m_keys.end()) {
        *known = key;
    } else {
        m_keys.append(key);
    }
    m_storage->mkdir(QString::fromLatin1(KEYS_DIR));
    m_storage->write(fileName(key), toJson(key));
    emit changed();
}

void KeyStore::onStorageDone(quint64 id, const QString &error, const QJsonObject &answer) {
    if (id == m_list_id) {
        m_list_id = 0;
        // No keys/ yet: no key.
        for (const auto &entry : answer.value(QStringLiteral("entries")).toArray()) {
            auto path = entry.toObject().value(QStringLiteral("path")).toString();
            auto name = path.section('/', -1);
            if (name.endsWith(QStringLiteral(".json"))) {
                m_read_ids.append(m_storage->read(
                    QStringLiteral("%1/%2").arg(QString::fromLatin1(KEYS_DIR), name)));
            }
        }
        if (m_read_ids.isEmpty()) {
            m_loaded = true;
            emit loaded();
        }
        return;
    }
    if (!m_read_ids.removeOne(id)) {
        return;
    }
    if (!error.isEmpty()) {
        emit failed(error);
    } else {
        auto data =
            QByteArray::fromBase64(answer.value(QStringLiteral("data")).toString().toLatin1());
        if (auto key = fromJson(data); key.has_value()) {
            m_keys.append(*key);
        }
    }
    if (m_read_ids.isEmpty()) {
        m_loaded = true;
        emit loaded();
    }
}

} // namespace hashcover
