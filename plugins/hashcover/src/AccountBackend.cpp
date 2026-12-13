#include "AccountBackend.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QThread>

#include <Qontrol>
#include <common.h>

#include "PluginStorage.h"

namespace hashcover {

namespace {

constexpr int POLL_MS = 1000;

auto toRustFiles(const QList<StoreFile> &files) -> rust::Vec<StoreFile> {
    rust::Vec<StoreFile> out;
    for (const auto &file : files) {
        out.push_back(file);
    }
    return out;
}

} // namespace

auto recordToJson(const AccountRecord &record) -> QByteArray {
    QJsonObject object{{QStringLiteral("id"), record.id},
                       {QStringLiteral("name"), record.name},
                       {QStringLiteral("network"), networkName(record.network)},
                       {QStringLiteral("descriptor"), record.descriptor},
                       {QStringLiteral("electrum"), record.electrum}};
    return QJsonDocument(object).toJson(QJsonDocument::Indented);
}

auto recordFromJson(const QByteArray &data) -> std::optional<AccountRecord> {
    auto object = QJsonDocument::fromJson(data).object();
    AccountRecord record{.id = object.value(QStringLiteral("id")).toString(),
                         .name = object.value(QStringLiteral("name")).toString(),
                         .descriptor = object.value(QStringLiteral("descriptor")).toString(),
                         .electrum = object.value(QStringLiteral("electrum")).toString()};
    auto network = object.value(QStringLiteral("network")).toString();
    auto known = false;
    for (auto candidate : {plugin::Network::Bitcoin, plugin::Network::Testnet,
                           plugin::Network::Signet, plugin::Network::Regtest}) {
        if (networkName(candidate) == network) {
            record.network = candidate;
            known = true;
        }
    }
    if (!known || record.id.isEmpty() || record.descriptor.isEmpty()) {
        return std::nullopt;
    }
    return record;
}

AccountBackend::AccountBackend(AccountRecord record, PluginStorage *storage)
    : m_record(std::move(record)),
      m_storage(storage) {
    m_poll.setInterval(POLL_MS);
    connect(&m_poll, &QTimer::timeout, this, &AccountBackend::onPoll, qontrol::UNIQUE);
    connect(m_storage, &PluginStorage::done, this, &AccountBackend::onStorageDone, qontrol::UNIQUE);
    connect(this, &AccountBackend::accountReady, this, &AccountBackend::onAccountReady,
            qontrol::UNIQUE);
    connect(this, &AccountBackend::broadcastDone, this, &AccountBackend::onBroadcastDone,
            qontrol::UNIQUE);
    connect(this, &AccountBackend::closeDone, this, &AccountBackend::onCloseDone, qontrol::UNIQUE);
}

AccountBackend::~AccountBackend() {
    if (m_worker != nullptr) {
        m_worker->wait();
    }
}

auto AccountBackend::record() const -> const AccountRecord & {
    return m_record;
}

auto AccountBackend::isOpen() const -> bool {
    return m_account.has_value();
}

auto AccountBackend::balance() const -> Balance {
    if (!m_account.has_value()) {
        return {};
    }
    return (*m_account)->balance();
}

auto AccountBackend::coins() const -> QList<CoinRow> {
    QList<CoinRow> out;
    if (m_account.has_value()) {
        for (const auto &coin : (*m_account)->coins()) {
            out.append(coin);
        }
    }
    return out;
}

auto AccountBackend::spendPaths() const -> QList<ReviewPath> {
    QList<ReviewPath> out;
    if (m_account.has_value()) {
        for (const auto &path : (*m_account)->spend_paths()) {
            out.append(path);
        }
    }
    return out;
}

auto AccountBackend::pendingIssuances() const -> QList<ShrincsRequest> {
    QList<ShrincsRequest> out;
    if (m_account.has_value()) {
        for (const auto &request : (*m_account)->shrincs_requests()) {
            out.append(request);
        }
    }
    return out;
}

void AccountBackend::open() {
    m_list_id = m_storage->list(accountDir());
}

auto AccountBackend::acceptShrincsKeys(const ShrincsRequest &request, const QStringList &keys)
    -> QString {
    if (!m_account.has_value()) {
        return TR("account-not-open");
    }
    rust::Vec<rust::String> hex;
    for (const auto &key : keys) {
        hex.push_back(toRust(key));
    }
    auto error = toQString((*m_account)
                               ->accept_shrincs_keys(request, rust::Slice<const rust::String>(
                                                                  hex.data(), hex.size())));
    writeChangedFiles();
    emit issuanceChanged();
    emit changed();
    return error;
}

auto AccountBackend::newReceiveAddress() -> ReceiveAddress {
    if (!m_account.has_value()) {
        return {.is_ok = false, .error = toRust(TR("account-not-open"))};
    }
    auto address = (*m_account)->new_receive_address();
    writeChangedFiles();
    return address;
}

auto AccountBackend::prepareSpend(const QString &address, quint64 amount, quint64 feerate_msat,
                                  int path) -> Spend {
    if (!m_account.has_value()) {
        return {.is_ok = false, .error = toRust(TR("account-not-open"))};
    }
    return (*m_account)->prepare_spend(toRust(address), amount, feerate_msat, path);
}

void AccountBackend::finalizeAndSend(const QString &psbt) {
    if (m_worker != nullptr || !m_account.has_value()) {
        emit spendFailed(TR("spend-busy"));
        return;
    }
    auto signedPsbt = toRust(psbt);
    m_worker = QThread::create([this, signedPsbt]() {
        auto result = (*m_account)->finalize_and_broadcast(signedPsbt);
        emit broadcastDone(result.is_ok, result.incomplete, toQString(result.txid),
                           toQString(result.error));
    });
    connect(m_worker, &QThread::finished, m_worker, &QObject::deleteLater, qontrol::UNIQUE);
    m_worker->start();
}

void AccountBackend::close() {
    m_closing = true;
    m_poll.stop();
    if (!m_account.has_value() || m_worker != nullptr) {
        emit closed(QString());
        return;
    }
    m_worker = QThread::create([this]() { emit closeDone(toQString((*m_account)->close())); });
    connect(m_worker, &QThread::finished, m_worker, &QObject::deleteLater, qontrol::UNIQUE);
    m_worker->start();
}

auto AccountBackend::accountDir() const -> QString {
    return QStringLiteral("%1/%2").arg(QString::fromLatin1(ACCOUNTS_DIR), m_record.id);
}

void AccountBackend::openAccount() {
    AccountConfig config{.id = toRust(m_record.id),
                         .network = toRust(m_record.network),
                         .descriptor = toRust(m_record.descriptor),
                         .electrum = toRust(m_record.electrum)};
    auto files = toRustFiles(m_files);
    m_files.clear();
    m_worker = QThread::create([this, config, files]() {
        m_opening = open_account(config, rust::Slice<const StoreFile>(files.data(), files.size()));
        emit accountReady();
    });
    connect(m_worker, &QThread::finished, m_worker, &QObject::deleteLater, qontrol::UNIQUE);
    m_worker->start();
}

void AccountBackend::writeChangedFiles() {
    if (!m_account.has_value()) {
        return;
    }
    for (const auto &file : (*m_account)->changed_files()) {
        QByteArray data(reinterpret_cast<const char *>(file.data.data()),
                        static_cast<qsizetype>(file.data.size()));
        m_storage->write(accountDir() + QStringLiteral("/") + toQString(file.name), data);
    }
}

// ===== Slots =====

void AccountBackend::onStorageDone(quint64 id, const QString &error, const QJsonObject &answer) {
    if (id == m_list_id) {
        m_list_id = 0;
        if (!error.isEmpty()) {
            emit failed(TR("storage-error").arg(error));
            return;
        }
        for (const auto &entry : answer.value(QStringLiteral("entries")).toArray()) {
            auto name = entry.toObject().value(QStringLiteral("name")).toString();
            if (name.isEmpty()) {
                name = entry.toObject().value(QStringLiteral("path")).toString().section('/', -1);
            }
            if (name != QString::fromLatin1(CONFIG_FILE)) {
                m_read_ids.append(m_storage->read(accountDir() + QStringLiteral("/") + name));
                m_files.append({.name = toRust(name)});
            }
        }
        if (m_read_ids.isEmpty()) {
            openAccount();
        }
        return;
    }
    auto index = m_read_ids.indexOf(id);
    if (index < 0) {
        return;
    }
    if (!error.isEmpty()) {
        m_read_ids.clear();
        m_files.clear();
        emit failed(TR("storage-error").arg(error));
        return;
    }
    auto data = QByteArray::fromBase64(answer.value(QStringLiteral("data")).toString().toLatin1());
    rust::Vec<std::uint8_t> bytes;
    for (auto byte : data) {
        bytes.push_back(static_cast<std::uint8_t>(byte));
    }
    m_files[index].data = std::move(bytes);
    m_read_ids[index] = 0;
    if (std::ranges::all_of(m_read_ids, [](quint64 read) { return read == 0; })) {
        m_read_ids.clear();
        openAccount();
    }
}

void AccountBackend::onAccountReady() {
    m_worker = nullptr;
    auto account = std::move(m_opening);
    m_opening.reset();
    if (!account.has_value() || !(*account)->is_ok()) {
        emit failed(account.has_value() ? toQString((*account)->error()) : QString());
        return;
    }
    m_account = std::move(account);
    writeChangedFiles();
    m_poll.start();
    emit opened();
    emit changed();
}

void AccountBackend::onPoll() {
    if (!m_account.has_value()) {
        return;
    }
    auto changedCoins = false;
    for (const auto &event : (*m_account)->poll()) {
        switch (event.kind) {
        case EventKind::CoinsChanged:
            changedCoins = true;
            break;
        case EventKind::KeysNeeded:
            emit issuanceChanged();
            break;
        case EventKind::Connected:
            emit connectionChanged(true, toQString(event.message));
            break;
        case EventKind::Disconnected:
            emit connectionChanged(false, QString());
            break;
        case EventKind::Error:
            emit connectionChanged(false, toQString(event.message));
            break;
        }
    }
    writeChangedFiles();
    if (changedCoins) {
        emit changed();
    }
}

void AccountBackend::onBroadcastDone(bool ok, bool incomplete, const QString &txid,
                                     const QString &error) {
    m_worker = nullptr;
    writeChangedFiles();
    if (ok) {
        emit sent(txid);
        emit changed();
    } else if (incomplete) {
        emit spendFailed(TR("spend-incomplete").arg(error));
    } else {
        emit spendFailed(error);
    }
}

void AccountBackend::onCloseDone(const QString &error) {
    m_worker = nullptr;
    writeChangedFiles();
    m_account.reset();
    emit closed(error);
}

} // namespace hashcover
