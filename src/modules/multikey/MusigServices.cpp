#include "modules/multikey/MusigServices.h"

#include "account/Extensions.h"
#include "account/RequestId.h"
#include "host/PluginGuard.h"
#include "i18n/Tr.h"
#include "interfaces/backend/blockchain.h"
#include "interfaces/backend/settings.h"

#include <QDebug>
#include <QJsonObject>
#include <QThread>

namespace musig {

namespace {

auto toRust(const QString &value) -> rust::String {
    return rust::String(value.toStdString());
}

auto toRustBytes(const QByteArray &bytes) -> rust::Vec<std::uint8_t> {
    rust::Vec<std::uint8_t> out;
    out.reserve(static_cast<std::size_t>(bytes.size()));
    for (auto byte : bytes) {
        out.push_back(static_cast<std::uint8_t>(byte));
    }
    return out;
}

// What `chain`, watching with gap limit `gap_limit`, reports, as the account reads it.
auto chainView(const backend::IBlockchain &chain, quint32 gap_limit) -> ChainView {
    ChainView view{};
    for (const auto &output : chain.ownedOutputs()) {
        view.outputs.push_back(ChainOutput{.outpoint = toRust(output.outpoint),
                                           .amount = output.amount,
                                           .script_pubkey = toRustBytes(output.scriptPubKey),
                                           .descriptor = output.descriptor,
                                           .keychain = output.keychain,
                                           .index = output.index,
                                           .height = output.height.value_or(0),
                                           .coinbase = output.coinbase,
                                           .spent_by = toRust(output.spentBy)});
    }
    for (const auto &used : chain.usedIndexes()) {
        view.used.push_back(ChainUsedIndex{.descriptor = used.descriptor,
                                           .keychain = used.keychain,
                                           .used = used.last.has_value(),
                                           .last = used.last.value_or(0)});
    }
    auto tip = chain.state().tip;
    view.gap_limit = gap_limit;
    view.tip = tip.value_or(0);
    view.has_tip = tip.has_value();
    return view;
}

} // namespace

MusigServices::MusigServices(const QString &account, MusigAccountController *controller)
    : AccountServices(account, controller) {
}

void MusigServices::broadcast(backend::RequestId token, QByteArray transaction) {
    if (!available() || !owner()->startBroadcast(transaction, [this, token](const auto &result) {
            onBroadcastDone(token, result);
        })) {
        emit failed(token, busy());
    }
}

void MusigServices::backup(backend::RequestId token) {
    startBackup(token, [backend = backupBackend()](const MusigAccount &wallet) {
        return wallet.backup_with_backend(backend);
    });
}

auto MusigServices::backupBackend() const -> BackupBackend {
    BackupBackend backend{.module_id = toRust(owner()->blockchainBackend())};
    if (backend.module_id.empty()) {
        return backend;
    }
    backend.plugin_id = toRust(owner()->blockchainBackendPlugin());
    backend.name = toRust(owner()->blockchainBackendName());
    if (m_settings == nullptr) {
        return backend;
    }
    for (const auto &endpoint :
         host::ask(m_settings.data(), &backend::IBackendSettings::settings).endpoints) {
        if (m_backed_up.contains(endpoint.id)) {
            backend.endpoints.push_back(BackupEndpoint{
                .id = toRust(endpoint.id),
                .url = toRust(endpoint.url),
                .verify_certificate = endpoint.verifyCertificate,
            });
        }
    }
    return backend;
}

// The plugin may answer during the call: the request is recorded before it.
void MusigServices::attachSettings(backend::IBackendSettings *settings) {
    if (m_settings != nullptr) {
        disconnect(m_settings, nullptr, this, nullptr);
    }
    m_settings = settings;
    m_backed_up.clear();
    m_presentation_req = 0;
    if (settings == nullptr) {
        return;
    }
    connect(settings, &backend::IService::valueResult, this, &MusigServices::onSettingsValue,
            qontrol::UNIQUE);
    m_presentation_req = account::nextRequestId();
    host::request(settings, &backend::IBackendSettings::value, m_presentation_req,
                  account::extension::ENDPOINT_PRESENTATION, QJsonValue());
}

void MusigServices::onSettingsValue(backend::RequestId request_id, const QJsonValue &payload) {
    if (request_id == 0 || request_id != m_presentation_req) {
        return;
    }
    m_presentation_req = 0;
    auto endpoints = payload.toObject();
    for (auto it = endpoints.constBegin(); it != endpoints.constEnd(); ++it) {
        if (it.value().toObject().value(QStringLiteral("backup")).toBool()) {
            m_backed_up.insert(it.key());
        }
    }
}

void MusigServices::newAddress(backend::RequestId token, QString kind) {
    if (m_chain == nullptr) {
        AccountServices::newAddress(token, kind);
        return;
    }
    auto *wallet = rustAccount();
    if (wallet == nullptr) {
        emit failed(token, busy());
        return;
    }
    auto next = wallet->next_chain_receive(rust::Str(kind.toStdString()));
    if (!next.is_ok) {
        emit failed(token, account::services::toQString(next.error));
        return;
    }
    if (!next.reveal) {
        takeReceive(token, next.index);
        return;
    }
    auto request = account::nextRequestId();
    // Registered before the request: the answer may come during the call.
    m_reveals.insert(request, {.token = token, .index = next.index});
    host::request(m_chain.data(), &backend::IBlockchain::reveal, request, next.descriptor,
                  next.keychain, next.index);
}

void MusigServices::attachChain(backend::IBlockchain *chain, quint32 gap_limit) {
    if (m_chain != nullptr) {
        disconnect(m_chain.data(), nullptr, this, nullptr);
    }
    auto reveals = std::move(m_reveals);
    m_reveals.clear();
    for (const auto &reveal : reveals) {
        emit failed(reveal.token, TR("musig-backend-changed"));
    }
    auto changeReveals = std::move(m_change_reveals);
    m_change_reveals.clear();
    for (const auto &done : changeReveals) {
        done(TR("musig-backend-changed"));
    }
    m_chain = chain;
    m_gap_limit = gap_limit;
    if (chain != nullptr) {
        connect(chain, &backend::IBlockchain::coinsChanged, this, &MusigServices::onChainChanged,
                qontrol::UNIQUE);
        connect(chain, &backend::IBlockchain::stateChanged, this, &MusigServices::onChainChanged,
                qontrol::UNIQUE);
        connect(chain, &backend::IBlockchain::completed, this, &MusigServices::onChainCompleted,
                qontrol::UNIQUE);
        connect(chain, &backend::IService::error, this, &MusigServices::onChainError,
                qontrol::UNIQUE);
        connect(chain, &backend::IBlockchain::broadcastFinished, this,
                &MusigServices::onChainBroadcastFinished, qontrol::UNIQUE);
    }
    feedChain();
}

void MusigServices::feedChain() {
    auto *wallet = rustAccount();
    if (wallet == nullptr) {
        return;
    }
    if (m_chain == nullptr) {
        wallet->clear_chain_view();
        return;
    }
    ChainView view{};
    // One that threw reports nothing: the account keeps the last view it was fed.
    if (host::attempt(m_chain, [&] { view = chainView(*m_chain, m_gap_limit); }).has_value()) {
        return;
    }
    if (!wallet->set_chain_view(std::move(view))) {
        qWarning() << "MusigServices: the account refused what its blockchain backend reports";
    }
}

void MusigServices::revealChange(quint32 descriptor, quint32 keychain, quint32 index,
                                 const std::function<void(const QString &error)> &done) {
    if (m_chain == nullptr) {
        done(TR("musig-no-backend-plugin"));
        return;
    }
    auto request = account::nextRequestId();
    // Registered before the request: the answer may come during the call.
    m_change_reveals.insert(request, done);
    host::request(m_chain.data(), &backend::IBlockchain::reveal, request, descriptor, keychain,
                  index);
}

void MusigServices::takeReceive(backend::RequestId token, quint32 index) {
    auto *wallet = rustAccount();
    if (wallet == nullptr) {
        emit failed(token, busy());
        return;
    }
    startWork(token, QThread::create([this, wallet, token, index] {
                  auto result = wallet->take_chain_receive(index);
                  emit addressFinished(token, result.is_ok,
                                       account::services::toAddress(result.address),
                                       account::services::toQString(result.error));
              }));
}

// ===== Slots =====

void MusigServices::onChainChanged() {
    feedChain();
}

void MusigServices::onChainCompleted(backend::RequestId request_id) {
    if (m_change_reveals.contains(request_id)) {
        m_change_reveals.take(request_id)(QString());
        return;
    }
    if (!m_reveals.contains(request_id)) {
        return;
    }
    auto reveal = m_reveals.take(request_id);
    takeReceive(reveal.token, reveal.index);
}

void MusigServices::onChainError(backend::RequestId request_id, const QString &message) {
    if (m_change_reveals.contains(request_id)) {
        m_change_reveals.take(request_id)(message);
        return;
    }
    if (!m_reveals.contains(request_id)) {
        return;
    }
    emit failed(m_reveals.take(request_id).token, message);
}

void MusigServices::onChainBroadcastFinished([[maybe_unused]] backend::RequestId request_id,
                                             const backend::BroadcastResult &result) {
    if (result.outcome == backend::BroadcastOutcome::Accepted) {
        owner()->recordBroadcast(result.txid);
    }
}

} // namespace musig
