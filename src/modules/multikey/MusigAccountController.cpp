#include "modules/multikey/MusigAccountController.h"

#include "AppController.h"
#include "account/AccountShell.h"
#include "account/InterfaceEnums.h"
#include "account/Services.h"
#include "account/Spending.h"
#include "account/services/Conversions.h"
#include "account/services/ServiceContext.h"
#include "account/views/Send.h"
#include "catalog/feedback/MessageModal.h"
#include "host/PluginGuard.h"
#include "host/PluginRegistry.h"
#include "i18n/Tr.h"
#include "interfaces/host.h"
#include "interfaces/keys.h"
#include "interfaces/signer.h"
#include "metatypes.h"
#include "modules/keys/KeysModule.h"
#include "modules/multikey/MusigAccountWidget.h"
#include "modules/multikey/MusigModule.h"
#include "modules/multikey/MusigServices.h"
#include "modules/multikey/SavedPsbts.h"
#include "modules/multikey/SettingsExtras.h"
#include "modules/multikey/SigningSection.h"
#include "views/BackendErrors.h"
#include "views/utils.h"

#include <QDebug>
#include <QThread>
#include <algorithm>
#include <common.h>
#include <memory>
#include <string>
#include <utility>
#include <variant>

namespace {

auto toQString(const rust::String &value) -> QString {
    return QString::fromUtf8(value.data(), static_cast<qsizetype>(value.size()));
}

auto failedImport(const QString &error) -> SavedPsbtImport {
    SavedPsbtImport result{};
    result.error = rust::String(error.toStdString());
    return result;
}

auto pathSlice(const rust::Vec<MusigCoinPath> &paths) -> rust::Slice<const MusigCoinPath> {
    return {paths.data(), paths.size()};
}

auto takesEveryKey(const MusigSpendLeaf &leaf) -> bool {
    return leaf.threshold >= leaf.fingerprints.size();
}

} // namespace

// The widget owns the controller: deleting it on stopped() frees both.
MusigAccountController::MusigAccountController(const QString &account, MusigAccountWidget *widget)
    : AccountLifecycle(widget),
      m_widget(widget),
      // Before the account loads, so its services follow the load.
      m_services(new musig::MusigServices(account, this)) {
    init(account);
}

MusigAccountController::~MusigAccountController() = default;

void MusigAccountController::init(const QString &account) {
    if (m_init) {
        return;
    }

    m_init = true;
    connect(m_reconnect, &account::ElectrumReconnect::reconnect, this,
            &MusigAccountController::onElectrumReconnect, qontrol::UNIQUE);
    connect(m_reconnect, &account::ElectrumReconnect::gaveUp, this,
            &MusigAccountController::onElectrumGaveUp, qontrol::UNIQUE);
    // The end of a signing round lets a refuted server be disconnected.
    connect(this, &MusigAccountController::roundChanged, this, &AccountLifecycle::stopRefuted,
            static_cast<Qt::ConnectionType>(Qt::QueuedConnection | Qt::UniqueConnection));
    connect(this, &AccountLifecycle::settingsIdle, this, &MusigAccountController::onSettingsIdle,
            qontrol::UNIQUE);
    auto *registry = AppController::get()->pluginRegistry();
    if (registry != nullptr) {
        connect(registry, &PluginRegistry::enabledPluginsChanged, this,
                &MusigAccountController::onEnabledPluginsChanged, qontrol::UNIQUE);
    }

    // Notifications come from a blocking recv() on a dedicated thread.
    connect(this, &MusigAccountController::notificationReceived, this,
            &MusigAccountController::onNotificationReceived, qontrol::UNIQUE);
    connect(this, &MusigAccountController::coinsPolled, this,
            &MusigAccountController::onCoinsPolled, qontrol::UNIQUE);
    loadAccount(account);
}

void MusigAccountController::loadAccount(const QString &name) {
    m_loading_account = std::make_shared<std::optional<rust::Box<MusigAccount>>>();
    auto *worker = accountLoadWorker(name, m_loading_account, ::new_musig_account_offline);
    connect(worker, &QThread::finished, this, &MusigAccountController::onAccountLoaded,
            qontrol::UNIQUE);
    startWorker(worker);
}

void MusigAccountController::onAccountLoaded() {
    auto error = installLoadedConfig();
    if (hasAccountMetadata()) {
        m_blockchain_backend = toQString(accountConfig().get_blockchain_backend());
        m_backend_plugin = toQString(accountConfig().get_blockchain_backend_plugin());
        m_allow_locked_paths = accountConfig().get_allow_locked_paths();
        m_allow_coin_paths = accountConfig().get_allow_coin_paths();
    }
    m_account = std::move(*m_loading_account);
    m_loading_account = nullptr;
    auto failure = configFailure();
    if (m_account.has_value() && !m_account.value()->is_ok()) {
        failure = m_account.value()->load_failure();
        auto message = m_account.value()->get_error();
        error = QString::fromUtf8(message.data(), message.size());
    }
    if (endpointsStopping()) {
        finishAccountLoad(error);
        stop();
        return;
    }
    if (m_account.has_value() && m_account.value()->is_ok()) {
        setAccountDescriptor(m_account.value()->descriptor());
        listenNotifications();
    }
    // Loaded first: the account supplies its services from here on.
    finishAccountLoad(error);
    if ((m_widget != nullptr || m_panels_requested) && hasAccountMetadata()) {
        loadPanels();
        pollCoins();
    }
    if (!error.isEmpty()) {
        reportEndpointFailure(Endpoint::Electrum, rust::String(error.toStdString()),
                              BackendErrorKind::Other);
    } else {
        probeChosenElectrum();
    }
    // Last: the controller may be gone once the window closes.
    if (m_widget != nullptr && failure != AccountLoadFailure::None) {
        warnLoadFailure(failure);
    }
}

void MusigAccountController::listenNotifications() {
    auto receiver = m_account.value()->take_receiver();
    m_notif_thread =
        QThread::create([this, recv = std::move(receiver), generation = ++m_notif_generation]() {
            while (true) {
                auto poll = recv->recv();
                if (!poll->is_some()) {
                    break;
                }
                emit notificationReceived(generation, poll->get_notification());
            }
        });
    m_notif_thread->start();
}

void MusigAccountController::loadPanels() {
    m_panels_requested = true;
    // The account supplies its services once loaded.
    if (shell() == nullptr || accountLoading() || !hasAccountMetadata() || !assembleServices()) {
        return;
    }
    if (shell()->screen(QStringLiteral("settings")) == std::nullopt) {
        shell()->openSettings(settingsExtras(), true);
    }
    // No funds without a blockchain: Settings names the missing backend.
    if (blockchainBackendMissing()) {
        shell()->showPanel(QStringLiteral("settings"));
        return;
    }
    if (shell()->fundsOpen() || !m_account.has_value() || !m_account.value()->is_ok()) {
        return;
    }
    // The views open on the account's funds, not on an empty read.
    if (!m_services->fundsKnown()) {
        connect(m_services, &account::ServiceContext::fundsAnswered, this,
                &MusigAccountController::onFundsAnswered, qontrol::UNIQUE);
        return;
    }
    auto services = shell()->services();
    auto *send = shell()->openFunds(new musig::SigningSection(this, services), module());
    connect(this, &MusigAccountController::savedPsbtWarningChanged, send,
            &account::view::Send::onSavedWarningChanged, qontrol::UNIQUE);
    shell()->insertPanel(new qontrol::Panel(new musig::SavedPsbts(this, services), "psbt"));
}

auto MusigAccountController::assembleServices() -> bool {
    if (shell()->services().blockchain != nullptr) {
        return true;
    }
    auto request = serviceRequest();
    if (!shell()->assemble(request)) {
        return false;
    }
    auto *const *chain = std::get_if<IModule *>(&request.blockchain);
    m_chain_module = chain != nullptr && *chain != module() ? *chain : nullptr;
    // The account crafts from the plugin's blockchain, or from its Electrum scanner.
    m_services->attachChain(blockchainBackendService(),
                            request.watch.has_value() ? request.watch->gapLimit : 0);
    m_services->attachSettings(m_chain_module != nullptr ? shell()->services().settings : nullptr);
    emit blockchainBackendChanged();
    return true;
}

auto MusigAccountController::serviceRequest() -> host::AssemblyRequest {
    auto request = account::moduleServices(module(), m_services->account(),
                                           account::services::toNetwork(network()));
    if (m_blockchain_backend.isEmpty()) {
        return request;
    }
    auto *chain = backendModule();
    auto watch = accountWatch();
    if (chain == nullptr || !watch.has_value()) {
        request.blockchain = host::Unsupported{};
        request.settings = host::Unsupported{};
        return request;
    }
    request.blockchain = chain;
    // Settings shows the endpoints of the backend chosen, never Electrum's.
    request.settings = host::IfSupplied{chain};
    request.watch = watch;
    return request;
}

auto MusigAccountController::backendModule() const -> IModule * {
    auto *registry = AppController::get()->pluginRegistry();
    if (m_blockchain_backend.isEmpty() || registry == nullptr) {
        return nullptr;
    }
    for (const auto &backend : registry->blockchainBackends()) {
        if (backend.moduleId == m_blockchain_backend) {
            return backend.module;
        }
    }
    return nullptr;
}

// A created account records its creation time, a restored one its backup's birthday height
// alone. The height a created one also records is its Electrum server's word: its time,
// checked against the backend's own blocks, comes first.
auto MusigAccountController::accountWatch() const -> std::optional<backend::AccountWatch> {
    auto canonical = ::validate_musig_descriptor(accountDescriptor());
    if (!canonical.is_ok) {
        qWarning() << "MusigAccountController: no descriptor to watch:"
                   << toQString(canonical.error);
        return std::nullopt;
    }
    backend::AccountWatch watch{.descriptors = {toQString(canonical.descriptor)}};
    auto birthday = accountConfig().get_birthday_time();
    if (birthday != 0) {
        watch.birthdayTime = static_cast<qint64>(birthday);
    } else if (birthdayHeight() != 0) {
        watch.birthdayHeight = birthdayHeight();
    }
    return watch;
}

void MusigAccountController::reassemble() {
    m_services->attachChain(nullptr, 0);
    m_services->attachSettings(nullptr);
    shell()->release();
    loadPanels();
}

void MusigAccountController::setShell(account::AccountShell *shell) {
    m_shell = shell;
}

auto MusigAccountController::shell() const -> account::AccountShell * {
    return m_shell;
}

void MusigAccountController::onFundsAnswered() {
    loadPanels();
}

void MusigAccountController::onEnabledPluginsChanged() {
    if (m_blockchain_backend.isEmpty() || !m_panels_requested || shell() == nullptr || m_stopping ||
        m_stop_requested || endpointsStopping() || accountDeletionPending()) {
        return;
    }
    // Retired with its plugin, or the chosen backend came or went.
    if (shell()->services().blockchain == nullptr || backendModule() != m_chain_module) {
        reassemble();
    }
}

auto MusigAccountController::screen(const QString &screen) const
    -> std::optional<qontrol::Screen *> {
    if (shell() == nullptr) {
        return std::nullopt;
    }
    return shell()->screen(screen);
}

auto MusigAccountController::getAccount() -> std::optional<rust::Box<MusigAccount>> & {
    return m_account;
}

auto MusigAccountController::newAddress() -> QString {
    if (m_account.has_value() && !accountDeletionPending() && !endpointsStopping()) {
        return toQString(m_account.value()->new_addr());
    }
    return {};
}

auto MusigAccountController::network() -> Network {
    return accountConfig().get_network();
}

auto MusigAccountController::backupDescription() -> backend::BackupDescription {
    return account::services::multikeyBackupDescription();
}

auto MusigAccountController::getDescriptor() -> rust::String {
    return accountDescriptor();
}

auto MusigAccountController::cosignerFingerprints() -> QStringList {
    QStringList out;
    if (!hasAccountMetadata()) {
        return out;
    }
    for (const auto &fingerprint : ::musig_descriptor_fingerprints(getDescriptor())) {
        out.append(QString::fromStdString(std::string(fingerprint)));
    }
    return out;
}

void MusigAccountController::nameAbsentKeys(QHash<QString, KeyEntry> &entries) {
    for (const auto &fingerprint : cosignerFingerprints()) {
        if (entries.contains(fingerprint.toLower())) {
            continue;
        }
        auto key = fingerprint.toStdString();
        auto name = toQString(::saved_key_name(network(), rust::Str(key)));
        if (!name.isEmpty()) {
            entries.insert(fingerprint.toLower(), {.fingerprint = fingerprint, .alias = name});
        }
    }
}

auto MusigAccountController::endpoints() -> QList<Endpoint> {
    return {Endpoint::Electrum};
}

auto MusigAccountController::endpointUrl([[maybe_unused]] Endpoint endpoint) -> QString {
    return electrumUrl();
}

auto MusigAccountController::verifiesCertificate() const -> bool {
    return savedEndpointVerify();
}

auto MusigAccountController::isEndpointRunning(Endpoint endpoint) const -> bool {
    return endpoint == Endpoint::Electrum && m_electrum_state == ElectrumState::Connected;
}

auto MusigAccountController::endpointChangeRefusal() const -> QString {
    if (!m_sign_reqs.empty() || m_resetting || m_finalizing || m_broadcast_pending) {
        return TR("account-signing-busy");
    }
    // The backend choice and the endpoints are saved in the same config file.
    if (m_backend_saving) {
        return TR("musig-backend-saving");
    }
    return {};
}

auto MusigAccountController::electrumState() const -> ElectrumState {
    if (endpointsStopping()) {
        return ElectrumState::Disconnecting;
    }
    if (accountLoading()) {
        return ElectrumState::Connecting;
    }
    // A settings test or save changes no connection.
    if (endpointOperationsBusy() && !settingsBusy()) {
        return m_endpoint_connect ? ElectrumState::Connecting : ElectrumState::Disconnecting;
    }
    return m_electrum_state;
}

auto MusigAccountController::module() -> IModule * {
    return MusigModule::get();
}

auto MusigAccountController::settingsExtras() -> QWidget * {
    return new musig::SettingsExtras(this);
}

auto MusigAccountController::blockchainBackend() const -> QString {
    return m_blockchain_backend;
}

auto MusigAccountController::birthdayHeight() const -> quint32 {
    return accountConfig().get_birthday_height();
}

auto MusigAccountController::pathNames() const -> QStringList {
    QStringList names;
    for (const auto &name : accountConfig().get_path_names()) {
        names.append(toQString(name));
    }
    return names;
}

auto MusigAccountController::pathNames(const rust::Vec<MusigSpendLeaf> &leaves) const
    -> QStringList {
    auto paths = pathNames();
    if (paths.isEmpty()) {
        return {};
    }
    QStringList names;
    auto descriptor = accountConfig().get_descriptor();
    for (auto index :
         ::spend_path_indexes(rust::Str(descriptor),
                              rust::Slice<const MusigSpendLeaf>(leaves.data(), leaves.size()))) {
        names.append(paths.value(index));
    }
    return names;
}

auto MusigAccountController::blockchainBackendMissing() const -> bool {
    return !m_blockchain_backend.isEmpty() && m_chain_module == nullptr;
}

auto MusigAccountController::lockedPathsAllowed() const -> bool {
    return m_allow_locked_paths;
}

void MusigAccountController::allowLockedPaths(bool allowed) {
    saveSetting(&::save_allow_locked_paths, m_allow_locked_paths, allowed,
                &MusigAccountController::lockedPathsSaved);
}

auto MusigAccountController::coinPathsAllowed() const -> bool {
    return m_allow_coin_paths;
}

void MusigAccountController::allowCoinPaths(bool allowed) {
    saveSetting(&::save_allow_coin_paths, m_allow_coin_paths, allowed,
                &MusigAccountController::coinPathsSaved);
}

void MusigAccountController::saveSetting(bool (*save)(rust::String, bool), bool &setting,
                                         bool allowed,
                                         void (MusigAccountController::*answer)(QString)) {
    if (!m_account.has_value() || m_stopping || m_stop_requested || endpointsStopping() ||
        accountDeletionPending()) {
        emit(this->*answer)(TR("account-busy"));
        return;
    }
    auto saved = std::make_shared<bool>(false);
    enqueueStorage([save, account = m_services->account().toStdString(), allowed,
                    saved] { *saved = save(rust::String(account), allowed); },
                   [this, &setting, allowed, saved, answer] {
                       if (*saved) {
                           setting = allowed;
                       }
                       emit(this->*answer)(*saved ? QString()
                                                  : TR("musig-locked-paths-save-failed"));
                   });
}

void MusigAccountController::chooseBlockchainBackend(const QString &module_id) {
    if (module_id == m_blockchain_backend) {
        return;
    }
    // The panels are rebuilt over the new services: nothing they run may be under way.
    if (m_backend_saving || !m_account.has_value() || m_endpoint_busy || settingsBusy() ||
        m_stopping || m_stop_requested || endpointsStopping() || accountDeletionPending() ||
        !endpointChangeRefusal().isEmpty()) {
        emit blockchainBackendFailed(TR("musig-backend-busy"));
        return;
    }
    m_backend_saving = true;
    auto pluginId = pluginOf(module_id);
    auto saved = std::make_shared<bool>(false);
    enqueueStorage(
        [account = m_services->account().toStdString(), id = module_id.toStdString(),
         plugin = pluginId.toStdString(), saved] {
            *saved = ::save_blockchain_backend(rust::String(account), rust::String(id),
                                               rust::String(plugin));
        },
        [this, module_id, pluginId, saved] {
            m_backend_saving = false;
            if (!*saved) {
                emit blockchainBackendFailed(TR("musig-backend-save-failed"));
                return;
            }
            m_blockchain_backend = module_id;
            m_backend_plugin = pluginId;
            reassemble();
            followBlockchainBackend();
        });
}

void MusigAccountController::followBlockchainBackend() {
    if (!m_blockchain_backend.isEmpty()) {
        m_reconnect->stopped();
        m_reconnect_pending = false;
        if (m_electrum_state != ElectrumState::Disconnected) {
            changeEndpoint(0, Endpoint::Electrum, false);
        }
        return;
    }
    probeChosenElectrum();
}

void MusigAccountController::probeChosenElectrum() {
    if (m_widget == nullptr || !m_blockchain_backend.isEmpty() ||
        m_electrum_state != ElectrumState::Disconnected || endpointOperationsBusy() ||
        electrumUrl().isEmpty()) {
        return;
    }
    m_endpoint_connect = true;
    probeElectrum(false);
}

auto MusigAccountController::blockchainBackendService() const -> backend::IBlockchain * {
    if (m_chain_module == nullptr || shell() == nullptr) {
        return nullptr;
    }
    return shell()->services().blockchain;
}

auto MusigAccountController::blockchainBackendName() const -> QString {
    auto *registry = AppController::get()->pluginRegistry();
    if (registry == nullptr) {
        return m_blockchain_backend;
    }
    for (const auto &backend : registry->blockchainBackends()) {
        if (backend.moduleId == m_blockchain_backend) {
            return backend.name;
        }
    }
    return m_backend_plugin.isEmpty() ? m_blockchain_backend
                                      : registry->pluginName(m_backend_plugin);
}

// An account saved before the plugin's id was finds it while the plugin is on.
auto MusigAccountController::blockchainBackendPlugin() const -> QString {
    return m_backend_plugin.isEmpty() ? pluginOf(m_blockchain_backend) : m_backend_plugin;
}

auto MusigAccountController::pluginOf(const QString &module_id) -> QString {
    auto *registry = AppController::get()->pluginRegistry();
    if (registry == nullptr) {
        return {};
    }
    for (const auto &backend : registry->blockchainBackends()) {
        if (backend.moduleId == module_id) {
            return backend.pluginId;
        }
    }
    return {};
}

auto MusigAccountController::services() const -> account::ServiceContext * {
    return m_services;
}

void MusigAccountController::startWorker(QThread *worker) {
    if (m_stopping || endpointsStopping() || accountDeletionPending()) {
        worker->deleteLater();
        return;
    }
    startAcceptedWorker(worker);
}

void MusigAccountController::startAcceptedWorker(QThread *worker) {
    m_workers.append(worker);
    connect(worker, &QThread::finished, this, &MusigAccountController::onWorkerFinished,
            qontrol::UNIQUE);
    worker->start();
}

auto MusigAccountController::electrumUrl() -> QString {
    return savedEndpointUrl(Endpoint::Electrum);
}

auto MusigAccountController::roundStatus() const -> MusigRoundStatus {
    MusigRoundStatus status;
    status.is_ok = false;
    status.round = MusigRound::NotMusig;
    if (!m_account.has_value()) {
        status.error = rust::String(TR("account-not-initialized").toStdString());
        return status;
    }
    if (m_psbt_v2_hex.isEmpty()) {
        status.error = rust::String(TR("musig-no-transaction").toStdString());
        return status;
    }
    std::string psbt = m_psbt_v2_hex.toStdString();
    return m_account.value()->round_status(rust::Str(psbt));
}

auto MusigAccountController::psbtInFlight() const -> QString {
    return m_psbt_v2_hex;
}

auto MusigAccountController::finalizedTx() const -> QString {
    return m_tx_hex;
}

auto MusigAccountController::spendSigners() const -> QStringList {
    return m_spend_signers;
}

auto MusigAccountController::signersDone() const -> QStringList {
    return m_signers_done;
}

auto MusigAccountController::signaturesRequired() const -> int {
    return m_signatures_required;
}

auto MusigAccountController::signaturesComplete() const -> int {
    return m_signatures_complete;
}

auto MusigAccountController::everySignerSigns() const -> bool {
    return m_every_signer_signs;
}

auto MusigAccountController::externalWallets() const -> const QList<MusigExternalWallet> & {
    return m_external_wallets;
}

auto MusigAccountController::walletName(int wallet) const -> QString {
    if (wallet > 0) {
        return toQString(m_external_wallets[wallet - 1].account);
    }
    return m_account.has_value() ? toQString(m_account.value()->name()) : QString();
}

auto MusigAccountController::signsFor(const QString &fingerprint, int wallet) const -> bool {
    return std::ranges::any_of(m_sign_reqs, [&](const SignTarget &target) {
        return target.wallet == wallet &&
               target.fingerprint.compare(fingerprint, Qt::CaseInsensitive) == 0;
    });
}

auto MusigAccountController::requestSigningPlan() -> uint64_t {
    auto reqId = ++m_next_plan_id;
    if (!m_account.has_value() || !m_account.value()->is_ok() || m_psbt_v2_hex.isEmpty() ||
        m_endpoint_busy || m_stopping || m_stop_requested) {
        return 0;
    }
    rust::Vec<LiveDevice> devices;
    for (const auto &entry : Host::get()->signers()) {
        if (entry.signer != nullptr &&
            host::ask(entry.signer, &ISigner::state) == plugin::SignerState::Ready) {
            devices.push_back(keys::KeysModule::toLiveDevice(entry));
        }
    }
    auto plan = std::make_shared<SigningPlan>();
    auto external = std::make_shared<QList<SigningPlan>>();
    auto *account = &*m_account.value();
    enqueueStorage(
        [account, plan, external, devices = std::move(devices), count = m_external_wallets.size()] {
            *plan = account->active_signing_plan(0, devices);
            for (qsizetype i = 1; i <= count; ++i) {
                external->append(account->active_signing_plan(i, devices));
            }
        },
        [this, plan, external, reqId] { emit signingPlanReady(reqId, *plan, *external); });
    return reqId;
}

auto MusigAccountController::requestSpendLeaves(const QStringList &outpoints, bool by_coin)
    -> uint64_t {
    if (!m_account.has_value() || !m_account.value()->is_ok() || m_stopping ||
        endpointsStopping() || accountDeletionPending()) {
        return 0;
    }
    rust::Vec<rust::String> list;
    for (const auto &outpoint : outpoints) {
        list.push_back(rust::String(outpoint.toStdString()));
    }
    auto reqId = ++m_next_leaves_id;
    startWorker(QThread::create(
        [this, reqId, by_coin, account = &*m_account.value(), list = std::move(list)]() mutable {
            emit spendLeavesListed(reqId, by_coin ? account->coin_spend_leaves(std::move(list))
                                                  : account->spend_leaves(std::move(list)));
        }));
    return reqId;
}

void MusigAccountController::finalizeIfReady() {
    if (!m_account.has_value() || m_psbt_v2_hex.isEmpty() || m_finalizing || !m_tx_hex.isEmpty() ||
        m_restart_pending || m_resetting) {
        return;
    }
    m_finalizing = true;
    auto generation = m_signing_generation;
    auto result = std::make_shared<MusigAttemptSnapshot>();
    auto *account = &*m_account.value();
    enqueueStorage([account, result] { *result = account->finalize_active_attempt(); },
                   [this, result, generation] {
                       if (generation != m_signing_generation) {
                           return;
                       }
                       m_finalizing = false;
                       if (!result->is_ok) {
                           emit finalizeFailed(toQString(result->error));
                           return;
                       }
                       applyAttempt(*result);
                       if (!result->finalize_error.empty()) {
                           emit finalizeFailed(toQString(result->finalize_error));
                           return;
                       }
                       emit savedPsbtsChanged();
                       if (!m_tx_hex.isEmpty()) {
                           emit transactionReady(m_tx_hex);
                       }
                   });
}

// Serialize the durable archive, retirement and new attempt behind progress writes.
void MusigAccountController::restartRounds() {
    if (m_resetting || m_psbt_v2_hex.isEmpty() || m_finalizing || !m_sign_reqs.isEmpty() ||
        !m_tx_hex.isEmpty() || !m_account.has_value() || m_saved_record_id.isEmpty() ||
        m_stopping || m_stop_requested || m_endpoint_busy) {
        return;
    }
    m_resetting = true;
    m_restart_generation = ++m_signing_generation;
    m_restart_source = m_psbt_v2_hex;
    m_restart_result = std::make_shared<MusigAttemptSnapshot>();
    auto result = m_restart_result;
    auto *account = &*m_account.value();
    enqueueStorage([account, result] { *result = account->reset_active_attempt(); },
                   [this] { onRestartFinished(); });
    emit roundChanged(roundStatus());
}

auto MusigAccountController::isRestarting() const -> bool {
    return m_resetting;
}

auto MusigAccountController::restartPending() const -> bool {
    return m_restart_pending;
}

// ===== Slots =====

// NOLINTNEXTLINE(readability-make-member-function-const)
void MusigAccountController::loadPanel(const QString &name) {
    if (shell() != nullptr) {
        shell()->showPanel(name);
    }
}

// On a worker: a sync holds the coins' lock while it derives addresses and saves. One read
// at a time, so a burst of notifications costs one more read, not one each.
void MusigAccountController::pollCoins() {
    if (m_polling) {
        m_poll_again = true;
        return;
    }
    if (!m_account.has_value() || !m_account.value()->is_ok() || m_stopping ||
        endpointsStopping() || accountDeletionPending()) {
        return;
    }
    m_polling = true;
    startWorker(QThread::create([this, account = &*m_account.value()] {
        emit coinsPolled(account->spending_coins(), account->spendable_coins());
    }));
}

void MusigAccountController::onCoinsPolled(const SpendCoinsResult &coins,
                                           const CoinState &balance) {
    m_polling = false;
    // Handed to an endpoint change: onEndpointFinished() reads them again.
    if (m_stopping || !m_account.has_value()) {
        return;
    }
    emit updateCoins(coins);
    emit updateBalance(balance);
    emit savedPsbtsChanged();
    if (std::exchange(m_poll_again, false)) {
        pollCoins();
    }
}

void MusigAccountController::onNotificationReceived(uint64_t generation, Notification notif) {
    if (generation == m_notif_generation) {
        handleNotification(std::move(notif));
    }
}

void MusigAccountController::handleNotification(Notification notif) {
    if (m_endpoint_account != nullptr || m_stopping) {
        if (m_endpoint_account != nullptr && !endpointsStopping()) {
            m_endpoint_notifications.append(notif);
        }
        return;
    }
    switch (notif.flag) {
    case NotificationFlag::NewOutput:
    case NotificationFlag::OutputSpent:
    case NotificationFlag::CoinUpdate:
    case NotificationFlag::PaymentUpdated:
    case NotificationFlag::AddressTipChanged:
        pollCoins();
        refreshActiveWarning();
        break;
    // The listener starts once connected, after ElectrumConnected: it changes no state
    // (it used to take a connected account back to Connecting).
    case NotificationFlag::ElectrumStarted:
        break;
    case NotificationFlag::ElectrumConnected:
        m_electrum_state = ElectrumState::Connected;
        clearEndpointFailure(Endpoint::Electrum);
        m_reconnect->connected();
        finishEndpointConnection(Endpoint::Electrum, true, rust::String(), BackendErrorKind::None);
        emit electrumConnected(QString::fromStdString(std::string(notif.payload.c_str())));
        emit endpointStateChanged(Endpoint::Electrum);
        break;
    case NotificationFlag::ElectrumError:
        qWarning() << "musig: electrum:"
                   << QString::fromStdString(std::string(notif.payload.c_str()));
        m_electrum_state = ElectrumState::Disconnected;
        reportEndpointFailure(Endpoint::Electrum, notif.payload, ::notification_error_kind(notif));
        finishEndpointConnection(Endpoint::Electrum, false, notif.payload,
                                 ::notification_error_kind(notif));
        m_reconnect->lost();
        emit electrumDisconnected();
        emit endpointStateChanged(Endpoint::Electrum);
        break;
    case NotificationFlag::ElectrumRefuted:
        m_reconnect->stopped();
        m_reconnect_pending = false;
        refuteEndpoint(Endpoint::Electrum, notif.payload);
        break;
    case NotificationFlag::ElectrumStopped:
        m_electrum_state = ElectrumState::Disconnected;
        finishEndpointConnection(Endpoint::Electrum, false,
                                 rust::String(TR("endpoint-electrum-stopped").toStdString()),
                                 BackendErrorKind::Electrum);
        m_reconnect->lost();
        emit electrumDisconnected();
        emit endpointStateChanged(Endpoint::Electrum);
        break;
    default:
        break;
    }
}

void MusigAccountController::onElectrumReconnect() {
    // A blockchain backend plugin syncs the account: no Electrum connection opens.
    if (endpointsStopping() || !m_blockchain_backend.isEmpty()) {
        return;
    }
    if (endpointOperationsBusy()) {
        m_reconnect_pending = true;
    } else if (m_account.has_value()) {
        m_reconnect_pending = false;
        m_endpoint_connect = true;
        probeElectrum(true);
    }
}

void MusigAccountController::connectElectrum(bool retry) {
    if (retry && !m_reconnect->armed()) {
        return;
    }
    changeEndpoint(0, Endpoint::Electrum, true, retry);
}

// The account never left: the failure ends the operation and counts for the reconnect.
void MusigAccountController::electrumProbeFailed(bool retry, const EndpointResult &result) {
    finishEndpointOperation(result);
    if (retry) {
        m_reconnect->lost();
    } else {
        m_reconnect->stopped();
        m_reconnect_pending = false;
    }
    if (m_reconnect_pending && !endpointOperationsBusy()) {
        onElectrumReconnect();
    }
}

void MusigAccountController::onSettingsIdle() {
    if (m_reconnect_pending && !endpointOperationsBusy()) {
        onElectrumReconnect();
    }
}

void MusigAccountController::onElectrumGaveUp(int losses) {
    m_reconnect_pending = false;
    warnElectrumGaveUp(losses);
}

void MusigAccountController::stop() {
    stopEndpointOperations();
    if (m_endpoint_busy || accountLoading()) {
        m_stop_requested = true;
        return;
    }
    if (m_stopping) {
        return;
    }
    // Flush queued progress before the account is dropped.
    if (!m_storage_queue.empty()) {
        m_stop_requested = true;
        cancelSigning();
        return;
    }
    m_stopping = true;
    ++m_notif_generation;
    m_electrum_state = ElectrumState::Disconnected;
    emit endpointStateChanged(Endpoint::Electrum);
    cancelSigning();
    m_reconnect->stopped();

    if (!m_account.has_value() && m_workers.isEmpty()) {
        onShutdownDrained({});
        return;
    }

    // The account and the threads go to a background thread so the GUI never blocks:
    // dropping the account closes the channel, which ends the listener's recv();
    // stopped() fires once the listener has exited. Each thread is deleted only after
    // the wait, so none can be gone before the teardown waits on it.
    auto account = std::move(m_account);
    m_account.reset();
    QThread *notif = m_notif_thread;
    m_notif_thread = nullptr;
    // A running broadcast or worker uses the account or a view: they end first.
    auto workers = std::move(m_workers);
    m_workers.clear();

    drainAccount(std::move(account), notif, workers);
}

auto MusigAccountController::preparable() const -> bool {
    return m_account.has_value() && !m_endpoint_busy && !endpointsStopping() &&
           !accountDeletionPending();
}

void MusigAccountController::whenChangeWatched(const backend::TransactionTemplate &tx,
                                               const QByteArray &psbt,
                                               const std::function<void(const QString &)> &next) {
    auto change = m_account.value()->chain_change(account::services::toTemplate(tx),
                                                  account::services::toSlice(psbt));
    if (!change.is_ok) {
        next(toQString(change.error));
        return;
    }
    if (!change.reveal) {
        next(QString());
        return;
    }
    m_services->revealChange(change.descriptor, change.keychain, change.index, next);
}

void MusigAccountController::adoptTransaction(const backend::TransactionTemplate &tx,
                                              const MusigSpendLeaf &spend,
                                              const rust::Vec<MusigCoinPath> &coin_paths,
                                              const QByteArray &psbt) {
    if (!preparable()) {
        emit prepareFailed(TR("send-no-account-loaded"));
        return;
    }
    whenChangeWatched(tx, psbt, [this, tx, spend, coin_paths, psbt](const QString &error) {
        if (!error.isEmpty()) {
            emit prepareFailed(error);
            return;
        }
        startAdoption(tx, spend, coin_paths, psbt);
    });
}

void MusigAccountController::startAdoption(const backend::TransactionTemplate &tx,
                                           const MusigSpendLeaf &spend,
                                           const rust::Vec<MusigCoinPath> &coin_paths,
                                           const QByteArray &psbt) {
    if (!preparable()) {
        emit prepareFailed(TR("send-no-account-loaded"));
        return;
    }
    cancelSigning();
    emit sessionLoading();
    auto generation = m_signing_generation;
    auto result = std::make_shared<std::optional<rust::Box<PsbtResult>>>();
    auto snapshot = std::make_shared<MusigAttemptSnapshot>();
    auto *account = &*m_account.value();
    enqueueStorage(
        [account, result, snapshot, tx = account::services::toTemplate(tx), spend, coin_paths,
         psbt] {
            result->emplace(account->adopt_transaction(tx, spend, pathSlice(coin_paths),
                                                       account::services::toSlice(psbt)));
            *snapshot = account->active_attempt();
        },
        [this, result, snapshot, generation] {
            emit savedPsbtsChanged();
            if (generation != m_signing_generation) {
                return;
            }
            auto &psbt = result->value();
            if (!psbt->is_ok()) {
                // A reused change index says to craft again.
                emit prepareFailed(mapBackendErrorSummary(psbt->get_error_kind()) +
                                   QStringLiteral("\n\n") +
                                   formatBackendErrorDetails(toQString(psbt->get_psbt_error())));
                return;
            }
            applyAttempt(*snapshot);
            recordExternalWallets();
            emit prepared(m_psbt_v2_hex, toQString(psbt->get_txid_preview()));
            emit roundChanged(roundStatus());
        });
}

void MusigAccountController::exportTransaction(const backend::TransactionTemplate &tx,
                                               const MusigSpendLeaf &spend,
                                               const rust::Vec<MusigCoinPath> &coin_paths,
                                               const QByteArray &psbt) {
    if (!preparable()) {
        emit exportFailed(TR("send-no-account-loaded"));
        return;
    }
    whenChangeWatched(tx, psbt, [this, tx, spend, coin_paths, psbt](const QString &error) {
        if (!error.isEmpty()) {
            emit exportFailed(error);
            return;
        }
        startExport(tx, spend, coin_paths, psbt);
    });
}

void MusigAccountController::startExport(const backend::TransactionTemplate &tx,
                                         const MusigSpendLeaf &spend,
                                         const rust::Vec<MusigCoinPath> &coin_paths,
                                         const QByteArray &psbt) {
    if (!preparable()) {
        emit exportFailed(TR("send-no-account-loaded"));
        return;
    }
    auto result = std::make_shared<std::optional<rust::Box<PsbtResult>>>();
    auto *account = &*m_account.value();
    enqueueStorage(
        [account, result, tx = account::services::toTemplate(tx), spend, coin_paths, psbt] {
            result->emplace(account->export_transaction(tx, spend, pathSlice(coin_paths),
                                                        account::services::toSlice(psbt)));
        },
        [this, result] {
            auto &psbt = result->value();
            if (!psbt->is_ok()) {
                // A reused change index says to craft again.
                emit exportFailed(mapBackendErrorSummary(psbt->get_error_kind()) +
                                  QStringLiteral("\n\n") +
                                  formatBackendErrorDetails(toQString(psbt->get_psbt_error())));
                return;
            }
            emit transactionExported(
                QByteArray::fromHex(toQString(psbt->bytes_v2_hex()).toLatin1()));
        });
}

auto MusigAccountController::beginSignRequest(const QString &fingerprint, int wallet)
    -> std::pair<IKeys *, ReqId> {
    if (m_restart_pending || m_endpoint_busy) {
        return {nullptr, 0};
    }
    if (m_resetting) {
        return {nullptr, 0};
    }
    if (m_psbt_v2_hex.isEmpty() || !m_account.has_value() || wallet > m_external_wallets.size() ||
        signingKeys().contains(fingerprint.toLower())) {
        return {nullptr, 0};
    }
    auto *keys = Host::get()->keys(MusigModule::get());
    if (keys == nullptr) {
        emit signingFailed(TR("musig-send-no-keys"), plugin::SignError::Other);
        return {nullptr, 0};
    }
    connect(keys, &IKeys::signed_, this, &MusigAccountController::onKeysSigned, qontrol::UNIQUE);
    connect(keys, &IKeys::error, this, &MusigAccountController::onKeysError, qontrol::UNIQUE);
    connect(keys, &IKeys::cancelled, this, &MusigAccountController::onKeysCancelled,
            qontrol::UNIQUE);
    // The answer may arrive during the request: the id is stored first.
    auto req = keys->newRequest();
    m_signing_keys = keys;
    m_sign_reqs.insert(req, {.fingerprint = fingerprint, .wallet = wallet});
    return {keys, req};
}

auto MusigAccountController::signingKeys() const -> QSet<QString> {
    QSet<QString> keys;
    for (const auto &target : m_sign_reqs) {
        keys.insert(target.fingerprint.toLower());
    }
    return keys;
}

auto MusigAccountController::walletRequest(int wallet) -> WalletRequest {
    if (wallet == 0) {
        return {.psbt_v2_hex = m_request_psbt_v2_hex,
                .descriptors = {toQString(getDescriptor())},
                .name = walletName(wallet)};
    }
    const auto &external = m_external_wallets[wallet - 1];
    return {.psbt_v2_hex = toQString(external.psbt_v2_hex),
            .descriptors = external.descriptor.empty()
                               ? QStringList{}
                               : QStringList{toQString(external.descriptor)},
            .name = walletName(wallet)};
}

void MusigAccountController::recordExternalWallets() {
    auto *keys = Host::get()->keys(MusigModule::get());
    if (keys == nullptr || !m_tx_hex.isEmpty()) {
        return;
    }
    for (const auto &wallet : m_external_wallets) {
        if (!wallet.registrations.empty()) {
            keys->recordRegistrations(account::toPublic<plugin::Network>(network()),
                                      account::fromRust(wallet.registrations));
        }
    }
}

void MusigAccountController::signRound(const QString &fingerprint, int wallet) {
    auto [keys, req] = beginSignRequest(fingerprint, wallet);
    if (keys == nullptr) {
        return;
    }
    auto request = walletRequest(wallet);
    keys->sign(req, account::toPublic<plugin::Network>(network()), request.psbt_v2_hex,
               request.descriptors, request.name, fingerprint);
}

void MusigAccountController::signRoundOnDevice(const QString &fingerprint, int wallet) {
    auto [keys, req] = beginSignRequest(fingerprint, wallet);
    if (keys == nullptr) {
        return;
    }
    auto request = walletRequest(wallet);
    keys->signOnDevice(req, account::toPublic<plugin::Network>(network()), request.psbt_v2_hex,
                       request.descriptors.value(0), fingerprint);
}

void MusigAccountController::prepareNonces(const QString &fingerprint, int wallet) {
    if (m_restart_pending || m_endpoint_busy || m_resetting || m_psbt_v2_hex.isEmpty() ||
        !m_account.has_value() || wallet > m_external_wallets.size() || !m_prepare_reqs.isEmpty() ||
        preparingKeys().contains(fingerprint.toLower()) ||
        signingKeys().contains(fingerprint.toLower())) {
        return;
    }
    auto *keys = Host::get()->keys(MusigModule::get());
    if (keys == nullptr) {
        emit signingFailed(TR("musig-send-no-keys"), plugin::SignError::Other);
        return;
    }
    connect(keys, &IKeys::noncesPrepared, this, &MusigAccountController::onNoncesPrepared,
            qontrol::UNIQUE);
    connect(keys, &IKeys::error, this, &MusigAccountController::onKeysError, qontrol::UNIQUE);
    connect(keys, &IKeys::cancelled, this, &MusigAccountController::onKeysCancelled,
            qontrol::UNIQUE);
    auto req = keys->newRequest();
    m_signing_keys = keys;
    m_prepare_reqs.insert(req, {.fingerprint = fingerprint, .wallet = wallet});
    auto request = walletRequest(wallet);
    keys->prepareNonces(req, account::toPublic<plugin::Network>(network()), request.psbt_v2_hex,
                        request.descriptors.value(0), fingerprint);
}

auto MusigAccountController::preparingKeys() const -> QSet<QString> {
    QSet<QString> keys;
    for (const auto &target : m_prepare_reqs) {
        keys.insert(target.fingerprint.toLower());
    }
    return keys;
}

auto MusigAccountController::noncesAllocated() const -> bool {
    return m_nonces_allocated;
}

void MusigAccountController::retireSignRequests() {
    auto requests = m_sign_reqs.keys();
    m_sign_reqs.clear();
    m_accepting_reqs.clear();
    requests += m_prepare_reqs.keys();
    m_prepare_reqs.clear();
    if (!m_signing_keys.isNull()) {
        for (auto req : requests) {
            m_signing_keys->cancelRequest(req);
        }
    }
}

void MusigAccountController::clearSigning() {
    ++m_signing_generation;
    m_restart_pending = false;
    m_spend_signers.clear();
    m_signers_done.clear();
    m_signatures_required = 0;
    m_signatures_complete = 0;
    m_every_signer_signs = false;
    m_external_wallets.clear();
    m_psbt_v2_hex.clear();
    m_request_psbt_v2_hex.clear();
    m_tx_hex.clear();
    m_saved_record_id.clear();
    m_finalizing = false;
    m_nonces_allocated = false;
    retireSignRequests();
    if (m_account.has_value()) {
        auto *account = &*m_account.value();
        enqueueStorage(
            [account] {
                if (!account->clear_active_attempt()) {
                    qWarning() << "Failed to clear active signing attempt";
                }
            },
            [] {});
    }
}

void MusigAccountController::cancelSigning() {
    clearSigning();
    emit sessionCleared();
}

void MusigAccountController::recordBroadcast(const QString &txid) {
    if (!m_account.has_value() || m_stopping || m_stop_requested) {
        return;
    }
    auto *account = &*m_account.value();
    auto generation = m_signing_generation;
    auto result = std::make_shared<BroadcastRecord>();
    enqueueStorage(
        [account, result, id = txid.toStdString()] { *result = account->record_broadcast(id); },
        [this, result, generation] {
            setSaveWarning(toQString(result->save_error));
            emit savedPsbtsChanged();
            // The recipients got their labels.
            m_services->onLabelsChanged();
            if (result->active && generation == m_signing_generation) {
                cancelSigning();
            }
        });
}

auto MusigAccountController::startBroadcast(
    const QByteArray &transaction, std::function<void(const backend::BroadcastResult &)> done)
    -> bool {
    // The storage queue drops work once the controller stops.
    if (m_restart_pending || m_resetting || !m_account.has_value() || m_broadcast_pending ||
        m_endpoint_busy || m_stopping || m_stop_requested || accountDeletionPending()) {
        return false;
    }
    // stop() waits on this thread before it drops the account and before stopped()
    // lets the owner delete this controller, so both outlive the worker.
    auto *account = &*m_account.value();
    auto generation = m_signing_generation;
    auto inFlight = !m_tx_hex.isEmpty() && transaction == QByteArray::fromHex(m_tx_hex.toLatin1());
    auto result = std::make_shared<backend::BroadcastResult>();
    auto warning = std::make_shared<QString>();
    m_broadcast_pending = true;
    enqueueStorage(
        [account, result, warning, transaction] {
            *result = account::services::toBroadcastResult(
                account->broadcast_report(account::services::toSlice(transaction)));
            *warning = toQString(account->saved_psbt_error());
        },
        [this, result, warning, generation, inFlight, done = std::move(done)] {
            m_broadcast_pending = false;
            setSaveWarning(*warning);
            emit savedPsbtsChanged();
            if (inFlight && generation == m_signing_generation &&
                result->outcome == backend::BroadcastOutcome::Accepted) {
                cancelSigning();
            }
            pollCoins();
            done(*result);
        });
    return true;
}

void MusigAccountController::onKeysSigned(ReqId req_id, const QString &psbt_v2_hex) {
    if (!m_sign_reqs.contains(req_id) || m_accepting_reqs.contains(req_id)) {
        return;
    }
    auto fingerprint = m_sign_reqs.value(req_id).fingerprint;
    m_accepting_reqs.insert(req_id);
    auto *account = &*m_account.value();
    auto generation = m_signing_generation;
    auto result = std::make_shared<MusigAttemptSnapshot>();
    enqueueStorage(
        [account, result, answer = psbt_v2_hex.toStdString()] {
            *result = account->accept_signed_progress(answer);
        },
        [this, result, fingerprint, generation, req_id] {
            emit savedPsbtsChanged();
            if (generation != m_signing_generation) {
                return;
            }
            m_sign_reqs.remove(req_id);
            m_accepting_reqs.remove(req_id);
            if (!result->is_ok) {
                emit signingFailed(toQString(result->error), plugin::SignError::Other);
                return;
            }
            applyAttempt(*result);
            emit signerAnswered(fingerprint);
            emit roundChanged(roundStatus());
            if (!result->finalize_error.empty()) {
                emit finalizeFailed(toQString(result->finalize_error));
            }
            if (!m_tx_hex.isEmpty()) {
                retireSignRequests();
                emit transactionReady(m_tx_hex);
            }
        });
}

void MusigAccountController::onKeysError(std::optional<ReqId> req_id, const QString &message,
                                         plugin::SignError kind, quint8 device_code) {
    // A device's own 0x0C is a lost MuSig2 session too (ws-plaude/silent#126): the
    // account restarts the attempt as for Reckless's own.
    if (plugin::musigSessionLost(kind, device_code)) {
        kind = plugin::SignError::MusigSession;
    }
    if (!req_id.has_value()) {
        return;
    }
    if (m_prepare_reqs.contains(req_id.value())) {
        m_prepare_reqs.remove(req_id.value());
        emit signingFailed(message, kind);
        return;
    }
    if (!m_sign_reqs.contains(req_id.value())) {
        return;
    }
    m_sign_reqs.remove(req_id.value());
    if (kind == plugin::SignError::MusigSession) {
        // Pending answers belong to a session that cannot safely resume.
        retireSignRequests();
        m_restart_pending = true;
        auto *account = &*m_account.value();
        auto generation = m_signing_generation;
        auto snapshot = std::make_shared<MusigAttemptSnapshot>();
        enqueueStorage([account, snapshot] { *snapshot = account->require_active_restart(); },
                       [this, snapshot, generation] {
                           if (generation == m_signing_generation && snapshot->is_ok) {
                               applyAttempt(*snapshot);
                               emit roundChanged(roundStatus());
                           }
                       });
        emit signingFailed(message, kind);
        emit roundChanged(roundStatus());
        return;
    }
    // The request may still have taken sessions before it failed: Reset follows the
    // durable allocation, not the request's outcome.
    refreshAttempt();
    emit signingFailed(message, kind);
}

// Re-reads the active attempt from Rust and refreshes everything that follows it.
void MusigAccountController::refreshAttempt() {
    if (!m_account.has_value()) {
        return;
    }
    auto *account = &*m_account.value();
    auto generation = m_signing_generation;
    auto snapshot = std::make_shared<MusigAttemptSnapshot>();
    enqueueStorage([account, snapshot] { *snapshot = account->active_attempt(); },
                   [this, snapshot, generation] {
                       if (generation == m_signing_generation) {
                           applyAttempt(*snapshot);
                           emit roundChanged(roundStatus());
                       }
                   });
}

void MusigAccountController::onRestartFinished() {
    m_resetting = false;
    if (m_stopping) {
        return;
    }
    if (m_restart_generation != m_signing_generation || m_restart_source != m_psbt_v2_hex) {
        if (!m_psbt_v2_hex.isEmpty()) {
            emit roundChanged(roundStatus());
        }
        return;
    }
    if (!m_restart_result->is_ok) {
        m_restart_pending = m_restart_pending || m_restart_result->reset_pending;
        setSaveWarning(toQString(m_restart_result->save_error));
        emit signingFailed(toQString(m_restart_result->error), plugin::SignError::Other);
        emit roundChanged(roundStatus());
        return;
    }
    applyAttempt(*m_restart_result);
    emit savedPsbtsChanged();
    emit signingReset();
    emit roundChanged(roundStatus());
}

// The PSBT keeps the round it was at.
void MusigAccountController::onKeysCancelled(ReqId req_id) {
    if (m_prepare_reqs.contains(req_id)) {
        m_prepare_reqs.remove(req_id);
        emit signingCancelled();
        return;
    }
    if (!m_sign_reqs.contains(req_id)) {
        return;
    }
    m_sign_reqs.remove(req_id);
    refreshAttempt();
    emit signingCancelled();
}

void MusigAccountController::onNoncesPrepared(ReqId req_id,
                                              [[maybe_unused]] const QString &fingerprint) {
    if (!m_prepare_reqs.contains(req_id)) {
        return;
    }
    m_prepare_reqs.remove(req_id);
    emit roundChanged(roundStatus());
}

// Once stop() took the workers, its teardown deletes them.
void MusigAccountController::onWorkerFinished() {
    for (auto it = m_workers.begin(); it != m_workers.end();) {
        if ((*it)->isFinished()) {
            (*it)->deleteLater();
            it = m_workers.erase(it);
        } else {
            ++it;
        }
    }
}

void MusigAccountController::historyClicked() {
    loadPanel("history");
}

void MusigAccountController::coinsClicked() {
    loadPanel("coins");
}

void MusigAccountController::sendClicked() {
    loadPanel("send");
}

void MusigAccountController::receiveClicked() {
    loadPanel("receive");
}

void MusigAccountController::settingsClicked() {
    loadPanel("settings");
}

auto MusigAccountController::saveWarning() const -> QString {
    return m_save_warning;
}

auto MusigAccountController::activeRecordId() const -> QString {
    return m_saved_record_id;
}

void MusigAccountController::setSaveWarning(const QString &message) {
    m_save_warning = message;
    emit saveWarningChanged(message);
}

void MusigAccountController::enqueueStorage(std::function<void()> work,
                                            std::function<void()> done) {
    if (m_stopping || m_stop_requested || accountDeletionPending() || !m_account.has_value()) {
        return;
    }
    m_storage_queue.push_back({std::move(work), std::move(done)});
    startStorage();
}

void MusigAccountController::startStorage() {
    if (m_storage_thread != nullptr || m_storage_queue.empty() || m_stopping) {
        return;
    }
    // Every change of a saved PSBT is made by a storage work.
    m_changed_psbts = std::make_shared<rust::Vec<rust::String>>();
    m_storage_thread = QThread::create([account = &*m_account.value(), changed = m_changed_psbts,
                                        work = m_storage_queue.front().work] {
        work();
        *changed = account->take_changed_psbts();
    });
    connect(m_storage_thread, &QThread::finished, this, &MusigAccountController::onStorageFinished,
            qontrol::UNIQUE);
    startAcceptedWorker(m_storage_thread);
}

void MusigAccountController::onStorageFinished() {
    m_storage_thread = nullptr;
    if (m_stopping) {
        return;
    }
    auto done = std::move(m_storage_queue.front().done);
    m_storage_queue.pop_front();
    auto changed = std::exchange(m_changed_psbts, nullptr);
    done();
    for (const auto &txid : *changed) {
        emit psbtChanged(toQString(txid));
    }
    startStorage();
    // `done` may have started the change itself: it holds the account since.
    if (m_endpoint_busy && m_endpoint_account == nullptr && m_storage_queue.empty()) {
        startEndpointChange();
    } else if (m_stop_requested && m_storage_queue.empty()) {
        stop();
    }
}

auto MusigAccountController::electrumUsable() const -> bool {
    return isEndpointRunning(Endpoint::Electrum) && !m_endpoint_busy;
}

void MusigAccountController::requestEndpointTip(uint64_t req_id, Endpoint endpoint) {
    if (endpoint != Endpoint::Electrum || !m_account.has_value() || endpointOperationsBusy() ||
        !isEndpointRunning(endpoint)) {
        ElectrumTipResult result;
        result.is_ok = false;
        result.error = rust::String(TR("endpoint-disconnected").toStdString());
        emit endpointTipReady(req_id, endpoint, result);
        return;
    }
    requestAccountEndpointTip(req_id, endpoint);
}

void MusigAccountController::setEndpointConnected(uint64_t req_id, Endpoint endpoint,
                                                  bool connected) {
    changeEndpoint(req_id, endpoint, connected);
}

void MusigAccountController::changeEndpoint(uint64_t req_id, Endpoint endpoint, bool connected,
                                            bool retry) {
    if (endpoint != Endpoint::Electrum || endpointOperationsBusy() || m_stopping ||
        m_stop_requested || !m_account.has_value() || !endpointChangeRefusal().isEmpty()) {
        EndpointResult result{};
        result.kind = BackendErrorKind::Other;
        result.is_ok = false;
        result.error = rust::String(TR("account-signing-busy").toStdString());
        if (endpointsStopping()) {
            result.error = rust::String(TR("account-stopping").toStdString());
        } else if (endpointOperationsBusy()) {
            result.error = rust::String(TR("endpoint-busy").toStdString());
        }
        emit endpointRequestFinished(req_id, endpoint, result);
        return;
    }
    if (connected && !m_blockchain_backend.isEmpty()) {
        EndpointResult result{};
        result.kind = BackendErrorKind::Other;
        result.is_ok = false;
        result.error = rust::String(TR("musig-backend-no-electrum").toStdString());
        emit endpointRequestFinished(req_id, endpoint, result);
        return;
    }
    m_endpoint_busy = true;
    m_endpoint_retry = retry;
    m_endpoint_notifications.clear();
    m_endpoint = endpoint;
    m_endpoint_connect = connected;
    if (!connected) {
        m_reconnect->stopped();
        m_reconnect_pending = false;
    }
    beginEndpointOperation(req_id, endpoint,
                           connected ? EndpointOperation::Connecting
                                     : EndpointOperation::Disconnecting);
    if (m_storage_queue.empty()) {
        startEndpointChange();
    }
}

void MusigAccountController::startEndpointChange() {
    m_endpoint_account =
        std::make_shared<std::optional<rust::Box<MusigAccount>>>(std::move(m_account));
    m_account.reset();
    m_endpoint_result = std::make_shared<EndpointResult>();
    m_endpoint_replaced = std::make_shared<bool>(false);
    auto workers = std::move(m_workers);
    m_workers.clear();
    auto *thread = endpointChangeWorker(
        m_endpoint_account, m_endpoint_result, m_endpoint_replaced, workers, m_notif_thread,
        [connected = m_endpoint_connect](rust::Box<MusigAccount> account) {
            return ::musig_endpoint_change(std::move(account), connected);
        },
        ::take_musig_endpoint_account);
    connect(thread, &QThread::finished, this, &MusigAccountController::onEndpointFinished,
            qontrol::UNIQUE);
    startWorker(thread);
}

void MusigAccountController::onEndpointFinished() {
    m_account = std::move(*m_endpoint_account);
    m_endpoint_account = nullptr;
    m_endpoint_busy = false;
    // What the blockchain backend reported while the account was away.
    m_services->feedChain();
    if (m_account.has_value() && m_account.value()->is_ok()) {
        setAccountDescriptor(m_account.value()->descriptor());
        setSavedEndpoint(Endpoint::Electrum, m_account.value()->electrum_url(),
                         m_account.value()->verify_certificate());
        if (m_panels_requested) {
            loadPanels();
        }
    }
    if (*m_endpoint_replaced) {
        if (!m_endpoint_retry) {
            m_reconnect->stopped();
            m_reconnect_pending = false;
        }
        m_notif_thread = nullptr;
        m_electrum_state = m_endpoint_result->connection_pending ? ElectrumState::Connecting
                                                                 : ElectrumState::Disconnected;
        if (m_account.has_value() && m_account.value()->is_ok()) {
            listenNotifications();
        }
        emit electrumDisconnected();
        emit electrumUrlChanged();
    }
    emit endpointStateChanged(Endpoint::Electrum);
    auto notifications = std::move(m_endpoint_notifications);
    m_endpoint_notifications.clear();
    bool replaced = *m_endpoint_replaced;
    bool retry = m_endpoint_retry;
    auto result = *m_endpoint_result;
    finishEndpointOperation(result);
    if (retry && !result.is_ok && !endpointsStopping()) {
        m_reconnect->lost();
    }
    if (!replaced && !endpointsStopping()) {
        for (const auto &notification : notifications) {
            handleNotification(notification);
        }
    }
    if (!m_psbt_v2_hex.isEmpty()) {
        emit roundChanged(roundStatus());
    }
    pollCoins();
    if (m_stop_requested) {
        stop();
    } else if (m_reconnect_pending && !endpointOperationsBusy()) {
        onElectrumReconnect();
    }
}

void MusigAccountController::applyAttempt(const MusigAttemptSnapshot &snapshot) {
    m_psbt_v2_hex = toQString(snapshot.psbt_v2_hex);
    m_request_psbt_v2_hex = toQString(snapshot.request_psbt_v2_hex);
    m_external_wallets = QList<MusigExternalWallet>(snapshot.external_wallets.begin(),
                                                    snapshot.external_wallets.end());
    m_tx_hex = toQString(snapshot.tx_hex);
    m_saved_record_id = toQString(snapshot.record_id);
    m_restart_pending = snapshot.reset_pending;
    m_nonces_allocated = snapshot.nonces_allocated;
    m_spend_signers.clear();
    for (const auto &fingerprint : snapshot.signers) {
        m_spend_signers.append(toQString(fingerprint));
    }
    m_signers_done.clear();
    for (const auto &fingerprint : snapshot.signers_done) {
        m_signers_done.append(toQString(fingerprint));
    }
    m_signatures_required = static_cast<int>(snapshot.signatures_required);
    m_signatures_complete = static_cast<int>(snapshot.signatures_complete);
    m_every_signer_signs =
        takesEveryKey(snapshot.spend) &&
        std::ranges::all_of(snapshot.coin_paths, takesEveryKey, &MusigCoinPath::spend);
    setSaveWarning(toQString(snapshot.save_error));
}

void MusigAccountController::listSavedPsbts(bool include_confirmed) {
    if (!m_account.has_value()) {
        return;
    }
    auto *account = &*m_account.value();
    auto result = std::make_shared<SavedPsbtList>();
    enqueueStorage(
        [account, result, include_confirmed] { *result = account->saved_psbts(include_confirmed); },
        [this, result] {
            setSaveWarning(toQString(result->save_error));
            emit savedPsbtsListed(*result);
        });
}

void MusigAccountController::restoreSavedPsbt(const QString &id) {
    if (!m_account.has_value()) {
        return;
    }
    clearSigning();
    emit sessionLoading();
    auto generation = m_signing_generation;
    auto *account = &*m_account.value();
    auto result = std::make_shared<SavedPsbtRestore>();
    auto snapshot = std::make_shared<MusigAttemptSnapshot>();
    enqueueStorage(
        [account, result, snapshot, id = id.toStdString()] {
            *result = account->activate_saved_psbt(id);
            *snapshot = account->active_attempt();
        },
        [this, result, snapshot, generation] {
            if (generation != m_signing_generation) {
                return;
            }
            if (!result->is_ok) {
                emit sessionCleared();
                emit savedPsbtFailed(toQString(result->error));
                return;
            }
            auto &entry = result->entry;
            applyAttempt(*snapshot);
            recordExternalWallets();
            emit savedPsbtRestored(entry);
            loadPanel("send");
            auto status = roundStatus();
            emit roundChanged(status);
            if (!snapshot->finalize_error.empty()) {
                emit finalizeFailed(toQString(snapshot->finalize_error));
            }
        });
}

void MusigAccountController::deleteSavedPsbt(const QString &id) {
    if (!m_account.has_value() || m_deletions.contains(id)) {
        return;
    }
    m_deletions.insert(id, DeletionState::Checking);
    auto *account = &*m_account.value();
    auto fresh = std::make_shared<SavedPsbtRestore>();
    auto deleted = std::make_shared<SavedPsbtMutation>();
    enqueueStorage(
        [account, fresh, deleted, id = id.toStdString()] {
            *fresh = account->restore_saved_psbt(id);
            // No GUI round trip between the chain-state check and prompt-free deletion.
            if (fresh->is_ok && fresh->entry.confirmed_height != 0) {
                *deleted = account->delete_saved_psbt(id);
            }
        },
        [this, fresh, deleted, id] {
            if (!fresh->is_ok) {
                m_deletions.remove(id);
                emit savedPsbtFailed(toQString(fresh->error));
                return;
            }
            if (fresh->entry.confirmed_height == 0) {
                m_deletions[id] = DeletionState::AwaitingConfirmation;
                emit savedPsbtDeleteConfirmationNeeded(id);
                return;
            }
            completeSavedPsbtDeletion(id, *deleted);
        });
}

void MusigAccountController::onSavedPsbtDeleteConfirmed(const QString &id) {
    auto pending = m_deletions.constFind(id);
    if (!m_account.has_value() || pending == m_deletions.cend() ||
        pending.value() != DeletionState::AwaitingConfirmation) {
        return;
    }
    m_deletions[id] = DeletionState::Deleting;
    auto *account = &*m_account.value();
    auto result = std::make_shared<SavedPsbtMutation>();
    enqueueStorage(
        [account, result, id = id.toStdString()] { *result = account->delete_saved_psbt(id); },
        [this, result, id] { completeSavedPsbtDeletion(id, *result); });
}

void MusigAccountController::onSavedPsbtDeleteCancelled(const QString &id) {
    auto pending = m_deletions.constFind(id);
    if (pending != m_deletions.cend() && pending.value() == DeletionState::AwaitingConfirmation) {
        m_deletions.remove(id);
    }
}

void MusigAccountController::completeSavedPsbtDeletion(const QString &id,
                                                       const SavedPsbtMutation &result) {
    m_deletions.remove(id);
    if (!result.is_ok) {
        emit savedPsbtFailed(toQString(result.error));
    } else if (id == m_saved_record_id || m_saved_record_id.isEmpty()) {
        cancelSigning();
    }
    setSaveWarning(toQString(result.save_error));
    emit savedPsbtsChanged();
}

void MusigAccountController::labelSavedPsbt(const QString &id, const QString &label) {
    if (!m_account.has_value()) {
        return;
    }
    auto *account = &*m_account.value();
    auto result = std::make_shared<SavedPsbtMutation>();
    enqueueStorage(
        [account, result, id = id.toStdString(), label = label.toStdString()] {
            *result = account->label_saved_psbt(id, rust::String(label));
        },
        [this, result] {
            if (!result->is_ok) {
                emit savedPsbtFailed(toQString(result->error));
            }
            setSaveWarning(toQString(result->save_error));
            emit savedPsbtsChanged();
        });
}

void MusigAccountController::retrySavedPsbts() {
    if (!m_account.has_value()) {
        return;
    }
    auto *account = &*m_account.value();
    auto result = std::make_shared<SavedPsbtMutation>();
    enqueueStorage([account, result] { *result = account->retry_saved_psbts(); },
                   [this, result] {
                       setSaveWarning(
                           toQString(result->is_ok ? result->save_error : result->error));
                       emit savedPsbtsChanged();
                   });
}

void MusigAccountController::importSavedPsbt(const QByteArray &text) {
    if (!m_account.has_value()) {
        emit psbtImported(failedImport(TR("account-not-initialized")));
        return;
    }
    auto *musigAccount = &*m_account.value();
    auto result = std::make_shared<SavedPsbtImport>();
    enqueueStorage(
        [musigAccount, result, text] {
            *result = musigAccount->import_psbt(account::services::toSlice(text));
        },
        [this, result] {
            takeImport(*result);
            emit psbtImported(*result);
        });
}

void MusigAccountController::takeImport(const SavedPsbtImport &result) {
    setSaveWarning(toQString(result.save_error));
    // Merged into the transaction in flight: its progress is read again.
    if (result.merged && toQString(result.record_id) == m_saved_record_id) {
        refreshAttempt();
    }
    emit savedPsbtsChanged();
}

void MusigAccountController::readPsbts(ReqId req_id) {
    if (!m_account.has_value()) {
        return;
    }
    auto *account = &*m_account.value();
    auto result = std::make_shared<SavedPsbtList>();
    enqueueStorage([account, result] { *result = account->saved_psbts(true); },
                   [this, req_id, result] { emit psbtsRead(req_id, *result); });
}

void MusigAccountController::savePsbt(ReqId req_id,
                                      std::function<SavedPsbtImport(const MusigAccount &)> save) {
    if (!m_account.has_value()) {
        return;
    }
    auto *account = &*m_account.value();
    auto result = std::make_shared<SavedPsbtImport>();
    enqueueStorage([account, result, save = std::move(save)] { *result = save(*account); },
                   [this, req_id, result] {
                       if (result->is_ok) {
                           takeImport(*result);
                       }
                       emit psbtSaved(req_id, *result);
                   });
}

void MusigAccountController::addPsbt(ReqId req_id, const QByteArray &psbt) {
    savePsbt(req_id, [psbt](const MusigAccount &account) {
        return account.import_psbt(account::services::toSlice(psbt));
    });
}

void MusigAccountController::mergePsbt(ReqId req_id, const QByteArray &psbt) {
    savePsbt(req_id, [psbt](const MusigAccount &account) {
        return account.merge_psbt(account::services::toSlice(psbt));
    });
}

void MusigAccountController::setPsbtTemplate(ReqId req_id, const QString &txid,
                                             const backend::TransactionTemplate &tx) {
    if (!m_account.has_value()) {
        return;
    }
    auto *account = &*m_account.value();
    auto draft = std::make_shared<PsbtDraft>();
    auto replaced = txid.toStdString();
    enqueueStorage(
        [account, draft, replaced, tx = account::services::toTemplate(tx)] {
            *draft = account->draft_psbt(replaced, tx);
        },
        [this, req_id, draft, replaced] { saveDraft(req_id, replaced, *draft); });
}

void MusigAccountController::saveDraft(ReqId req_id, const std::string &replaced,
                                       const PsbtDraft &draft) {
    if (!draft.is_ok) {
        emit psbtSaved(req_id, failedImport(toQString(draft.error)));
        return;
    }
    if (!preparable()) {
        emit psbtSaved(req_id, failedImport(TR("send-no-account-loaded")));
        return;
    }
    whenChangeWatched(account::services::fromTemplate(draft.tx_template),
                      account::services::toBytes(draft.psbt),
                      [this, req_id, replaced, draft](const QString &error) {
                          if (!error.isEmpty()) {
                              emit psbtSaved(req_id, failedImport(error));
                              return;
                          }
                          savePsbt(req_id, [replaced, draft](const MusigAccount &account) {
                              return account.save_draft(replaced, draft);
                          });
                      });
}

void MusigAccountController::psbtClicked() {
    loadPanel("psbt");
}

void MusigAccountController::refreshActiveWarning() {
    if (!m_account.has_value() || m_saved_record_id.isEmpty()) {
        return;
    }
    auto *account = &*m_account.value();
    auto generation = m_signing_generation;
    auto result = std::make_shared<SavedPsbtRestore>();
    enqueueStorage(
        [account, result, id = m_saved_record_id.toStdString()] {
            *result = account->restore_saved_psbt(id);
        },
        [this, result, generation] {
            if (generation == m_signing_generation && result->is_ok) {
                emit savedPsbtWarningChanged(toQString(result->entry.warning));
            }
        });
}
