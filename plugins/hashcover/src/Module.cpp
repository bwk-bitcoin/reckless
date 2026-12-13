#include "Module.h"

#include <QJsonArray>
#include <QTimer>

#include <Qontrol>
#include <common.h>

#include <interfaces/host.h>

#include "CreateWizard.h"
#include "Instance.h"

namespace hashcover {

Module::Module() : m_storage(this) {
    connect(&m_storage, &PluginStorage::done, this, &Module::onStorageDone, qontrol::UNIQUE);
    connect(&m_storage, &PluginStorage::drained, this, &Module::onDrained,
            static_cast<Qt::ConnectionType>(qontrol::UNIQUE | Qt::QueuedConnection));
    if (auto *host = Host::get(); host != nullptr && host->events() != nullptr) {
        connect(host->events(), &HostEvents::instanceRemoved, this, &Module::onInstanceRemoved,
                qontrol::UNIQUE);
    }
}

Module::~Module() = default;

auto Module::meta() const -> QMap<QString, QString> {
    return {{QStringLiteral("id"), QStringLiteral("hashcover.module")},
            {QStringLiteral("name"), QStringLiteral("Hashcover accounts")},
            {QStringLiteral("icon"), QStringLiteral("users")}};
}

// Discovery never waits for the storage: the answer lists what is loaded, and the
// launcher is refreshed once the load completes.
auto Module::list() -> ReqId {
    auto reqId = nextReqId();
    m_pending_list.append(reqId);
    QTimer::singleShot(0, this, &Module::onEmitInstances);
    return reqId;
}

auto Module::autoStart() -> ReqId {
    auto reqId = nextReqId();
    m_pending_autostart.append(reqId);
    QTimer::singleShot(0, this, &Module::onEmitAutoStart);
    return reqId;
}

void Module::startInstance(const QString &id) {
    if (m_stopping || m_wizard_active) {
        return;
    }
    if (id == QString::fromLatin1(CREATE_INSTANCE_ID)) {
        runCreateWizard();
        return;
    }
    startAccount(id);
}

void Module::deleteInstance(const QString &id) {
    release(id);
}

void Module::deleteAccount(ReqId req_id, const QString &id) {
    if (!m_records.contains(id)) {
        emit accountDeleted(req_id, id, TR("unknown-account").arg(id));
        return;
    }
    Host::get()->removeInstance(id, this);
    release(id);
    auto removal =
        m_storage.remove(QStringLiteral("%1/%2").arg(QString::fromLatin1(ACCOUNTS_DIR), id));
    m_removals.insert(removal, {req_id, id});
}

void Module::shutdown(ReqId req_id) {
    if (m_wizard_active) {
        emit shutdownFinished(req_id, TR("shutdown-wizard-open"));
        return;
    }
    m_stopping = true;
    m_shutdown_req = req_id;
    m_pending_list.clear();
    m_pending_autostart.clear();
    auto instances = std::move(m_instances);
    m_instances.clear();
    for (auto &instance : instances) {
        connect(instance->backend(), &AccountBackend::closed, this, &Module::onBackendClosed,
                qontrol::UNIQUE);
        instance->stop();
        m_closing.push_back(std::move(instance));
    }
    finishShutdown();
}

void Module::load() {
    if (m_loading || m_loaded) {
        return;
    }
    m_loading = true;
    m_keys.load();
    m_list_id = m_storage.list(QString::fromLatin1(ACCOUNTS_DIR));
}

void Module::runCreateWizard() {
    m_wizard_active = true;
    m_created.clear();
    CreatorInstance creator;
    auto *wizard = new CreateWizard(&m_storage, &m_keys);
    connect(wizard, &CreateWizard::accountCreated, this, &Module::onAccountCreated,
            qontrol::UNIQUE);
    Host::get()->openWizard(wizard, &creator);
    m_wizard_active = false;
    if (!m_created.isEmpty() && !m_stopping) {
        Host::get()->refreshLauncher();
        startAccount(m_created);
    }
    m_created.clear();
}

void Module::startAccount(const QString &id) {
    if (m_stopping || !m_records.contains(id)) {
        return;
    }
    for (const auto &instance : m_instances) {
        if (instance->id() == id) {
            Host::get()->showInstanceTab(id);
            return;
        }
    }
    auto instance = std::make_unique<Instance>(m_records.value(id), &m_storage, &m_keys);
    auto *host = Host::get();
    host->registerInstance(id, instance.get(), this);
    if (!instance->start()) {
        host->removeInstance(id, this);
        return;
    }
    m_instances.push_back(std::move(instance));
}

// Stops the instance; it is dropped once its account has written its last changes.
void Module::release(const QString &id) {
    auto it = std::ranges::find_if(m_instances,
                                   [&id](const auto &instance) { return instance->id() == id; });
    if (it == m_instances.end()) {
        return;
    }
    auto instance = std::move(*it);
    m_instances.erase(it);
    connect(instance->backend(), &AccountBackend::closed, this, &Module::onBackendClosed,
            qontrol::UNIQUE);
    instance->stop();
    m_closing.push_back(std::move(instance));
}

void Module::finishShutdown() {
    if (m_shutdown_req == 0 || !m_closing.empty() || !m_storage.idle()) {
        return;
    }
    auto reqId = m_shutdown_req;
    m_shutdown_req = 0;
    emit shutdownFinished(reqId, QString());
}

// ===== Slots =====

void Module::onEmitInstances() {
    if (m_pending_list.isEmpty()) {
        return;
    }
    auto reqId = m_pending_list.takeFirst();
    QList<QPair<QString, QString>> payload;
    for (const auto &record : m_records) {
        payload.append({record.id, record.name});
    }
    payload.append({QString::fromLatin1(CREATE_INSTANCE_ID), TR("create-account")});
    emit IModule::instances(reqId, payload);
    load();
}

void Module::onEmitAutoStart() {
    if (m_pending_autostart.isEmpty()) {
        return;
    }
    emit IModule::autoStart(m_pending_autostart.takeFirst(), QStringList{});
}

void Module::onStorageDone(quint64 id, const QString &error, const QJsonObject &answer) {
    if (id == m_list_id) {
        m_list_id = 0;
        if (!error.isEmpty() && error != QStringLiteral("not_found")) {
            m_loading = false;
            emit IModule::error(std::nullopt, TR("load-failed").arg(error));
            return;
        }
        for (const auto &entry : answer.value(QStringLiteral("entries")).toArray()) {
            auto object = entry.toObject();
            if (object.value(QStringLiteral("kind")).toString() != QStringLiteral("directory")) {
                continue;
            }
            auto path = object.value(QStringLiteral("path")).toString();
            m_config_reads.append(
                m_storage.read(path + QStringLiteral("/") + QString::fromLatin1(CONFIG_FILE)));
        }
        if (m_config_reads.isEmpty()) {
            m_loading = false;
            m_loaded = true;
        }
        return;
    }
    if (m_config_reads.removeOne(id)) {
        if (error.isEmpty()) {
            auto data =
                QByteArray::fromBase64(answer.value(QStringLiteral("data")).toString().toLatin1());
            if (auto record = recordFromJson(data); record.has_value()) {
                m_records.insert(record->id, *record);
            }
        }
        if (m_config_reads.isEmpty()) {
            m_loading = false;
            m_loaded = true;
            Host::get()->refreshLauncher();
        }
        return;
    }
    if (m_removals.contains(id)) {
        auto [reqId, account] = m_removals.take(id);
        if (error.isEmpty() || error == QStringLiteral("not_found")) {
            m_records.remove(account);
            emit accountDeleted(reqId, account, QString());
            Host::get()->refreshLauncher();
        } else {
            emit accountDeleted(reqId, account, TR("storage-error").arg(error));
        }
    }
}

void Module::onAccountCreated(const QByteArray &config) {
    auto record = recordFromJson(config);
    if (!record.has_value()) {
        return;
    }
    m_records.insert(record->id, *record);
    m_created = record->id;
}

void Module::onInstanceRemoved(const QString &id) {
    release(id);
}

void Module::onBackendClosed() {
    auto *backend = qobject_cast<AccountBackend *>(sender());
    auto it = std::ranges::find_if(
        m_closing, [backend](const auto &instance) { return instance->backend() == backend; });
    if (it == m_closing.end()) {
        return;
    }
    // Deleted once the slot returns: the backend is still emitting.
    auto *closed = it->release();
    m_closing.erase(it);
    QTimer::singleShot(0, this, [closed]() { delete closed; });
    finishShutdown();
}

void Module::onDrained() {
    finishShutdown();
}

} // namespace hashcover
