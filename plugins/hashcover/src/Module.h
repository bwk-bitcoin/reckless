#pragma once

#include <memory>
#include <vector>

#include <QJsonObject>
#include <QMap>

#include <interfaces/module.h>

#include "AccountBackend.h"
#include "KeyStore.h"
#include "PluginStorage.h"

namespace hashcover {

class Instance;

// The hashcover module: lists the saved mr() accounts and the creator, opens an
// account as an instance, deletes one with its files, and on shutdown closes every
// account and drains the storage.
class Module final : public IModule {
    Q_OBJECT

public:
    Module();
    ~Module() override;

    [[nodiscard]] auto meta() const -> QMap<QString, QString> override;
    auto list() -> ReqId override;
    auto autoStart() -> ReqId override;
    void startInstance(const QString &id) override;
    void deleteInstance(const QString &id) override;
    void deleteAccount(ReqId req_id, const QString &id) override;
    void shutdown(ReqId req_id) override;

public slots:
    void onEmitInstances();
    void onEmitAutoStart();
    void onStorageDone(quint64 id, const QString &error, const QJsonObject &answer);
    void onAccountCreated(const QByteArray &config);
    void onInstanceRemoved(const QString &id);
    void onBackendClosed();
    void onDrained();

protected:
    void load();
    void runCreateWizard();
    void startAccount(const QString &id);
    void release(const QString &id);
    void finishShutdown();

private:
    PluginStorage m_storage;
    KeyStore m_keys{&m_storage};
    QMap<QString, AccountRecord> m_records;
    std::vector<std::unique_ptr<Instance>> m_instances;
    std::vector<std::unique_ptr<Instance>> m_closing;
    QList<ReqId> m_pending_list;
    QList<ReqId> m_pending_autostart;
    bool m_loading = false;
    bool m_loaded = false;
    quint64 m_list_id = 0;
    QList<quint64> m_config_reads;
    QMap<quint64, QPair<ReqId, QString>> m_removals;
    QString m_created;
    bool m_wizard_active = false;
    bool m_stopping = false;
    ReqId m_shutdown_req = 0;
};

} // namespace hashcover
