#pragma once

#include "host/PluginRegistry.h"
#include "host/ServiceAssembly.h"
#include "interfaces/backend/types.h"

#include <QJsonObject>
#include <QJsonValue>
#include <QList>
#include <QPointer>
#include <QString>
#include <QWidget>
#include <memory>
#include <optional>
#include <vector>

namespace backend {
class IAccountBackend;
class IBackendSettings;
} // namespace backend

namespace catalog {
class ComboBox;
class EndpointRow;
class Label;
class Notice;
} // namespace catalog

namespace qontrol {
class Column;
} // namespace qontrol

namespace musig {

// The blockchain backend a restored Multikey account syncs from, under the restore modal's
// review: hidden for a backup of an Electrum account. With the backup's backend plugin on, a
// picker selects it, over its own settings, tested, the backup's filled in where none is set on
// this computer. Off or not installed, the account is restored on Electrum and a notice says
// what to do. Nothing here keeps the account from being restored: settings that did not pass
// their test are not saved, and a notice says so once the account is restored.
class RestoreBackend : public QWidget {
    Q_OBJECT

public:
    // `target` is a Multikey restore target (extension::RESTORE_BACKEND).
    explicit RestoreBackend(backend::IAccountBackend *target);
    ~RestoreBackend() override;

public slots:
    void onTargetEvent(const QString &operation, const QJsonValue &payload);
    void onBackupInspected(backend::RequestId request_id, const backend::BackupInfo &info);
    void onBackendPicked(int index);
    void onEndpointEdited();
    void onTestClicked();
    void onEndpointTested(backend::RequestId request_id);
    // The plugin has read or changed its settings: the endpoints not edited here follow.
    void onSettingsChanged();
    void onSettingsError(backend::RequestId request_id, const QString &message);
    // The plugin of the settings shown stops: they are handed back, the backends listed again.
    void onSettingsRetired();

protected:
    void init();
    void doConnect();
    void view();
    void showBackend();
    // The picker over the backends on, the backup's selected.
    void listBackends(const QList<PluginRegistry::BlockchainBackend> &backends);
    void showNotice(const QString &text);
    // Restores the account over `backend`, as extension::RESTORE_BACKEND takes it, null for
    // Electrum.
    void choose(const QJsonValue &backend);
    // Shows the settings of the plugin's module.
    void openSettings(IModule *module, const QString &module_id);
    void closeSettings();
    // What the plugin's `endpoint` starts as: the backup's when none is set on this computer.
    // A plugin may share its settings between its accounts: one set stays.
    [[nodiscard]] auto offered(const backend::Endpoint &endpoint) const -> backend::Endpoint;
    void onAccountRestored(bool backend_saved);
    // Saves the endpoints that differ from the plugin's own, each having passed its test.
    void saveSettings();
    [[nodiscard]] auto settings() const -> backend::IBackendSettings *;
    // What the backup records of `endpoint`, `endpoint` itself when nothing.
    [[nodiscard]] auto backedUp(const backend::Endpoint &endpoint) const -> backend::Endpoint;

private:
    struct Row {
        backend::Endpoint endpoint;
        catalog::Label *label = nullptr;
        std::unique_ptr<catalog::EndpointRow> field;
        backend::RequestId test_req = 0;
        bool edited = false;
    };

    // Asks what its plugin was not asked yet, and tells when it may not save its settings.
    // False when the backend, or this, went meanwhile.
    auto askAccess(const PluginRegistry::BlockchainBackend &backend) -> bool;
    void test(Row &row);
    auto rowOfRequest(backend::RequestId request_id) -> Row *;

    QPointer<backend::IAccountBackend> m_target;
    // As extension::RESTORE_BACKEND sends it, empty for Electrum.
    QJsonObject m_backup;
    QString m_account;
    std::optional<backend::Network> m_network;
    bool m_restored = false;
    std::unique_ptr<host::ServiceAssembly> m_assembly;
    backend::RequestId m_save_req = 0;
    // The settings shown are of the backup's backend.
    bool m_is_backed_up = false;
    std::vector<Row> m_rows;
    catalog::Label *m_title = nullptr;
    catalog::ComboBox *m_picker = nullptr;
    catalog::Label *m_settings_text = nullptr;
    qontrol::Column *m_endpoints = nullptr;
    catalog::Notice *m_notice = nullptr;
};

} // namespace musig
