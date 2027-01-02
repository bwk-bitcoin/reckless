#pragma once

#include <QList>
#include <QString>
#include <QWidget>
#include <cstdint>
#include <reckless.h>

#include "views/modals/AppSettings.h"

class PluginStore;

namespace catalog {
class Button;
class ComboBox;
class FieldGroup;
class Label;
class Markdown;
class ModalActions;
class Notice;
class ScrollArea;
class Section;
class SelectRow;
} // namespace catalog

namespace qontrol {
class Column;
class Row;
} // namespace qontrol

namespace modal {

// The plugins the store lists, then the page of the one picked: who stands for it, what it
// asks, and the version to install.
class StoreFlow final : public AppSettingsFlow {
    Q_OBJECT

public:
    explicit StoreFlow(PluginStore *store);
    void start() override;

public slots:
    void onBackClicked();
    void onNextClicked();
    void onStoreChanged();
    void onInstallFinished(const PluginInstallResult &result);
    void onUpdateClicked();
    void onPluginClicked();
    void onVersionActivated(int index);
    void onInstallConfirmed();

protected:
    void init();
    void doConnect();
    void view();

    // List view
    void initList();
    void connectList();
    [[nodiscard]] auto viewList() -> catalog::ScrollArea *;
    void showList();
    void refreshList();
    [[nodiscard]] auto pluginRow(const StorePlugin &plugin) -> catalog::SelectRow *;

    // Plugin view
    void initPlugin();
    void connectPlugin();
    [[nodiscard]] auto viewPlugin() -> catalog::ScrollArea *;
    void showPlugin();
    // The page of the plugin picked, on the version picked while it is still listed.
    void refreshPlugin();
    void fillVersions(const StorePlugin &plugin);
    void refreshVersion(const StorePlugin &plugin, const StoreVersion &version);
    void fillAccess(const PluginGrantedAccess &access);
    // Why the version picked cannot be installed, empty when it can.
    [[nodiscard]] auto refusal(const StoreVersion &version) const -> QString;
    // Warns first when `trust` asks for it: `digest` is the build the user then confirms.
    void warnThenInstall(PluginTrust trust, const QString &name, const QString &version,
                         const QString &digest);

    // Shared
    // Null once the store no longer lists it.
    [[nodiscard]] auto plugin() const -> const StorePlugin *;

private:
    enum class View : std::uint8_t { List, Plugin };

    PluginStore *m_store = nullptr;
    View m_view = View::List;

    catalog::ScrollArea *m_list = nullptr;
    catalog::Label *m_updated = nullptr;
    catalog::Button *m_update_btn = nullptr;
    catalog::Notice *m_list_error = nullptr;
    qontrol::Column *m_rows = nullptr;
    catalog::ModalActions *m_list_actions = nullptr;

    catalog::ScrollArea *m_page = nullptr;
    catalog::Label *m_summary = nullptr;
    qontrol::Row *m_pills = nullptr;
    catalog::Notice *m_external = nullptr;
    catalog::Notice *m_result = nullptr;
    catalog::FieldGroup *m_fields = nullptr;
    catalog::ComboBox *m_versions = nullptr;
    catalog::Label *m_author = nullptr;
    catalog::Label *m_author_key = nullptr;
    catalog::Label *m_license = nullptr;
    catalog::Label *m_source = nullptr;
    qontrol::Column *m_access = nullptr;
    catalog::Section *m_changes_section = nullptr;
    catalog::Markdown *m_changes = nullptr;
    catalog::Markdown *m_description = nullptr;
    catalog::ModalActions *m_page_actions = nullptr;
    catalog::Button *m_install_btn = nullptr;

    QString m_plugin_id;
    // Empty until the user picks one.
    QString m_version;
    // The build of the warning shown.
    QString m_confirmed_version;
    QString m_confirmed_digest;
};

} // namespace modal
