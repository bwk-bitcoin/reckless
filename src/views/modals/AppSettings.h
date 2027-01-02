#pragma once

#include "interfaces/host.h"
#include "interfaces/types.h"
#include "theme/Palette.h"
#include <QHash>
#include <QList>
#include <QPointer>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QWidget>
#include <Qontrol>
#include <memory>
#include <reckless.h>

class QDragEnterEvent;
class QDropEvent;
class QEvent;
class QHideEvent;
class QThread;

namespace catalog {
class Button;
class ComboBox;
class Card;
class EmptyState;
class FieldGroup;
class FieldNote;
class Label;
class ModalStatus;
class Notice;
class ScrollArea;
class Section;
class SelectRow;
class Separator;
class Toggle;
class ViewSlots;
} // namespace catalog

class PluginRegistry;
class PluginStore;
class IThemeProvider;

namespace modal {

class AccessSettings;
class AppSettingsFlow;
class DisablePlugin;
class RemovePlugin;

// The global Settings, the page of the Settings tab right of Keys
// (ws-plaude/silent#46): General, Plugin Manager and Extension Settings on the main
// view; a module's settings section is a flow shown in its place, with its way back.
// Removing and disabling a plugin are confirmed in a modal over the tab
// (ws-plaude/silent#108, #124), and a plugin's access opens in one (#128).
class AppSettings : public QWidget {
    Q_OBJECT

public:
    explicit AppSettings(QWidget *parent = nullptr);
    ~AppSettings() override;

public slots:
    void onThemeSelectionChanged(int index);
    void onLanguageSelectionChanged(int index);
    // The languages, or the one shown, changed: a plugin giving one came or went.
    void onLanguagesChanged();
    void onPluginToggled(bool enabled);
    void onPluginAccessClicked();
    void onPluginRemoveClicked();
    void onPluginRemoveConfirmed(const QString &plugin_id);
    void onPluginDisableRetryClicked();
    void onPluginStopFinished(const QString &plugin_id, bool removed, const QString &error);
    void onPluginsChanged();
    void onRetryPluginState();
    void onImportFinished();
    // The dropped bundles sealed into the state, by plugin id, and why the others were not.
    void onBundlesImported(const QStringList &plugin_ids, const QStringList &errors);
    void onImportConfirmed();
    void onPluginRunConfirmed();
    void onGetPluginsClicked();
    void onStoreChanged();
    void onStoreSettingsActivated();
    void onOpenSectionClicked();
    void onHostSettingsSectionsChanged();
    void onHostInstanceChanged(const QString &id);
    void onThemeNames(ReqId req_id, const QStringList &themes);
    void onThemePalette(ReqId req_id, theme::Palette palette);
    void onFlowViewChanged(const QString &title, ModalWidth width);
    void onFlowBack();
    void onPluginDisableConfirmed(const QString &plugin_id);
    void onPriceSourcesChanged();
    void onPriceSourceActivated(int index);
    void onPriceCurrencyActivated(int index);
    void onFeeSourcesChanged();
    void onFeePreferencesActivated(int index);

protected:
    void init();
    void doConnect();
    void view();

    // Main view
    // Main view
    void initMain();
    void connectMain();
    void initPrices();
    void connectPrices();
    void initFees();
    void connectFees();
    auto viewMain() -> catalog::ScrollArea *;
    auto buildGeneral() -> QWidget *;
    auto buildPlugins() -> QWidget *;
    void showMain();
    void initStore();
    void connectStore();
    auto buildStore() -> QWidget *;
    auto pluginRow(const QString &id, const QString &meta) -> catalog::SelectRow *;
    // Who stands for the plugin and what the store says of it.
    [[nodiscard]] auto pluginMarks(const QString &id) const -> QWidget *;
    void requestPluginDisable(const QString &id);

    // A dropped bundle; `confirmed` is the digest of the build the user was warned about.
    struct Drop {
        QString path;
        QString confirmed;
        PluginInstallResult result{};
    };

    void importPlugins(const QList<Drop> &drops);
    // Adds the plugins dropped on the window (ws-plaude/silent#41).
    void dragEnterEvent(QDragEnterEvent *event) override;
    void dropEvent(QDropEvent *event) override;
    void rebuildSettingSectionRows();
    [[nodiscard]] auto sectionModuleName(Host::SectionId section) const -> QString;
    void refreshThemeProviders();
    void requestThemeList();
    void applyPersistedTheme();
    void setThemePickerIndexSilently(int index);
    // The picker on the active theme, once it is listed.
    void showSelectedTheme();
    void updateThemeNote();
    void updateLanguageNote();
    void switchToLightTheme();

    // Shared
    // Shared
    void changeEvent(QEvent *event) override;
    // Leaving the tab ends what was open in it, as closing the window did.
    void hideEvent(QHideEvent *event) override;
    // The title and the content width of the view now shown, the title inset as its
    // content is.
    void setView(const QString &title, int width, int title_inset);
    void retranslateUi();
    void openFlow(AppSettingsFlow *flow);
    void closeFlow();

private:
    catalog::Label *m_title = nullptr;
    qontrol::Row *m_title_row = nullptr;
    qontrol::Column *m_column = nullptr;
    catalog::ViewSlots *m_slots = nullptr;
    catalog::ScrollArea *m_main = nullptr;

    catalog::Section *m_general = nullptr;
    catalog::FieldGroup *m_theme_field = nullptr;
    catalog::FieldGroup *m_language_field = nullptr;
    catalog::ComboBox *m_theme_picker = nullptr;
    catalog::ComboBox *m_language_picker = nullptr;
    catalog::FieldNote *m_theme_note = nullptr;
    catalog::FieldNote *m_language_note = nullptr;
    catalog::Section *m_prices = nullptr;
    catalog::Separator *m_prices_separator = nullptr;
    catalog::FieldGroup *m_price_source_field = nullptr;
    catalog::FieldGroup *m_price_currency_field = nullptr;
    catalog::ComboBox *m_price_source_picker = nullptr;
    catalog::ComboBox *m_price_currency_picker = nullptr;
    catalog::Section *m_fees = nullptr;
    catalog::FieldGroup *m_fee_mode_field = nullptr;
    catalog::ComboBox *m_fee_mode_picker = nullptr;
    catalog::ComboBox *m_fee_source_picker = nullptr;
    catalog::FieldGroup *m_fee_source_field = nullptr;

    catalog::Section *m_plugins = nullptr;
    // The only way a plugin comes in: dropped on the window, sealed into the state.
    catalog::Card *m_plugin_drop = nullptr;
    catalog::Label *m_plugin_drop_caption = nullptr;
    catalog::Notice *m_plugin_notice = nullptr;
    catalog::Notice *m_removal_notice = nullptr;
    catalog::Button *m_removal_retry_btn = nullptr;
    catalog::Label *m_plugin_result = nullptr;
    qontrol::Column *m_plugins_column = nullptr;
    // Seals the dropped bundles off the GUI thread; no other drop is taken meanwhile.
    QPointer<QThread> m_import_worker;
    std::shared_ptr<QList<Drop>> m_import;
    // The drop of the warning shown, and the ones the user confirmed.
    Drop m_warned_drop;
    QList<Drop> m_confirmed_drops;
    // The stopped plugin of the warning shown.
    QString m_warned_plugin;
    catalog::Button *m_get_plugins_btn = nullptr;
    catalog::FieldGroup *m_store_fields = nullptr;
    catalog::ComboBox *m_store_refresh = nullptr;
    catalog::Toggle *m_store_unreviewed = nullptr;
    catalog::Notice *m_store_notice = nullptr;

    catalog::Separator *m_extensions_separator = nullptr;
    catalog::Section *m_extensions = nullptr;
    qontrol::Column *m_section_column = nullptr;

    PluginRegistry *m_plugin_registry = nullptr;
    PluginStore *m_plugin_store = nullptr;
    Host *m_host = nullptr;
    HostEvents *m_host_events = nullptr;
    QHash<QString, QString> m_plugin_meta;
    // The disable confirmation while it runs over the tab, and whether it was confirmed.
    QPointer<DisablePlugin> m_disable_modal;
    bool m_disable_confirmed = false;
    // The removal confirmation while it runs over the tab.
    QPointer<RemovePlugin> m_remove_modal;
    // The open access modal, withdrawn with the others when the plugin state cannot be read.
    QPointer<AccessSettings> m_access_modal;
    QSet<QString> m_stopping_theme_plugins;
    QString m_unloading_id;

    QList<IThemeProvider *> m_theme_providers;
    QHash<IThemeProvider *, QString> m_provider_plugin;
    QHash<ReqId, IThemeProvider *> m_pending_theme_list;
    QHash<ReqId, IThemeProvider *> m_pending_palette;
    QHash<QString, IThemeProvider *> m_provider_for_theme_name;
    QHash<QString, QString> m_theme_plugin;
    bool m_updating_theme_picker = false;
    bool m_updating_language_picker = false;
    // The language was picked in this page: it says so.
    bool m_language_saved = false;
    QString m_pending_theme_to_apply;
    QString m_selected_theme;

    // The flow picked off the main view, deleted once it goes back or the tab is left.
    AppSettingsFlow *m_flow = nullptr;
};

// One page off the main settings, embedded in AppSettings in place of the main view:
// its views, their button bars and the work behind them. Deleting it stops that work.
class AppSettingsFlow : public QWidget {
    Q_OBJECT

public:
    explicit AppSettingsFlow(QWidget *parent = nullptr);
    // Shows the first view, once AppSettings listens to the signals.
    virtual void start() = 0;

signals:
    // The window title and width of the view now shown.
    void viewChanged(const QString &title, ModalWidth width);
    // Back left the flow: AppSettings shows its main view again.
    void back();

protected:
    [[nodiscard]] auto viewSlots() const -> catalog::ViewSlots *;

private:
    catalog::ViewSlots *m_slots = nullptr;
};

} // namespace modal
