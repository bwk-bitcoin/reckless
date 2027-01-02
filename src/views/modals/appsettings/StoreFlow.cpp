#include "StoreFlow.h"

#include "AppController.h"
#include "catalog/Button.h"
#include "catalog/ClearRows.h"
#include "catalog/SelectRow.h"
#include "catalog/Variants.h"
#include "catalog/containers/ModalActions.h"
#include "catalog/containers/ScrollArea.h"
#include "catalog/containers/Section.h"
#include "catalog/containers/ViewSlots.h"
#include "catalog/display/Badge.h"
#include "catalog/display/Label.h"
#include "catalog/display/Markdown.h"
#include "catalog/feedback/EmptyState.h"
#include "catalog/feedback/Notice.h"
#include "catalog/form/FieldGroup.h"
#include "catalog/inputs/ComboBox.h"
#include "host/PluginRegistry.h"
#include "host/PluginStore.h"
#include "i18n/Tr.h"
#include "theme/Icon.h"
#include "theme/Palette.h"
#include "views/PluginTrust.h"
#include "views/modals/PluginWarning.h"

#include <QDateTime>
#include <QLocale>
#include <QVariant>
#include <Qontrol>
#include <algorithm>
#include <common.h>
#include <string>

namespace modal {

using catalog::Label;
using catalog::LabelRole;
using catalog::LabelTone;
using catalog::Notice;

namespace {

const char *const K_PLUGIN_ID = "pluginId";

auto text(const rust::String &value) -> QString {
    return QString::fromUtf8(value.data(), static_cast<qsizetype>(value.size()));
}

auto categoryName(StoreCategory category) -> QString {
    switch (category) {
    case StoreCategory::Account:
        return TR("store-category-account");
    case StoreCategory::Chain:
        return TR("store-category-chain");
    case StoreCategory::Feed:
        return TR("store-category-feed");
    case StoreCategory::Signer:
        return TR("store-category-signer");
    case StoreCategory::Theme:
        return TR("store-category-theme");
    case StoreCategory::Translation:
        return TR("store-category-translation");
    case StoreCategory::Tool:
        break;
    }
    return TR("store-category-tool");
}

auto versionName(const StoreVersion &version) -> QString {
    auto name = text(version.version);
    switch (version.fit) {
    case StoreFit::OtherInterface:
        return TR("store-version-interface").arg(name);
    case StoreFit::OtherPlatform:
        return TR("store-version-platform").arg(name);
    case StoreFit::Frozen:
        if (!version.is_installed) {
            return TR("store-version-frozen").arg(name);
        }
        break;
    case StoreFit::Fits:
        break;
    }
    return version.is_installed ? TR("store-version-installed").arg(name) : name;
}

// The version a plugin's page opens on: its update, else the newest that runs here.
auto proposedVersion(const StorePlugin &plugin) -> QString {
    if (!plugin.update.empty()) {
        return text(plugin.update);
    }
    auto fitting = std::ranges::find(plugin.versions, StoreFit::Fits, &StoreVersion::fit);
    if (fitting != plugin.versions.end()) {
        return text(fitting->version);
    }
    return plugin.versions.empty() ? QString() : text(plugin.versions.front().version);
}

auto value() -> Label * {
    auto *label = new Label(LabelRole::Body);
    label->setTextInteractionFlags(Qt::TextSelectableByMouse);
    label->setTextFormat(Qt::PlainText);
    label->setWordWrap(true);
    return label;
}

} // namespace

StoreFlow::StoreFlow(PluginStore *store) : m_store(store) {
    init();
    doConnect();
    view();
}

void StoreFlow::start() {
    // What is installed may have changed since the last read.
    m_store->read();
    showList();
}

void StoreFlow::init() {
    initList();
    initPlugin();
}

void StoreFlow::doConnect() {
    connectList();
    connectPlugin();
    connect(m_store, &PluginStore::changed, this, &StoreFlow::onStoreChanged, qontrol::UNIQUE);
    connect(m_store, &PluginStore::installFinished, this, &StoreFlow::onInstallFinished,
            qontrol::UNIQUE);
}

void StoreFlow::view() {
    m_list = viewList();
    m_page = viewPlugin();
    viewSlots()->keep(m_page);
    viewSlots()->keep(m_page_actions);
}

// ===== List view =====

void StoreFlow::initList() {
    m_updated = new Label(LabelRole::Caption);
    m_updated->setTone(LabelTone::Muted);
    m_update_btn = catalog::btnUpdatePluginsList();
    m_list_error = new Notice(Notice::Tone::Error);
    m_list_error->setVisible(false);
    m_rows = new qontrol::Column;
    m_list_actions = new catalog::ModalActions;
    m_list_actions->setBack(catalog::ModalActions::Back::AllSettings);
}

void StoreFlow::connectList() {
    connect(m_update_btn, &QPushButton::clicked, this, &StoreFlow::onUpdateClicked,
            qontrol::UNIQUE);
    connect(m_list_actions, &catalog::ModalActions::backClicked, this, &StoreFlow::onBackClicked,
            qontrol::UNIQUE);
}

auto StoreFlow::viewList() -> catalog::ScrollArea * {
    auto *column = (new qontrol::Column)
                       ->spacing(resolve(Spacing::M))
                       ->push((new qontrol::Row)
                                  ->spacing(resolve(Spacing::M))
                                  ->push(m_updated)
                                  ->pushSpacer()
                                  ->push(m_update_btn))
                       ->push(m_list_error)
                       ->push(m_rows);
    auto *scroll = new catalog::ScrollArea;
    scroll->setFitContent(true);
    column->setFixedWidth(metric::SETTINGS_BODY_WIDTH);
    scroll->setWidget(column);
    return scroll;
}

void StoreFlow::showList() {
    m_view = View::List;
    refreshList();
    viewSlots()->setHeader(nullptr);
    viewSlots()->setBody(m_list);
    viewSlots()->setFooter(m_list_actions);
    emit viewChanged(TR("store-title"), ModalWidth::Wide);
}

void StoreFlow::refreshList() {
    const auto &store = m_store->view();
    bool refreshing = m_store->refreshing();
    m_update_btn->setEnabled(!refreshing);
    auto fetched = store.has_value() ? store->fetched_at : 0;
    if (refreshing) {
        m_updated->setText(TR("store-updating"));
    } else if (fetched == 0) {
        m_updated->setText(TR("store-never-updated"));
    } else {
        auto date = QDateTime::fromSecsSinceEpoch(static_cast<qint64>(fetched));
        m_updated->setText(
            TR("store-updated-at").arg(QLocale().toString(date, QLocale::ShortFormat)));
    }
    bool unread = store.has_value() && !store->is_ok;
    m_list_error->setTitle(unread ? TR("store-read-failed") : TR("store-update-failed"));
    m_list_error->setText(unread ? text(store->error) : m_store->error());
    m_list_error->setVisible(!refreshing && (unread || !m_store->error().isEmpty()));

    // clear() also resets the layout spacing.
    catalog::clearRows(m_rows);
    m_rows->spacing(resolve(Spacing::S));
    if (!store.has_value()) {
        return;
    }
    for (const auto &plugin : store->plugins) {
        auto *row = pluginRow(plugin);
        m_rows->push(row);
        row->show();
    }
    if (store->plugins.empty() && !unread) {
        auto *empty =
            new catalog::EmptyState(icon::puzzle, TR("store-empty"), TR("store-empty-text"));
        m_rows->push(empty);
        empty->show();
    }
}

auto StoreFlow::pluginRow(const StorePlugin &plugin) -> catalog::SelectRow * {
    auto *row = new catalog::SelectRow;
    row->setIcon(icon::puzzle);
    row->setTitle(text(plugin.name));
    row->setSub(text(plugin.summary));
    auto *pills = (new qontrol::Row)->spacing(resolve(Spacing::XS));
    auto proposed = proposedVersion(plugin);
    for (const auto &version : plugin.versions) {
        if (text(version.version) == proposed) {
            pills->push(views::trustPill(version.trust));
        }
    }
    if (!plugin.update.empty()) {
        pills->push(catalog::pillPluginUpdate(text(plugin.update)));
    } else if (!plugin.installed_version.empty()) {
        row->setMeta(TR("store-version-installed").arg(text(plugin.installed_version)));
    }
    row->setStatus(pills);
    row->setProperty(K_PLUGIN_ID, text(plugin.id));
    connect(row, &catalog::SelectRow::clicked, this, &StoreFlow::onPluginClicked, qontrol::UNIQUE);
    return row;
}

// ===== Plugin view =====

void StoreFlow::initPlugin() {
    m_summary = value();
    m_pills = new qontrol::Row;
    m_external = new Notice(Notice::Tone::Warning);
    m_result = new Notice;
    m_result->setVisible(false);
    m_versions = new catalog::ComboBox;
    m_versions->setMinimumWidth(metric::SETTINGS_PICKER_WIDTH);
    m_versions->setSizeAdjustPolicy(QComboBox::AdjustToContents);
    m_author = value();
    m_author_key = new Label(LabelRole::Mono);
    m_author_key->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_license = value();
    m_source = value();
    m_access = new qontrol::Column;
    m_changes = new catalog::Markdown;
    m_description = new catalog::Markdown;
    m_page_actions = new catalog::ModalActions;
    m_page_actions->setBack(catalog::ModalActions::Back::Back);
    m_install_btn = catalog::btnInstallPlugin();
    m_page_actions->addAction(m_install_btn);
}

void StoreFlow::connectPlugin() {
    connect(m_versions, qOverload<int>(&QComboBox::activated), this, &StoreFlow::onVersionActivated,
            qontrol::UNIQUE);
    connect(m_install_btn, &QPushButton::clicked, this, &StoreFlow::onNextClicked, qontrol::UNIQUE);
    connect(m_page_actions, &catalog::ModalActions::backClicked, this, &StoreFlow::onBackClicked,
            qontrol::UNIQUE);
}

auto StoreFlow::viewPlugin() -> catalog::ScrollArea * {
    m_fields = new catalog::FieldGroup;
    m_fields->addField(TR("store-version"), m_versions)
        ->addField(TR("store-author"), m_author)
        ->addField(TR("store-author-key"), m_author_key, true)
        ->addField(TR("store-license"), m_license)
        ->addField(TR("store-source"), m_source);
    auto *access = new catalog::Section(TR("store-access"));
    access->setContent(m_access);
    m_changes_section = new catalog::Section(TR("store-changes"));
    m_changes_section->setContent(m_changes);
    auto *description = new catalog::Section(TR("store-description"));
    description->setContent(m_description);
    auto *column = (new qontrol::Column)
                       ->spacing(resolve(Spacing::M))
                       ->push(m_result)
                       ->push(m_summary)
                       ->push(m_pills)
                       ->push(m_external)
                       ->push(m_fields)
                       ->push(access)
                       ->push(m_changes_section)
                       ->push(description);
    auto *scroll = new catalog::ScrollArea;
    scroll->setFitContent(true);
    column->setFixedWidth(metric::SETTINGS_BODY_WIDTH);
    scroll->setWidget(column);
    return scroll;
}

void StoreFlow::showPlugin() {
    const auto *shown = plugin();
    if (shown == nullptr) {
        showList();
        return;
    }
    m_view = View::Plugin;
    refreshPlugin();
    viewSlots()->setHeader(nullptr);
    viewSlots()->setBody(m_page);
    viewSlots()->setFooter(m_page_actions);
    emit viewChanged(text(shown->name), ModalWidth::Wide);
}

void StoreFlow::refreshPlugin() {
    const auto *shown = plugin();
    if (shown == nullptr) {
        showList();
        return;
    }
    m_summary->setText(text(shown->summary));
    m_author->setText(text(shown->author));
    m_license->setText(text(shown->license));
    m_source->setText(text(shown->repository));
    m_description->setText(text(shown->description));
    fillVersions(*shown);
    for (const auto &version : shown->versions) {
        if (text(version.version) == m_versions->currentData().toString()) {
            refreshVersion(*shown, version);
        }
    }
}

void StoreFlow::fillVersions(const StorePlugin &plugin) {
    m_versions->clear();
    for (const auto &version : plugin.versions) {
        m_versions->addItem(versionName(version), text(version.version));
        m_versions->setItemEnabled(m_versions->count() - 1, version.fit == StoreFit::Fits);
    }
    auto index = m_version.isEmpty() ? -1 : m_versions->findData(m_version);
    m_versions->setCurrentIndex(index >= 0 ? index : m_versions->findData(proposedVersion(plugin)));
}

void StoreFlow::refreshVersion(const StorePlugin &plugin, const StoreVersion &version) {
    // clear() also resets the layout spacing.
    catalog::clearRows(m_pills);
    m_pills->spacing(resolve(Spacing::S));
    m_pills->push(views::trustPill(version.trust));
    if (version.stop != PluginStop::None) {
        m_pills->push(catalog::pillPluginStopped());
    }
    auto *category = new catalog::Badge(categoryName(plugin.category));
    m_pills->push(category)->pushSpacer();
    bool stopped = version.stop != PluginStop::None;
    m_external->setTone(stopped ? Notice::Tone::Error : Notice::Tone::Warning);
    m_external->setText(stopped ? views::stopReason(version.stop) : TR("store-external-text"));
    m_external->setVisible(stopped || version.trust != PluginTrust::Reviewed);
    m_author_key->setTextWrapAnywhere(text(version.author_key));
    fillAccess(version.access);
    m_changes->setText(text(version.changes));
    m_changes_section->setVisible(!version.changes.empty());

    auto reason = refusal(version);
    m_page_actions->setReason(reason);
    m_install_btn->setEnabled(reason.isEmpty());
    bool updates = !plugin.update.empty() && version.version == plugin.update;
    m_install_btn->setText(updates ? TR("btn-update-plugin") : TR("btn-install-plugin"));
}

void StoreFlow::fillAccess(const PluginGrantedAccess &access) {
    // clear() also resets the layout spacing.
    catalog::clearRows(m_access);
    m_access->spacing(resolve(Spacing::S));

    struct Grant {
        bool asked;
        IconFn icon;
        QString title;
        QString sub;
    };

    const QList<Grant> grants{
        {access.account, icon::users, TR("plugin-access-accounts"),
         TR("plugin-access-accounts-sub")},
        {access.labels, icon::pencil, TR("plugin-access-labels"), TR("plugin-access-labels-sub")},
        {access.psbts, icon::send, TR("plugin-access-psbts"), TR("plugin-access-psbts-sub")},
        {access.keys, icon::key, TR("plugin-access-keys"), TR("plugin-access-keys-sub")},
        {access.state, icon::folder, TR("plugin-access-state"), TR("plugin-access-state-sub")},
    };
    for (const auto &grant : grants) {
        if (!grant.asked) {
            continue;
        }
        auto *row = new catalog::SelectRow;
        row->setIcon(grant.icon);
        row->setTitle(grant.title);
        row->setSub(grant.sub);
        row->setClickable(false);
        m_access->push(row);
        row->show();
    }
    if (std::ranges::none_of(grants, &Grant::asked)) {
        auto *none = new Label(TR("store-access-none"), LabelRole::Body);
        m_access->push(none);
        none->show();
    }
}

auto StoreFlow::refusal(const StoreVersion &version) const -> QString {
    if (!m_store->installing().isEmpty()) {
        return TR("store-installing");
    }
    if (version.is_installed) {
        return TR("store-reason-installed");
    }
    switch (version.fit) {
    case StoreFit::OtherInterface:
        return TR("store-reason-interface");
    case StoreFit::OtherPlatform:
        return TR("store-reason-platform");
    case StoreFit::Frozen:
        return TR("store-reason-frozen");
    case StoreFit::Fits:
        break;
    }
    return views::refusal(version.admission, true);
}

void StoreFlow::warnThenInstall(PluginTrust trust, const QString &name, const QString &version,
                                const QString &digest) {
    m_confirmed_version = version;
    m_confirmed_digest = digest;
    auto *modal = new PluginWarning(PluginWarning::installing(trust), name, version);
    connect(modal, &PluginWarning::confirmed, this, &StoreFlow::onInstallConfirmed,
            qontrol::UNIQUE);
    AppController::execModal(modal);
}

// ===== Shared =====

auto StoreFlow::plugin() const -> const StorePlugin * {
    const auto &store = m_store->view();
    if (!store.has_value()) {
        return nullptr;
    }
    auto id = m_plugin_id.toStdString();
    auto found = std::ranges::find_if(
        store->plugins, [&id](const auto &plugin) { return std::string(plugin.id) == id; });
    return found != store->plugins.end() ? &*found : nullptr;
}

// ===== Slots =====

void StoreFlow::onBackClicked() {
    if (m_view == View::Plugin) {
        showList();
        return;
    }
    emit back();
}

void StoreFlow::onNextClicked() {
    const auto *shown = plugin();
    if (shown == nullptr) {
        showList();
        return;
    }
    auto picked = m_versions->currentData().toString();
    for (const auto &version : shown->versions) {
        if (text(version.version) != picked) {
            continue;
        }
        m_version = picked;
        m_result->setVisible(false);
        if (version.admission == PluginAdmission::Confirm) {
            warnThenInstall(version.trust, text(shown->name), picked, text(version.digest));
        } else {
            m_store->install(m_plugin_id, picked);
        }
        return;
    }
}

void StoreFlow::onInstallConfirmed() {
    m_store->install(m_plugin_id, m_confirmed_version, m_confirmed_digest);
}

void StoreFlow::onStoreChanged() {
    if (m_view == View::List) {
        refreshList();
    } else {
        refreshPlugin();
    }
}

void StoreFlow::onInstallFinished(const PluginInstallResult &result) {
    bool failed = !result.is_ok;
    auto error = text(result.error);
    // The list said less than the bundle: the user is warned of the build downloaded.
    if (failed && error.isEmpty() && result.admission == PluginAdmission::Confirm) {
        warnThenInstall(result.trust, text(result.name), text(result.version), text(result.digest));
        return;
    }
    if (failed && error.isEmpty()) {
        error = views::refusal(result.admission, true);
    }
    auto *registry = AppController::get()->pluginRegistry();
    bool running = registry->isPluginEnabled(text(result.plugin_id));
    m_result->setTone(failed ? Notice::Tone::Error : Notice::Tone::Success);
    m_result->setTitle(failed ? TR("store-install-failed") : QString());
    m_result->setText(failed ? error
                             : (running ? TR("store-updated") : TR("store-installed"))
                                   .arg(text(result.name), text(result.version)));
    m_result->setVisible(true);
}

void StoreFlow::onUpdateClicked() {
    m_store->refresh();
}

void StoreFlow::onPluginClicked() {
    if (sender() == nullptr) {
        return;
    }
    m_plugin_id = sender()->property(K_PLUGIN_ID).toString();
    m_version.clear();
    m_result->setVisible(false);
    showPlugin();
}

void StoreFlow::onVersionActivated([[maybe_unused]] int index) {
    m_version = m_versions->currentData().toString();
    refreshPlugin();
}

} // namespace modal
