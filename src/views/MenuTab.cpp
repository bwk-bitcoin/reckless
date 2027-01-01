#include "MenuTab.h"
#include "AppController.h"
#include "catalog/Button.h"
#include "catalog/ClearRows.h"
#include "catalog/Variants.h"
#include "catalog/display/Label.h"
#include "catalog/feedback/MessageModal.h"
#include "host/Host.h"
#include "host/PluginRegistry.h"
#include "i18n/Tr.h"
#include "interfaces/module.h"
#include "theme/Icon.h"
#include "theme/Palette.h"
#include "theme/Theme.h"
#include "views/LauncherEntries.h"
#include "views/modals/AccountType.h"
#include "views/modals/ConfirmDelete.h"
#include <QEvent>
#include <Qontrol>
#include <common.h>

using catalog::Label;
using catalog::LabelRole;

MenuTab::MenuTab(QWidget *parent) : QWidget(parent) {
    init();
    doConnect();
    view();
}

void MenuTab::init() {
    m_create_btn = catalog::btnCreateAccount();
    m_create_btn->setVisible(false);

    m_accounts_column = new qontrol::Column;

    m_host = Host::get();
    if (m_host != nullptr) {
        m_host_events = m_host->events();
    }
}

void MenuTab::doConnect() {
    auto *controller = AppController::get();
    connect(m_create_btn, &QPushButton::clicked, this, &MenuTab::onCreateClicked, qontrol::UNIQUE);
    connect(controller, &AppController::accountList, this, &MenuTab::onAccountList,
            qontrol::UNIQUE);
    if (controller != nullptr && controller->pluginRegistry() != nullptr) {
        connect(controller->pluginRegistry(), &PluginRegistry::enabledPluginsChanged, this,
                &MenuTab::onPluginRegistryChanged, qontrol::UNIQUE);
        connect(controller->pluginRegistry(), &PluginRegistry::accountDeletionFinished, this,
                &MenuTab::onAccountDeletionFinished, qontrol::UNIQUE);
    }
    if (m_host_events != nullptr) {
        connect(m_host_events, &HostEvents::instanceRegistered, this,
                &MenuTab::onHostInstanceChanged, qontrol::UNIQUE);
        connect(m_host_events, &HostEvents::instanceRemoved, this, &MenuTab::onHostInstanceChanged,
                qontrol::UNIQUE);
        connect(m_host_events, &HostEvents::settingSectionsChanged, this,
                &MenuTab::onHostSettingsChanged, qontrol::UNIQUE);
    }
    onRefreshLauncherItems();
}

void MenuTab::onCreateClicked() {
    AppController::execModal(new modal::AccountType(m_creators));
}

void MenuTab::onItemClicked() {
    views::openLauncherEntry(sender(), TR("launcher-account-closing-title"));
}

void MenuTab::onTrashClicked() {
    auto *btn = qobject_cast<QPushButton *>(sender());
    if (btn == nullptr) {
        return;
    }
    auto id = btn->property("accountName").toString();
    auto modulePtr = btn->property("modulePtr").toULongLong();
    // NOLINTNEXTLINE(performance-no-int-to-ptr)
    auto *module = reinterpret_cast<IModule *>(modulePtr);
    if (module == nullptr || id.isEmpty()) {
        return;
    }
    m_pending_delete_module = module;
    m_pending_delete_id = id;
    auto *modal = new modal::ConfirmDelete(entryName(module, id));
    connect(modal, &modal::ConfirmDelete::confirmed, this, &MenuTab::onDeleteConfirmed,
            qontrol::UNIQUE);
    AppController::execModal(modal);
}

void MenuTab::onDeleteConfirmed() {
    auto *controller = AppController::get();
    auto *registry = controller != nullptr ? controller->pluginRegistry() : nullptr;
    if (registry != nullptr) {
        registry->deleteInstance(m_pending_delete_module, m_pending_delete_id);
    }
    m_pending_delete_module = nullptr;
    m_pending_delete_id.clear();
}

void MenuTab::onAccountDeletionFinished(IModule *module, const QString &id, const QString &error) {
    if (!error.isEmpty()) {
        auto name = entryName(module, id);
        rebuildRows();
        AppController::execModal(new catalog::MessageModal(
            TR("common-error"),
            TR("delete-wallet-title") + QStringLiteral(": ") + name + QLatin1Char('\n') + error));
    }
}

void MenuTab::view() {
    // The full logo names the app, with no heading under it (ws-plaude/silent#120).
    m_logo = new Label(LabelRole::Title);
    m_logo->setAlignment(Qt::AlignCenter);
    refreshLogo();
    auto *logoRow = (new qontrol::Row)->pushSpacer()->push(m_logo)->pushSpacer();
    auto *createRow = (new qontrol::Row)->pushSpacer()->push(m_create_btn)->pushSpacer();

    auto *col = (new qontrol::Column)
                    ->pushSpacer()
                    ->push(logoRow)
                    ->pushSpacer(resolve(Spacing::XL))
                    ->push(m_accounts_column)
                    ->pushSpacer(resolve(Spacing::M))
                    ->push(createRow)
                    ->pushSpacer();

    setLayout(col->layout());
}

void MenuTab::refreshLogo() {
    if (m_logo == nullptr) {
        return;
    }
    // By the background's lightness, so a plugin's palette gets the right one too.
    const bool dark = Theme::get()->palette().bg.lightnessF() < 0.5;
    const QSize size(metric::MENU_LOGO_WIDTH, metric::MENU_LOGO_HEIGHT);
    m_logo->setPixmap(icon::recklessWordmark(dark).pixmap(size, devicePixelRatioF()));
    m_logo->setFixedSize(size);
}

void MenuTab::changeEvent(QEvent *event) {
    // A theme applied restyles every widget: the logo follows it at once.
    if (event->type() == QEvent::StyleChange || event->type() == QEvent::PaletteChange) {
        refreshLogo();
    }
    QWidget::changeEvent(event);
}

void MenuTab::clearRows() {
    catalog::clearRows(m_accounts_column);
    m_rows.clear();
}

void MenuTab::onAccountList([[maybe_unused]] const QList<QString> &accounts) {
    onRefreshLauncherItems();
}

// Renders the instances the registry last got from each module. The registry asks the
// modules for them itself (on activation, account creation and deletion) and emits
// enabledPluginsChanged with each answer, so a refresh here never calls list(): that
// reads the module's storage on the GUI thread.
void MenuTab::onRefreshLauncherItems() {
    rebuildRows();
}

void MenuTab::onHostInstanceChanged(const QString &id) {
    if (AppController::get()->pluginRegistry()->accountDeletionPending(id)) {
        return;
    }
    AppController::get()->listAccounts();
    onRefreshLauncherItems();
}

void MenuTab::onHostSettingsChanged() {
    onRefreshLauncherItems();
}

void MenuTab::onPluginRegistryChanged() {
    onRefreshLauncherItems();
}

auto MenuTab::entryName(const IModule *module, const QString &id) const -> QString {
    for (const auto &entry : m_entries) {
        if (entry.module == module && entry.id == id) {
            return entry.name;
        }
    }
    return id;
}

void MenuTab::rebuildRows() {
    clearRows();
    m_entries = views::launcherEntries(views::EntryKind::Account);

    for (const auto &entry : m_entries) {
        auto *btn = views::launcherButton(entry);
        connect(btn, &QPushButton::clicked, this, &MenuTab::onItemClicked, qontrol::UNIQUE);

        auto *trashBtn = catalog::btnDeleteWallet();
        trashBtn->setProperty("accountName", entry.id);
        trashBtn->setProperty("modulePtr",
                              QVariant::fromValue(reinterpret_cast<qulonglong>(entry.module)));
        connect(trashBtn, &QPushButton::clicked, this, &MenuTab::onTrashClicked, qontrol::UNIQUE);
        auto *row = (new qontrol::Row)
                        ->pushSpacer()
                        ->push(btn)
                        ->pushSpacer(resolve(Spacing::XS))
                        ->push(trashBtn)
                        ->pushSpacer();

        views::dimUnavailable(row, entry);

        if (!m_rows.isEmpty()) {
            m_accounts_column->pushSpacer(resolve(Spacing::S));
        }

        m_accounts_column->push(row);
        m_rows.append(row);
    }

    auto *controller = AppController::get();
    auto *registry = controller != nullptr ? controller->pluginRegistry() : nullptr;
    m_creators = registry != nullptr ? registry->creatorLaunchers()
                                     : QList<PluginRegistry::CreatorLauncher>{};
    m_create_btn->setVisible(!m_creators.isEmpty());
}
