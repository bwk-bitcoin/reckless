#include "PluginsTab.h"

#include "AppController.h"
#include "catalog/Button.h"
#include "catalog/ClearRows.h"
#include "catalog/feedback/EmptyState.h"
#include "host/Host.h"
#include "host/PluginRegistry.h"
#include "i18n/Tr.h"
#include "theme/Icon.h"
#include "views/LauncherEntries.h"

#include <Qontrol>
#include <common.h>

PluginsTab::PluginsTab(QWidget *parent) : QWidget(parent) {
    init();
    doConnect();
    view();
}

void PluginsTab::init() {
    m_entries_column = new qontrol::Column;
}

void PluginsTab::doConnect() {
    auto *controller = AppController::get();
    if (controller != nullptr && controller->pluginRegistry() != nullptr) {
        connect(controller->pluginRegistry(), &PluginRegistry::enabledPluginsChanged, this,
                &PluginsTab::onPluginRegistryChanged, qontrol::UNIQUE);
    }
    auto *host = Host::get();
    if (host != nullptr && host->events() != nullptr) {
        connect(host->events(), &HostEvents::instanceRegistered, this,
                &PluginsTab::onHostInstanceChanged, qontrol::UNIQUE);
        connect(host->events(), &HostEvents::instanceRemoved, this,
                &PluginsTab::onHostInstanceChanged, qontrol::UNIQUE);
    }
}

void PluginsTab::view() {
    auto *row = (new qontrol::Row)->pushSpacer()->push(m_entries_column)->pushSpacer();
    auto *column = (new qontrol::Column)->pushSpacer()->push(row)->pushSpacer();
    setLayout(column->layout());
    rebuildRows();
}

void PluginsTab::rebuildRows() {
    catalog::clearRows(m_entries_column);
    const auto entries = views::launcherEntries(views::EntryKind::Plugin);
    if (entries.isEmpty()) {
        m_entries_column->push(new catalog::EmptyState(icon::puzzle, TR("plugins-tab-empty-title"),
                                                       TR("plugins-tab-empty-sub")));
        return;
    }
    m_entries_column->spacing(resolve(Spacing::S));
    for (const auto &entry : entries) {
        auto *button = views::launcherButton(entry);
        connect(button, &QPushButton::clicked, this, &PluginsTab::onItemClicked, qontrol::UNIQUE);
        views::dimUnavailable(button, entry);
        m_entries_column->push(button);
    }
}

void PluginsTab::changeEvent(QEvent *event) {
    if (event->type() == QEvent::LanguageChange) {
        rebuildRows();
    }
    QWidget::changeEvent(event);
}

// ===== Slots =====

void PluginsTab::onItemClicked() {
    views::openLauncherEntry(sender(), TR("plugins-tab-closing-title"));
}

void PluginsTab::onHostInstanceChanged([[maybe_unused]] const QString &id) {
    rebuildRows();
}

void PluginsTab::onPluginRegistryChanged() {
    rebuildRows();
}
