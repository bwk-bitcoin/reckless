#include "LauncherEntries.h"

#include "AppController.h"
#include "catalog/Button.h"
#include "catalog/Variants.h"
#include "catalog/feedback/MessageModal.h"
#include "host/PluginGuard.h"
#include "host/PluginRegistry.h"
#include "i18n/Tr.h"
#include "interfaces/module.h"
#include "theme/Icon.h"

#include <QGraphicsOpacityEffect>
#include <QVariant>
#include <QWidget>

namespace views {

auto launcherEntries(EntryKind kind) -> QList<LauncherEntry> {
    QList<LauncherEntry> entries;
    auto *controller = AppController::get();
    auto *registry = controller != nullptr ? controller->pluginRegistry() : nullptr;
    if (registry == nullptr) {
        return entries;
    }
    for (auto *module : registry->enabledModulesForLauncher()) {
        auto moduleKind =
            host::ask(module, &IModule::keepsAccounts) ? EntryKind::Account : EntryKind::Plugin;
        if (moduleKind != kind) {
            continue;
        }
        for (const auto &item : registry->launcherInstancesForModule(module)) {
            auto id = item.first.trimmed();
            if (PluginRegistry::isCreatorInstanceId(id)) {
                continue;
            }
            auto name = item.second.trimmed();
            entries.append({.module = module, .id = id, .name = name.isEmpty() ? id : name});
        }
    }
    return entries;
}

auto launcherButton(const LauncherEntry &entry) -> catalog::Button * {
    auto *button = catalog::btnOpenWallet(entry.name);
    button->setProperty("instanceId", entry.id);
    button->setProperty("modulePtr",
                        QVariant::fromValue(reinterpret_cast<qulonglong>(entry.module)));
    auto *controller = AppController::get();
    auto *registry = controller != nullptr ? controller->pluginRegistry() : nullptr;
    if (registry != nullptr && registry->isUnreviewed(entry.module)) {
        button->setIcon(icon::alert(IconColor::Warning));
        button->setToolTip(TR("plugin-mark-external"));
    }
    return button;
}

void openLauncherEntry(const QObject *button, const QString &closing_title) {
    if (button == nullptr) {
        return;
    }
    auto id = button->property("instanceId").toString();
    auto modulePtr = button->property("modulePtr").toULongLong();
    // NOLINTNEXTLINE(performance-no-int-to-ptr)
    auto *module = reinterpret_cast<IModule *>(modulePtr);
    if (module == nullptr || id.isEmpty()) {
        return;
    }
    if (host::ask(module, &IModule::instanceClosing, id)) {
        AppController::execModal(new catalog::MessageModal(
            closing_title, TR("launcher-account-closing-message").arg(id)));
        return;
    }
    // Route through the registry so the started instance is attributed to its
    // owning plugin; a direct module->startInstance() leaves it unowned and
    // blocks the plugin from being disabled later.
    auto *controller = AppController::get();
    auto *registry = controller != nullptr ? controller->pluginRegistry() : nullptr;
    if (registry != nullptr) {
        registry->startLauncherInstance(module, id);
    } else {
        host::ask(module, &IModule::startInstance, id);
    }
}

void dimUnavailable(QWidget *row, const LauncherEntry &entry) {
    auto open = AppController::get()->isAccountOpen(entry.id);
    row->setEnabled(!open);
    if (open || host::ask(entry.module, &IModule::instanceClosing, entry.id)) {
        auto *dim = new QGraphicsOpacityEffect(row);
        dim->setOpacity(0.5); // design dims already-open wallets
        row->setGraphicsEffect(dim);
    }
}

} // namespace views
