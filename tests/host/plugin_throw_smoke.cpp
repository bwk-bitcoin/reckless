#include "AppController.h"
#include "PluginBundleFixture.h"
#include "PluginStopProbe.h"
#include "host/PluginRegistry.h"
#include "interfaces/module.h"

#include <QCoreApplication>
#include <QFile>
#include <QString>
#include <algorithm>

namespace smoke {
namespace {

void require(bool condition, const char *message) {
    if (!condition) {
        qFatal("plugin throw: %s", message);
    }
}

} // namespace

// What a plugin throws, in each kind of call the host makes, is its error in Settings.
void pluginThrowSmoke() {
    QFile library(QStringLiteral(RECKLESS_THROWING_FIXTURE));
    require(library.open(QIODevice::ReadOnly), "the throwing fixture is read");
    auto id = QStringLiteral("throwing.fixture");
    require(installBundle(id, QStringLiteral("Throwing fixture"), library.readAll()).is_ok,
            "the throwing fixture installs");
    auto *registry = AppController::get()->pluginRegistry();
    rescanPluginsAndWait(registry);

    for (const auto *call : {"constructor", "modules"}) {
        qputenv("RECKLESS_THROW", call);
        require(!enablePluginAndWait(registry, id) || !registry->isPluginEnabled(id),
                "a plugin that throws while it loads is not enabled");
        require(registry->pluginLoadError(id).contains(QStringLiteral("%1 threw").arg(call)),
                "what it threw while loading is its load error");
    }

    qputenv("RECKLESS_THROW", "event");
    require(enablePluginAndWait(registry, id) && registry->pluginLoadError(id).isEmpty(),
            "the same plugin is enabled once it throws no more");
    auto modules = registry->enabledModulesForLauncher();
    auto module = std::ranges::find_if(modules, [](const IModule *entry) {
        return entry->meta().value(QStringLiteral("id")) == QStringLiteral("throwing.module");
    });
    require(module != modules.end(), "the fixture's module is active");
    QMetaObject::invokeMethod(*module, "onEvent", Qt::QueuedConnection);
    QCoreApplication::processEvents();
    QCoreApplication::processEvents();
    require(registry->isPluginEnabled(id) &&
                registry->pluginLoadError(id).contains(QStringLiteral("event threw")),
            "an exception leaving the plugin's own event is its error");

    qputenv("RECKLESS_THROW", "shutdown");
    PluginStopProbe refused(registry, id);
    require(registry->setEnabled(id, false), "the disable is accepted");
    require(refused.wait().contains(QStringLiteral("shutdown threw")),
            "a shutdown that throws is a refused one");
    require(registry->pluginDisableRetryable(id), "a refused disable can be retried");
    qunsetenv("RECKLESS_THROW");
    PluginStopProbe retried(registry, id);
    require(registry->setEnabled(id, false), "the retry is accepted");
    require(retried.wait().isEmpty(), "the retry completes");
    waitForPluginScan(registry);

    qputenv("RECKLESS_THROW", "list");
    require(enablePluginAndWait(registry, id) && registry->isPluginEnabled(id),
            "a throwing listing leaves the plugin enabled");
    QCoreApplication::processEvents();
    require(registry->pluginLoadError(id).contains(QStringLiteral("list threw")),
            "a throwing listing is the plugin's error");
    qunsetenv("RECKLESS_THROW");
}

} // namespace smoke
