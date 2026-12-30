#include "PluginGuard.h"

#include "AppController.h"
#include "PluginRegistry.h"

#include <QDebug>
#include <exception>
#include <limits>

namespace host {

auto thrownText() -> QString {
    try {
        throw;
    } catch (const std::exception &e) {
        return QStringLiteral("unexpected exception: %1").arg(QString::fromUtf8(e.what()));
    } catch (...) {
        return QStringLiteral("unexpected exception of an unknown type");
    }
}

void reportThrown(const QString &library, const QString &error) {
    qCritical() << "Plugin library" << library << "threw:" << error;
    auto *controller = AppController::get();
    auto *registry = controller != nullptr ? controller->pluginRegistry() : nullptr;
    if (registry != nullptr) {
        QMetaObject::invokeMethod(registry, "onPluginThrew", Qt::QueuedConnection,
                                  Q_ARG(QString, library), Q_ARG(QString, error));
    }
}

auto pluginMeta(const IPlugin *plugin) -> QMap<QString, QString> {
    return guarded(dynamic_cast<const QObject *>(plugin), [plugin] { return plugin->meta(); });
}

auto pluginWantedAccess(const IPlugin *plugin) -> plugin::Access {
    return guarded(dynamic_cast<const QObject *>(plugin),
                   [plugin] { return plugin->wantedAccess(); });
}

auto refusedRequest() -> ReqId {
    static ReqId next = std::numeric_limits<ReqId>::max();
    return next--;
}

auto Application::notify(QObject *receiver, QEvent *event) -> bool {
    auto library = PluginLibrary::owner(receiver);
    if (library.isEmpty()) {
        return notifyHost(receiver, event);
    }
    try {
        return QApplication::notify(receiver, event);
    } catch (...) {
        reportThrown(library, thrownText());
        return false;
    }
}

auto Application::notifyHost(QObject *receiver, QEvent *event) noexcept -> bool {
    return QApplication::notify(receiver, event);
}

} // namespace host
