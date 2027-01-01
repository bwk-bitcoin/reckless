#pragma once

#include <optional>

#include <QList>
#include <QMap>
#include <QObject>
#include <QPair>
#include <QString>
#include <QStringList>

#include <interfaces/types.h>

class IModule;

class IPlugin {
public:
    virtual ~IPlugin() = default;

    [[nodiscard]] virtual QMap<QString, QString> meta() const = 0;
    // All async work belongs to these modules; constructors stay idle until activation.
    [[nodiscard]] virtual QList<IModule *> modules() const = 0;

    // The grants the plugin needs, constant: the user is asked for them when the plugin is
    // enabled, before its modules start. One left out is asked on its first use.
    [[nodiscard]] virtual auto wantedAccess() const -> plugin::Access {
        return {};
    }
};

class IModule : public QObject {
    Q_OBJECT

public:
    using QObject::QObject;
    ~IModule() override = default;

    [[nodiscard]] virtual QMap<QString, QString> meta() const = 0;
    // Answers instances(), or error() with the same id when they cannot be read. When only
    // some can, error() comes first, then instances() with those: the launcher shows them, and
    // Host::accountIds() is unknown until a listing succeeds.
    virtual ReqId list() = 0;
    virtual ReqId autoStart() = 0;
    virtual void startInstance(const QString &id) = 0;

    // Runtime release only. Tab close and plugin unload must preserve saved data.
    virtual void deleteInstance(const QString & /*id*/) {
    }

    // Explicit confirmed deletion. Record the nonzero request ID before dispatch:
    // refusal may answer inside this call. Empty error means shutdown, backend
    // destruction and authorized storage removal all completed successfully.
    virtual void deleteAccount(ReqId req_id, const QString &id) {
        emit accountDeleted(req_id, id, QStringLiteral("Account deletion is not supported"));
    }

    // Whether the instances list() answers are accounts: the launcher lists them, and
    // offers to delete them through deleteAccount(). Any other is listed in the Plugins
    // tab. Constant. Default: they are.
    [[nodiscard]] virtual auto keepsAccounts() const -> bool {
        return true;
    }

    // Stop accepting work and asynchronously drain every owned instance, including
    // already-closing ones, workers, callbacks and backend writes. Success promises
    // no owned work or callbacks can outlive plugin destruction. Never infer this from a
    // removed host registration. Refusal keeps the library mapped and retryable. Reckless
    // also calls it on every enabled module when it quits, once its event loop has
    // returned, and waits up to 5 seconds for the answers before the process exits.
    virtual void shutdown(ReqId req_id) {
        emit shutdownFinished(req_id, QStringLiteral("Module shutdown is not supported"));
    }

    // The host tells every module whether signing devices must be polled; it is on
    // while any module has asked for it through Host::requestSignerPolling. A module
    // that owns a device service starts or stops it here. Default: no-op for modules
    // that poll nothing.
    virtual void setSignerPolling(bool /*enabled*/) {
    }

    // The instance `id` was closed and still winds down: it cannot start again until it
    // has. Default: an instance is gone once closed.
    [[nodiscard]] virtual auto instanceClosing(const QString & /*id*/) const -> bool {
        return false;
    }

signals:
    void shutdownFinished(ReqId req_id, QString error);
    void accountDeleted(ReqId req_id, QString id, QString error);
    void instances(ReqId req_id, QList<QPair<QString, QString>> instances);
    void autoStart(ReqId req_id, QStringList ids);
    void error(std::optional<ReqId> req_id, QString message);
};

#define RECKLESS_IPlugin_IID "dev.reckless.IPlugin/1.0"
Q_DECLARE_INTERFACE(IPlugin, RECKLESS_IPlugin_IID)

#define RECKLESS_IModule_IID "dev.reckless.IModule/1.0"
