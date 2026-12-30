#include "interfaces/module.h"

#include <QByteArray>
#include <stdexcept>
#include <string>

namespace {
// Throws in the call RECKLESS_THROW names, and in no other.
void throwIn(const char *call) {
    if (qgetenv("RECKLESS_THROW") == call) {
        throw std::runtime_error(std::string(call) + " threw");
    }
}
} // namespace

class Q_DECL_HIDDEN ThrowingModule final : public IModule {
    Q_OBJECT

public:
    using IModule::IModule;

    [[nodiscard]] auto meta() const -> QMap<QString, QString> override {
        return {{QStringLiteral("id"), QStringLiteral("throwing.module")}};
    }

    auto list() -> ReqId override {
        throwIn("list");
        return 0;
    }

    auto autoStart() -> ReqId override {
        return 0;
    }

    void startInstance([[maybe_unused]] const QString &id) override {
    }

    void shutdown(ReqId req_id) override {
        throwIn("shutdown");
        emit shutdownFinished(req_id, QString());
    }

public slots:

    void onEvent() {
        throwIn("event");
    }
};

class Q_DECL_HIDDEN ThrowingPlugin final : public QObject, public IPlugin {
    Q_OBJECT
    Q_PLUGIN_METADATA(IID RECKLESS_IPlugin_IID)
    Q_INTERFACES(IPlugin)

public:
    ThrowingPlugin() {
        throwIn("constructor");
        m_module = new ThrowingModule(this);
    }

    [[nodiscard]] auto meta() const -> QMap<QString, QString> override {
        return {{QStringLiteral("id"), QStringLiteral("throwing.fixture")}};
    }

    [[nodiscard]] auto modules() const -> QList<IModule *> override {
        throwIn("modules");
        return {m_module};
    }

private:
    ThrowingModule *m_module = nullptr;
};

#include "ThrowingPlugin.moc"
