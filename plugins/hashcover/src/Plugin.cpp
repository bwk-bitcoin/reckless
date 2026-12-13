#include <QObject>

#include <interfaces/module.h>

#include "Module.h"

namespace hashcover {

class Plugin final : public QObject, public IPlugin {
    Q_OBJECT
    Q_PLUGIN_METADATA(IID RECKLESS_IPlugin_IID FILE "hashcover.json")
    Q_INTERFACES(IPlugin)

public:
    [[nodiscard]] auto meta() const -> QMap<QString, QString> override {
        return {{QStringLiteral("id"), QStringLiteral("hashcover")},
                {QStringLiteral("name"), QStringLiteral("Hashcover")},
                {QStringLiteral("version"), QStringLiteral(HASHCOVER_VERSION)}};
    }

    [[nodiscard]] auto modules() const -> QList<IModule *> override {
        return {&m_module};
    }

private:
    mutable Module m_module;
};

} // namespace hashcover

#include "Plugin.moc"
