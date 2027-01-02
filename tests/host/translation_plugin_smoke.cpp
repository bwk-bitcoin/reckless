// The example translation plugin through the host: imported, enabled, disabled and
// removed as any plugin, with no library to load.

#include "PluginBundleFixture.h"
#include "PluginStopProbe.h"
#include "catalog/inputs/ComboBox.h"
#include "host/PluginRegistry.h"
#include "i18n/I18nManager.h"
#include "i18n/Tr.h"
#include "views/modals/AppSettings.h"

#include <QByteArray>
#include <QDir>
#include <QFile>
#include <QIODevice>
#include <QString>
#include <QTemporaryDir>
#include <algorithm>
#include <common.h>
#include <reckless.h>
#include <string>

namespace smoke {
namespace {

void require(bool condition, const char *message) {
    if (!condition) {
        qFatal("translation plugin smoke: %s", message);
    }
}

auto example(const QString &path) -> QByteArray {
    QFile file(QDir(QStringLiteral(RECKLESS_TRANSLATION_PLUGIN)).filePath(path));
    require(file.open(QIODevice::ReadOnly), "the example translation plugin is read");
    return file.readAll();
}

auto installExample() -> PluginInstallResult {
    QList<QPair<QString, QByteArray>> entries;
    for (const auto &path :
         {QStringLiteral("manifest.json"), QStringLiteral("i18n/reckless_nl.lang"),
          QStringLiteral("i18n/app/reckless_nl.lang")}) {
        entries.append({path, example(path)});
    }
    QTemporaryDir directory;
    QFile bundle(directory.filePath(QStringLiteral("dutch.zip")));
    auto archive = storedZip(entries);
    require(directory.isValid() && bundle.open(QIODevice::WriteOnly) &&
                bundle.write(archive) == archive.size(),
            "the example bundle is written");
    bundle.close();
    return smoke::importUnreviewed(bundle.fileName());
}

auto offered(const QString &locale) -> bool {
    return std::ranges::any_of(
        i18n::I18nManager::get()->languages(),
        [&locale](const auto &language) { return language.locale == locale; });
}

auto picker(const modal::AppSettings &settings, const QString &locale) -> catalog::ComboBox * {
    for (auto *combo : settings.findChildren<catalog::ComboBox *>()) {
        if (combo->findData(locale) >= 0) {
            return combo;
        }
    }
    return nullptr;
}

} // namespace

void translationPluginSmoke() {
    const auto id = QStringLiteral("dutch");
    const auto dutch = QStringLiteral("nl");
    auto *manager = i18n::I18nManager::get();
    auto installed = installExample();
    if (!installed.is_ok) {
        qFatal("translation plugin smoke: import failed: %s", installed.error.c_str());
    }

    PluginRegistry registry;
    rescanPluginsAndWait(&registry);
    require(!registry.isPluginEnabled(id), "the plugin is listed disabled");
    require(registry.pluginMetadata(id).value(QStringLiteral("name")) ==
                QStringLiteral("Nederlands"),
            "the plugin is listed under its name");
    require(!offered(dutch), "a disabled plugin offers no language");

    require(enablePluginAndWait(&registry, id), "a plugin without a library enables");
    require(registry.pluginLoadError(id).isEmpty(), "it enables without an error");
    require(offered(dutch), "its language is offered");
    require(manager->applyLocale(dutch, true), "its language applies");
    require(TR("send-action-send") == QStringLiteral("Versturen"), "the app is translated");
    require(TR("settings-network") == QStringLiteral("Network:"),
            "a missing entry stays in English");
    require(registry.pluginDescription(id) == QStringLiteral("Nederlandse vertaling van Reckless"),
            "its own catalog translates its description");

    modal::AppSettings settings;
    auto *languages = picker(settings, dutch);
    require(languages != nullptr && languages->currentText() == QStringLiteral("Nederlands"),
            "Settings shows the language picked under its own name");

    require(stopPlugin(&registry, id).isEmpty(), "the plugin disables");
    require(!offered(dutch), "its language is no longer offered");
    require(TR("send-action-send") == QStringLiteral("Send"), "the app is back in English");
    require(manager->selectedLocale() == QStringLiteral("en"), "English is the language shown");
    require(manager->requestedLocale() == dutch && std::string(::app_language()) == "nl",
            "the language picked is kept");
    require(languages->currentData().toString() == dutch &&
                languages->currentText() != QStringLiteral("Nederlands"),
            "Settings still shows it, as unavailable");

    require(enablePluginAndWait(&registry, id), "the plugin enables again");
    require(TR("send-action-send") == QStringLiteral("Versturen"), "its language is back");

    // At startup, before the registry has read anything.
    manager->unregisterAppCatalogs(id);
    require(!offered(dutch), "its catalogs are forgotten");
    manager->loadAppCatalogs();
    require(offered(dutch) && TR("send-action-send") == QStringLiteral("Versturen"),
            "an enabled plugin's language loads from the app state");

    // Completing a built-in language: only the entries given are replaced.
    require(manager->applyLocale(QStringLiteral("fr"), false), "French applies");
    auto cancel = TR("common-cancel");
    manager->registerAppCatalogs(
        QStringLiteral("french"),
        {{.locale = QStringLiteral("fr"),
          .autonym = QStringLiteral("Autre"),
          .messages = {{QStringLiteral("send-action-send"), QStringLiteral("Expédier")}}}});
    require(TR("send-action-send") == QStringLiteral("Expédier"), "a plugin replaces an entry");
    require(TR("common-cancel") == cancel, "the other entries stay the built-in ones");
    require(std::ranges::none_of(
                manager->languages(),
                [](const auto &language) { return language.autonym == QStringLiteral("Autre"); }),
            "a built-in language keeps its name");
    manager->unregisterAppCatalogs(QStringLiteral("french"));
    require(TR("send-action-send") != QStringLiteral("Expédier"), "the built-in entry is back");

    require(stopPlugin(&registry, id, true).isEmpty(), "the plugin is removed");
    require(!offered(dutch), "a removed plugin offers no language");
    require(manager->applyLocale(QStringLiteral("en"), true), "English is back");
}

} // namespace smoke
