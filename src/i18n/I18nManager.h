#pragma once

#include <QHash>
#include <QList>
#include <QMap>
#include <QObject>
#include <QString>
#include <QTranslator>

class QApplication;
struct PluginAppCatalog;

namespace i18n {

// A language of the app, under its own name.
struct Language {
    QString locale;
    QString autonym;
};

// A plugin's translation of the app itself, its entries checked by Rust.
struct AppCatalog {
    QString locale;
    QString autonym;
    QHash<QString, QString> messages;

    auto operator==(const AppCatalog &other) const -> bool = default;
};

[[nodiscard]] auto appCatalog(const PluginAppCatalog &catalog) -> AppCatalog;

class I18nManager : public QObject {
    Q_OBJECT

public:
    static auto get() -> I18nManager *;

    void init(QApplication *app);
    // The locale shown.
    [[nodiscard]] auto selectedLocale() const -> QString;
    // The locale the user picked. Not the one shown while the plugin giving it is off or
    // gone: English is, and the choice is kept until it is back.
    [[nodiscard]] auto requestedLocale() const -> QString;
    // Every language the app can show, the enabled plugins' ones included: English
    // first, then by name.
    [[nodiscard]] auto languages() const -> QList<Language>;
    [[nodiscard]] auto applyLocale(const QString &locale, bool persist = true) -> bool;
    auto registerPluginTranslations(const QString &plugin_id, const QString &dir) -> bool;
    // A plugin's catalogs held in memory, by file name (reckless_en.lang): an external
    // plugin's, opened from the app state.
    auto registerPluginCatalogs(const QString &plugin_id, const QHash<QString, QString> &catalogs)
        -> bool;
    void unregisterPluginTranslations(const QString &plugin_id);
    // The app catalogs of every enabled plugin, read at once from the app state: before
    // the first view is built, so that it is in the language of a plugin.
    void loadAppCatalogs();
    // They add a language or replace entries of a built-in one. Of two plugins giving
    // the same entry, the first by id has it.
    void registerAppCatalogs(const QString &plugin_id, const QList<AppCatalog> &catalogs);
    void unregisterAppCatalogs(const QString &plugin_id);

signals:
    void languageChanged(const QString &locale, bool success);
    void languagesChanged();

protected:
    // The entries of `locale`: the built-in ones under the plugins' ones.
    [[nodiscard]] auto localeMessages(const QString &locale) const -> QHash<QString, QString>;
    // Shows the requested locale again once a catalog came or went.
    auto reapplyLocale() -> bool;

private:
    static I18nManager *s_instance; // NOLINT

    QApplication *m_app = nullptr;
    QTranslator *m_base_translator = nullptr;
    QTranslator *m_translator = nullptr;
    QString m_current_locale;
    QString m_requested_locale;
    QList<Language> m_builtin_languages;
    bool m_base_translator_installed = false;
    bool m_translator_installed = false;

    struct PluginTranslatorEntry {
        QTranslator *translator = nullptr;
        QString plugin_id;
        QString dir;
        // Catalogs held in memory, by file name (reckless_en.lang), read before `dir`.
        QHash<QString, QString> catalogs;
        bool installed = false;
    };

    QHash<QString, PluginTranslatorEntry> m_plugin_translators;
    QMap<QString, QList<AppCatalog>> m_app_catalogs;
};

} // namespace i18n
