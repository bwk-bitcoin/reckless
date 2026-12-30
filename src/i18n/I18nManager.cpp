#include "I18nManager.h"
#include <QApplication>
#include <QDir>
#include <QFile>
#include <QLoggingCategory>
#include <QTextStream>
#include <algorithm>
#include <reckless.h>

namespace i18n {

namespace {
const QString ENGLISH = QStringLiteral("en");
// The catalog entry holding the language's own name.
const char *const K_LANGUAGE_NAME = "language-name";

auto unescapeText(const QString &value) -> QString {
    QString out;
    out.reserve(value.size());
    for (int i = 0; i < value.size(); ++i) {
        QChar c = value[i];
        if (c != '\\' || (i + 1) >= value.size()) {
            out += c;
            continue;
        }
        QChar next = value[i + 1];
        if (next == 'n') {
            out += '\n';
        } else if (next == 't') {
            out += '\t';
        } else {
            out += next;
        }
        ++i;
    }
    return out;
}

auto parseQuotedValues(const QString &line) -> QStringList {
    QStringList values;
    bool inQuote = false;
    bool escaped = false;
    QString current;
    for (QChar c : line) {
        if (!inQuote) {
            if (c == '"') {
                inQuote = true;
                current.clear();
            }
            continue;
        }

        if (escaped) {
            current += '\\';
            current += c;
            escaped = false;
            continue;
        }

        if (c == '\\') {
            escaped = true;
            continue;
        }

        if (c == '"') {
            values << unescapeText(current);
            inQuote = false;
            continue;
        }

        current += c;
    }
    return values;
}

class CatalogTranslator final : public QTranslator {
public:
    auto loadLangResource(const QString &resource_path, const QString &id_prefix = QString())
        -> bool {
        m_messages.clear();

        QFile file(resource_path);
        if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
            return false;
        }

        QTextStream input(&file);
        return parse(input, id_prefix);
    }

    // A catalog held in memory: a plugin's, opened from the app state.
    auto loadLangText(const QString &text, const QString &id_prefix) -> bool {
        m_messages.clear();
        QString copy = text;
        QTextStream input(&copy);
        return parse(input, id_prefix);
    }

    void setMessages(const QHash<QString, QString> &messages) {
        m_messages = messages;
    }

    [[nodiscard]] auto messages() const -> const QHash<QString, QString> & {
        return m_messages;
    }

    auto parse(QTextStream &input, const QString &id_prefix) -> bool {
        QString currentId;
        QStringList blockValues;
        while (!input.atEnd()) {
            QString raw = input.readLine();
            QString line = raw.trimmed();
            if (line.isEmpty() || line.startsWith('#')) {
                continue;
            }

            if (line.contains("=>")) {
                if (!currentId.isEmpty()) {
                    bool end = line.endsWith(";;");
                    auto values = parseQuotedValues(line);
                    for (const auto &value : values) {
                        blockValues << value;
                    }
                    if (end) {
                        if (!blockValues.isEmpty()) {
                            QString picked = blockValues.last();
                            if (picked != "NONE") {
                                m_messages.insert(id_prefix + currentId, picked);
                            }
                        }
                        currentId.clear();
                        blockValues.clear();
                    }
                    continue;
                }

                int idSep = line.indexOf("=>");
                if (idSep <= 0) {
                    return false;
                }
                QString msgId = line.left(idSep).trimmed();
                QString rest = line.mid(idSep + 2).trimmed();
                auto values = parseQuotedValues(rest);
                if (values.isEmpty() || values.size() > 2) {
                    return false;
                }
                QString picked = values.last();
                if (picked != "NONE") {
                    m_messages.insert(id_prefix + msgId, picked);
                }
                continue;
            }

            if (!currentId.isEmpty()) {
                return false;
            }
            currentId = line;
            blockValues.clear();
        }

        return true;
    }

    auto translate(const char *context, const char *source_text, const char *disambiguation,
                   int n) const -> QString override {
        Q_UNUSED(context);
        Q_UNUSED(disambiguation);
        Q_UNUSED(n);
        QString key = QString::fromUtf8(source_text);
        auto it = m_messages.constFind(key);
        if (it == m_messages.constEnd()) {
            return QString();
        }
        return *it;
    }

    // QTranslator reports itself empty unless it loaded a .qm file, and Qt neither
    // installs an empty translator nor sends LanguageChange for it.
    [[nodiscard]] auto isEmpty() const -> bool override {
        return m_messages.isEmpty();
    }

private:
    QHash<QString, QString> m_messages;
};

// The locale, its language, then English.
auto resolveCandidateLocales(const QString &locale) -> QStringList {
    QStringList candidates;
    auto normalized = locale.trimmed();
    if (!normalized.isEmpty()) {
        normalized.replace('-', '_');
        candidates << normalized;

        int sep = normalized.indexOf('_');
        if (sep > 0) {
            candidates << normalized.left(sep);
        }
    }

    candidates << ENGLISH;
    candidates.removeDuplicates();
    return candidates;
}

auto languageLess(const Language &a, const Language &b) -> bool {
    if ((a.locale == ENGLISH) != (b.locale == ENGLISH)) {
        return a.locale == ENGLISH;
    }
    return QString::localeAwareCompare(a.autonym, b.autonym) < 0;
}

auto catalogPath(const QString &locale) -> QString {
    return QStringLiteral(":/i18n/reckless_%1.lang").arg(locale);
}

// The catalogs embedded in the app, one per language.
auto builtinLanguages() -> QList<Language> {
    QList<Language> languages;
    const QDir dir(QStringLiteral(":/i18n"));
    for (const auto &file : dir.entryInfoList({QStringLiteral("reckless_*.lang")}, QDir::Files)) {
        const QString locale = file.completeBaseName().section('_', 1);
        CatalogTranslator catalog;
        QString autonym;
        if (catalog.loadLangResource(file.filePath())) {
            autonym = catalog.translate(nullptr, K_LANGUAGE_NAME, nullptr, -1);
        }
        languages.append({.locale = locale, .autonym = autonym.isEmpty() ? locale : autonym});
    }
    std::sort(languages.begin(), languages.end(), languageLess);
    return languages;
}
} // namespace

auto appCatalog(const PluginAppCatalog &catalog) -> AppCatalog {
    AppCatalog result{.locale = QString::fromStdString(std::string(catalog.locale)),
                      .autonym = QString::fromStdString(std::string(catalog.autonym)),
                      .messages = {}};
    for (const auto &entry : catalog.entries) {
        result.messages.insert(QString::fromStdString(std::string(entry.id)),
                               QString::fromStdString(std::string(entry.text)));
    }
    return result;
}

I18nManager *I18nManager::s_instance = nullptr;

auto I18nManager::get() -> I18nManager * {
    if (s_instance == nullptr) {
        s_instance = new I18nManager();
    }
    return s_instance;
}

void I18nManager::init(QApplication *app) {
    m_app = app;
    m_base_translator = new CatalogTranslator();
    m_translator = new CatalogTranslator();
    m_builtin_languages = builtinLanguages();

    QString startupLocale = QString::fromStdString(std::string(app_language_before_unlock()));
    if (startupLocale.isEmpty()) {
        startupLocale = ENGLISH;
    }
    bool loaded = applyLocale(startupLocale, false);
    qInfo() << "i18n init locale=" << startupLocale << " loaded=" << loaded;
}

auto I18nManager::selectedLocale() const -> QString {
    return m_current_locale;
}

auto I18nManager::requestedLocale() const -> QString {
    return m_requested_locale;
}

auto I18nManager::languages() const -> QList<Language> {
    auto languages = m_builtin_languages;
    for (const auto &catalogs : m_app_catalogs) {
        for (const auto &catalog : catalogs) {
            // The name of a language given twice is the first one's, a built-in first.
            bool listed = std::ranges::any_of(languages, [&catalog](const auto &language) {
                return language.locale == catalog.locale;
            });
            if (!listed) {
                languages.append({.locale = catalog.locale, .autonym = catalog.autonym});
            }
        }
    }
    std::sort(languages.begin(), languages.end(), languageLess);
    return languages;
}

auto I18nManager::localeMessages(const QString &locale) const -> QHash<QString, QString> {
    CatalogTranslator builtin;
    QHash<QString, QString> messages;
    if (builtin.loadLangResource(catalogPath(locale))) {
        messages = builtin.messages();
    }
    QHash<QString, QString> added;
    for (const auto &catalogs : m_app_catalogs) {
        for (const auto &catalog : catalogs) {
            if (catalog.locale != locale) {
                continue;
            }
            for (auto it = catalog.messages.cbegin(); it != catalog.messages.cend(); ++it) {
                if (!added.contains(it.key())) {
                    added.insert(it.key(), it.value());
                }
            }
        }
    }
    messages.insert(added);
    return messages;
}

auto I18nManager::applyLocale(const QString &locale, bool persist) -> bool {
    if (m_app == nullptr) {
        qWarning() << "i18n applyLocale called before init";
        return false;
    }

    m_requested_locale = locale;
    auto candidates = resolveCandidateLocales(locale);

    if (m_translator_installed) {
        QApplication::removeTranslator(m_translator);
        m_translator_installed = false;
    }
    if (m_base_translator_installed) {
        QApplication::removeTranslator(m_base_translator);
        m_base_translator_installed = false;
    }
    auto *baseTranslator = static_cast<CatalogTranslator *>(m_base_translator);
    if (baseTranslator->loadLangResource(catalogPath(ENGLISH))) {
        m_base_translator_installed = QApplication::installTranslator(m_base_translator);
    }

    // The first of the candidates with a catalog, over the ones it falls back to.
    m_current_locale = ENGLISH;
    QHash<QString, QString> messages;
    for (const auto &candidate : candidates) {
        auto found = localeMessages(candidate);
        if (found.isEmpty()) {
            continue;
        }
        if (messages.isEmpty()) {
            m_current_locale = candidate;
        }
        found.insert(messages);
        messages = found;
    }
    static_cast<CatalogTranslator *>(m_translator)->setMessages(messages);
    if (!messages.isEmpty()) {
        m_translator_installed = QApplication::installTranslator(m_translator);
    }
    bool success = m_base_translator_installed || m_translator_installed;
    if (!success) {
        qWarning() << "No embedded translation resource found for" << candidates;
    }

    for (auto it = m_plugin_translators.begin(); it != m_plugin_translators.end(); ++it) {
        auto &entry = it.value();
        auto *pluginTranslator = static_cast<CatalogTranslator *>(entry.translator);
        if (pluginTranslator == nullptr) {
            continue;
        }

        if (entry.installed) {
            QApplication::removeTranslator(entry.translator);
            entry.installed = false;
        }

        bool pluginLoaded = false;
        const QString prefix = entry.plugin_id + '.';
        for (const auto &candidate : candidates) {
            QString name = QString("reckless_%1.lang").arg(candidate);
            if (entry.catalogs.contains(name)) {
                if (pluginTranslator->loadLangText(entry.catalogs.value(name), prefix)) {
                    pluginLoaded = true;
                    break;
                }
                continue;
            }
            if (entry.dir.isEmpty()) {
                continue;
            }
            auto filePath = QDir(entry.dir).filePath(name);
            if (pluginTranslator->loadLangResource(filePath, prefix)) {
                pluginLoaded = true;
                break;
            }
        }

        if (pluginLoaded) {
            entry.installed = QApplication::installTranslator(entry.translator);
        }
    }

    if (persist) {
        app_set_language(rust::String(locale.toStdString()));
    }

    emit languageChanged(m_current_locale, success);
    qInfo() << "Applied locale request=" << locale << " active=" << m_current_locale
            << " success=" << success;
    return success;
}

auto I18nManager::reapplyLocale() -> bool {
    return applyLocale(m_requested_locale.isEmpty() ? ENGLISH : m_requested_locale, false);
}

auto I18nManager::registerPluginTranslations(const QString &plugin_id, const QString &dir) -> bool {
    if (m_app == nullptr) {
        qWarning() << "registerPluginTranslations called before init";
        return false;
    }

    QString normalizedId = plugin_id.trimmed();
    QString normalizedDir = dir.trimmed();
    if (normalizedId.isEmpty() || normalizedDir.isEmpty()) {
        return false;
    }

    unregisterPluginTranslations(normalizedId);

    PluginTranslatorEntry entry;
    entry.translator = new CatalogTranslator();
    entry.plugin_id = normalizedId;
    entry.dir = normalizedDir;

    m_plugin_translators.insert(normalizedId, entry);
    return reapplyLocale();
}

auto I18nManager::registerPluginCatalogs(const QString &plugin_id,
                                         const QHash<QString, QString> &catalogs) -> bool {
    if (m_app == nullptr) {
        qWarning() << "registerPluginCatalogs called before init";
        return false;
    }
    QString normalizedId = plugin_id.trimmed();
    if (normalizedId.isEmpty() || catalogs.isEmpty()) {
        return false;
    }

    unregisterPluginTranslations(normalizedId);

    PluginTranslatorEntry entry;
    entry.translator = new CatalogTranslator();
    entry.plugin_id = normalizedId;
    entry.catalogs = catalogs;

    m_plugin_translators.insert(normalizedId, entry);
    return reapplyLocale();
}

void I18nManager::unregisterPluginTranslations(const QString &plugin_id) {
    QString normalizedId = plugin_id.trimmed();
    if (normalizedId.isEmpty() || !m_plugin_translators.contains(normalizedId)) {
        return;
    }

    auto entry = m_plugin_translators.take(normalizedId);
    if (entry.installed && entry.translator != nullptr) {
        QApplication::removeTranslator(entry.translator);
    }
    delete entry.translator;
}

void I18nManager::loadAppCatalogs() {
    QMap<QString, QList<AppCatalog>> catalogs;
    for (const auto &catalog : ::plugin_app_catalogs()) {
        catalogs[QString::fromStdString(std::string(catalog.plugin_id))].append(
            appCatalog(catalog));
    }
    for (auto it = catalogs.cbegin(); it != catalogs.cend(); ++it) {
        registerAppCatalogs(it.key(), it.value());
    }
}

void I18nManager::registerAppCatalogs(const QString &plugin_id, const QList<AppCatalog> &catalogs) {
    if (catalogs.isEmpty()) {
        unregisterAppCatalogs(plugin_id);
        return;
    }
    // Already loaded at startup, or by an earlier enable.
    if (m_app_catalogs.value(plugin_id) == catalogs) {
        return;
    }
    m_app_catalogs.insert(plugin_id, catalogs);
    (void)reapplyLocale();
    emit languagesChanged();
}

void I18nManager::unregisterAppCatalogs(const QString &plugin_id) {
    if (m_app_catalogs.remove(plugin_id) == 0) {
        return;
    }
    (void)reapplyLocale();
    emit languagesChanged();
}

} // namespace i18n
