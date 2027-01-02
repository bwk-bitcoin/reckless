#include "AppController.h"
#include "MainWindow.h"
#include "catalog/feedback/MessageModal.h"
#include "host/PluginGuard.h"
#include "host/PluginRegistry.h"
#include "i18n/I18nManager.h"
#include "i18n/Tr.h"
#include "interfaces/host.h"
#include "interfaces/types.h"
#include "metatypes.h"
#include "modules/hwi/HwiPlugin.h"
#include "modules/keys/KeysModule.h"
#include "modules/multikey/MusigPlugin.h"
#include "modules/sp/SpPlugin.h"
#include "qr/QrTypes.h"
#include "resources/font/noto_sans.h"
#include "resources/font/noto_sans_bold.h"
#include "resources/font/noto_sans_mono.h"
#include "resources/font/noto_sans_mono_bold.h"
#include "state/StateGate.h"
#include "theme/Icon.h"
#include "theme/Theme.h"
#include <QApplication>
#include <QFontDatabase>
#include <QtPlugin>
#include <common.h>
#include <memory>

#ifdef RECKLESS_STATIC_PLUGINS
Q_IMPORT_PLUGIN(SpPlugin)
Q_IMPORT_PLUGIN(HwiPlugin)
Q_IMPORT_PLUGIN(MusigPlugin)
#endif

auto main(int argc, char *argv[]) -> int {
#ifdef Q_OS_LINUX
    // On KDE the file dialog runs in our process and takes the app's theme: through the
    // portal it runs in its own and follows the OS theme. Read only by KDE's platform
    // theme, before the application exists.
    if (!qEnvironmentVariableIsSet("PLASMA_INTEGRATION_USE_PORTAL")) {
        qputenv("PLASMA_INTEGRATION_USE_PORTAL", "1");
    }
    // The desktop's file dialogs, through its portal; Qt's own where there is none. The
    // other theme plugins one may ask for only bring fonts and colours the app sets itself.
    qputenv("QT_QPA_PLATFORMTHEME", "xdgdesktopportal");
#endif
    host::Application app(argc, argv);

    // Embed default font
    QFontDatabase::addApplicationFontFromData(QByteArray(
        reinterpret_cast<const char *>(embedded_font::NOTO_SANS), embedded_font::NOTO_SANS_SIZE));
    QFontDatabase::addApplicationFontFromData(
        QByteArray(reinterpret_cast<const char *>(embedded_font::NOTO_SANS_MONO),
                   embedded_font::NOTO_SANS_MONO_SIZE));
    // font::DEMIBOLD and Bold resolve to the real Bold faces, as in the design, instead
    // of a bold synthesized from the regular face where Noto is not installed.
    QFontDatabase::addApplicationFontFromData(
        QByteArray(reinterpret_cast<const char *>(embedded_font::NOTO_SANS_BOLD),
                   embedded_font::NOTO_SANS_BOLD_SIZE));
    QFontDatabase::addApplicationFontFromData(
        QByteArray(reinterpret_cast<const char *>(embedded_font::NOTO_SANS_MONO_BOLD),
                   embedded_font::NOTO_SANS_MONO_BOLD_SIZE));

    // Register CXX types for cross-thread signal-slot connections
    qRegisterMetaType<BackendInfo>();
    qRegisterMetaType<ConnectionResult>();
    qRegisterMetaType<TxResult>();
    qRegisterMetaType<Notification>();
    qRegisterMetaType<HwiEvent>();
    qRegisterMetaType<HwiDevice>();
    qRegisterMetaType<qr::QrRender>();
    qRegisterMetaType<qr::QrScan>();
    qRegisterMetaType<MnemonicResult>();
    qRegisterMetaType<HotSpDescriptorResult>();
    qRegisterMetaType<KeyInfoResult>();
    qRegisterMetaType<std::optional<ReqId>>();
    qRegisterMetaType<plugin::SignError>();

    // Initialize Rust logging (Debug level for verbose output)
    init_logging(LogLevel::Error);

    // Initialize and apply default theme; persisted provider themes are applied by AppController.
    Theme::init();
    Theme::get()->apply();
    // The reckless mark (ws-plaude/silent#111), in its own colours.
    // The desktop entry the installed icon belongs to (ws-plaude/silent#112).
    QGuiApplication::setDesktopFileName(QStringLiteral("reckless"));
    // The app's Qt names (ws-plaude/silent#113). No data path derives from them.
    QCoreApplication::setApplicationName(QStringLiteral("reckless"));
    QCoreApplication::setOrganizationName(QStringLiteral("Reckless"));
    QApplication::setWindowIcon(icon::windowIcon(icon::windowIconPremultiplied()));

    // Initialize i18n before creating UI widgets
    i18n::I18nManager::get()->init(&app);

    // Silent's data directory moves to Reckless's before anything reads it
    // (ws-plaude/silent#113). A failed move leaves it in place, in use for this run.
    if (QString error = QString::fromStdString(std::string(app_datadir_migration_error()));
        !error.isEmpty()) {
        AppController::execModal(new catalog::MessageModal(
            TR("datadir-migration-failed"), TR("datadir-migration-failed-text").arg(error)));
    }

    // The theme picked is in the encrypted state: whether it is dark is kept beside it.
    if (app_dark_before_unlock()) {
        Theme::get()->setMode(ThemeMode::Dark);
    }

    // The state is encrypted: nothing reads it before it is unlocked. The unlock screens are
    // in the language kept beside it, in English when a plugin gives that one.
    if (!state::unlockAtStartup()) {
        return 0;
    }
    // Kept again: a state saved before the language was kept beside it has none there.
    app_remember_language(app_language());
    if (QString locale = QString::fromStdString(std::string(app_language())); !locale.isEmpty()) {
        (void)i18n::I18nManager::get()->applyLocale(locale, false);
    }
    i18n::I18nManager::get()->loadAppCatalogs();

    // Initialize application controller
    AppController::init();
    auto *controller = AppController::get();

    // Initialize host singleton and register built-in plugins before controller state setup.
    Host::get();
    controller->registerBuiltinPlugin(std::make_unique<SpPlugin>());
    controller->registerBuiltinPlugin(std::make_unique<MusigPlugin>());
    controller->registerBuiltinPlugin(std::make_unique<HwiPlugin>());
    controller->registerBuiltinPlugin(std::make_unique<keys::KeysModule>());

    // Create and show main window
    auto *window = new MainWindow();
    controller->start(window);

    // Initialize state (load accounts)
    controller->initState();

    // Show window
    window->show();

    auto code = QApplication::exec();
    // The modules shut down, and their storage writes land, before the process exits.
    if (auto *registry = controller->pluginRegistry(); registry != nullptr) {
        registry->shutdownAtQuit();
    }
    return code;
}
