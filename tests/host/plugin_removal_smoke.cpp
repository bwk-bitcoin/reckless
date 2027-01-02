#include "AppController.h"
#include "MainWindow.h"
#include "MockPlugin.h"
#include "PluginBundleFixture.h"
#include "PluginStopProbe.h"
#include "catalog/Button.h"
#include "catalog/SelectRow.h"
#include "catalog/feedback/Spinner.h"
#include "catalog/inputs/Toggle.h"
#include "host/HostWidgets.h"
#include "host/PluginMetadata.h"
#include "host/PluginRegistry.h"
#include "host/PluginStore.h"
#include "interfaces/host.h"
#include "theme/Theme.h"
#include "views/modals/AccessSettings.h"
#include "views/modals/AppSettings.h"
#include "views/modals/DisablePlugin.h"
#include "views/modals/RemovePlugin.h"

#include <QAbstractButton>
#include <QApplication>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QKeyEvent>
#include <QLabel>
#include <QMouseEvent>
#include <QPointer>
#include <QPushButton>
#include <QScreen>
#include <QScrollArea>
#include <QScrollBar>
#include <QTemporaryDir>
#include <QThread>
#include <QTimer>
#include <algorithm>
#include <common.h>
#include <functional>
#include <memory>
#include <reckless.h>
#include <string>

namespace smoke {
namespace {
constexpr int TIMEOUT_MS = 10000;

class RemovalBuiltin final : public IPlugin {
public:
    [[nodiscard]] auto meta() const -> QMap<QString, QString> override {
        return {{QStringLiteral("id"), QStringLiteral("removal.builtin")}};
    }

    [[nodiscard]] auto modules() const -> QList<IModule *> override {
        return {};
    }
};

void require(bool condition, const char *message) {
    if (!condition) {
        qFatal("plugin removal: %s", message);
    }
}

template <typename Predicate> void waitForCompletion(Predicate completed, const char *message) {
    QElapsedTimer timer;
    timer.start();
    while (!completed() && timer.elapsed() < TIMEOUT_MS) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
        QThread::msleep(1);
    }
    require(completed(), message);
}

void waitForRegistry(PluginRegistry *registry) {
    waitForCompletion([registry] { return !registry->pluginStateLoading(); },
                      "checked asynchronous plugin state read completes");
}

void waitForStop(PluginRegistry *registry, const QString &id) {
    waitForCompletion([registry, &id] { return !registry->pluginStopPending(id); },
                      "plugin stop checkpoint settles after its runtime completion");
    waitForRegistry(registry);
}

void waitForEnable(PluginRegistry *registry, const QString &id) {
    waitForCompletion(
        [registry, &id] {
            return !registry->pluginEnablePending(id) && !registry->pluginStopPending(id) &&
                   !registry->pluginStateLoading();
        },
        "asynchronous plugin enable and any compensating disable complete");
}

void waitForAccess(modal::AccessSettings *flow) {
    auto *busy = flow->findChild<catalog::Spinner *>();
    require(busy != nullptr, "actual access modal exposes its read/save loading state");
    waitForCompletion([busy] { return busy->isHidden(); },
                      "asynchronous Settings access read or save completes");
}

auto read(const QString &path) -> QByteArray {
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray();
}

void allowNativeStorage(const QString &id, const QByteArray &bytes) {
    auto hash =
        QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex());
    auto request = ::app_plugin_access_request(rust::String(id.toStdString()),
                                               rust::String(hash.toStdString()));
    require(request.is_ok, "the native fixture grant request reads the app state");
    auto access = request.access;
    access.plugin_id = rust::String(id.toStdString());
    access.hash = rust::String(hash.toStdString());
    access.state = PluginGrant::Allowed;
    require(::app_set_plugin_access(access, request.storage_epoch).empty(),
            "the native fixture grant is saved");
    require(::app_plugin_grants(rust::String(hash.toStdString())).state,
            "native fixture has a real hash-specific Saved Data grant");
}

auto removalPending(const QString &id) -> bool {
    auto pending = ::app_removing_plugins();
    require(pending.is_ok, "pending removals are checked before interpreting entries");
    return std::ranges::any_of(pending.entries, [&id](const auto &entry) {
        return QString::fromStdString(std::string(entry.plugin_id)) == id;
    });
}

auto visibleToggle(modal::AppSettings *settings, const QString &id) -> catalog::Toggle * {
    for (auto *toggle : settings->findChildren<catalog::Toggle *>()) {
        if (toggle->isVisible() && toggle->property("pluginId").toString() == id) {
            return toggle;
        }
    }
    return nullptr;
}

void mouseClick(QAbstractButton *button) {
    require(button != nullptr, "mouse action target exists");
    auto position = QPointF(button->rect().center());
    auto global = QPointF(button->mapToGlobal(position.toPoint()));
    QMouseEvent press(QEvent::MouseButtonPress, position, global, Qt::LeftButton, Qt::LeftButton,
                      Qt::NoModifier);
    QMouseEvent release(QEvent::MouseButtonRelease, position, global, Qt::LeftButton, Qt::NoButton,
                        Qt::NoModifier);
    QCoreApplication::sendEvent(button, &press);
    QCoreApplication::sendEvent(button, &release);
    QCoreApplication::processEvents();
}

class RemovalProbe final : public QObject {
    Q_OBJECT

public:
    bool finished = false;
    bool removed = false;
    QString error;

    void wait() const {
        QElapsedTimer timer;
        timer.start();
        while (!finished && timer.elapsed() < TIMEOUT_MS) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
            QThread::msleep(1);
        }
        require(finished, "asynchronous removal completes");
    }

public slots:

    void onFinished([[maybe_unused]] const QString &id, bool was_removed, const QString &failure) {
        finished = true;
        removed = was_removed;
        error = failure;
    }

signals:
    void releaseWorker();
};

// The removal confirmation while it runs over the window, if it does.
// The disable confirmation while it runs over the window, if it does (ws-plaude/silent#124).
auto disableModal() -> modal::DisablePlugin * {
    auto *modal = qobject_cast<modal::DisablePlugin *>(QApplication::activeModalWidget());
    return modal != nullptr && modal->isVisible() ? modal : nullptr;
}

// Runs a step on the disable confirmation once its exec() shows it; the step closes it.
class DisableModalStep final : public QObject {
    Q_OBJECT

public:
    explicit DisableModalStep(std::function<void(modal::DisablePlugin *)> step)
        : m_step(std::move(step)) {
        connect(&m_timer, &QTimer::timeout, this, &DisableModalStep::onTick, qontrol::UNIQUE);
        m_timer.start(10);
    }

    [[nodiscard]] auto ran() const -> bool {
        return m_ran;
    }

public slots:

    void onTick() {
        auto *modal = disableModal();
        if (modal == nullptr) {
            return;
        }
        m_timer.stop();
        m_ran = true;
        m_step(modal);
        require(disableModal() == nullptr, "the step closes the disable confirmation");
    }

private:
    std::function<void(modal::DisablePlugin *)> m_step;
    QTimer m_timer;
    bool m_ran = false;
};

auto removeModal() -> modal::RemovePlugin * {
    auto *modal = qobject_cast<modal::RemovePlugin *>(QApplication::activeModalWidget());
    return modal != nullptr && modal->isVisible() ? modal : nullptr;
}

// Runs a step on the removal confirmation once its exec() shows it. The step closes
// it, by a click or a withdrawal, so the click that opened it returns.
class RemoveModalStep final : public QObject {
    Q_OBJECT

public:
    explicit RemoveModalStep(std::function<void(modal::RemovePlugin *)> step)
        : m_step(std::move(step)) {
        connect(&m_timer, &QTimer::timeout, this, &RemoveModalStep::onTick, qontrol::UNIQUE);
        m_timer.start(10);
    }

    [[nodiscard]] auto ran() const -> bool {
        return m_ran;
    }

public slots:

    void onTick() {
        auto *modal = removeModal();
        if (modal == nullptr) {
            return;
        }
        m_timer.stop();
        m_ran = true;
        m_step(modal);
        require(removeModal() == nullptr, "the step closes the removal confirmation");
    }

private:
    std::function<void(modal::RemovePlugin *)> m_step;
    QTimer m_timer;
    bool m_ran = false;
};

auto storageRequest(quint64 session, const QByteArray &request) -> QJsonObject {
    auto result = ::storage_request(session, rust::String(request.toStdString()));
    return QJsonDocument::fromJson(QByteArray(result.data(), result.size())).object();
}

void removeAndWait(PluginRegistry *registry, RemovalProbe &probe, const QString &id) {
    probe.finished = false;
    probe.error.clear();
    registry->removePlugin(id);
    probe.wait();
    waitForStop(registry, id);
}

void checkPendingReadFailure(PluginRegistry *registry, modal::AppSettings *settings,
                             const QString &id, const QString &known_phase,
                             const QByteArray &bytes) {
    auto failed = ::app_removing_plugins();
    require(!failed.is_ok && !failed.error.empty(),
            "Rust pending-list error is explicit, never a successful empty list");
    registry->rescanDiscoveredPlugins();
    waitForRegistry(registry);
    require(!registry->pluginRemovalReadError().isEmpty(), "registry exposes pending-list failure");
    require(registry->pluginStopError(id) == known_phase,
            "failed rescan retains the last known removal phase");
    require(registry->pluginMetadata(id).value(QStringLiteral("id")) == id,
            "failed rescan does not discard the known pending row");
    auto *notice = settings->findChild<QWidget *>(QStringLiteral("pendingRemovalReadError"));
    auto *retry = settings->findChild<QPushButton *>(QStringLiteral("retryPendingRemovals"));
    require(notice != nullptr && retry != nullptr && notice->isVisible() && retry->isVisible() &&
                retry->isEnabled(),
            "actual Settings shows pending-list failure and working retry");
    bool namedFailure = false;
    for (auto *label : notice->findChildren<QLabel *>()) {
        namedFailure |= label->text() == QStringLiteral("Could not read pending plugin removals");
    }
    require(namedFailure, "the error is shown as a failure, not no pending removals");
    require(!settings->acceptDrops(), "unreadable state disables bundle drops");
    require(removeModal() == nullptr,
            "an open destructive confirmation is withdrawn when its journal cannot be read");
    int blockedButtons = 0;
    for (auto *button : settings->findChildren<QAbstractButton *>()) {
        if (button->property("pluginId").toString() == id && button->isVisible()) {
            require(!button->isEnabled(), "all plugin-row controls fail closed");
            ++blockedButtons;
        }
    }
    require(blockedButtons > 0, "the retained plugin row really contains blocked controls");
    require(!registry->setEnabled(id, true), "registry enable cannot bypass the read failure");
    require(!::app_set_plugin_enabled(rust::String(id.toStdString()), true).empty(),
            "direct persisted enable also refuses unreadable removal state");
    require(
        !installBundle(id, QStringLiteral("Removal fixture"), bytes, {QStringLiteral("saved_data")})
             .is_ok,
        "direct import cannot bypass the read failure");
    PluginRegistry restarted;
    waitForRegistry(&restarted);
    require(!restarted.pluginRemovalReadError().isEmpty(),
            "a new registry reports unreadable state instead of claiming no pending removal");
}

auto visibleButton(QWidget *page, const QString &text) -> QPushButton * {
    for (auto *button : page->findChildren<QPushButton *>()) {
        if (button->isVisible() && button->text() == text) {
            return button;
        }
    }
    qFatal("required action is missing: %s", qPrintable(text));
}

// ws-plaude/silent#131: Forget asks first, in Reckless's confirmation modal over the
// access modal.
auto forgetConfirmation(QWidget *access) -> HostConfirmModal * {
    for (auto *modal : access->findChildren<HostConfirmModal *>()) {
        if (modal->isVisible()) {
            return modal;
        }
    }
    return nullptr;
}

auto confirmationButton(HostConfirmModal *modal, const QString &text) -> QPushButton * {
    for (auto *button : modal->findChildren<QPushButton *>()) {
        if (button->isVisible() && button->text() == text) {
            return button;
        }
    }
    qFatal("plugin removal smoke: no %s in the Forget confirmation", qPrintable(text));
}

// Forget, confirmed.
void forgetAnswers(QWidget *access) {
    visibleButton(access, QStringLiteral("Forget"))->click();
    auto *confirm = forgetConfirmation(access);
    require(confirm != nullptr, "Forget asks to confirm before anything is dropped");
    confirmationButton(confirm, QStringLiteral("Forget"))->click();
    QCoreApplication::processEvents();
}

auto stateGrantToggle(QWidget *page) -> QCheckBox * {
    for (auto *toggle : page->findChildren<QCheckBox *>()) {
        if (toggle->isVisible() &&
            toggle->property("accessGrant").toString() == QStringLiteral("state")) {
            return toggle;
        }
    }
    qFatal("Saved Data toggle is missing");
}

auto hasVisibleAccessFailure(QWidget *page, const QString &error = QStringLiteral("removed since"))
    -> bool {
    return std::ranges::any_of(page->findChildren<QLabel *>(), [&error](auto *label) {
        return label->isVisible() && label->text().contains(error);
    });
}

// The window is made before initState(), as main() does: Settings has the store all the same.
// On as the fixture left it, turned off, then on again for what follows.
void allowUnreviewedToggle(modal::AppSettings *settings, const PluginStore *store) {
    require(store != nullptr, "the store is there with the built-in plugins");
    auto *toggle = settings->findChild<catalog::Toggle *>(QStringLiteral("allowUnreviewedPlugins"));
    require(toggle != nullptr, "Settings has the unreviewed plugins toggle");
    waitForCompletion([toggle] { return toggle->isEnabled(); },
                      "the unreviewed plugins toggle is enabled once the store is read");
    require(toggle->isChecked(), "the toggle shows the saved setting");
    for (bool allowed : {false, true}) {
        mouseClick(toggle);
        require(toggle->isChecked() == allowed, "the toggle keeps the click while it is saved");
        waitForCompletion(
            [allowed] {
                return ::plugin_store_view(pluginHost()).settings.allow_unreviewed == allowed;
            },
            "the setting is saved");
        QCoreApplication::processEvents();
        require(toggle->isChecked() == allowed && store->settingsError().isEmpty(),
                "the toggle shows the setting saved");
    }
}

// Dropping a bundle of a plugin already listed and off updates it without a caption;
// one not listed yet is added with its caption (ws-plaude/silent#141).
void importCaptions(modal::AppSettings *settings, PluginRegistry *registry, const QString &id,
                    const QString &shots) {
    auto *result = settings->findChild<QLabel *>(QStringLiteral("pluginResult"));
    require(result != nullptr, "the plugin import caption exists");
    require(!registry->isPluginEnabled(id) && visibleToggle(settings, id) != nullptr,
            "the listed plugin is off");
    settings->onBundlesImported({id}, {});
    waitForRegistry(registry);
    QCoreApplication::processEvents();
    require(!result->isVisibleTo(settings), "updating a plugin that is off shows no caption");
    if (!shots.isEmpty()) {
        require(QDir().mkpath(shots), "create import captures directory");
        require(settings->window()->grab().save(
                    QDir(shots).filePath(QStringLiteral("issue141-updated.png"))),
                "capture the whole window after the update");
    }
    auto fresh = QStringLiteral("import.fresh");
    settings->onBundlesImported({fresh}, {});
    require(result->isVisibleTo(settings) && result->text().contains(fresh),
            "adding a plugin not listed yet shows its caption");
    waitForRegistry(registry);
    QCoreApplication::processEvents();
}

void staleSettingsGrant(modal::AppSettings *settings, PluginRegistry *registry, const QString &id,
                        const QByteArray &bytes, bool forget, const QString &shots) {
    auto hash =
        QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex());
    allowNativeStorage(id, bytes);
    registry->rescanDiscoveredPlugins();
    waitForRegistry(registry);
    visibleButton(settings, QStringLiteral("Access"))->click();
    QPointer<modal::AccessSettings> flow = settings->window()->findChild<modal::AccessSettings *>();
    require(flow != nullptr && flow->isVisible() && flow->isWindow(),
            "actual Settings access modal captures its lifetime");
    waitForAccess(flow);
    require(stateGrantToggle(flow)->isChecked(), "the old view starts from its Allowed answer");
    require(::app_begin_plugin_removal(rust::String(id.toStdString())).empty() &&
                ::plugin_remove(rust::String(id.toStdString())).empty(),
            "real administrative removal advances the durable epoch while the view stays open");
    require(
        installBundle(id, QStringLiteral("Removal fixture"), bytes, {QStringLiteral("saved_data")})
            .is_ok,
        "same-hash reinstall clears neither the epoch nor the stale-view fence");
    if (forget) {
        allowNativeStorage(id, bytes);
        forgetAnswers(flow);
    } else {
        mouseClick(stateGrantToggle(flow));
    }
    waitForAccess(flow);
    require(hasVisibleAccessFailure(flow), "stale Settings save is visibly rejected with retry");
    if (!shots.isEmpty()) {
        require(QDir().mkpath(shots), "create stale access captures directory");
        auto name = forget ? QStringLiteral("issue71-access-stale-forget-wip.png")
                           : QStringLiteral("issue71-access-stale-toggle-wip.png");
        require(settings->window()->grab().save(QDir(shots).filePath(name)),
                "capture the real whole window with the stale access failure");
    }
    require(!stateGrantToggle(flow)->isEnabled() && stateGrantToggle(flow)->isChecked(),
            "failed save leaves the old answer intact and disables stale controls");
    auto history = ::app_plugin_history(rust::String(id.toStdString()));
    require(forget ? history.size() == 1 : history.empty(),
            "stale toggle never recreates old grants; stale Forget never erases a fresh grant");
    ::state_lock();
    visibleButton(flow, QStringLiteral("Try Again"))->click();
    waitForAccess(flow);
    require(hasVisibleAccessFailure(flow, QStringLiteral("locked")) &&
                !stateGrantToggle(flow)->isEnabled() && stateGrantToggle(flow)->isChecked(),
            "a failed reload reports the read error and retains the disabled old rows");
    require(::state_unlock_with_password(rust::String("host smoke")).empty(),
            "unlock the production grant state before deliberate retry");
    if (!forget) {
        allowNativeStorage(id, bytes);
    }
    visibleButton(flow, QStringLiteral("Try Again"))->click();
    waitForAccess(flow);
    require(!hasVisibleAccessFailure(flow) && stateGrantToggle(flow)->isEnabled(),
            "deliberate reload captures the current installation lifetime");
    mouseClick(stateGrantToggle(flow));
    waitForAccess(flow);
    auto request = ::app_plugin_access_request(rust::String(id.toStdString()),
                                               rust::String(hash.toStdString()));
    require(request.is_ok && request.access.state == PluginGrant::Denied,
            "a fresh Settings action really saves the new Denied answer");
    forgetAnswers(flow);
    waitForAccess(flow);
    require(::app_plugin_history(rust::String(id.toStdString())).empty(),
            "fresh Forget saves against the current epoch");
    visibleButton(flow, QStringLiteral("Close"))->click();
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    require(flow.isNull(), "Close ends the access modal");
}
} // namespace

void pluginRemovalSmoke() {
    auto unlockPath = QDir::homePath() + QStringLiteral("/.reckless/unlock.key");
    auto unlockBytes = read(unlockPath);
    require(!unlockBytes.isEmpty(), "actual password-wrapped application unlock key exists");
    QTemporaryDir directory;
    require(directory.isValid(), "isolated native sentinel directory");
    auto sentinel = directory.filePath(QStringLiteral("native-events"));
    qputenv("RECKLESS_REMOVAL_SENTINEL", QFile::encodeName(sentinel));
    auto bytes = read(QStringLiteral(RECKLESS_REMOVAL_FIXTURE));
    require(!bytes.isEmpty(), "actual native fixture bytes");
    auto id = QStringLiteral("removal.fixture");
    AppController::get()->registerBuiltinPlugin(std::make_unique<RemovalBuiltin>());
    auto *registry = AppController::get()->pluginRegistry();
    waitForRegistry(registry);
    RemovalProbe probe;
    QObject::connect(registry, &PluginRegistry::pluginStopFinished, &probe,
                     &RemovalProbe::onFinished, qontrol::UNIQUE);
    removeAndWait(registry, probe, QStringLiteral("removal.builtin"));
    require(!probe.removed && !probe.error.isEmpty() &&
                registry->isPluginBuiltin(QStringLiteral("removal.builtin")),
            "built-in removal is refused without removing the registration");

    auto installed =
        installBundle(id, QStringLiteral("Removal fixture"), bytes, {QStringLiteral("saved_data")});
    require(installed.is_ok, "native bundle imports without execution");
    registry->rescanDiscoveredPlugins();
    waitForRegistry(registry);
    require(read(sentinel).isEmpty(), "disabled inspection does not run a constructor");
    removeAndWait(registry, probe, id);
    require(probe.removed && probe.error.isEmpty(), "disabled plugin removal succeeds");
    require(read(sentinel).isEmpty(), "disabled removal never loads the library");

    require(
        installBundle(id, QStringLiteral("Removal fixture"), bytes, {QStringLiteral("saved_data")})
            .is_ok,
        "reinstall empty plugin");
    registry->rescanDiscoveredPlugins();
    waitForRegistry(registry);
    auto session = ::storage_session_open(rust::String(id.toStdString()), rust::String(), false);
    auto opened = storageRequest(session, R"({"id":"open","op":"open","storage":"private"})");
    auto handle = opened.value(QStringLiteral("storage")).toString();
    QJsonObject write{{QStringLiteral("id"), QStringLiteral("write")},
                      {QStringLiteral("op"), QStringLiteral("write")},
                      {QStringLiteral("storage"), handle},
                      {QStringLiteral("path"), QStringLiteral("account")},
                      {QStringLiteral("data"), QStringLiteral("d2FsbGV0")},
                      {QStringLiteral("mode"), QStringLiteral("create")}};
    require(storageRequest(session, QJsonDocument(write).toJson())
                .value(QStringLiteral("error"))
                .toString()
                .isEmpty(),
            "seed real private account file");
    allowNativeStorage(id, bytes);
    require(registry->setEnabled(id, true), "enable real native worker");
    waitForEnable(registry, id);
    require(registry->isPluginEnabled(id), "real native worker finishes enabling");
    auto privatePath = QDir::homePath() + QStringLiteral("/.reckless/removal.fixture/tree.bip138");
    auto privateBytes = read(privatePath);
    require(!privateBytes.isEmpty(), "native fixture has actual encrypted private data");
    IModule *nativeModule = nullptr;
    for (auto *module : registry->enabledModulesForLauncher()) {
        if (module->meta().value(QStringLiteral("id")) == QStringLiteral("removal.module")) {
            nativeModule = module;
        }
    }
    require(nativeModule != nullptr, "native module owns the delayed worker");
    QObject::connect(&probe, SIGNAL(releaseWorker()), nativeModule, SLOT(releaseWorker()),
                     qontrol::UNIQUE);
    qputenv("RECKLESS_REMOVAL_REFUSE", "1");
    removeAndWait(registry, probe, id);
    require(probe.error.contains(QStringLiteral("deliberate native refusal")),
            "native shutdown failure is explicit");
    require(!registry->isPluginEnabled(id), "failed removal stays disabled");
    require(!read(sentinel).contains("destructor"), "refused shutdown cannot delete the plugin");
    require(read(privatePath) == privateBytes,
            "shutdown refusal preserves complete private ciphertext");
    require(!registry->setEnabled(id, true), "pending removal cannot be enabled");
    require(Host::get()->keys(nativeModule) == nullptr &&
                Host::get()->transactions(nativeModule) == nullptr &&
                Host::get()->instances(nativeModule).isEmpty(),
            "closing admission refuses all new capability handles");
    registry->deleteInstance(nativeModule, QStringLiteral("removal.account"));
    require(nativeModule->property("deleteCalls").toInt() == 0,
            "account deletion cannot start after module shutdown admission closes");
    require(Host::get()->storage(nativeModule) == nullptr,
            "closing admission refuses new storage acquisition while retaining the owned handle "
            "for shutdown persistence");
    require(!installBundle(id, QStringLiteral("replacement"), bytes).is_ok,
            "pending removal cannot be bypassed by reinstall");
    qunsetenv("RECKLESS_REMOVAL_REFUSE");
    probe.finished = false;
    registry->removePlugin(id);
    QElapsedTimer timer;
    timer.start();
    while (timer.elapsed() < 50) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
    }
    require(!probe.finished, "native work remains pending after runtime registrations are gone");
    require(!read(sentinel).contains("destructor"), "the plugin lives during native delay");
    auto writeFailure = qEnvironmentVariableIsSet("RECKLESS_EXPECT_NATIVE_WRITE_FAILURE");
    auto privatePermissions = QFileInfo(QFileInfo(privatePath).path()).permissions();
    if (writeFailure) {
        require(QFile::setPermissions(QFileInfo(privatePath).path(),
                                      QFile::ReadOwner | QFile::ExeOwner),
                "make native final persistence fail with actual EACCES");
    }
    emit probe.releaseWorker();
    probe.wait();
    waitForStop(registry, id);
    if (writeFailure) {
        require(QFile::setPermissions(QFileInfo(privatePath).path(), privatePermissions),
                "restore private storage permissions");
        require(probe.error.contains(QStringLiteral("io")),
                "native final persistence failure is explicit and cannot delete the plugin");
        require(!read(sentinel).contains("destructor"),
                "failed native flush retains the worker owner");
        require(read(privatePath) == privateBytes,
                "failed final persistence leaves the original complete private tree");
        removeAndWait(registry, probe, id);
    }
    require(probe.removed && probe.error.isEmpty(),
            "retry waits for native completion then removes");
    auto events = read(sentinel);
    require(
        events.count("widget\n") == 1 &&
            events.indexOf("widget\n") < events.indexOf("destructor\n"),
        "native widget destruction precedes the plugin's without a global deferred-delete flush");
    events.replace("widget\n", "");
    require(events == (writeFailure ? "constructor\nworker\nflush-failed\nflush\ndestructor\n"
                                    : "constructor\nworker\nflush\ndestructor\n"),
            "worker completion precedes the plugin's destruction");
    require(!removalPending(id), "successful cleanup clears durable journal");
    require(
        installBundle(id, QStringLiteral("Removal fixture"), bytes, {QStringLiteral("saved_data")})
            .is_ok,
        "reinstall after successful purge");
    auto restarted = ::storage_session_open(rust::String(id.toStdString()), rust::String(), false);
    opened = storageRequest(restarted, R"({"id":"open","op":"open","storage":"private"})");
    QJsonObject inspect{{QStringLiteral("id"), QStringLiteral("inspect")},
                        {QStringLiteral("op"), QStringLiteral("inspect")},
                        {QStringLiteral("storage"), opened.value(QStringLiteral("storage"))},
                        {QStringLiteral("path"), QStringLiteral("account")}};
    require(
        storageRequest(restarted, QJsonDocument(inspect).toJson()).value(QStringLiteral("error")) ==
            QStringLiteral("not_found"),
        "reinstall starts without old account data");
    registry->rescanDiscoveredPlugins();
    waitForRegistry(registry);
    auto bundlesDirectory = QDir::homePath() + QStringLiteral("/.reckless/plugins");
    auto permissions = QFileInfo(bundlesDirectory).permissions();
    require(QFile::setPermissions(bundlesDirectory, QFile::ReadOwner | QFile::ExeOwner),
            "make installed bundle directory unwritable");
    removeAndWait(registry, probe, id);
    require(QFile::setPermissions(bundlesDirectory, permissions),
            "restore installed bundle directory permissions");
    require(probe.error.contains(QStringLiteral("bundle removal failed")),
            "bundle deletion failure reports the already-cleared private-data phase");
    require(removalPending(id), "failed bundle deletion retains retry journal");
    require(::plugin_library(rust::String(id.toStdString())).is_ok,
            "failed bundle deletion does not hide installed metadata");
    removeAndWait(registry, probe, id);
    require(probe.error.isEmpty(), "final disabled cleanup succeeds");

    auto oldLibrary = read(QStringLiteral(RECKLESS_ABI11_FIXTURE_PATH));
    auto compatibility = libraryCompatibility(oldLibrary);
    auto oldId = QStringLiteral("incompatible.fixture");
    auto payload = QStringLiteral("payload/libold.so");
    auto archive = storedZip(
        {{QStringLiteral("manifest.json"),
          bundleManifest(oldId, QStringLiteral("Old installed plugin"), payload, compatibility)},
         {payload, oldLibrary}});
    auto oldBundlePath = directory.filePath(QStringLiteral("old-bundle"));
    QFile oldBundle(oldBundlePath);
    require(oldBundle.open(QIODevice::WriteOnly) && oldBundle.write(archive) == archive.size(),
            "old installation fixture bundle");
    oldBundle.close();
    // Admit with the old host expectation to model an encrypted install surviving an upgrade.
    auto oldHost = pluginHost();
    oldHost.iid = rust::String("dev.reckless.IPlugin/11.0");
    auto legacy = importUnreviewed(oldBundlePath, oldHost);
    require(legacy.is_ok, "old host admits old installation without executing it");
    auto oldSentinel = directory.filePath(QStringLiteral("old-constructor"));
    qputenv("RECKLESS_ABI_SENTINEL", QFile::encodeName(oldSentinel));
    registry->rescanDiscoveredPlugins();
    waitForRegistry(registry);
    require(registry->setEnabled(oldId, true), "incompatible library enable check is admitted");
    waitForEnable(registry, oldId);
    require(!registry->isPluginEnabled(oldId),
            "current host refuses incompatible installed library");
    require(!registry->pluginLoadError(oldId).isEmpty(),
            "incompatible plugin keeps its explicit error");
    removeAndWait(registry, probe, oldId);
    require(probe.error.isEmpty(), "incompatible installed plugin removes through metadata");
    require(!QFile::exists(oldSentinel),
            "incompatible inspection, load refusal and removal never run its constructor");
    qunsetenv("RECKLESS_ABI_SENTINEL");
    require(read(unlockPath) == unlockBytes,
            "enabled, disabled, incompatible and retried removal preserve actual unlock-key bytes");
    qunsetenv("RECKLESS_REMOVAL_SENTINEL");
}

namespace {

// ws-plaude/silent#128: Access opens a modal over the Settings tab, the tab left as it
// was under it, scrolled where it was; Escape and Close end it, keeping what was saved,
// and it closes by itself when its plugin is removed.
auto accessModal(QWidget *window) -> modal::AccessSettings * {
    auto *modal = window->findChild<modal::AccessSettings *>();
    return modal != nullptr && modal->isVisible() ? modal : nullptr;
}

void shotWindow(QWidget *window, const QString &shots, const QString &name) {
    if (shots.isEmpty()) {
        return;
    }
    require(QDir().mkpath(shots), "create access modal captures directory");
    QElapsedTimer settle;
    settle.start();
    while (settle.elapsed() < 300) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
    }
    // The screen as shown, the modal over the window included.
    const QRect frame = window->frameGeometry();
    require(window->screen()
                ->grabWindow(0, frame.x(), frame.y(), frame.width(), frame.height())
                .save(QDir(shots).filePath(name)),
            "capture the whole window with the access modal");
}

// However many versions were answered, the rows keep their height and scroll, the text
// above them and Close staying in the modal.
void accessRowsScroll(QWidget *window, QPushButton *access, const QString &id) {
    constexpr int MANY = 30;
    int versions = static_cast<int>(::app_plugin_history(rust::String(id.toStdString())).size());
    for (int count : {versions, 5, MANY}) {
        for (; versions < count; ++versions) {
            auto request = ::app_plugin_access_request(
                rust::String(id.toStdString()),
                rust::String(
                    QStringLiteral("%1").arg(versions, 64, 16, QLatin1Char('0')).toStdString()));
            require(request.is_ok, "the grant request of an earlier version reads the app state");
            auto answer = request.access;
            answer.state = PluginGrant::Denied;
            require(::app_set_plugin_access(answer, request.storage_epoch).empty(),
                    "the answer of an earlier version is saved");
        }
        access->click();
        QPointer<modal::AccessSettings> modal = accessModal(window);
        require(modal != nullptr, "the access modal opens");
        waitForAccess(modal);
        QCoreApplication::processEvents();
        QCoreApplication::processEvents();
        auto rows = modal->findChildren<catalog::SelectRow *>();
        require(rows.size() == count, "one row per version answered");
        for (auto *row : rows) {
            require(row->height() >= row->heightForWidth(row->width()) &&
                        row->height() >= row->minimumSizeHint().height(),
                    "a row keeps its full height");
        }
        auto *close = visibleButton(modal, QStringLiteral("Close"));
        require(
            modal->rect().contains(QRect(close->mapTo(modal.data(), QPoint(0, 0)), close->size())),
            "Close stays in the modal");
        auto *scroll = modal->findChild<QScrollArea *>();
        require(scroll != nullptr && scroll->y() > 0, "the text stays above the rows");
        require(modal->frameGeometry().height() <= modal->screen()->availableGeometry().height(),
                "the modal fits the screen");
        if (count == MANY) {
            require(scroll->verticalScrollBar()->maximum() > 0, "many rows scroll");
        }
        close->click();
        QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
        require(modal.isNull(), "Close ends the access modal");
    }
}

void accessModalOverSettings(QWidget *window, modal::AppSettings *settings,
                             PluginRegistry *registry, const QString &id, const QByteArray &bytes,
                             const QString &shots) {
    allowNativeStorage(id, bytes);
    registry->rescanDiscoveredPlugins();
    waitForRegistry(registry);
    // Short enough to scroll, scrolled to the end: the modal must leave it there.
    window->resize(1440, 560);
    QCoreApplication::processEvents();
    QScrollBar *scroll = nullptr;
    for (auto *area : settings->findChildren<QScrollArea *>()) {
        if (area->isVisible() && area->verticalScrollBar()->maximum() > 0) {
            scroll = area->verticalScrollBar();
        }
    }
    require(scroll != nullptr, "the short Settings tab scrolls");
    scroll->setValue(scroll->maximum());
    const int scrolled = scroll->value();
    auto *access = visibleButton(settings, QStringLiteral("Access"));
    for (auto mode : {ThemeMode::Light, ThemeMode::Dark}) {
        Theme::get()->setMode(mode);
        Theme::get()->apply();
        access->click();
        QPointer<modal::AccessSettings> modal = accessModal(window);
        require(modal != nullptr && modal->isWindow() && modal->parentWidget() == window &&
                    modal->windowModality() == Qt::WindowModal,
                "Access opens a window-modal over the Settings tab");
        require(modal->windowTitle() == QStringLiteral("Removal fixture Access"),
                "the modal is titled with the plugin's name");
        waitForAccess(modal);
        require(settings->isVisible() && access->isVisible() && scroll->value() == scrolled,
                "the Settings tab stays under the modal as it was, scrolled where it was");
        require(stateGrantToggle(modal) != nullptr && stateGrantToggle(modal)->isEnabled(),
                "the modal shows the plugin's grants");
        shotWindow(window, shots,
                   mode == ThemeMode::Light ? QStringLiteral("issue-128-access-light.png")
                                            : QStringLiteral("issue-128-access-dark.png"));
        // ws-plaude/silent#131: Forget asks first; Cancel (light) and Escape (dark) keep
        // every answer.
        const auto kept = ::app_plugin_history(rust::String(id.toStdString())).size();
        require(kept > 0, "the plugin has answers to forget");
        visibleButton(modal, QStringLiteral("Forget"))->click();
        QPointer<HostConfirmModal> confirm = forgetConfirmation(modal);
        require(confirm != nullptr && confirm->isWindow() && confirm->parentWidget() == modal &&
                    confirm->windowModality() == Qt::WindowModal,
                "Forget opens a confirmation over the access modal");
        require(confirm->windowTitle() == QStringLiteral("Forget Access?"),
                "the confirmation asks to forget the access");
        bool named = false;
        for (auto *label : confirm->findChildren<QLabel *>()) {
            named |= label->text().startsWith(QStringLiteral("Removal fixture loses its Accounts"));
        }
        require(named, "the confirmation names the plugin and what Forget drops");
        auto *drop =
            qobject_cast<catalog::Button *>(confirmationButton(confirm, QStringLiteral("Forget")));
        require(drop != nullptr && drop->role() == catalog::ButtonRole::Destructive &&
                    confirmationButton(confirm, QStringLiteral("Cancel")) != nullptr,
                "the confirmation offers Cancel and a destructive Forget");
        shotWindow(window, shots,
                   mode == ThemeMode::Light ? QStringLiteral("issue-131-forget-light.png")
                                            : QStringLiteral("issue-131-forget-dark.png"));
        if (mode == ThemeMode::Light) {
            confirmationButton(confirm, QStringLiteral("Cancel"))->click();
        } else {
            QKeyEvent escape(QEvent::KeyPress, Qt::Key_Escape, Qt::NoModifier);
            QApplication::sendEvent(confirm, &escape);
        }
        QCoreApplication::processEvents();
        QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
        require(confirm.isNull() && modal != nullptr && modal->isVisible(),
                "Cancel and Escape close the confirmation, the access modal still open");
        require(::app_plugin_history(rust::String(id.toStdString())).size() == kept &&
                    stateGrantToggle(modal)->isEnabled(),
                "Cancel and Escape forget nothing");
        if (mode == ThemeMode::Light) {
            QKeyEvent escape(QEvent::KeyPress, Qt::Key_Escape, Qt::NoModifier);
            QApplication::sendEvent(modal, &escape);
        } else {
            visibleButton(modal, QStringLiteral("Close"))->click();
        }
        QCoreApplication::processEvents();
        QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
        require(modal.isNull() && accessModal(window) == nullptr,
                "Escape and Close end the access modal");
        require(settings->isVisible() && access->isVisible() && scroll->value() == scrolled,
                "closing returns to the Settings tab as it was");
    }
    Theme::get()->setMode(ThemeMode::Light);
    Theme::get()->apply();
    accessRowsScroll(window, access, id);
    // Removed while it is open: the modal closes by itself.
    access->click();
    QPointer<modal::AccessSettings> open = accessModal(window);
    require(open != nullptr, "the access modal opens again");
    waitForAccess(open);
    RemovalProbe probe;
    QObject::connect(registry, &PluginRegistry::pluginStopFinished, &probe,
                     &RemovalProbe::onFinished, qontrol::UNIQUE);
    removeAndWait(registry, probe, id);
    require(probe.removed && probe.error.isEmpty(), "the plugin is removed");
    QCoreApplication::processEvents();
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    require(open.isNull(), "the access modal closes by itself once its plugin is removed");
    window->resize(1440, 1000);
}

} // namespace

void pluginAccessSettingsFailureSmoke(const QString &shots) {
    auto bytes = read(QStringLiteral(RECKLESS_REMOVAL_FIXTURE));
    auto id = QStringLiteral("removal.fixture");
    require(
        installBundle(id, QStringLiteral("Removal fixture"), bytes, {QStringLiteral("saved_data")})
            .is_ok,
        "access failure fixture installs without loading native code");
    auto *controller = AppController::get();
    controller->registerBuiltinPlugin(std::make_unique<MockPlugin>());
    auto *registry = controller->pluginRegistry();
    registry->rescanDiscoveredPlugins();
    waitForRegistry(registry);
    MainWindow window;
    controller->start(&window);
    window.resize(1440, 1000);
    window.show();
    auto *settings = window.findChild<modal::AppSettings *>();
    require(settings != nullptr, "actual Settings exists for grant lifetime exercise");
    window.showTab(settings);
    QCoreApplication::processEvents();
    waitForRegistry(registry);
    allowUnreviewedToggle(settings, controller->pluginStore());
    importCaptions(settings, registry, id, shots);
    staleSettingsGrant(settings, registry, id, bytes, false, shots);
    staleSettingsGrant(settings, registry, id, bytes, true, shots);
    accessModalOverSettings(&window, settings, registry, id, bytes, shots);
}

void pluginRemovalReadFailureSmoke(const QString &shots) {
    auto bytes = read(QStringLiteral(RECKLESS_REMOVAL_FIXTURE));
    auto id = QStringLiteral("removal.fixture");
    require(
        installBundle(id, QStringLiteral("Removal fixture"), bytes, {QStringLiteral("saved_data")})
            .is_ok,
        "read-failure fixture installs");
    require(::app_begin_plugin_removal(rust::String(id.toStdString())).empty(),
            "read-failure fixture has a durable pending journal");
    auto *controller = AppController::get();
    controller->registerBuiltinPlugin(std::make_unique<MockPlugin>());
    auto *registry = controller->pluginRegistry();
    registry->rescanDiscoveredPlugins();
    waitForRegistry(registry);
    auto knownPhase = registry->pluginStopError(id);
    require(!knownPhase.isEmpty(), "registry initially knows the pending phase");
    MainWindow window;
    controller->start(&window);
    window.resize(1440, 1000);
    window.show();
    auto *settings = window.findChild<modal::AppSettings *>();
    require(settings != nullptr, "real Settings exists for read-failure exercise");
    window.showTab(settings);
    QCoreApplication::processEvents();
    waitForRegistry(registry);
    auto statePath = QDir::homePath() + QStringLiteral("/.reckless/app.bip138");
    auto lockPath = QDir::homePath() + QStringLiteral("/.reckless/app.lock");
    auto original = read(statePath);
    auto statePermissions = QFileInfo(statePath).permissions();
    auto lockPermissions = QFileInfo(lockPath).permissions();
    require(!original.isEmpty(), "read-failure journal contains real ciphertext");
    auto *notice = settings->findChild<QWidget *>(QStringLiteral("pendingRemovalReadError"));
    auto *retry = settings->findChild<QPushButton *>(QStringLiteral("retryPendingRemovals"));
    require(notice != nullptr && retry != nullptr, "named read failure and retry controls exist");
    RemovalProbe probe;
    QObject::connect(registry, &PluginRegistry::pluginStopFinished, &probe,
                     &RemovalProbe::onFinished, qontrol::UNIQUE);
    for (const auto &fault : {QStringLiteral("locked"), QStringLiteral("corrupt"),
                              QStringLiteral("unreadable"), QStringLiteral("unwritable-lock")}) {
        QPointer<modal::RemovePlugin> confirmation;
        RemoveModalStep withdrawn([&](modal::RemovePlugin *modal) {
            confirmation = modal;
            if (fault == QStringLiteral("locked")) {
                ::state_lock();
            } else if (fault == QStringLiteral("corrupt")) {
                QFile state(statePath);
                require(state.open(QIODevice::WriteOnly | QIODevice::Truncate) &&
                            state.write("corrupt journal") > 0,
                        "install corrupt journal fixture");
            } else {
                require(QFile::setPermissions(
                            fault == QStringLiteral("unreadable") ? statePath : lockPath,
                            fault == QStringLiteral("unreadable") ? QFile::Permissions()
                                                                  : QFile::ReadOwner),
                        "install actual inaccessible journal or unwritable lock fixture");
            }
            checkPendingReadFailure(registry, settings, id, knownPhase, bytes);
            require(confirmation == nullptr ||
                        (!confirmation->isVisible() && !confirmation->isEnabled()),
                    "the actual previously open confirmation is gone or withdrawn and disabled");
        });
        visibleButton(settings, QStringLiteral("Remove"))->click();
        require(withdrawn.ran(), "read failure also protects a confirmation that was already open");
        auto error = registry->pluginRemovalReadError();
        removeAndWait(registry, probe, id);
        require(!probe.removed && probe.error == error,
                "removal reports the read failure instead of destructive success");
        retry->click();
        waitForRegistry(registry);
        require(!registry->pluginRemovalReadError().isEmpty() && notice->isVisible(),
                "retry while still inaccessible remains an explicit failure");
        if (!shots.isEmpty()) {
            require(QDir().mkpath(shots), "create read-failure captures directory");
            require(window.grab().save(QDir(shots).filePath(
                        QStringLiteral("issue71-pending-%1-wip.png").arg(fault))),
                    "capture real whole-window pending-read failure");
        }
        if (fault == QStringLiteral("locked")) {
            require(::state_unlock_with_password(rust::String("host smoke")).empty(),
                    "unlock production state for retry without any device");
        } else if (fault == QStringLiteral("corrupt")) {
            QFile state(statePath);
            require(state.open(QIODevice::WriteOnly | QIODevice::Truncate) &&
                        state.write(original) == original.size(),
                    "restore exact original ciphertext");
        } else {
            require(QFile::setPermissions(
                        fault == QStringLiteral("unreadable") ? statePath : lockPath,
                        fault == QStringLiteral("unreadable") ? statePermissions : lockPermissions),
                    "restore file access before retry");
        }
        require(read(statePath) == original,
                "failed reads and refused operations preserve journal bytes");
        retry->click();
        waitForRegistry(registry);
        require(registry->pluginRemovalReadError().isEmpty() && !notice->isVisible() &&
                    !retry->isVisible() && settings->acceptDrops(),
                "successful checked retry restores controls and clears only the error");
        require(removalPending(id) && registry->pluginStopError(id) == knownPhase,
                "successful read recovers the real pending record, not an empty default");
        require(!registry->setEnabled(id, true),
                "recovered pending removal still cannot be enabled");
    }
    removeAndWait(registry, probe, id);
    require(probe.removed && probe.error.isEmpty() && !removalPending(id),
            "recovered journal permits actual metadata-only cleanup to finish");
}

void pluginRemovalUiSmoke(const QString &shots) {
    auto bytes = read(QStringLiteral(RECKLESS_REMOVAL_FIXTURE));
    auto id = QStringLiteral("removal.fixture");
    require(
        installBundle(id, QStringLiteral("Removal fixture"), bytes, {QStringLiteral("saved_data")})
            .is_ok,
        "UI fixture installs");
    auto *controller = AppController::get();
    controller->registerBuiltinPlugin(std::make_unique<MockPlugin>());
    auto *registry = controller->pluginRegistry();
    MainWindow window;
    controller->start(&window);
    window.resize(1440, 1000);
    window.show();
    auto *settings = window.findChild<modal::AppSettings *>();
    require(settings != nullptr, "actual MainWindow owns Settings");
    window.showTab(settings);
    QCoreApplication::processEvents();
    waitForRegistry(registry);
    ::app_set_active_theme(rust::String("light"));
    auto appState = QDir::homePath() + QStringLiteral("/.reckless/app.bip138");
    auto original = read(appState);
    require(!original.isEmpty(), "cancellation checks nonempty encrypted application state");
    auto capture = [&window, &shots](const QString &name) {
        if (shots.isEmpty()) {
            return;
        }
        require(QDir().mkpath(shots), "create whole-window capture directory");
        QCoreApplication::processEvents();
        require(window.grab().save(QDir(shots).filePath(name)), "save actual whole MainWindow");
    };
    auto removeButton = [settings, &id]() -> QPushButton * {
        for (auto *button : settings->findChildren<QPushButton *>()) {
            if (button->isVisible() && button->property("pluginId").toString() == id &&
                button->text() == QStringLiteral("Remove")) {
                return button;
            }
        }
        return nullptr;
    };
    auto click = [](QWidget *page, const QString &text) {
        for (auto *button : page->findChildren<QPushButton *>()) {
            if (button->isVisible() && button->text() == text) {
                button->click();
                return;
            }
        }
        qFatal("removal UI action is missing: %s", qPrintable(text));
    };
    require(removeButton() != nullptr && removeButton()->isVisible(),
            "external plugin row offers visible Remove");
    capture(QStringLiteral("issue71-settings-wip.png"));
    RemoveModalStep cancelled([&](modal::RemovePlugin *modal) {
        require(modal->isWindow() && !settings->isAncestorOf(modal) && settings->isVisible(),
                "Remove opens the destructive confirmation as a modal over Settings");
        bool named = false;
        bool warning = false;
        for (auto *label : modal->findChildren<QLabel *>()) {
            named |= label->text() == QStringLiteral("Remove Removal fixture?");
            warning |=
                label->text().contains(QStringLiteral("all of its saved state and accounts"));
        }
        require(named && warning,
                "confirmation names the plugin and warns about deletion of all state/accounts");
        if (!shots.isEmpty() && window.screen() != nullptr) {
            // On a real display the window grab holds the modal over it.
            QElapsedTimer exposed;
            exposed.start();
            while (!exposed.hasExpired(200)) {
                QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
            }
            auto shot = window.screen()->grabWindow(window.winId());
            require(!shot.isNull() && shot.save(QDir(shots).filePath(
                                          QStringLiteral("issue108-confirmation-wip.png"))),
                    "save the whole window with the removal confirmation over it");
        }
        click(modal, QStringLiteral("Cancel"));
    });
    removeButton()->click();
    require(cancelled.ran(), "Remove opens the destructive confirmation");
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    require(read(appState) == original,
            "confirmation cancellation leaves app-state ciphertext byte-identical");
    require(!removalPending(id), "cancel never prepares removal");
    auto library = ::plugin_library(rust::String(id.toStdString()));
    require(library.is_ok && QByteArray(reinterpret_cast<const char *>(library.library.data()),
                                        library.library.size()) == bytes,
            "cancel preserves the installed native bytes");
    allowNativeStorage(id, bytes);
    auto *toggle = visibleToggle(settings, id);
    require(toggle != nullptr && !toggle->isChecked(), "real external toggle starts disabled");
    mouseClick(toggle);
    waitForEnable(registry, id);
    require(registry->isPluginEnabled(id),
            "actual mouse events enable the plugin through its toggle");
    RemovalProbe native;
    for (auto *module : registry->enabledModulesForLauncher()) {
        if (module->meta().value(QStringLiteral("id")) == QStringLiteral("removal.module")) {
            QObject::connect(&native, SIGNAL(releaseWorker()), module, SLOT(releaseWorker()),
                             qontrol::UNIQUE);
            emit native.releaseWorker();
        }
    }
    // ws-plaude/silent#124: the confirmation is a modal over Settings; Cancel leaves the
    // plugin enabled and its toggle on.
    DisableModalStep disableCancelled([&](modal::DisablePlugin *modal) {
        require(modal->isWindow() && !settings->isAncestorOf(modal) && settings->isVisible() &&
                    modal->windowTitle() == QStringLiteral("Disable Plugin"),
                "the disable confirmation is a modal over Settings");
        click(modal, QStringLiteral("Cancel"));
    });
    mouseClick(visibleToggle(settings, id));
    require(disableCancelled.ran(), "turning the toggle off opens the disable confirmation");
    QCoreApplication::processEvents();
    require(registry->isPluginEnabled(id) && visibleToggle(settings, id)->isChecked(),
            "Cancel leaves the plugin enabled and its toggle on");
    qputenv("RECKLESS_REMOVAL_REFUSE", "1");
    PluginStopProbe disabledFailure(registry, id);
    DisableModalStep refused(
        [&click](modal::DisablePlugin *modal) { click(modal, QStringLiteral("Disable Plugin")); });
    mouseClick(visibleToggle(settings, id));
    require(refused.ran(), "real disable confirmation opens");
    require(disabledFailure.wait().contains(QStringLiteral("deliberate native refusal")),
            "failed disable shows the actual native error");
    waitForStop(registry, id);
    qunsetenv("RECKLESS_REMOVAL_REFUSE");
    require(registry->pluginDisableRetryable(id) && !removalPending(id),
            "failed disable has a non-destructive retry, not a removal journal");
    capture(QStringLiteral("issue71-disable-failed-wip.png"));
    PluginStopProbe retriedDisable(registry, id);
    click(settings, QStringLiteral("Retry disable"));
    require(retriedDisable.wait().isEmpty(),
            "retry disable completes without selecting destructive Remove");
    waitForStop(registry, id);
    require(::plugin_library(rust::String(id.toStdString())).is_ok,
            "disable retry retains installed bundle");
    auto preservedSession =
        ::storage_session_open(rust::String(id.toStdString()), rust::String(), false);
    auto preserved =
        storageRequest(preservedSession, R"({"id":"open","op":"open","storage":"private"})");
    QJsonObject saved{{QStringLiteral("id"), QStringLiteral("saved")},
                      {QStringLiteral("op"), QStringLiteral("read")},
                      {QStringLiteral("storage"), preserved.value(QStringLiteral("storage"))},
                      {QStringLiteral("path"), QStringLiteral("shutdown-flush")}};
    require(storageRequest(preservedSession, QJsonDocument(saved).toJson())
                    .value(QStringLiteral("data")) == QStringLiteral("bmF0aXZlLWZpbmFsLXdyaXRl"),
            "retry disable preserves actual final backend data");
    ::storage_session_revoke(preservedSession);
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    mouseClick(visibleToggle(settings, id));
    waitForEnable(registry, id);
    require(registry->isPluginEnabled(id), "a safely disabled plugin can be enabled again");
    for (auto *module : registry->enabledModulesForLauncher()) {
        if (module->meta().value(QStringLiteral("id")) == QStringLiteral("removal.module")) {
            QObject::connect(&native, SIGNAL(releaseWorker()), module, SLOT(releaseWorker()),
                             qontrol::UNIQUE);
            emit native.releaseWorker();
        }
    }
    capture(QStringLiteral("issue71-enabled-wip.png"));
    require(!removeButton()->isEnabled(), "Remove is disabled while the plugin is enabled");
    PluginStopProbe disabledFirst(registry, id);
    DisableModalStep disabled(
        [&click](modal::DisablePlugin *modal) { click(modal, QStringLiteral("Disable Plugin")); });
    mouseClick(visibleToggle(settings, id));
    require(disabled.ran(), "disabling before removal opens its confirmation");
    require(disabledFirst.wait().isEmpty(), "the plugin disables before removal");
    waitForStop(registry, id);
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    require(!registry->isPluginEnabled(id) && removeButton()->isEnabled(),
            "Remove is enabled once the plugin is disabled");
    capture(QStringLiteral("issue80-disabled-wip.png"));
    PluginStopProbe completion(registry, id);
    RemoveModalStep confirmed(
        [&click](modal::RemovePlugin *modal) { click(modal, QStringLiteral("Remove")); });
    removeButton()->click();
    require(confirmed.ran(), "confirmation can be reopened after cancellation");
    auto error = completion.wait();
    require(error.isEmpty(), "real Settings removal completes successfully");
    waitForStop(registry, id);
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    require(removeButton() == nullptr, "completion refresh removes the installed row");
    capture(QStringLiteral("issue71-removed-wip.png"));
}

} // namespace smoke

#include "plugin_removal_smoke.moc"
