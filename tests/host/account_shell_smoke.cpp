// The generic backup and restore flows (the shell over two plugins is in
// account_services_smoke). The real SP and Multikey accounts back up through their account
// service, from their shell; the restore modal reads a backup through the module's
// restore target, asks for a key to open it: it lists a fake signing device, fetches its
// xpubs at the backup's paths and opens the backup with them, and its other options take
// a pasted xpub and refuse an invalid xpub or mnemonic. It refuses another kind of account
// and an existing account, and restores one that is gone, which the module then lists. It
// warns of what another wallet's document holds and a restore drops. The launcher's Account
// Type picker lists the account types only, and offers Create or Restore for SP and Multikey,
// each opening that type's flow; a type with a create entry only starts it.
// An account whose saved state is unreadable opens a window offering to recreate it: Close
// changes nothing, Recreate opens it. State from a newer version is told, with no offer.
// Also the labels shown on the coins of a blockchain backend plugin.

#include <QAbstractItemModel>
#include <QApplication>
#include <QByteArray>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QList>
#include <QMap>
#include <QObject>
#include <QPair>
#include <QPointer>
#include <QString>
#include <QStringList>
#include <QTemporaryDir>
#include <QThread>
#include <QTimer>
#include <QWidget>
#include <Qontrol>
#include <common.h>
#include <functional>
#include <memory>
#include <optional>
#include <reckless.h>
#include <tuple>

#include "SpSigningProbe.h"
#include "ViewServices.h"

#define private public
#define protected public
#include "AppController.h"
#include "MainWindow.h"
#include "account/AccountModule.h"
#include "account/AccountShell.h"
#include "account/Labels.h"
#include "account/services/ServiceAdapters.h"
#include "account/views/BackupAccount.h"
#include "account/views/ExternalCoins.h"
#include "account/views/RecreateAccount.h"
#include "account/views/RestoreAccount.h"
#include "account/views/Settings.h"
#include "catalog/Button.h"
#include "catalog/SelectRow.h"
#include "catalog/containers/ModalActions.h"
#include "catalog/display/Label.h"
#include "catalog/feedback/EmptyState.h"
#include "catalog/feedback/MessageModal.h"
#include "catalog/feedback/Notice.h"
#include "catalog/form/FieldGroup.h"
#include "catalog/form/FieldNote.h"
#include "catalog/form/ValidatedInput.h"
#include "catalog/inputs/Checkbox.h"
#include "catalog/inputs/ComboBox.h"
#include "catalog/inputs/Input.h"
#include "host/Host.h"
#include "host/PluginRegistry.h"
#include "i18n/Tr.h"
#include "interfaces/account.h"
#include "interfaces/backend/account.h"
#include "interfaces/instance.h"
#include "modules/keys/DeviceName.h"
#include "modules/multikey/MusigAccountWidget.h"
#include "modules/multikey/MusigPlugin.h"
#include "modules/multikey/creator/CreatePolicy.h"
#include "modules/multikey/creator/MusigCreatorModule.h"
#include "modules/shared/AccountLifecycle.h"
#include "modules/sp/AccountWidget.h"
#include "modules/sp/SpModule.h"
#include "modules/sp/SpPlugin.h"
#include "modules/sp/modals/CreateAccount.h"
#include "views/MenuTab.h"
#include "views/modals/AccountType.h"
#undef private
#undef protected

namespace smoke {
namespace {

constexpr int TIMEOUT_MS = 30000;
const QString SP_ACCOUNT = QStringLiteral("shell-sp");
const QString MULTIKEY_ACCOUNT = QStringLiteral("shell-multikey");
const QString PLUGIN_TYPE = QStringLiteral("Plugin Wallet");
const char *const SP_DESCRIPTOR =
    "sp([73c5da0a/352'/1'/0']tspscan1q8pjcdy7qzlzxl44chw2tsanvzg7dtwhkqf3nsvzmdavls2ekl8qq9qe"
    "sshy6w9knddr825kqp442302zuwddh6vtqk7zqvgszace9aczgnuqn3)#ke33wu3h";
const char *const MULTIKEY_DESCRIPTOR =
    "tr(musig([4ba43603/87'/1'/0'/2]tpubDFGmrfdE8Bya4CPLde4Q54gxkY4KKJzzs6y5tGWxVEcrfmzZb17aCamv"
    "X9k1UwKPPHtd7u5WqyS5SiRwxBZvHhbCJumqwECQQycuAmYtfzZ,[8dfc9b34/87'/1'/0'/2]tpubDFWeBGy8cbQXd"
    "CA37ePK189L12ML8fZCuuG9EZtwybxBx2jrVRLrWwsXvRHvXuCS5Q6sRyLB92TsidhBVbwWoeTAxDsDC2w5vQmPVnL2v"
    "KB)/<0;1>/*,pk([56c4fac3/87'/1'/0'/2]tpubDE1s5mmJDMZQ9uwi2KHe99ioqqEpwwZbAmAWP1UK6Y6zHLTKQw"
    "hkGLeSsQi38VaBwzfWtUrSL7v4tD1DPmHKjSfXBRbXVYUVboM7idebk7T/<2;3>/*))";
// The mnemonic of SP_DESCRIPTOR's key: its scan secret opens an SP backup.
const QString SP_MNEMONIC = QStringLiteral("abandon abandon abandon abandon abandon abandon "
                                           "abandon abandon abandon abandon abandon about");
// Another key's sp() descriptor: its scan secret opens no backup here.
const char *const OTHER_SP_DESCRIPTOR =
    "sp([b8688df1/352'/1'/0']tspscan1qj4e6layek964chal6ynl2zx8627tthvvkpf0yenpqndklh6pu98sxvs2qf"
    "4hta4a3se7qzn83tw2wgvqtl3x67g4znw4d708jpgrcuyz7tumh8)#dwt5rltp";
// The SP key's xpub at its BIP352 spend path: its root is the spend key the SP address
// shows, which opens no SP backup.
const QString SP_SPEND_PATH = QStringLiteral("m/352'/1'/0'/0'/0");
const QString SP_XPUB = QStringLiteral("tpubDFx6p4d9GVuNiNrxXR4MRPDFB3JSnm43ptWkAghygFYu73tXBZ5wnjX"
                                       "gzgDWqYd4m9giKQcnNwitc2etQm9ppxuDKvz"
                                       "3KkiK7rZFAdqWmwu");
// The first musig() participant of the Multikey policy, its xpub at its origin path.
const QString MULTIKEY_PATH = QStringLiteral("m/87'/1'/0'/2");
const QString MULTIKEY_XPUB = QStringLiteral("tpubDFGmrfdE8Bya4CPLde4Q54gxkY4KKJzzs6y5tGWxVEcrfmzZb"
                                             "17aCamvX9k1UwKPPHtd7u5WqyS5SiRwxBZvHhbCJum"
                                             "qwECQQycuAmYtfzZ");

void require(bool condition, const char *message) {
    if (!condition) {
        qFatal("account shell: %s", message);
    }
}

template <typename Predicate> void waitFor(Predicate done, const char *message) {
    QElapsedTimer timer;
    timer.start();
    while (!done() && timer.elapsed() < TIMEOUT_MS) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
        QThread::msleep(1);
    }
    require(done(), message);
}

// The answers of an account service.
class Backups final : public QObject {
    Q_OBJECT

public:
    QByteArray backup;
    backend::RequestId created = 0;
    backend::RequestId failed = 0;
    QString error;

public slots:

    void onBackupCreated(backend::RequestId request_id, const QByteArray &bytes,
                         [[maybe_unused]] const QStringList &excluded) {
        created = request_id;
        backup = bytes;
    }

    void onError(backend::RequestId request_id, const QString &message) {
        failed = request_id;
        error = message;
    }
};

// Answers the windows of an account that does not open, and records what they show.
class LoadFailures final : public QObject {
    Q_OBJECT

public:
    explicit LoadFailures(bool recreate) : m_recreate(recreate) {
        connect(&m_poll, &QTimer::timeout, this, &LoadFailures::onPoll, qontrol::UNIQUE);
        m_poll.start(10);
    }

    int offers = 0;
    bool labels_lost = false;
    bool psbts_lost = false;
    QStringList messages;

public slots:

    void onPoll() {
        auto *active = QApplication::activeModalWidget();
        if (auto *message = qobject_cast<catalog::MessageModal *>(active); message != nullptr) {
            for (auto *label : message->findChildren<QLabel *>()) {
                messages.append(label->text());
            }
            message->reject();
            return;
        }
        auto *modal = qobject_cast<account::view::RecreateAccount *>(active);
        if (modal == nullptr) {
            return;
        }
        switch (modal->m_view) {
        case account::view::RecreateAccount::View::Offer:
            require(modal->m_offer_error->isHidden(), "the account is recreated");
            ++offers;
            (m_recreate ? modal->m_recreate : modal->m_close)->click();
            break;
        case account::view::RecreateAccount::View::Busy:
            break;
        case account::view::RecreateAccount::View::Done:
            labels_lost = !modal->m_labels_notice->isHidden();
            psbts_lost = !modal->m_psbts_notice->isHidden();
            modal->m_done_button->click();
            break;
        }
    }

private:
    QTimer m_poll;
    bool m_recreate;
};

// A plugin's creator that lists a create entry only, "plugin.create", and records the
// entries started.
class CreateOnlyModule final : public IModule {
    Q_OBJECT

public:
    [[nodiscard]] auto started() const -> const QStringList & {
        return m_started;
    }

    [[nodiscard]] auto meta() const -> QMap<QString, QString> override {
        return {{QStringLiteral("id"), QStringLiteral("create-only.creator")},
                {QStringLiteral("name"), QStringLiteral("Create Only Creator")}};
    }

    auto list() -> ReqId override {
        emit IModule::instances(++m_req, {{QStringLiteral("plugin.create"), PLUGIN_TYPE}});
        return m_req;
    }

    auto autoStart() -> ReqId override {
        emit IModule::autoStart(++m_req, QStringList{});
        return m_req;
    }

    void startInstance(const QString &id) override {
        m_started.append(id);
    }

private:
    QStringList m_started;
    ReqId m_req = 0;
};

class CreateOnlyPlugin final : public IPlugin {
public:
    [[nodiscard]] auto meta() const -> QMap<QString, QString> override {
        return {{QStringLiteral("id"), QStringLiteral("create-only")},
                {QStringLiteral("name"), QStringLiteral("Create Only")}};
    }

    [[nodiscard]] auto modules() const -> QList<IModule *> override {
        return {&m_module};
    }

    mutable CreateOnlyModule m_module;
};

// A connected signing device that answers its xpub at each path of `xpubs` a turn of the
// event loop later, as a real one does, and refuses any other path.
class FakeDevice final : public ISigner {
    Q_OBJECT

public:
    FakeDevice(QString fingerprint, QMap<QString, QString> xpubs, QObject *parent)
        : ISigner(parent),
          m_fingerprint(std::move(fingerprint)),
          m_xpubs(std::move(xpubs)) {
    }

    [[nodiscard]] auto implemented() const -> bool override {
        return true;
    }

    [[nodiscard]] auto id() const -> QString override {
        return QStringLiteral("fake-device");
    }

    [[nodiscard]] auto fingerprint() const -> QString override {
        return m_fingerprint;
    }

    [[nodiscard]] auto walletName() const -> QString override {
        return {};
    }

    [[nodiscard]] auto brand() const -> QString override {
        return QStringLiteral("jade");
    }

    [[nodiscard]] auto model() const -> QString override {
        return {};
    }

    [[nodiscard]] auto serial() const -> QString override {
        return {};
    }

    [[nodiscard]] auto state() const -> plugin::SignerState override {
        return plugin::SignerState::Ready;
    }

    [[nodiscard]] auto stateDetail() const -> QString override {
        return {};
    }

    [[nodiscard]] auto capabilities() const -> plugin::SignerCapabilities override {
        return {};
    }

    [[nodiscard]] auto asked() const -> const QStringList & {
        return m_asked;
    }

    auto init() -> ReqId override {
        return 0;
    }

    auto info() -> ReqId override {
        return 0;
    }

    auto getXpub(const QString &path) -> ReqId override {
        m_asked.append(path);
        m_pending.append({++m_req, path});
        QTimer::singleShot(0, this, &FakeDevice::onAnswer);
        return m_req;
    }

    auto isDescriptorRegistered([[maybe_unused]] const QString &descriptor) -> ReqId override {
        return 0;
    }

    auto registerDescriptor([[maybe_unused]] const QString &descriptor) -> ReqId override {
        return 0;
    }

    auto signWithDescriptor([[maybe_unused]] const QString &psbt_base64,
                            [[maybe_unused]] const QString &descriptor) -> ReqId override {
        return 0;
    }

    auto displayAddress([[maybe_unused]] const QString &descriptor,
                        [[maybe_unused]] const QString &path,
                        [[maybe_unused]] const QString &address) -> ReqId override {
        return 0;
    }

    auto raw([[maybe_unused]] const QByteArray &request) -> ReqId override {
        return 0;
    }

public slots:

    void onAnswer() {
        auto [req, path] = m_pending.takeFirst();
        if (m_xpubs.contains(path)) {
            emit xpub(req, m_xpubs.value(path));
        } else {
            emit error(req, QStringLiteral("no xpub at %1").arg(path));
        }
    }

private:
    QString m_fingerprint;
    QMap<QString, QString> m_xpubs;
    QList<QPair<ReqId, QString>> m_pending;
    QStringList m_asked;
    ReqId m_req = 0;
};

// The instance a fake device is listed under.
class FakeDeviceInstance final : public QObject, public IInstance {
    Q_OBJECT
    Q_INTERFACES(IInstance)

public:
    FakeDeviceInstance(QString id, const QString &fingerprint, QMap<QString, QString> xpubs)
        : m_id(std::move(id)),
          m_device(new FakeDevice(fingerprint, std::move(xpubs), this)) {
    }

    [[nodiscard]] auto id() const -> QString override {
        return m_id;
    }

    void stop() override {
    }

    auto account() -> IAccount * override {
        return nullptr;
    }

    auto feed() -> IFeed * override {
        return nullptr;
    }

    auto signer() -> ISigner * override {
        return m_device;
    }

    auto theme() -> IThemeProvider * override {
        return nullptr;
    }

    [[nodiscard]] auto device() const -> FakeDevice * {
        return m_device;
    }

private:
    QString m_id;
    FakeDevice *m_device = nullptr;
};

// Backup asks the account for its backup, and shows the account's refusal.
void backupModal() {
    ViewServices fakes;
    fakes.account.script(QStringLiteral("backup")).error = QStringLiteral("disk full");
    account::view::BackupAccount modal(&fakes.account);
    require(modal.m_view == account::view::BackupAccount::View::Save && modal.m_save->isEnabled(),
            "the backup is saved with no password");
    modal.onNextClicked();
    require(fakes.account.requestsOf(QStringLiteral("backup")).size() == 1,
            "Save Backup asks the account for its backup");
    waitFor([&modal] { return modal.m_view == account::view::BackupAccount::View::Save; },
            "the account answers");
    require(!modal.m_save_error->isHidden() &&
                modal.m_save_error->m_text->text() == TR("backup-failed").arg("disk full"),
            "a refused backup says why");
    require(account::view::backupFileName(QStringLiteral("my wallet")).startsWith("my_wallet-") &&
                account::view::backupFileName(QStringLiteral("x")).endsWith(".bip138"),
            "a backup file is named after its account, as a BIP138 file");
    QTemporaryDir dir;
    auto path = dir.filePath(QStringLiteral("backup.bip138"));
    require(account::view::writeBackupFile(path, QByteArray("encrypted")).isEmpty(),
            "a backup file is written");
    QFile written(path);
    require(written.open(QIODevice::ReadOnly) && written.readAll() == "encrypted",
            "the file holds the backup as it is");
}

auto openAccount(account::AccountModule *module, QWidget &window, const QString &id)
    -> account::AccountShell * {
    module->startInstance(id);
    account::AccountShell *shell = nullptr;
    waitFor(
        [&] {
            for (auto *candidate : window.findChildren<account::AccountShell *>()) {
                if (candidate->services().account != nullptr &&
                    candidate->services().account->id() == id) {
                    shell = candidate;
                }
            }
            return shell != nullptr;
        },
        "the account's shell assembles its services");
    // A request finds the account busy while its startup connection runs.
    waitFor(
        [&] {
            for (auto *lifecycle : window.findChildren<AccountLifecycle *>()) {
                if (lifecycle->property("logicalAccountId").toString() == id) {
                    return !lifecycle->endpointOperationsBusy();
                }
            }
            return false;
        },
        "the account's startup connection ends");
    return shell;
}

auto backupOf(backend::IAccountBackend *account) -> QByteArray {
    Backups backups;
    QObject::connect(account, &backend::IAccountBackend::backupCreated, &backups,
                     &Backups::onBackupCreated, qontrol::UNIQUE);
    QObject::connect(account, &backend::IService::error, &backups, &Backups::onError,
                     qontrol::UNIQUE);
    account->backup(41);
    waitFor([&backups] { return backups.created == 41 || backups.failed == 41; },
            "the account answers its backup");
    require(backups.created == 41 && !backups.backup.isEmpty(), qPrintable(backups.error));
    Backups refused;
    QObject::connect(account, &backend::IService::error, &refused, &Backups::onError,
                     qontrol::UNIQUE);
    account->restore(42, backups.backup, {}, {}, QStringLiteral("restored"),
                     backend::Network::Regtest);
    require(refused.failed == 42, "an open account is never restored over");
    return backups.backup;
}

// The Backup modal and the Settings backup section of the account `services` serve say
// its own kind's texts, `details` and `summary`.
void backupTexts(const account::Services &services, const QString &details,
                 const QString &summary) {
    account::view::BackupAccount modal(services.account);
    require(modal.m_save_text->text() == details, "the Backup modal says its kind's backup");
    account::view::Settings settings(services, nullptr);
    require(settings.m_backup_text->text() == summary,
            "the Settings backup section says its kind's backup");
}

// Closed, its page deleted.
void closeAccount(account::AccountModule *module, const QString &id) {
    Host::get()->removeInstance(id, module);
    waitFor([module, &id] { return !module->accountUnavailable(id); }, "the account closes");
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
}

// The restore modal over `plugin_id`'s restore target, `backup` chosen.
// `module`, when set, asks Keys for scan keys.
auto restoreModal(const QString &plugin_id, const QByteArray &backup, IModule *module = nullptr)
    -> std::unique_ptr<account::view::RestoreAccount> {
    auto modal = std::make_unique<account::view::RestoreAccount>(
        account::restoreTarget(plugin_id, nullptr), module,
        static_cast<account::view::RestoreAccount::DeviceName>(&keys::deviceName));
    modal->m_backup = backup;
    modal->m_backup_path = QStringLiteral("/backups/account.bip138");
    modal->showFile();
    return modal;
}

// Reads the chosen backup: an encrypted one asks for a key.
void readBackup(account::view::RestoreAccount &modal) {
    require(modal.m_read->isEnabled(), "a chosen file reads the backup");
    modal.onNextClicked();
    require(modal.m_view == account::view::RestoreAccount::View::Busy, "the backup is read");
    waitFor([&modal] { return modal.m_view != account::view::RestoreAccount::View::Busy; },
            "the backup read answers");
    require(modal.m_view == account::view::RestoreAccount::View::Decrypt,
            "an encrypted backup asks for a key to open it");
}

// Pastes `xpub` in the Decrypt view and waits for its answer.
void pasteXpub(account::view::RestoreAccount &modal, const QString &xpub) {
    modal.m_xpub_input->input()->setText(xpub);
    modal.onXpubEdited();
    waitFor(
        [&modal] {
            return modal.m_view != account::view::RestoreAccount::View::Decrypt ||
                   !modal.m_xpub_note->isHidden();
        },
        "the pasted xpub is tried");
}

// Types `mnemonic` in the Decrypt view, its risk acknowledged, and waits for its answer.
void typeMnemonic(account::view::RestoreAccount &modal, const QString &mnemonic) {
    modal.m_mnemonic_ack->setChecked(true);
    modal.m_mnemonic_input->input()->setText(mnemonic);
    modal.onMnemonicEdited();
    waitFor(
        [&modal] {
            return modal.m_view != account::view::RestoreAccount::View::Decrypt ||
                   !modal.m_mnemonic_note->isHidden();
        },
        "the mnemonic is tried");
}

// What opens a backup in the Decrypt view: a pasted xpub, or a typed mnemonic.
struct Key {
    QString xpub;
    QString mnemonic;
};

void openWith(account::view::RestoreAccount &modal, const Key &key) {
    if (key.mnemonic.isEmpty()) {
        pasteXpub(modal, key.xpub);
    } else {
        typeMnemonic(modal, key.mnemonic);
    }
}

// The key was refused under its field, the view still asking for one.
auto refused(account::view::RestoreAccount &modal, const Key &key) -> bool {
    auto *note = key.mnemonic.isEmpty() ? modal.m_xpub_note : modal.m_mnemonic_note;
    return modal.m_view == account::view::RestoreAccount::View::Decrypt && !note->isHidden();
}

auto opener(const Key &key) -> QString {
    return key.mnemonic.isEmpty() ? TR("restore-opened-xpub") : TR("restore-opened-mnemonic");
}

// The texts of the rows of `rows`: name, sub and note.
auto rowTexts(qontrol::Column *rows) -> QStringList {
    QStringList texts;
    for (auto *row : rows->findChildren<catalog::SelectRow *>()) {
        texts.append(row->m_title->text() + QStringLiteral(" ") + row->m_sub->text() +
                     QStringLiteral(" ") + row->m_note->text());
    }
    return texts;
}

// The texts of the device rows the Decrypt view lists: name, sub and note.
auto deviceRows(account::view::RestoreAccount &modal) -> QStringList {
    return rowTexts(modal.m_device_rows);
}

// Clicks the row of the device `instance` in the Decrypt view.
void clickDevice(account::view::RestoreAccount &modal, const QString &instance) {
    for (auto *row : modal.m_device_rows->findChildren<catalog::SelectRow *>()) {
        if (row->property("instance").toString() == instance) {
            emit row->clicked();
            return;
        }
    }
    qFatal("account shell: no device row %s", qPrintable(instance));
}

// The Decrypt view of `backup`: no device listed, an invalid xpub, an xpub that does not
// open it and an invalid mnemonic refused under their field. Then a fake device that holds
// no key of the account is listed, asked nothing until clicked, and fails, and one holding
// `xpub` at `path` is clicked, asked its xpub at the backup's path and opens it: the review
// says which device did.
void decryptWithDevice(const QString &plugin_id, const QByteArray &backup, const QString &path,
                       const QString &xpub, const QString &other_xpub, IModule *owner) {
    auto modal = restoreModal(plugin_id, backup);
    readBackup(*modal);
    require(modal->m_xpub_paths.contains(path), "the backup names the path of its key");
    require(!modal->m_option_fields->isHidden() &&
                modal->m_airgap_text->text() == TR("restore-airgap-help"),
            "an xpub may open it: its xpub field and file are offered");
    require(deviceRows(*modal).isEmpty() &&
                !modal->m_device_rows->findChildren<catalog::EmptyState *>().isEmpty(),
            "no device connected says so");

    pasteXpub(*modal, QStringLiteral("tpubnotanxpub"));
    require(modal->m_xpub_note->m_text->text() == TR("restore-invalid-xpub"),
            "an invalid xpub is refused as such");
    pasteXpub(*modal, other_xpub);
    require(modal->m_xpub_note->m_text->text() == TR("restore-xpub-cannot-decrypt"),
            "an xpub of no key of the account cannot decrypt the backup");
    modal->m_mnemonic_ack->setChecked(true);
    require(modal->m_mnemonic_input->isEnabled(), "the mnemonic is typed once its risk is acked");
    modal->m_mnemonic_input->input()->setText(QStringLiteral("abandon abandon abandon"));
    modal->onMnemonicEdited();
    waitFor([&modal] { return !modal->m_mnemonic_note->isHidden(); }, "the mnemonic is tried");
    require(modal->m_mnemonic_note->m_text->text() == TR("restore-invalid-mnemonic"),
            "an invalid mnemonic is refused as such");

    FakeDeviceInstance stranger(QStringLiteral("fake.stranger"), QStringLiteral("deadbeef"),
                                {{path, other_xpub}});
    Host::get()->registerInstance(stranger.id(), &stranger, owner);
    require(
        deviceRows(*modal).contains(QStringLiteral("Jade #deadbeef ") + TR("restore-device-ask")) &&
            stranger.device()->asked().isEmpty(),
        "a connected device is offered and asked nothing");
    clickDevice(*modal, stranger.id());
    waitFor(
        [&modal] {
            return deviceRows(*modal).contains(QStringLiteral("Jade #deadbeef ") +
                                               TR("restore-device-failed"));
        },
        "a device holding no key of the account is listed and fails to decrypt");
    require(stranger.device()->asked().contains(path), "the device is asked the backup's paths");

    FakeDeviceInstance holder(QStringLiteral("fake.holder"), QStringLiteral("73c5da0a"),
                              {{path, xpub}});
    Host::get()->registerInstance(holder.id(), &holder, owner);
    clickDevice(*modal, holder.id());
    waitFor([&modal] { return modal->m_view == account::view::RestoreAccount::View::Review; },
            "the device holding the key opens the backup");
    require(holder.device()->asked() == modal->m_xpub_paths, "it is asked each path of the backup");
    require(!modal->m_review_opened->isHidden() &&
                modal->m_review_opened->m_text->text() ==
                    TR("restore-opened-device")
                        .arg(QStringLiteral("Jade"), QStringLiteral("#73c5da0a")),
            "the review says the device opened the backup");
    require(modal->m_xpubs == QStringList{xpub}, "its xpub is held for the restore");
    Host::get()->removeInstance(stranger.id(), owner);
    Host::get()->removeInstance(holder.id(), owner);
    QCoreApplication::processEvents();
}

// Keys holding `keys`, each a fingerprint and the sp() descriptor its key answers when asked
// for its silent payment account (a hot route), a turn of the event loop later. They are
// registered on every network: on mainnet each answers another key's descriptor.
class ScanKeys final : public DeferredKeys {
public:
    explicit ScanKeys(QMap<QString, QString> keys) : m_keys(std::move(keys)) {
    }

    [[nodiscard]] auto readKeys([[maybe_unused]] plugin::Network network) const
        -> KeyListResult override {
        KeyListResult result{.is_ok = true};
        for (const auto &fingerprint : m_keys.keys()) {
            result.entries.append({.fingerprint = fingerprint,
                                   .alias = QStringLiteral("key ") + fingerprint,
                                   .descriptor_route = plugin::KeyRouteKind::Hot,
                                   .route = plugin::KeyRouteKind::Hot});
        }
        return result;
    }

    void spDescriptor(ReqId req_id, plugin::Network network, const QString &fingerprint) override {
        asked.append(fingerprint);
        m_pending.append({.req = req_id,
                          .fingerprint = fingerprint,
                          .descriptor = network == plugin::Network::Bitcoin
                                            ? QString::fromLatin1(OTHER_SP_DESCRIPTOR)
                                            : m_keys.value(fingerprint)});
        QTimer::singleShot(0, this, &ScanKeys::answer);
    }

    void answer() {
        auto pending = m_pending.takeFirst();
        emit spDescriptorReady(pending.req, pending.descriptor, pending.fingerprint);
    }

    QStringList asked;

private:
    struct Pending {
        ReqId req = 0;
        QString fingerprint;
        QString descriptor;
    };

    QMap<QString, QString> m_keys;
    QList<Pending> m_pending;
};

// The Decrypt view of the SP backup `backup`, keyed by the scan secret and naming no path: a
// connected device is offered and asked nothing until clicked, and the spend path's xpub (the
// key the SP address shows) cannot decrypt it. Of the keys of
// Keys, one holding another key's scan secret fails and the SP key opens it through its
// scan secret: the review says which key did.
void decryptWithScanKey(const QByteArray &backup, IModule *owner) {
    // Kept by the host until the end: owned by `owner`.
    auto *keys =
        new ScanKeys({{QStringLiteral("deadbeef"), QString::fromLatin1(OTHER_SP_DESCRIPTOR)},
                      {QStringLiteral("73c5da0a"), QString::fromLatin1(SP_DESCRIPTOR)}});
    keys->setParent(owner);
    Host::get()->setKeys(keys, owner);
    auto modal = restoreModal(QStringLiteral("sp"), backup, owner);
    readBackup(*modal);
    require(modal->mayTakeScanKey() && !modal->m_xpub_paths.isEmpty(),
            "an SP backup names no path: a scan key or an xpub may open it");
    require(modal->m_airgap_text->isHidden() && modal->m_paths_label->isHidden(),
            "the common paths are not listed");

    FakeDeviceInstance usb(QStringLiteral("fake.usb"), QStringLiteral("73c5da0a"),
                           {{SP_SPEND_PATH, SP_XPUB}});
    Host::get()->registerInstance(usb.id(), &usb, owner);
    QCoreApplication::processEvents();
    require(!modal->m_device_rows->isHidden() && !modal->m_keys_text->isHidden() &&
                modal->m_keys_text->text() == TR("restore-keys-text"),
            "the devices are listed, and the text says a scan key comes from Keys");
    require(usb.device()->asked().isEmpty(), "the device is asked nothing until clicked");
    require(!modal->m_option_fields->isHidden() && !modal->m_mnemonic_fields->isHidden(),
            "an xpub and a mnemonic can be typed");
    pasteXpub(*modal, SP_XPUB);
    require(modal->m_xpub_note->m_text->text() == TR("restore-xpub-cannot-decrypt"),
            "the spend path's xpub cannot decrypt an SP backup");

    require(rowTexts(modal->m_key_rows) ==
                QStringList{QStringLiteral("key 73c5da0a #73c5da0a ") + TR("restore-key-ask"),
                            QStringLiteral("key deadbeef #deadbeef ") + TR("restore-key-ask")},
            "the keys of Keys that can give a scan key are offered");
    auto clickKey = [&modal](const QString &fingerprint) {
        for (auto *row : modal->m_key_rows->findChildren<catalog::SelectRow *>()) {
            if (row->property("fingerprint").toString() == fingerprint) {
                emit row->clicked();
                return;
            }
        }
        qFatal("account shell: no key row %s", qPrintable(fingerprint));
    };
    clickKey(QStringLiteral("deadbeef"));
    waitFor(
        [&modal] {
            return rowTexts(modal->m_key_rows)
                .contains(QStringLiteral("key deadbeef #deadbeef ") + TR("restore-key-failed"));
        },
        "another key's scan secret fails to decrypt");
    clickKey(QStringLiteral("73c5da0a"));
    waitFor([&modal] { return modal->m_view == account::view::RestoreAccount::View::Review; },
            "the SP key's scan secret opens the backup");
    require(keys->asked == QStringList{QStringLiteral("deadbeef"), QStringLiteral("deadbeef"),
                                       QStringLiteral("73c5da0a"), QStringLiteral("73c5da0a")},
            "each key is asked on its click only, for its mainnet scan key then its test one");
    require(modal->m_review_opened->m_text->text() ==
                TR("restore-opened-device")
                    .arg(QStringLiteral("key 73c5da0a"), QStringLiteral("#73c5da0a")),
            "the review says the key opened the backup");
    require(modal->m_xpubs == QStringList{QString::fromLatin1(SP_DESCRIPTOR)},
            "its answer is held for the restore");
    QStringList review;
    for (auto *label : modal->m_review_lists->findChildren<QLabel *>()) {
        review.append(label->text());
    }
    require(
        review.filter(QStringLiteral("holds no secret")).isEmpty() &&
            (review.contains(TR("backup-requires-sp-key")) ||
             !review.filter(QStringLiteral("holds the scan key, not the spending key")).isEmpty()),
        "an SP backup's review says it holds the scan key, never that it holds no secret");
    Host::get()->removeInstance(usb.id(), owner);
    QCoreApplication::processEvents();
}

// The restore of `backup`, the account `id`, opened with `key`: refused as another kind of
// account and while the account exists; restored once it is gone.
void restoreFlow(account::AccountModule *module, QWidget &window, const QString &plugin_id,
                 const QString &other_plugin, const QString &id, const QByteArray &backup,
                 const Key &key) {
    auto other = restoreModal(other_plugin, backup);
    readBackup(*other);
    openWith(*other, key);
    require(refused(*other, key), "another module's restore target refuses the backup");

    auto existing = restoreModal(plugin_id, backup);
    readBackup(*existing);
    openWith(*existing, key);
    require(existing->m_view == account::view::RestoreAccount::View::Review &&
                existing->m_name_input->text() == id &&
                existing->m_review_opened->m_text->text() == opener(key) &&
                existing->m_network_combo->isHidden(),
            "the backup opened with its key is reviewed, named after its account, on its own "
            "network");
    existing->onNextClicked();
    waitFor([&] { return existing->m_view != account::view::RestoreAccount::View::Busy; },
            "the restore answers");
    require(existing->m_view == account::view::RestoreAccount::View::Review &&
                !existing->m_review_error->isHidden(),
            "an existing account is not restored over");

    closeAccount(module, id);
    auto removed = module->m_remove(rust::String(id.toStdString()));
    require(removed.empty(), "the account's storage is removed");
    require(!::config_from_file(rust::String(id.toStdString()))->is_ok(), "the account is gone");
    auto restore = restoreModal(plugin_id, backup);
    readBackup(*restore);
    openWith(*restore, key);
    restore->onNextClicked();
    waitFor([&] { return restore->m_view != account::view::RestoreAccount::View::Busy; },
            "the restore answers");
    require(restore->m_view == account::view::RestoreAccount::View::Restored &&
                restore->m_xpubs.isEmpty(),
            "the account is restored, the key dropped");
    require(restore->m_mnemonic.isEmpty(), "no mnemonic is held after the restore");
    require(::config_from_file(rust::String(id.toStdString()))->is_ok(),
            "the restored account is saved");
    auto *shell = openAccount(module, window, id);
    require(shell->services().account->id() == id, "the restored account opens");
    closeAccount(module, id);
}

// The review of a plain BIP139 document of another wallet, holding `entries` beside a
// Multikey account of `keys`: every text it shows.
auto foreignReview(const QJsonObject &entries, const QJsonObject &keys) -> QStringList {
    auto document = entries;
    document.insert(QStringLiteral("version"), QStringLiteral("BIP139-1"));
    document.insert(QStringLiteral("network"), QStringLiteral("regtest"));
    document.insert(QStringLiteral("accounts"),
                    QJsonArray{QJsonObject{
                        {QStringLiteral("type"), QStringLiteral("bip380")},
                        {QStringLiteral("descriptor"), QString::fromLatin1(MULTIKEY_DESCRIPTOR)},
                        {QStringLiteral("keys"), keys},
                    }});
    auto modal = restoreModal(QStringLiteral("musig"), QJsonDocument(document).toJson());
    modal->onNextClicked();
    waitFor([&modal] { return modal->m_view != account::view::RestoreAccount::View::Busy; },
            "the plain document is read");
    require(modal->m_view == account::view::RestoreAccount::View::Review &&
                modal->m_restore->isEnabled() != modal->m_name_input->text().isEmpty(),
            "a plain document is reviewed, its restore waiting for a name alone");
    QStringList texts;
    for (auto *label : modal->m_review_lists->findChildren<QLabel *>()) {
        texts.append(label->text());
    }
    return texts;
}

// The restore of another wallet's document lists what it holds, and warns of what Reckless
// does not restore of it, and of nothing it does not hold.
void droppedDataWarned() {
    auto entry = QJsonObject{{QString(64, QLatin1Char('1')), QJsonObject{}}};
    auto full = foreignReview(
        {{QStringLiteral("signers"),
          QJsonArray{QJsonObject{
              {QStringLiteral("fingerprints"), QJsonArray{QStringLiteral("73c5da0a")}},
              {QStringLiteral("devices"),
               QJsonArray{QJsonObject{
                   {QStringLiteral("vendor"), QStringLiteral("ledger")},
                   {QStringLiteral("transports"), QJsonArray{QStringLiteral("usb")}}}}}}}},
         {QStringLiteral("transactions"), entry},
         {QStringLiteral("psbts"), entry}},
        {{QStringLiteral("73c5da0a"),
          QJsonObject{{QStringLiteral("key"), QStringLiteral("73c5da0a")},
                      {QStringLiteral("proof_of_registration"),
                       QJsonArray{QJsonArray{QStringLiteral("d"), QStringLiteral("00")}}}}}});
    auto bare = foreignReview({}, {});
    auto warning = TR("backup-warning-registrations");
    require(full.contains(warning) && !bare.contains(warning),
            "the review warns of dropped data the backup holds only");
    for (const auto &included :
         {TR("backup-includes-devices").arg(1), TR("backup-includes-psbts").arg(1)}) {
        require(full.contains(included) && !bare.contains(included),
                "the review lists the devices and PSBTs the backup holds only");
    }
}

// Runs `step` on the modal exec() shows next, a T, then closes it.
template <typename T>
void onNextModal(const std::function<void(T &)> &step, bool *ran, const char *message) {
    QTimer::singleShot(0, [step, ran, message] {
        auto *modal = qobject_cast<T *>(QApplication::activeModalWidget());
        require(modal != nullptr, message);
        step(*modal);
        *ran = true;
        if (modal->isVisible()) {
            modal->reject();
        }
    });
}

// The titles of the rows `modal` shows, in their order.
auto rowTitles(QWidget &modal) -> QStringList {
    QStringList titles;
    for (auto *row : modal.findChildren<catalog::SelectRow *>()) {
        if (row->isVisibleTo(&modal)) {
            titles.append(row->m_title->text());
        }
    }
    return titles;
}

// Clicks the row of `modal` titled `title`.
void pick(QWidget &modal, const QString &title) {
    for (auto *row : modal.findChildren<catalog::SelectRow *>()) {
        if (row->isVisibleTo(&modal) && row->m_title->text() == title) {
            emit row->clicked();
            return;
        }
    }
    qFatal("account shell: no row %s", qPrintable(title));
}

// Opens the launcher's Account Type picker and runs `step` on it.
void onPicker(MenuTab &menu, const std::function<void(modal::AccountType &)> &step) {
    bool ran = false;
    onNextModal<modal::AccountType>(step, &ran, "the launcher opens the Account Type picker");
    menu.onCreateClicked();
    require(ran, "the Account Type picker ran");
}

// Picks `type` in `picker`, which offers Create and Restore for it, then `entry` of the two,
// which opens the T modal: `step` runs on it.
template <typename T>
void pickEntry(modal::AccountType &picker, const QString &type, const QString &entry,
               const std::function<void(T &)> &step, const char *message) {
    pick(picker, type);
    require(rowTitles(picker) == QStringList{TR("account-type-create"), TR("account-type-restore")},
            "picking SP or Multikey offers Create and Restore");
    require(picker.windowTitle() == TR("account-type-choice-title").arg(type),
            "the choice names the type picked");
    bool ran = false;
    onNextModal<T>(step, &ran, message);
    pick(picker, entry);
    require(ran, message);
    require(!picker.isVisible(), "a started entry closes the picker");
}

// Backups chosen together are restored in turn: one that is none is said so and skipped.
void restoresInTurn() {
    using View = account::view::RestoreAccount::View;
    auto modal = restoreModal(QStringLiteral("musig"), MULTIKEY_DESCRIPTOR);
    modal->m_next_backups = {
        {.path = QStringLiteral("/backups/broken.json"), .bytes = "broken"},
        {.path = QStringLiteral("/backups/last.txt"), .bytes = MULTIKEY_DESCRIPTOR}};
    modal->m_chosen = 3;
    modal->showFile();
    require(modal->m_skip_file->isHidden(), "nothing is skipped before it is read");
    modal->onNextClicked();
    waitFor([&modal] { return modal->m_view == View::Review; }, "the first backup is reviewed");
    require(modal->windowTitle() == TR("restore-title-of").arg(1).arg(3),
            "the title counts the backups");
    modal->onSkipClicked();
    waitFor([&modal] { return modal->m_view == View::File; }, "the broken backup is refused");
    require(!modal->m_file_error->isHidden() && !modal->m_skip_file->isHidden(),
            "its error is shown, and it can be skipped");
    modal->onSkipClicked();
    waitFor([&modal] { return modal->m_view == View::Review; }, "the last backup is reviewed");
    require(modal->m_skip_review->isHidden() && modal->m_file_error->isHidden(),
            "nothing follows the last one");
}

// The restore `modal` opened from the picker reads a backup of its own kind, `own` of the
// account `id`, opened with `key`, and refuses `other`, a backup of another kind opened
// with `other_key`.
void restoresKind(account::view::RestoreAccount &modal, const QByteArray &own, const Key &key,
                  const QByteArray &other, const Key &other_key, const QString &id) {
    modal.m_backup_path = QStringLiteral("/backups/account.bip138");
    modal.m_backup = other;
    modal.showFile();
    readBackup(modal);
    openWith(modal, other_key);
    require(refused(modal, other_key),
            "the restore opened from the picker refuses another kind's backup");
    modal.onBackClicked();
    modal.m_backup = own;
    readBackup(modal);
    openWith(modal, key);
    require(modal.m_view == account::view::RestoreAccount::View::Review &&
                modal.m_name_input->text() == id,
            "the restore opened from the picker reads its own kind's backup");
}

// The picker lists the account types only. SP and Multikey each offer Create, opening their
// create wizard, and Restore, opening the restore over their own restore target; Back
// returns to the types. The plugin's type, a create entry only, starts it at once.
void accountTypePicker(MenuTab &menu, CreateOnlyModule &plugin, const QByteArray &sp_backup,
                       const QByteArray &multikey_backup) {
    auto types = QStringList{TR("sp-account-type"), TR("musig-account-type"), PLUGIN_TYPE};
    onPicker(menu, [&types](modal::AccountType &picker) {
        require(rowTitles(picker) == types,
                "the Account Type picker lists the account types only, no restore entry");
        require(picker.windowTitle() == TR("account-type-title"), "the picker is Account Type");
        pick(picker, TR("sp-account-type"));
        require(rowTitles(picker) ==
                    QStringList{TR("account-type-create"), TR("account-type-restore")},
                "picking SP offers Create and Restore");
        auto *back = picker.findChild<catalog::ModalActions *>();
        require(back != nullptr && back->isVisibleTo(&picker), "the choice has a Back");
        emit back->backClicked();
        require(rowTitles(picker) == types && picker.windowTitle() == TR("account-type-title"),
                "Back returns to the account types");
    });
    onPicker(menu, [](modal::AccountType &picker) {
        pickEntry<modal::CreateAccount>(
            picker, TR("sp-account-type"), TR("account-type-create"), [](modal::CreateAccount &) {},
            "SP's Create opens the SP create wizard");
    });
    onPicker(menu, [&sp_backup, &multikey_backup](modal::AccountType &picker) {
        pickEntry<account::view::RestoreAccount>(
            picker, TR("sp-account-type"), TR("account-type-restore"),
            [&sp_backup, &multikey_backup](account::view::RestoreAccount &modal) {
                restoresKind(modal, sp_backup, {.mnemonic = SP_MNEMONIC}, multikey_backup,
                             {.xpub = MULTIKEY_XPUB}, SP_ACCOUNT);
            },
            "SP's Restore opens the restore");
    });
    onPicker(menu, [](modal::AccountType &picker) {
        pickEntry<musig::modal::CreatePolicy>(
            picker, TR("musig-account-type"), TR("account-type-create"),
            [](musig::modal::CreatePolicy &) {}, "Multikey's Create opens the Multikey wizard");
    });
    onPicker(menu, [&sp_backup, &multikey_backup](modal::AccountType &picker) {
        pickEntry<account::view::RestoreAccount>(
            picker, TR("musig-account-type"), TR("account-type-restore"),
            [&sp_backup, &multikey_backup](account::view::RestoreAccount &modal) {
                restoresKind(modal, multikey_backup, {.xpub = MULTIKEY_XPUB}, sp_backup,
                             {.mnemonic = SP_MNEMONIC}, MULTIKEY_ACCOUNT);
            },
            "Multikey's Restore opens the restore");
    });
    onPicker(menu, [&plugin](modal::AccountType &picker) {
        pick(picker, PLUGIN_TYPE);
        require(!picker.isVisible() &&
                    plugin.started() == QStringList{QStringLiteral("plugin.create")},
                "a type with a create entry only starts it at once");
    });
}

// An account of another plugin, answering its name and coins at once.
class LendingAccount final : public IAccount {
public:
    [[nodiscard]] auto implemented() const -> bool override {
        return true;
    }

    auto name() -> ReqId override {
        auto request = ++m_next;
        emit IAccount::name(request, QStringLiteral("Savings"));
        return request;
    }

    auto coins() -> ReqId override {
        auto request = ++m_next;
        emit IAccount::coins(request, held, std::nullopt);
        return request;
    }

    auto registrations() -> ReqId override {
        auto request = ++m_next;
        emit IAccount::registrations(
            request, {{.descriptor = QStringLiteral("wsh"), .alias = QStringLiteral("vault")}});
        return request;
    }

    void push() {
        emit IAccount::coins(0, held, std::nullopt);
    }

    auto info() -> ReqId override {
        return ++m_next;
    }

    auto balance() -> ReqId override {
        return ++m_next;
    }

    auto newReceiveAddress() -> ReqId override {
        return ++m_next;
    }

    auto newChangeAddress() -> ReqId override {
        return ++m_next;
    }

    auto descriptors() -> ReqId override {
        return ++m_next;
    }

    auto transactionIds() -> ReqId override {
        return ++m_next;
    }

    auto transaction([[maybe_unused]] const QString &txid) -> ReqId override {
        return ++m_next;
    }

    auto setLabel([[maybe_unused]] plugin::LabelKind kind, [[maybe_unused]] const QString &id,
                  [[maybe_unused]] const QString &text) -> ReqId override {
        return ++m_next;
    }

    auto savedPsbts() -> ReqId override {
        return ++m_next;
    }

    auto savedPsbt([[maybe_unused]] const QString &id) -> ReqId override {
        return ++m_next;
    }

    auto updatePsbt([[maybe_unused]] const QString &id, [[maybe_unused]] const QString &psbt_v2_hex,
                    [[maybe_unused]] bool overwrite) -> ReqId override {
        return ++m_next;
    }

    auto addPsbt([[maybe_unused]] const QString &psbt_v2_hex) -> ReqId override {
        return ++m_next;
    }

    auto setPsbtTemplate([[maybe_unused]] const QString &id,
                         [[maybe_unused]] const backend::TransactionTemplate &transaction)
        -> ReqId override {
        return ++m_next;
    }

    auto openSpend([[maybe_unused]] const backend::TransactionTemplate &transaction)
        -> ReqId override {
        return ++m_next;
    }

    auto openSpendPsbt([[maybe_unused]] const QString &psbt_v2_hex) -> ReqId override {
        return ++m_next;
    }

    auto raw([[maybe_unused]] const QByteArray &request) -> ReqId override {
        return ++m_next;
    }

    QList<plugin::Coin> held;

private:
    ReqId m_next = 0;
};

class LendingInstance final : public IInstance {
public:
    [[nodiscard]] auto id() const -> QString override {
        return QStringLiteral("lending");
    }

    void stop() override {
    }

    auto account() -> IAccount * override {
        return &lender;
    }

    auto feed() -> IFeed * override {
        return nullptr;
    }

    auto signer() -> ISigner * override {
        return nullptr;
    }

    auto theme() -> IThemeProvider * override {
        return nullptr;
    }

    LendingAccount lender;
};

auto lentCoin(const QString &outpoint, const QList<plugin::SpendAvailability> &paths)
    -> plugin::Coin {
    plugin::Coin coin{.outpoint = outpoint, .value = 50000, .network = plugin::Network::Regtest};
    for (auto availability : paths) {
        coin.variants.append({.pathId = QStringLiteral("path-%1").arg(coin.variants.size()),
                              .display = QStringLiteral("Path %1").arg(coin.variants.size()),
                              .availability = availability});
    }
    return coin;
}

auto pickerRows(const account::view::ExternalCoinPicker &picker) -> QList<catalog::SelectRow *> {
    return picker.m_page->findChildren<catalog::SelectRow *>();
}

// The picker offers the unspent coins of another account on the same network, a locked path
// and a coin without one greyed out; the coin picked is spent until unticked, or until its
// account reports it spent. The account that sends is not offered.
void externalCoinPicked(IModule *owner) {
    using plugin::SpendAvailability;
    const QString twoPaths = QString(64, QLatin1Char('a')) + QStringLiteral(":0");
    const QString onePath = QString(64, QLatin1Char('b')) + QStringLiteral(":0");
    const QString locked = QString(64, QLatin1Char('c')) + QStringLiteral(":0");
    const QString noPath = QString(64, QLatin1Char('d')) + QStringLiteral(":0");
    LendingInstance instance;
    auto &account = instance.lender;
    account.held = {lentCoin(twoPaths, {SpendAvailability::Available, SpendAvailability::Immature}),
                    lentCoin(onePath, {SpendAvailability::Available}),
                    lentCoin(locked, {SpendAvailability::Immature}), lentCoin(noPath, {})};
    auto spent = lentCoin(QString(64, QLatin1Char('e')) + QStringLiteral(":0"),
                          {SpendAvailability::Available});
    spent.spent = true;
    auto elsewhere = lentCoin(QString(64, QLatin1Char('f')) + QStringLiteral(":0"),
                              {SpendAvailability::Available});
    elsewhere.network = plugin::Network::Signet;
    account.held.append({spent, elsewhere});
    Host::get()->registerInstance(instance.id(), &instance, owner);

    ViewServices fakes;
    fakes.account.model.network = backend::Network::Regtest;
    account::view::ExternalCoins external(fakes.services(), owner);
    {
        account::view::ExternalCoinPicker picker(fakes.services(), owner, {});
        QObject::connect(&picker, &account::view::ExternalCoinPicker::picked, &external,
                         &account::view::ExternalCoins::onPicked, qontrol::UNIQUE);
        require(pickerRows(picker).size() == 1, "only the account holding coins is offered");
        emit pickerRows(picker).first()->clicked();
        auto coins = pickerRows(picker);
        require(coins.size() == 4, "a spent coin and one of another network are left out");
        require(coins.at(0)->isEnabled() && coins.at(1)->isEnabled() && !coins.at(2)->isEnabled() &&
                    !coins.at(3)->isEnabled(),
                "a coin with no path open yet, or none at all, cannot be picked");
        emit coins.at(0)->clicked();
        auto paths = pickerRows(picker);
        require(paths.size() == 2 && paths.at(0)->isEnabled() && !paths.at(1)->isEnabled(),
                "of its two paths the locked one is greyed out");
        emit paths.at(0)->clicked();
    }
    auto inputs = external.inputs();
    require(inputs.size() == 1 && inputs.first().outpoint == twoPaths &&
                inputs.first().amount == 50000 &&
                inputs.first().account == QStringLiteral("Savings") &&
                inputs.first().variant.pathId == QStringLiteral("path-0") &&
                inputs.first().registrations.size() == 1,
            "the coin picked is spent through its path, with its account's registrations");
    auto *paths = external.m_rows->findChild<catalog::ComboBox *>();
    require(paths != nullptr && paths->count() == 2 && paths->currentIndex() == 0 &&
                !paths->model()->flags(paths->model()->index(1, 0)).testFlag(Qt::ItemIsEnabled),
            "the coin's paths are listed, the locked one greyed out");
    account.held[0].variants[1].availability = SpendAvailability::Available;
    account.push();
    paths = external.m_rows->findChild<catalog::ComboBox *>();
    require(paths->currentIndex() == 0 &&
                paths->model()->flags(paths->model()->index(1, 0)).testFlag(Qt::ItemIsEnabled),
            "a path unlocked since can be picked, the coin keeping its own");
    paths->setCurrentIndex(1);
    emit paths->activated(1);
    require(external.inputs().size() == 1 &&
                external.inputs().first().variant.pathId == QStringLiteral("path-1"),
            "the coin takes the other path");
    account.held[0].variants[1].availability = SpendAvailability::Immature;
    account.push();
    require(external.inputs().first().variant.pathId == QStringLiteral("path-1") &&
                external.inputs().first().variant.availability == SpendAvailability::Immature,
            "locked again, the path chosen is kept and known to be locked");
    {
        account::view::ExternalCoinPicker picker(fakes.services(), owner, {twoPaths});
        QObject::connect(&picker, &account::view::ExternalCoinPicker::picked, &external,
                         &account::view::ExternalCoins::onPicked, qontrol::UNIQUE);
        emit pickerRows(picker).first()->clicked();
        require(pickerRows(picker).size() == 3, "a coin already spent here is not offered again");
        emit pickerRows(picker).first()->clicked();
    }
    require(external.inputs().size() == 2 &&
                external.m_rows->findChildren<catalog::ComboBox *>().size() == 1,
            "a coin with one path is picked at once, with no path to choose");

    account.held[0].spent = true;
    external.setLocked(true);
    account.push();
    require(external.inputs().size() == 2, "a transaction being signed keeps its coins");
    external.setLocked(false);
    require(external.inputs().size() == 1 && external.inputs().first().outpoint == onePath &&
                !external.m_notice->isHidden(),
            "a coin spent meanwhile leaves the transaction, with a message");
    external.m_rows->findChild<catalog::Checkbox *>()->setChecked(false);
    require(external.inputs().isEmpty(), "unticking a coin takes it out");

    {
        account::view::ExternalCoinPicker picker(fakes.services(), owner, {}, true);
        QObject::connect(&picker, &account::view::ExternalCoinPicker::picked, &external,
                         &account::view::ExternalCoins::onPicked, qontrol::UNIQUE);
        emit pickerRows(picker).first()->clicked();
        auto coins = pickerRows(picker);
        require(coins.size() == 3 && coins.at(1)->isEnabled() && !coins.at(2)->isEnabled(),
                "once allowed, a locked coin can be picked, one without path still cannot");
        emit coins.at(1)->clicked();
        require(external.inputs().size() == 1 && external.inputs().first().outpoint == locked,
                "the locked coin is spent in advance");
        external.clear();
    }

    account.held = {lentCoin(onePath, {SpendAvailability::Available})};
    account.held.first().variants.first().requiredPreimages = {QStringLiteral("sha256:") +
                                                               QString(64, QLatin1Char('1'))};
    account.push();
    {
        account::view::ExternalCoinPicker picker(fakes.services(), owner, {});
        QObject::connect(&picker, &account::view::ExternalCoinPicker::picked, &external,
                         &account::view::ExternalCoins::onPicked, qontrol::UNIQUE);
        emit pickerRows(picker).first()->clicked();
        auto coins = pickerRows(picker);
        require(coins.size() == 1 && coins.first()->isEnabled(),
                "a path that needs a hash preimage can be picked");
        emit coins.first()->clicked();
        require(external.inputs().size() == 1 &&
                    external.inputs().first().variant.requiredPreimages.size() == 1,
                "the coin is spent with the preimage its path needs told");
        external.clear();
    }

    account.held = {
        lentCoin(twoPaths, {SpendAvailability::Available, SpendAvailability::Available})};
    external.setLocked(true);
    external.restore({{.outpoint = twoPaths,
                       .amount = 50000,
                       .account = QStringLiteral("Savings"),
                       .variant = account.held.first().variants[1]}});
    require(external.inputs().size() == 1 &&
                external.m_rows->findChild<catalog::ComboBox *>() == nullptr,
            "a saved transaction shows its coin of another account, not yet its paths");
    external.setLocked(false);
    paths = external.m_rows->findChild<catalog::ComboBox *>();
    require(external.inputs().size() == 1 &&
                external.inputs().first().variant.pathId == QStringLiteral("path-1") &&
                paths != nullptr && paths->count() == 2 && paths->currentIndex() == 1,
            "unlocked for editing, the coin keeps its path and can take the other one");
    account.held[0].spent = true;
    account.push();
    require(external.inputs().isEmpty() && !external.m_notice->isHidden(),
            "it follows its account again: spent, it leaves the transaction");

    fakes.blockchain.model.coins = {{.outpoint = onePath}};
    account::view::ExternalCoinPicker own(fakes.services(), owner, {});
    require(pickerRows(own).isEmpty(), "the account that sends is not offered");
    Host::get()->removeInstance(instance.id(), owner);
    QCoreApplication::processEvents();
}

auto storageRequest(uint64_t session, QJsonObject request) -> QJsonObject {
    request.insert(QStringLiteral("id"), QStringLiteral("account-file"));
    auto json = QJsonDocument(request).toJson(QJsonDocument::Compact).toStdString();
    auto answer = ::storage_request(session, rust::String(json));
    auto object =
        QJsonDocument::fromJson(QByteArray(answer.data(), static_cast<qsizetype>(answer.size())))
            .object();
    require(object.value(QStringLiteral("error")).toString().isEmpty(),
            "the account's storage answers");
    return object;
}

// Replaces the file `file` of the closed account `id` of `plugin_id` with `bytes`.
void replaceAccountFile(const QString &plugin_id, const QString &id, const QString &file,
                        const QByteArray &bytes) {
    auto session =
        ::storage_session_open(rust::String(plugin_id.toStdString()), rust::String(""), false);
    auto storage = storageRequest(session, {{QStringLiteral("op"), QStringLiteral("discover")}})
                       .value(QStringLiteral("storages"))
                       .toArray()
                       .first()
                       .toObject()
                       .value(QStringLiteral("id"));
    auto handle = storageRequest(session, {{QStringLiteral("op"), QStringLiteral("open")},
                                           {QStringLiteral("storage"), storage}})
                      .value(QStringLiteral("storage"));
    auto account = QCryptographicHash::hash(id.toUtf8(), QCryptographicHash::Sha256).toHex();
    storageRequest(session,
                   {{QStringLiteral("op"), QStringLiteral("write")},
                    {QStringLiteral("storage"), handle},
                    {QStringLiteral("path"),
                     QStringLiteral("accounts/%1/%2").arg(QString::fromLatin1(account), file)},
                    {QStringLiteral("data"), QString::fromLatin1(bytes.toBase64())},
                    {QStringLiteral("mode"), QStringLiteral("upsert")}});
    ::storage_session_revoke(session);
}

auto lifecycleOf(QWidget &window, const QString &id) -> AccountLifecycle * {
    for (auto *lifecycle : window.findChildren<AccountLifecycle *>()) {
        if (lifecycle->property("logicalAccountId").toString() == id) {
            return lifecycle;
        }
    }
    return nullptr;
}

// The closed account `id`, its file `file` unreadable: closing the window leaves it as it
// was, recreating it opens it. Its labels are told lost when they were in that file.
void unreadableStateRecreated(account::AccountModule *module, QWidget &window,
                              const QString &plugin_id, const QString &id, const QString &file,
                              bool labels_lost) {
    replaceAccountFile(plugin_id, id, file, "not json");
    for (auto recreate : {false, true}) {
        LoadFailures failures(recreate);
        openAccount(module, window, id);
        waitFor([&failures] { return failures.offers == 1; },
                "an unreadable state offers to recreate the account");
        waitFor([&] { return !lifecycleOf(window, id)->endpointOperationsBusy(); },
                "the account is loaded");
        require(lifecycleOf(window, id)->accountLoadError().isEmpty() == recreate,
                "the account opens once recreated, and stays unreadable without");
        require(failures.labels_lost == (recreate && labels_lost) && !failures.psbts_lost &&
                    failures.messages.isEmpty(),
                "the window tells what is left out only");
        closeAccount(module, id);
    }
    replaceAccountFile(plugin_id, id, file, R"({"version":99,"rows":{}})");
    LoadFailures failures(true);
    openAccount(module, window, id);
    waitFor([&failures] { return !failures.messages.isEmpty(); }, "a newer state is told");
    require(failures.messages.contains(TR("account-too-new-message")) && failures.offers == 0,
            "an account saved by a newer version is not recreated");
    closeAccount(module, id);
}

void builtinBackups() {
    for (const auto &[name, descriptor, plugin] :
         {std::tuple{SP_ACCOUNT, SP_DESCRIPTOR, "sp"},
          std::tuple{MULTIKEY_ACCOUNT, MULTIKEY_DESCRIPTOR, "musig"}}) {
        auto config = ::new_config(rust::String(name.toStdString()), Network::Regtest,
                                   rust::String(descriptor), rust::String("http://127.0.0.1:1"),
                                   rust::String(""), 0, rust::String(plugin));
        require(config->save().empty(), "the Regtest fixture account saves");
    }
    auto sp = std::make_unique<SpPlugin>();
    auto multikey = std::make_unique<MusigPlugin>();
    auto createOnly = std::make_unique<CreateOnlyPlugin>();
    auto *spModule = qobject_cast<account::AccountModule *>(sp->modules().first());
    auto *multikeyModule = qobject_cast<account::AccountModule *>(multikey->modules().first());
    auto *multikeyCreator = multikey->modules().last();
    auto *createOnlyModule = &createOnly->m_module;
    auto *controller = AppController::get();
    controller->registerBuiltinPlugin(std::move(sp));
    controller->registerBuiltinPlugin(std::move(multikey));
    controller->registerBuiltinPlugin(std::move(createOnly));
    auto *registry = controller->pluginRegistry();
    waitFor([registry] { return !registry->pluginStateLoading(); }, "the plugin state loads");
    MainWindow window;
    controller->start(&window);

    auto entries = qobject_cast<SpModule *>(spModule)->instanceEntries({});
    require(entries.contains(
                QPair<QString, QString>(QStringLiteral("sp.restore"), TR("sp-account-restore"))) &&
                PluginRegistry::isCreatorInstanceId(QStringLiteral("sp.restore")) &&
                PluginRegistry::isCreatorInstanceId(QStringLiteral("musig.restore")),
            "each built-in account kind lists its restore among the creators");

    auto *spShell = openAccount(spModule, window, SP_ACCOUNT);
    auto spBackup = backupOf(spShell->services().account);
    auto *multikeyShell = openAccount(multikeyModule, window, MULTIKEY_ACCOUNT);
    auto multikeyBackup = backupOf(multikeyShell->services().account);
    backupTexts(spShell->services(), TR("backup-text-sp"), TR("settings-backup-text-sp"));
    backupTexts(multikeyShell->services(), TR("backup-text-multikey"),
                TR("settings-backup-text-multikey"));
    waitFor(
        [registry, spModule, multikeyCreator, createOnlyModule] {
            return !registry->launcherInstancesForModule(spModule).isEmpty() &&
                   !registry->launcherInstancesForModule(multikeyCreator).isEmpty() &&
                   !registry->launcherInstancesForModule(createOnlyModule).isEmpty();
        },
        "the launcher lists every module's entries");
    accountTypePicker(*qobject_cast<MenuTab *>(window.m_menu_tab), *createOnlyModule, spBackup,
                      multikeyBackup);
    externalCoinPicked(createOnlyModule);
    decryptWithScanKey(spBackup, createOnlyModule);
    decryptWithDevice(QStringLiteral("musig"), multikeyBackup, MULTIKEY_PATH, MULTIKEY_XPUB,
                      SP_XPUB, createOnlyModule);
    droppedDataWarned();
    restoresInTurn();
    restoreFlow(spModule, window, QStringLiteral("sp"), QStringLiteral("musig"), SP_ACCOUNT,
                spBackup, {.mnemonic = SP_MNEMONIC});
    restoreFlow(multikeyModule, window, QStringLiteral("musig"), QStringLiteral("sp"),
                MULTIKEY_ACCOUNT, multikeyBackup, {.xpub = MULTIKEY_XPUB});
    unreadableStateRecreated(spModule, window, QStringLiteral("sp"), SP_ACCOUNT,
                             QStringLiteral("sp/coins.json"), false);
    unreadableStateRecreated(multikeyModule, window, QStringLiteral("musig"), MULTIKEY_ACCOUNT,
                             QStringLiteral("wallet/labels.json"), true);
    controller->start(nullptr);
}

// A blockchain backend plugin reports no address with its coins: the label of a receive
// address reaches the coin at its derivation index, then its transaction.
void pluginCoinTakesAddressLabel() {
    const QString address = QStringLiteral("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080");
    const QString paying = QString(64, QLatin1Char('a'));
    const QString change = QString(64, QLatin1Char('b'));
    ViewServices fakes;
    fakes.account.model.verification = {{address, {.path = QStringLiteral("0/3")}}};
    fakes.labels.model.labels = {
        {.key = {.kind = backend::LabelKind::Address, .id = address}, .text = "invoice"}};
    fakes.blockchain.model.ownedOutputs = {
        {.outpoint = paying + QStringLiteral(":0"), .keychain = 0, .index = 3},
        {.outpoint = change + QStringLiteral(":0"), .keychain = 1, .index = 3}};
    QList<backend::Coin> coins{{.outpoint = paying + QStringLiteral(":0")},
                               {.outpoint = change + QStringLiteral(":0")}};
    QList<backend::Transaction> history{{.txid = paying}, {.txid = change}};
    account::applyLabels(fakes.services(), coins, history);
    account::applyLabels(fakes.services(), coins);
    require(coins.first().label == QStringLiteral("invoice") &&
                history.first().label == QStringLiteral("invoice"),
            "the coin paying the labelled address and its transaction show the label");
    require(coins.last().label.isEmpty() && history.last().label.isEmpty(),
            "a change output at the same index shows none");
}

} // namespace

void accountShellSmoke() {
    pluginCoinTakesAddressLabel();
    backupModal();
    builtinBackups();
}

} // namespace smoke

#include "account_shell_smoke.moc"
