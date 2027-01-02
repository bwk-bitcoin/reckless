#pragma once

#include "catalog/containers/Modal.h"
#include "interfaces/backend/types.h"
#include "interfaces/signer.h"
#include "interfaces/types.h"

#include <QByteArray>
#include <QEvent>
#include <QHash>
#include <QList>
#include <QPointer>
#include <QString>
#include <QStringList>
#include <cstdint>
#include <optional>

class IKeys;
class IModule;

namespace backend {
class IAccountBackend;
} // namespace backend

namespace catalog {
class Button;
class Checkbox;
class ComboBox;
class FieldGroup;
class FieldNote;
class FoldSection;
class Input;
class Label;
class ModalActions;
class ModalStatus;
class Notice;
class ScrollArea;
class ValidatedInput;
} // namespace catalog

namespace qontrol {
class Column;
} // namespace qontrol

namespace account::view {

// Restores accounts, one after the other, each from its backup through `target`, a module's restore
// target (an IAccountBackend with no account behind it): the backup file, then what inspectBackup()
// reports it holds and needs, then restore(), which makes the account. An encrypted backup
// asks for a key first, as Liana's decrypt modal does. A backup does not say which keys open
// it, only their paths: the xpubs Keys caches at those paths are tried at once, asking
// nothing. Then each connected signing device, and each key of Keys with a QR or hot route,
// is listed and asked on a click, so a device of another account never prompts. Other
// options paste or import an xpub, or take a mnemonic. The keys that open the backup are held
// from then to the restore, never longer. A backup that a silent payment scan key opens lists
// the keys of Keys that can give one. `module` asks
// for the devices to be polled while they are
// listed, none when null; `device_name` names each one, as the keys module does (the shared
// account page reaches no module). `extras`, when set, is what the module adds under the
// review, still shown once restored. The modal takes `target` and `extras` as its children.
class RestoreAccount final : public catalog::Modal {
    Q_OBJECT

public:
    using DeviceName = QString (*)(const ISigner &signer);

    RestoreAccount(backend::IAccountBackend *target, IModule *module, DeviceName device_name,
                   QWidget *extras = nullptr);
    ~RestoreAccount() override;

public slots:
    void onTargetEvent(const QString &operation, const QJsonValue &payload);
    void onBackClicked();
    void onNextClicked();
    void onChooseClicked();
    void onSkipClicked();
    void onBackupInspected(backend::RequestId request_id, const backend::BackupInfo &info);
    void onBackupLocked(backend::RequestId request_id, const QStringList &derivation_paths);
    void onRestored(backend::RequestId request_id);
    void onServiceError(backend::RequestId request_id, const QString &message);
    void onInstanceChanged(const QString &id);
    void onDeviceXpub(ReqId req_id, const QString &xpub);
    void onDeviceError(std::optional<ReqId> req_id, const QString &message);
    void onDeviceRowClicked();
    void onKeyRowClicked();
    void onKeyXpubReady(ReqId req_id, const QString &xpub, const QString &fingerprint,
                        const QString &path);
    void onSpDescriptorReady(ReqId req_id, const QString &descriptor, const QString &fingerprint);
    void onKeysError(std::optional<ReqId> req_id, const QString &message);
    void onKeysCancelled(ReqId req_id);
    void onXpubEdited();
    void onPasteXpubClicked();
    void onImportXpubClicked();
    void onMnemonicAckToggled(bool acknowledged);
    void onMnemonicEdited();
    void onNameEdited();
    void onNetworkChosen(int index);

protected:
    struct Backup {
        QString path;
        QByteArray bytes;
    };

    enum class View : std::uint8_t { File, Busy, Decrypt, Review, Restored };
    // How a listed device's try goes.
    enum class DeviceStatus : std::uint8_t { Trying, Failed };

    // A connected device the backup is tried with: its xpubs at each path, then one read.
    struct DeviceTry {
        QPointer<ISigner> signer;
        QString name;
        QString fingerprint;
        DeviceStatus status = DeviceStatus::Trying;
        // The index of the path the device is asked next.
        int path = 0;
        QStringList xpubs;
        ReqId xpub_req = 0;
        backend::RequestId read_req = 0;
    };

    // How asking a key of Keys goes.
    enum class KeyStatus : std::uint8_t { Offered, Asking, Failed };

    // A key of Keys asked for what may open the backup: its silent payment account, for the
    // scan secret, or its xpub at each path.
    struct KeyTry {
        QString fingerprint;
        QString alias;
        plugin::Network network = plugin::Network::Regtest;
        KeyStatus status = KeyStatus::Offered;
        bool scan_key = false;
        // Where it is asked its scan key: one network per coin the key is registered on.
        QList<plugin::Network> scan_networks;
        // The index of the one it is asked on.
        int scan_network = 0;
        // The index of the path the key is asked its xpub at.
        int path = 0;
        // Why it gave no key, empty when it did or was not asked.
        QString error;
        ReqId req = 0;
        backend::RequestId read_req = 0;
        // Its answer: the sp() descriptor carrying its scan secret, or an xpub.
        QString given;
    };

    void init();
    void doConnect();
    void view();
    void changeEvent(QEvent *event) override;
    void retranslateUi();

    // File view
    void initFile();
    void connectFile();
    auto viewFile() -> QWidget *;
    void showFile();
    void readBackup();
    // Takes the next backup chosen as the current one, closing the modal after the last.
    void nextBackup();
    // The title, and Skip while another backup follows.
    void refreshProgress();

    // Busy view
    void initBusy();
    auto viewBusy() -> QWidget *;
    void showBusy(const QString &title);
    void hideBusy();

    // Decrypt view
    void initDecrypt();
    void connectDecrypt();
    auto viewDecrypt() -> catalog::ScrollArea *;
    void showDecrypt(const QStringList &derivation_paths);
    void hideDecrypt();
    void leaveDecrypt();
    // Lists the connected devices again, each ready one asked on a click.
    void refreshDevices();
    void tryDevice(const QString &instance_id, ISigner *signer);
    // Asks the device its xpub at the next path, or reads the backup with the ones it gave.
    void fetchNext(DeviceTry &device);
    // The device `signer` (the sender of its answer) whose request `req_id` is.
    auto deviceOf(const QObject *signer, ReqId req_id) -> DeviceTry *;
    auto deviceRead(backend::RequestId request_id) -> DeviceTry *;
    // The backup names no path, as a silent payment account's: a scan key may open it.
    [[nodiscard]] auto mayTakeScanKey() const -> bool;
    void stopDevices();
    // Lists the keys of Keys that can give a scan key when one may open the backup, else an
    // xpub at its paths.
    void listKeys();
    // Lists those that can give a scan key.
    void listScanKeys();
    // Reads the backup with the xpubs Keys caches at its paths.
    void readWithCachedXpubs();
    // The networks of the keys at `path`, by its coin.
    static auto pathNetworks(const QString &path) -> QList<plugin::Network>;
    // Asks the key its silent payment account on its scan network.
    void askScanKey(KeyTry &key);
    // Asks it on the next one. False when there is none.
    auto askNextScanKey(KeyTry &key) -> bool;
    // Asks the key its xpub at its path.
    void askKeyXpub(KeyTry &key);
    // Reads the backup with what the key gave.
    void readWithKey(KeyTry &key, const QString &given);
    void refreshKeyRows();
    auto keyAsked(ReqId req_id) -> KeyTry *;
    auto keyRead(backend::RequestId request_id) -> KeyTry *;
    void readWithXpub(const QString &xpub);
    void opened(const QStringList &xpubs, const QString &opener);

    // Review view
    void initReview();
    void connectReview();
    auto viewReview() -> qontrol::Column *;
    void showReview(const backend::BackupInfo &info);
    void hideReview();
    // Restore opens once the account is named and its network known.
    void refreshRestore();
    void restoreBackup();
    // A titled list of `lines`, one bullet each.
    static auto reviewList(const QString &title, const QStringList &lines) -> QWidget *;

    // Restored view
    void initRestored();
    void connectRestored();
    auto viewRestored() -> qontrol::Column *;
    void showRestored();
    void hideRestored();

    // Shared
    void clearKeys();

private:
    QPointer<backend::IAccountBackend> m_target;
    IModule *m_module = nullptr;
    DeviceName m_device_name = nullptr;
    QWidget *m_extras = nullptr;
    View m_view = View::File;
    backend::RequestId m_read_req = 0;
    backend::RequestId m_xpub_req = 0;
    backend::RequestId m_cached_req = 0;
    backend::RequestId m_mnemonic_req = 0;
    backend::RequestId m_restore_req = 0;
    // The current one.
    QByteArray m_backup;
    QString m_backup_path;
    // The ones chosen with it, still to restore.
    QList<Backup> m_next_backups;
    // How many were chosen.
    qsizetype m_chosen = 0;
    // The BIP352 scan paths whose key may open the backup: no device gives a scan key
    // (ISigner has no such request).
    QStringList m_scan_paths;
    // The paths a device is asked its xpub at.
    QStringList m_xpub_paths;
    // The devices tried, by instance id.
    QHash<QString, DeviceTry> m_devices;
    // The xpubs of Keys tried by m_cached_req.
    QStringList m_cached_xpubs;
    // The keys of Keys offered.
    QList<KeyTry> m_keys_tried;
    // Null when the modal has no module to ask Keys through.
    IKeys *m_keys = nullptr;
    // The keys that opened the backup, from then to the restore.
    QStringList m_xpubs;
    QByteArray m_mnemonic;
    // Who opened it, said in the review: empty for a plain backup.
    QString m_opener;
    std::optional<backend::Network> m_network;
    QString m_account;

    QWidget *m_file_view = nullptr;
    catalog::Label *m_file_text = nullptr;
    catalog::FieldGroup *m_file_fields = nullptr;
    QWidget *m_file_row = nullptr;
    catalog::Label *m_file_label = nullptr;
    catalog::Button *m_choose = nullptr;
    catalog::Notice *m_file_error = nullptr;
    catalog::Button *m_read = nullptr;
    catalog::Button *m_skip_file = nullptr;
    catalog::ModalActions *m_file_actions = nullptr;

    catalog::ModalStatus *m_busy = nullptr;

    QWidget *m_decrypt_view = nullptr;
    catalog::Label *m_decrypt_text = nullptr;
    qontrol::Column *m_device_rows = nullptr;
    catalog::Label *m_keys_text = nullptr;
    qontrol::Column *m_key_rows = nullptr;
    catalog::FoldSection *m_options = nullptr;
    catalog::Label *m_airgap_text = nullptr;
    catalog::Label *m_paths_label = nullptr;
    catalog::FieldGroup *m_option_fields = nullptr;
    QWidget *m_xpub_row = nullptr;
    catalog::ValidatedInput *m_xpub_input = nullptr;
    catalog::Button *m_paste_xpub = nullptr;
    catalog::FieldNote *m_xpub_note = nullptr;
    catalog::Button *m_import_xpub = nullptr;
    catalog::Notice *m_mnemonic_warning = nullptr;
    catalog::Checkbox *m_mnemonic_ack = nullptr;
    catalog::FieldGroup *m_mnemonic_fields = nullptr;
    catalog::ValidatedInput *m_mnemonic_input = nullptr;
    catalog::FieldNote *m_mnemonic_note = nullptr;
    catalog::Button *m_skip_decrypt = nullptr;
    catalog::ModalActions *m_decrypt_actions = nullptr;

    qontrol::Column *m_review_view = nullptr;
    catalog::Notice *m_review_opened = nullptr;
    catalog::Label *m_review_account = nullptr;
    catalog::FieldGroup *m_review_fields = nullptr;
    catalog::Input *m_name_input = nullptr;
    catalog::ComboBox *m_network_combo = nullptr;
    qontrol::Column *m_review_lists = nullptr;
    catalog::Notice *m_review_error = nullptr;
    catalog::Button *m_skip_review = nullptr;
    catalog::Button *m_restore = nullptr;
    catalog::ModalActions *m_review_actions = nullptr;

    qontrol::Column *m_restored_view = nullptr;
    catalog::Notice *m_restored_notice = nullptr;
    // How many of the backup's PSBTs the restored account did not take, hidden for none.
    catalog::Notice *m_psbts_notice = nullptr;
    catalog::Button *m_done = nullptr;
    // In place of Done while another backup follows.
    catalog::Button *m_next = nullptr;
    catalog::ModalActions *m_restored_actions = nullptr;
};

} // namespace account::view
