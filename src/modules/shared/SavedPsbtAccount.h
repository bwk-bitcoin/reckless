#pragma once

#include "interfaces/backend/types.h"
#include "modules/shared/AccountLifecycle.h"

#include <QByteArray>
#include <QHash>
#include <QString>
#include <cstdint>
#include <deque>
#include <functional>
#include <interfaces/types.h>
#include <memory>
#include <optional>
#include <reckless.h>
#include <string>

namespace qontrol {
class Screen;
} // namespace qontrol

// The part of an account's controller that keeps its PSBTs, for both kinds of account: each
// request runs on a worker, one after the other, and is answered by a signal. A stop or an
// endpoint change waits for those asked before it.
class SavedPsbtAccount : public AccountLifecycle {
    Q_OBJECT

public:
    using AccountLifecycle::AccountLifecycle;

    // Why the last progress is not on disk, empty when it is.
    [[nodiscard]] auto saveWarning() const -> QString;
    // The panel `name` of the account, nullopt while it is not built.
    [[nodiscard]] virtual auto screen(const QString &name) const
        -> std::optional<qontrol::Screen *> = 0;
    // The id of the saved PSBT open in Send, empty for none.
    [[nodiscard]] virtual auto activeRecordId() const -> QString = 0;
    void listSavedPsbts(bool include_confirmed);
    // Opens the saved PSBT in Send: savedPsbtRestored() or savedPsbtFailed() answers.
    virtual void restoreSavedPsbt(const QString &id) = 0;
    void deleteSavedPsbt(const QString &id);
    void labelSavedPsbt(const QString &id, const QString &label);
    // Reads the saved PSBT `id` once all asked before is done, then runs `done`. False, without
    // it, while the account stops.
    auto readSavedPsbt(const QString &id, std::function<void(const SavedPsbtRestore &)> done)
        -> bool;
    void retrySavedPsbts();
    // Saves the PSBT `text` holds (base64, or binary) ready to sign, or merges it into
    // the saved PSBT of its transaction; psbtImported() answers.
    void importSavedPsbt(const QByteArray &text);
    // For a plugin, beside the panels: psbtsRead() answers the first, with every saved PSBT,
    // and psbtSaved() the others, as IAccount tells them.
    void readPsbts(ReqId req_id);
    void addPsbt(ReqId req_id, const QByteArray &psbt);
    void mergePsbt(ReqId req_id, const QString &id, const QByteArray &psbt);
    void overwritePsbt(ReqId req_id, const QString &id, const QString &psbt_v2_hex);
    virtual void setPsbtTemplate(ReqId req_id, const QString &id,
                                 const backend::TransactionTemplate &tx) = 0;

signals:
    void savedPsbtsListed(SavedPsbtList result);
    void savedPsbtRestored(SavedPsbtEntry entry);
    void savedPsbtsChanged();
    void saveWarningChanged(QString message);
    void savedPsbtFailed(QString message);
    // What the one open in Send warns about, read again.
    void savedPsbtWarningChanged(QString message);
    void savedPsbtDeleteConfirmationNeeded(QString id);
    void psbtImported(SavedPsbtImport result);
    void psbtsRead(ReqId req_id, SavedPsbtList result);
    void psbtSaved(ReqId req_id, SavedPsbtImport result);
    // The saved PSBT `id` was created, changed or deleted.
    void psbtChanged(QString id);

public slots:
    // Shows the panel `name`.
    virtual void loadPanel(const QString &name) = 0;
    void onStorageFinished();
    void onSavedPsbtDeleteConfirmed(const QString &id);
    void onSavedPsbtDeleteCancelled(const QString &id);

protected:
    // What the account's Rust wallet does of its saved PSBTs, on the storage thread.
    struct PsbtWallet {
        std::function<SavedPsbtList(bool)> list;
        std::function<SavedPsbtRestore(const std::string &)> read;
        std::function<SavedPsbtMutation(const std::string &)> remove;
        std::function<SavedPsbtMutation(const std::string &, const std::string &)> label;
        std::function<SavedPsbtMutation()> retry;
        std::function<SavedPsbtImport(const QByteArray &)> import;
        std::function<SavedPsbtImport(const std::string &, const QByteArray &)> merge;
        std::function<SavedPsbtImport(const std::string &, const std::string &)> overwrite;
        std::function<rust::Vec<rust::String>()> takeChanged;
    };

    // That of `wallet`, which outlives the storage work.
    template <typename T> static auto psbtWalletOf(const T &wallet) -> PsbtWallet {
        const auto *account = &wallet;
        return {
            .list = [account](bool confirmed) { return account->saved_psbts(confirmed); },
            .read = [account](const std::string &id) { return account->restore_saved_psbt(id); },
            .remove = [account](const std::string &id) { return account->delete_saved_psbt(id); },
            .label =
                [account](const std::string &id, const std::string &label) {
                    return account->label_saved_psbt(id, rust::String(label));
                },
            .retry = [account] { return account->retry_saved_psbts(); },
            .import =
                [account](const QByteArray &text) { return account->import_psbt(bytesOf(text)); },
            .merge =
                [account](const std::string &id, const QByteArray &text) {
                    return account->merge_psbt(id, bytesOf(text));
                },
            .overwrite =
                [account](const std::string &id, const std::string &psbt) {
                    return account->overwrite_psbt(id, psbt);
                },
            .takeChanged = [account] { return account->take_changed_psbts(); },
        };
    }

    // The loaded account's, nullopt while there is none to ask.
    [[nodiscard]] virtual auto psbtWallet() const -> std::optional<PsbtWallet> = 0;
    // Starts a worker even while the account stops: it was accepted before.
    virtual void startAcceptedWorker(QThread *worker) = 0;
    // The last storage work ended: what waited for it goes on.
    virtual void storageIdle() = 0;
    // The saved PSBT `id` is deleted.
    virtual void savedPsbtDeleted(const QString &id) = 0;
    // A PSBT was merged into the one open in Send.
    virtual void activePsbtMerged() = 0;

    // Runs `work` on the storage thread once those before it ended, then `done` here. False,
    // with neither run, while the account stops or there is none.
    auto enqueueStorage(std::function<void()> work, std::function<void()> done) -> bool;
    [[nodiscard]] auto storageBusy() const -> bool;
    void setSaveWarning(const QString &message);
    // Reads the warning of the saved PSBT open in Send again.
    void refreshActiveWarning();
    // Runs `save` on the storage thread: psbtSaved() answers.
    void savePsbt(ReqId req_id, std::function<SavedPsbtImport()> save);
    [[nodiscard]] static auto failedImport(const QString &error) -> SavedPsbtImport;

private:
    struct StorageWork {
        std::function<void()> work;
        std::function<void()> done;
    };

    enum class DeletionState : std::uint8_t { Checking, AwaitingConfirmation, Deleting };

    [[nodiscard]] static auto bytesOf(const QByteArray &bytes) -> rust::Slice<const std::uint8_t>;
    void startStorage();
    // An import or a merge is saved.
    void takeImport(const SavedPsbtImport &result);
    void completeDeletion(const QString &id, const SavedPsbtMutation &result);

    QString m_save_warning;
    QHash<QString, DeletionState> m_deletions;
    std::deque<StorageWork> m_storage_queue;
    QThread *m_storage_thread = nullptr;
    // The saved PSBTs the running storage work changed, by id.
    std::shared_ptr<rust::Vec<rust::String>> m_changed_psbts;
};
