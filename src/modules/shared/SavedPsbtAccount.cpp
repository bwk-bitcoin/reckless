#include "modules/shared/SavedPsbtAccount.h"

#include "account/services/Conversions.h"
#include "i18n/Tr.h"

#include <QThread>
#include <Qontrol>
#include <common.h>
#include <utility>

using account::services::toQString;

auto SavedPsbtAccount::saveWarning() const -> QString {
    return m_save_warning;
}

void SavedPsbtAccount::setSaveWarning(const QString &message) {
    m_save_warning = message;
    emit saveWarningChanged(message);
}

auto SavedPsbtAccount::bytesOf(const QByteArray &bytes) -> rust::Slice<const std::uint8_t> {
    return account::services::toSlice(bytes);
}

auto SavedPsbtAccount::failedImport(const QString &error) -> SavedPsbtImport {
    SavedPsbtImport result{};
    result.error = rust::String(error.toStdString());
    return result;
}

// ===== Storage =====

auto SavedPsbtAccount::storageBusy() const -> bool {
    return !m_storage_queue.empty();
}

auto SavedPsbtAccount::enqueueStorage(std::function<void()> work, std::function<void()> done)
    -> bool {
    if (endpointsStopping() || accountDeletionPending() || !psbtWallet().has_value()) {
        return false;
    }
    m_storage_queue.push_back({std::move(work), std::move(done)});
    startStorage();
    return true;
}

void SavedPsbtAccount::startStorage() {
    auto wallet = psbtWallet();
    if (m_storage_thread != nullptr || m_storage_queue.empty() || !wallet.has_value()) {
        return;
    }
    // Every change of a saved PSBT is made by a storage work.
    m_changed_psbts = std::make_shared<rust::Vec<rust::String>>();
    m_storage_thread =
        QThread::create([takeChanged = std::move(wallet->takeChanged), changed = m_changed_psbts,
                         work = m_storage_queue.front().work] {
            work();
            *changed = takeChanged();
        });
    connect(m_storage_thread, &QThread::finished, this, &SavedPsbtAccount::onStorageFinished,
            qontrol::UNIQUE);
    startAcceptedWorker(m_storage_thread);
}

void SavedPsbtAccount::onStorageFinished() {
    m_storage_thread = nullptr;
    auto done = std::move(m_storage_queue.front().done);
    m_storage_queue.pop_front();
    auto changed = std::exchange(m_changed_psbts, nullptr);
    done();
    for (const auto &id : *changed) {
        emit psbtChanged(toQString(id));
    }
    startStorage();
    if (m_storage_queue.empty()) {
        storageIdle();
    }
}

// ===== Saved PSBTs =====

void SavedPsbtAccount::listSavedPsbts(bool include_confirmed) {
    auto wallet = psbtWallet();
    if (!wallet.has_value()) {
        return;
    }
    auto result = std::make_shared<SavedPsbtList>();
    enqueueStorage([list = std::move(wallet->list), result,
                    include_confirmed] { *result = list(include_confirmed); },
                   [this, result] {
                       setSaveWarning(toQString(result->save_error));
                       emit savedPsbtsListed(*result);
                   });
}

void SavedPsbtAccount::deleteSavedPsbt(const QString &id) {
    auto wallet = psbtWallet();
    if (!wallet.has_value() || m_deletions.contains(id)) {
        return;
    }
    m_deletions.insert(id, DeletionState::Checking);
    auto fresh = std::make_shared<SavedPsbtRestore>();
    auto deleted = std::make_shared<SavedPsbtMutation>();
    enqueueStorage(
        [wallet, fresh, deleted, id = id.toStdString()] {
            *fresh = wallet->read(id);
            // No GUI round trip between the chain-state check and prompt-free deletion.
            if (fresh->is_ok && fresh->entry.confirmed_height != 0) {
                *deleted = wallet->remove(id);
            }
        },
        [this, fresh, deleted, id] {
            if (!fresh->is_ok) {
                m_deletions.remove(id);
                emit savedPsbtFailed(toQString(fresh->error));
                return;
            }
            if (fresh->entry.confirmed_height == 0) {
                m_deletions[id] = DeletionState::AwaitingConfirmation;
                emit savedPsbtDeleteConfirmationNeeded(id);
                return;
            }
            completeDeletion(id, *deleted);
        });
}

void SavedPsbtAccount::onSavedPsbtDeleteConfirmed(const QString &id) {
    auto wallet = psbtWallet();
    auto pending = m_deletions.constFind(id);
    if (!wallet.has_value() || pending == m_deletions.cend() ||
        pending.value() != DeletionState::AwaitingConfirmation) {
        return;
    }
    m_deletions[id] = DeletionState::Deleting;
    auto result = std::make_shared<SavedPsbtMutation>();
    enqueueStorage([remove = std::move(wallet->remove), result,
                    id = id.toStdString()] { *result = remove(id); },
                   [this, result, id] { completeDeletion(id, *result); });
}

void SavedPsbtAccount::onSavedPsbtDeleteCancelled(const QString &id) {
    auto pending = m_deletions.constFind(id);
    if (pending != m_deletions.cend() && pending.value() == DeletionState::AwaitingConfirmation) {
        m_deletions.remove(id);
    }
}

void SavedPsbtAccount::completeDeletion(const QString &id, const SavedPsbtMutation &result) {
    m_deletions.remove(id);
    if (result.is_ok) {
        savedPsbtDeleted(id);
    } else {
        emit savedPsbtFailed(toQString(result.error));
    }
    setSaveWarning(toQString(result.save_error));
    emit savedPsbtsChanged();
}

void SavedPsbtAccount::labelSavedPsbt(const QString &id, const QString &label) {
    auto wallet = psbtWallet();
    if (!wallet.has_value()) {
        return;
    }
    auto result = std::make_shared<SavedPsbtMutation>();
    enqueueStorage([write = std::move(wallet->label), result, id = id.toStdString(),
                    label = label.toStdString()] { *result = write(id, label); },
                   [this, result] {
                       if (!result->is_ok) {
                           emit savedPsbtFailed(toQString(result->error));
                       }
                       setSaveWarning(toQString(result->save_error));
                       emit savedPsbtsChanged();
                   });
}

auto SavedPsbtAccount::readSavedPsbt(const QString &id,
                                     std::function<void(const SavedPsbtRestore &)> done) -> bool {
    auto wallet = psbtWallet();
    if (!wallet.has_value()) {
        return false;
    }
    auto result = std::make_shared<SavedPsbtRestore>();
    return enqueueStorage(
        [read = std::move(wallet->read), result, id = id.toStdString()] { *result = read(id); },
        [result, done = std::move(done)] { done(*result); });
}

void SavedPsbtAccount::retrySavedPsbts() {
    auto wallet = psbtWallet();
    if (!wallet.has_value()) {
        return;
    }
    auto result = std::make_shared<SavedPsbtMutation>();
    enqueueStorage([retry = std::move(wallet->retry), result] { *result = retry(); },
                   [this, result] {
                       setSaveWarning(
                           toQString(result->is_ok ? result->save_error : result->error));
                       emit savedPsbtsChanged();
                   });
}

void SavedPsbtAccount::importSavedPsbt(const QByteArray &text) {
    auto wallet = psbtWallet();
    if (!wallet.has_value()) {
        emit psbtImported(failedImport(TR("account-not-initialized")));
        return;
    }
    auto result = std::make_shared<SavedPsbtImport>();
    enqueueStorage([import = std::move(wallet->import), result, text] { *result = import(text); },
                   [this, result] {
                       takeImport(*result);
                       emit psbtImported(*result);
                   });
}

void SavedPsbtAccount::takeImport(const SavedPsbtImport &result) {
    setSaveWarning(toQString(result.save_error));
    if (result.merged && toQString(result.record_id) == activeRecordId()) {
        activePsbtMerged();
    }
    emit savedPsbtsChanged();
}

void SavedPsbtAccount::refreshActiveWarning() {
    auto wallet = psbtWallet();
    auto id = activeRecordId();
    if (!wallet.has_value() || id.isEmpty()) {
        return;
    }
    auto result = std::make_shared<SavedPsbtRestore>();
    enqueueStorage(
        [read = std::move(wallet->read), result, id = id.toStdString()] { *result = read(id); },
        [this, result, id] {
            if (id == activeRecordId() && result->is_ok) {
                emit savedPsbtWarningChanged(toQString(result->entry.warning));
            }
        });
}

// ===== For a Plugin =====

void SavedPsbtAccount::readPsbts(ReqId req_id) {
    auto wallet = psbtWallet();
    if (!wallet.has_value()) {
        return;
    }
    auto result = std::make_shared<SavedPsbtList>();
    enqueueStorage([list = std::move(wallet->list), result] { *result = list(true); },
                   [this, req_id, result] { emit psbtsRead(req_id, *result); });
}

void SavedPsbtAccount::savePsbt(ReqId req_id, std::function<SavedPsbtImport()> save) {
    auto result = std::make_shared<SavedPsbtImport>();
    if (!enqueueStorage([result, save = std::move(save)] { *result = save(); },
                        [this, req_id, result] {
                            if (result->is_ok) {
                                takeImport(*result);
                            }
                            emit psbtSaved(req_id, *result);
                        })) {
        emit psbtSaved(req_id, failedImport(TR("account-not-initialized")));
    }
}

void SavedPsbtAccount::addPsbt(ReqId req_id, const QByteArray &psbt) {
    if (auto wallet = psbtWallet(); wallet.has_value()) {
        savePsbt(req_id, [import = std::move(wallet->import), psbt] { return import(psbt); });
    } else {
        emit psbtSaved(req_id, failedImport(TR("account-not-initialized")));
    }
}

void SavedPsbtAccount::mergePsbt(ReqId req_id, const QString &id, const QByteArray &psbt) {
    if (auto wallet = psbtWallet(); wallet.has_value()) {
        savePsbt(req_id, [merge = std::move(wallet->merge), id = id.toStdString(), psbt] {
            return merge(id, psbt);
        });
    }
}

void SavedPsbtAccount::overwritePsbt(ReqId req_id, const QString &id, const QString &psbt_v2_hex) {
    if (auto wallet = psbtWallet(); wallet.has_value()) {
        savePsbt(req_id, [overwrite = std::move(wallet->overwrite), id = id.toStdString(),
                          psbt = psbt_v2_hex.toStdString()] { return overwrite(id, psbt); });
    }
}
