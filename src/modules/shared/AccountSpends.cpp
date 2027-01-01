#include "modules/shared/AccountSpends.h"

#include "AppController.h"
#include "account/Spending.h"
#include "account/services/Conversions.h"
#include "account/views/Send.h"
#include "host/PluginRegistry.h"
#include "i18n/Tr.h"
#include "interfaces/host.h"
#include "modules/shared/SavedPsbtAccount.h"

#include <QDialog>
#include <QPointer>
#include <QTimer>
#include <Qontrol>
#include <common.h>
#include <utility>

using account::services::toQString;

AccountSpends::AccountSpends(SavedPsbtAccount *controller, IAccount *account)
    : QObject(account),
      m_controller(controller),
      m_account(account) {
    connect(controller, &SavedPsbtAccount::psbtSaved, this, &AccountSpends::onPsbtSaved,
            qontrol::UNIQUE);
    connect(controller, &SavedPsbtAccount::savedPsbtRestored, this, &AccountSpends::onPsbtRestored,
            qontrol::UNIQUE);
    connect(controller, &SavedPsbtAccount::savedPsbtFailed, this, &AccountSpends::onRestoreFailed,
            qontrol::UNIQUE);
}

void AccountSpends::open(ReqId req_id, const backend::TransactionTemplate &transaction) {
    if (!account::validTemplate(transaction)) {
        emit m_account->error(req_id, QStringLiteral("invalid public enum value"));
        return;
    }
    // A copy of its own: a plugin's QStringLiteral points into its library.
    start({.reqId = req_id,
           .transaction =
               account::services::fromTemplate(account::services::toTemplate(transaction))});
}

void AccountSpends::openPsbt(ReqId req_id, const QString &psbt_v2_hex) {
    auto psbt = QByteArray::fromHex(psbt_v2_hex.toLatin1());
    if (psbt.isEmpty()) {
        emit m_account->error(req_id, QStringLiteral("The PSBT is empty"));
        return;
    }
    start({.reqId = req_id, .psbt = psbt});
}

void AccountSpends::cancel(ReqId req_id) {
    if (m_opening.has_value() && m_opening->reqId == req_id) {
        // An open question stays: its answer then changes nothing.
        take();
    }
    if (m_filled == req_id) {
        m_filled = 0;
    }
    m_shown.requests.removeAll(req_id);
}

void AccountSpends::watch(account::view::Send *panel) {
    connect(panel, &account::view::Send::saved, this, &AccountSpends::onSpendSaved,
            qontrol::UNIQUE);
    connect(panel, &account::view::Send::startedOver, this, &AccountSpends::onStartedOver,
            qontrol::UNIQUE);
    connect(panel, &account::view::Send::released, this, &AccountSpends::onReleased,
            qontrol::UNIQUE);
    connect(panel, &QObject::destroyed, this, &AccountSpends::onStartedOver, qontrol::UNIQUE);
}

void AccountSpends::holdShown(ReqId req_id, const QString &record, const QString &txid) {
    if (m_shown.record != record) {
        onReleased();
        m_shown.record = record;
    }
    m_shown.requests.append(req_id);
    m_shown.txid = txid;
}

void AccountSpends::start(Opening opening) {
    if (m_question != nullptr) {
        emit m_account->error(opening.reqId,
                              QStringLiteral("Another transaction waits for the user's answer"));
        return;
    }
    auto pluginId = m_account->caller().pluginId;
    auto *registry = AppController::get()->pluginRegistry();
    opening.origin = registry == nullptr ? pluginId : registry->pluginName(pluginId);
    // One that got no answer, its account being away, never holds the next ones back.
    auto previous = std::exchange(m_opening, std::move(opening));
    // The caller gets its request id first.
    QTimer::singleShot(0, this, &AccountSpends::onStart);
    if (previous.has_value()) {
        emit m_account->cancelled(previous->reqId);
    }
}

void AccountSpends::askReplace() {
    auto *panel = send();
    if (panel == nullptr || !panel->hasDraft()) {
        show();
        return;
    }
    showSend();
    auto *question = Host::get()->createConfirmModal(
        panel, {.title = TR("send-replace-title"),
                .message = TR("send-replace-message").arg(m_opening->origin),
                .confirmLabel = TR("send-replace-confirm"),
                .destructive = true});
    m_question = question;
    connect(question, &QDialog::accepted, this, &AccountSpends::onReplaceAccepted, qontrol::UNIQUE);
    connect(question, &QDialog::rejected, this, &AccountSpends::onReplaceRefused, qontrol::UNIQUE);
    connect(question, &QObject::destroyed, this, &AccountSpends::onReplaceRefused, qontrol::UNIQUE);
    question->open();
}

void AccountSpends::show() {
    auto *panel = send();
    if (panel == nullptr) {
        fail(QStringLiteral("The account is not loaded"));
        return;
    }
    if (panel->isLocked()) {
        fail(QStringLiteral("The account is signing another transaction"));
        return;
    }
    if (!m_opening->psbt.isEmpty()) {
        m_controller->restoreSavedPsbt(m_opening->record);
        return;
    }
    // Its coins may be spent since it was asked.
    if (auto refusal = panel->refusal(m_opening->transaction); !refusal.isEmpty()) {
        fail(refusal);
        return;
    }
    watch(panel);
    auto opening = take();
    // The one it showed before ends there.
    panel->fill(opening.transaction);
    panel->setOrigin(opening.origin);
    m_filled = opening.reqId;
    showSend();
    emit m_account->spendOpened(opening.reqId);
}

void AccountSpends::showSend() {
    m_controller->loadPanel(QStringLiteral("send"));
    Host::get()->showInstanceTab(m_controller->accountName());
}

void AccountSpends::fail(const QString &error) {
    emit m_account->error(take().reqId, error);
}

auto AccountSpends::take() -> Opening {
    return std::exchange(m_opening, std::nullopt).value_or(Opening{});
}

auto AccountSpends::send() const -> account::view::Send * {
    return qobject_cast<account::view::Send *>(
        m_controller->screen(QStringLiteral("send")).value_or(nullptr));
}

// ===== Slots =====

void AccountSpends::onStart() {
    if (!m_opening.has_value() || std::exchange(m_opening->started, true)) {
        return;
    }
    auto *panel = send();
    if (panel == nullptr) {
        fail(QStringLiteral("The account is not loaded"));
        return;
    }
    if (!m_opening->psbt.isEmpty()) {
        m_controller->addPsbt(m_opening->reqId, m_opening->psbt);
        return;
    }
    if (panel->isLocked()) {
        fail(QStringLiteral("The account is signing another transaction"));
        return;
    }
    if (auto refusal = panel->refusal(m_opening->transaction); !refusal.isEmpty()) {
        fail(refusal);
        return;
    }
    askReplace();
}

void AccountSpends::onPsbtSaved(ReqId req_id, const SavedPsbtImport &result) {
    if (!m_opening.has_value() || m_opening->reqId != req_id || m_opening->psbt.isEmpty()) {
        return;
    }
    if (!result.is_ok || !result.save_error.empty()) {
        fail(toQString(result.is_ok ? result.save_error : result.error));
        return;
    }
    m_opening->record = toQString(result.record_id);
    m_opening->txid = toQString(result.txid);
    auto *panel = send();
    bool locked = panel != nullptr && panel->isLocked();
    if (locked && m_opening->record == m_controller->activeRecordId()) {
        // Send holds it already, and took what the PSBT adds.
        onPsbtShown();
        return;
    }
    if (locked) {
        fail(QStringLiteral("The account is signing another transaction"));
        return;
    }
    askReplace();
}

void AccountSpends::onReplaceAccepted() {
    if (sender() != m_question) {
        return;
    }
    m_question = nullptr;
    if (m_opening.has_value()) {
        show();
    }
}

void AccountSpends::onReplaceRefused() {
    if (m_question == nullptr || sender() != m_question) {
        return;
    }
    m_question = nullptr;
    if (m_opening.has_value()) {
        emit m_account->cancelled(take().reqId);
    }
}

void AccountSpends::onPsbtRestored(const SavedPsbtEntry &entry) {
    if (m_opening.has_value() && !m_opening->record.isEmpty() &&
        toQString(entry.record.id) == m_opening->record) {
        // Once the signing step showed it in Send.
        QTimer::singleShot(0, this, &AccountSpends::onPsbtShown);
    }
}

void AccountSpends::onRestoreFailed(const QString &message) {
    if (m_opening.has_value() && !m_opening->record.isEmpty() && m_question == nullptr) {
        fail(message);
    }
}

void AccountSpends::onPsbtShown() {
    if (!m_opening.has_value() || m_opening->record.isEmpty()) {
        return;
    }
    auto opening = take();
    if (auto *panel = send(); panel != nullptr) {
        watch(panel);
        panel->setOrigin(opening.origin);
    }
    holdShown(opening.reqId, opening.record, opening.txid);
    showSend();
    emit m_account->spendOpened(opening.reqId);
    emit m_account->spendSaved(opening.reqId, opening.txid);
}

void AccountSpends::onSpendSaved(const QString &txid) {
    if (auto reqId = std::exchange(m_filled, 0); reqId != 0) {
        holdShown(reqId, m_controller->activeRecordId(), txid);
        emit m_account->spendSaved(reqId, txid);
    }
}

void AccountSpends::onStartedOver() {
    if (auto reqId = std::exchange(m_filled, 0); reqId != 0) {
        emit m_account->cancelled(reqId);
    }
    // The user may open again the PSBT Send already holds.
    if (m_shown.record != m_controller->activeRecordId()) {
        onReleased();
    }
}

void AccountSpends::onReleased() {
    auto shown = std::exchange(m_shown, {});
    if (shown.requests.isEmpty()) {
        return;
    }
    // Read after what the user did last is saved. Nothing is told when the account closes.
    m_controller->readSavedPsbt(
        shown.record, [account = QPointer<IAccount>(m_account), shown](const auto &read) {
            auto txid = read.is_ok ? toQString(read.entry.txid) : shown.txid;
            for (auto reqId : shown.requests) {
                if (account != nullptr) {
                    emit account->spendClosed(reqId, txid, read.is_ok && read.entry.own_signed);
                }
            }
        });
}
