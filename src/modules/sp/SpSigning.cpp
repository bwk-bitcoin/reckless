#include "SpSigning.h"
#include "account/InterfaceEnums.h"
#include "account/PsbtTransfer.h"
#include "account/RequestId.h"
#include "account/Spending.h"
#include "account/services/Conversions.h"
#include "account/views/Send.h"

#include "AccountController.h"
#include "AppController.h"
#include "catalog/Button.h"
#include "catalog/Variants.h"
#include "catalog/containers/Modal.h"
#include "catalog/containers/ModalActions.h"
#include "catalog/display/Badge.h"
#include "catalog/display/Label.h"
#include "catalog/feedback/MessageModal.h"
#include "host/PluginGuard.h"
#include "i18n/Tr.h"
#include "interfaces/backend/blockchain.h"
#include "interfaces/backend/labels.h"
#include "interfaces/backend/transaction.h"
#include "interfaces/host.h"
#include "interfaces/keys.h"
#include "modules/sp/SpModule.h"
#include "theme/Palette.h"
#include "views/BackendErrors.h"
#include "views/utils.h"

#include <QByteArray>
#include <QDebug>
#include <QDialog>
#include <QPushButton>
#include <QSet>
#include <QThread>
#include <Qontrol>
#include <common.h>
#include <string>

using catalog::Label;

SpSigning::SpSigning(AccountController *controller, const account::Services &services)
    : m_controller(controller),
      m_services(services) {
    init();
    doConnect();
    view();
}

auto SpSigning::actions() -> QWidget * {
    return m_actions;
}

// NOLINTNEXTLINE(readability-convert-member-functions-to-static)
auto SpSigning::coinsWidget() -> QWidget * {
    return nullptr;
}

void SpSigning::setTransaction(const std::optional<backend::TransactionTemplate> &tx,
                               [[maybe_unused]] const QStringList &outpoints) {
    if (m_tx_template.has_value() || !m_imported_psbt.isEmpty()) {
        return;
    }
    m_tx = tx;
    updateButtons();
}

auto SpSigning::estimatesFee() const -> bool {
    return true;
}

void SpSigning::init() {
    m_signed_pill = catalog::pillTxSigned();
    m_cancel_btn = catalog::btnCancelSigned();
    m_sign_btn = catalog::btnSign();
    m_sign_btn->setEnabled(false);
    m_broadcast_btn = catalog::btnBroadcast();
    m_export_btn = catalog::btnExportPsbt();
    m_import_btn = catalog::btnImportPsbt();
    m_status_label = new Label;
    m_status_label->setVisible(false);
}

void SpSigning::doConnect() {
    connect(m_sign_btn, &QPushButton::clicked, this, &SpSigning::onSignClicked, qontrol::UNIQUE);
    connect(m_broadcast_btn, &QPushButton::clicked, this, &SpSigning::onBroadcastClicked,
            qontrol::UNIQUE);
    connect(m_cancel_btn, &QPushButton::clicked, this, &SpSigning::onCancelClicked,
            qontrol::UNIQUE);
    connect(m_export_btn, &QPushButton::clicked, this, &SpSigning::onExportClicked,
            qontrol::UNIQUE);
    connect(m_import_btn, &QPushButton::clicked, this, &SpSigning::onImportClicked,
            qontrol::UNIQUE);
    connect(this, &SpSigning::validationReady, this, &SpSigning::onValidationResult,
            qontrol::UNIQUE);
    connect(this, &SpSigning::signReady, this, &SpSigning::onSignResult, qontrol::UNIQUE);
    connect(m_services.blockchain, &backend::IBlockchain::broadcastFinished, this,
            &SpSigning::onBroadcastFinished, qontrol::UNIQUE);
    connect(m_services.blockchain, &backend::IService::error, this, &SpSigning::onBroadcastError,
            qontrol::UNIQUE);
    connect(m_services.labels, &backend::IService::error, this, &SpSigning::onLabelError,
            qontrol::UNIQUE);
    connect(m_services.transaction, &backend::IService::error, this, &SpSigning::onTransactionError,
            qontrol::UNIQUE);
}

void SpSigning::view() {
    // Spacing, not spacers: a hidden button leaves no gap.
    m_actions = (new qontrol::Row)
                    ->spacing(resolve(Spacing::S))
                    ->push(m_signed_pill)
                    ->push(m_cancel_btn)
                    ->push(m_export_btn)
                    ->push(m_sign_btn)
                    ->push(m_broadcast_btn);
    // The step's own widget, under the fee row: Import there, the fee row being full.
    auto *importRow = (new qontrol::Row)->push(m_import_btn)->pushSpacer();
    auto *col =
        (new qontrol::Column)->spacing(resolve(Spacing::S))->push(m_status_label)->push(importRow);
    col->layout()->setContentsMargins(0, 0, 0, 0);
    setLayout(col->layout());
    updateButtons();
}

auto SpSigning::showReuseWarning(PsbtValidation result) -> bool {
    auto issues = QString::fromStdString(std::string(result.issues.c_str()));
    auto *modal = new qontrol::Modal();
    catalog::fixedDialog(modal);
    modal->setWindowTitle(TR("send-address-reuse-warning"));
    auto *label = new Label(issues + "\n\n" + TR("send-proceed-anyway"));
    label->setWordWrap(true);
    auto *proceedBtn = catalog::btnProceed();
    connect(proceedBtn, &QPushButton::clicked, modal, &QDialog::accept);
    auto *actions = new catalog::ModalActions;
    actions->addAction(proceedBtn);
    auto *col = (new qontrol::Column)->spacing(resolve(Spacing::M))->push(label)->push(actions);
    modal->setMainWidget(margin(col, resolve(Padding::L)));
    int dialogResult = modal->exec();
    delete modal;
    return dialogResult == QDialog::Accepted;
}

void SpSigning::showSignerStep() {
    auto &account = m_controller->getAccount();
    auto *keys = Host::get()->keys(SpModule::get());
    if (!account.has_value() || m_psbt.isEmpty() || keys == nullptr) {
        dropTransaction();
        AppController::execModal(
            new catalog::MessageModal(TR("common-error"), TR("send-transaction-state-lost")));
        return;
    }

    m_paused = false;
    m_status_label->setVisible(false);
    auto state = account.value()->signing_state(account::services::toTemplate(*m_tx_template),
                                                account::services::toSlice(m_psbt));
    if (!state.is_ok) {
        failSigning(account::services::toQString(state.error));
        return;
    }
    m_several = state.several;
    if (state.requests.empty() && !state.elsewhere) {
        if (state.preimages) {
            pauseSigning(TR("sign-preimage-left"));
        } else {
            finalizeSigned();
        }
        return;
    }

    auto network = account::toPublic<plugin::Network>(m_controller->network());
    if (!state.registrations.empty()) {
        keys->recordRegistrations(network, account::fromRust(state.registrations));
    }
    // The account's own key is asked even when missing: the keys module says why it cannot.
    QSet<QString> known{QString()};
    if (m_several) {
        for (const auto &entry : keys->keys(network).entries) {
            known.insert(entry.fingerprint.toLower());
        }
    }
    const SpSignRequest *next = nullptr;
    for (const auto &request : state.requests) {
        auto fingerprint = account::services::toQString(request.fingerprint).toLower();
        if (!known.contains(fingerprint)) {
            continue;
        }
        if (!m_skipped_keys.contains(fingerprint)) {
            next = &request;
            break;
        }
        if (next == nullptr) {
            next = &request;
        }
    }
    if (next == nullptr) {
        pauseSigning(TR("send-signatures-left"));
        return;
    }
    requestSignature(keys, *next);
}

void SpSigning::requestSignature(IKeys *keys, const SpSignRequest &request) {
    connect(keys, &IKeys::signed_, this, &SpSigning::onSignerSigned, qontrol::UNIQUE);
    connect(keys, &IKeys::error, this, &SpSigning::onSignerError, qontrol::UNIQUE);
    connect(keys, &IKeys::cancelled, this, &SpSigning::onSignerCancelled, qontrol::UNIQUE);

    auto walletName = account::services::toQString(
        request.account.empty() ? m_controller->getAccount().value()->name() : request.account);
    QStringList descriptors;
    if (!request.descriptor.empty()) {
        descriptors.append(account::services::toQString(request.descriptor));
    }
    m_asked_key = account::services::toQString(request.fingerprint).toLower();
    m_sign_req_id = keys->newRequest();
    updateButtons();
    keys->sign(m_sign_req_id, account::toPublic<plugin::Network>(m_controller->network()),
               account::services::toQString(request.psbt_v2_hex), descriptors, walletName,
               account::services::toQString(request.fingerprint));
}

void SpSigning::finalizeSigned() {
    const Account *workerAccount = &*m_controller->getAccount().value();
    auto *thread = QThread::create(
        [this, workerAccount, tx = account::services::toTemplate(*m_tx_template), psbt = m_psbt]() {
            auto result = workerAccount->finalize_psbt(tx, account::services::toSlice(psbt));
            emit signReady(result);
        });
    m_controller->startWorker(thread);
}

void SpSigning::pauseSigning(const QString &status) {
    disconnectSigner();
    m_sign_req_id = 0;
    m_paused = true;
    m_status_label->setText(status);
    m_status_label->setVisible(true);
    updateButtons();
}

auto SpSigning::mergeAnswer(const QByteArray &answer) -> QString {
    auto merged = m_controller->getAccount().value()->merge_signed(
        account::services::toTemplate(*m_tx_template), account::services::toSlice(m_psbt),
        account::services::toSlice(answer));
    if (!merged.is_ok) {
        return account::services::toQString(merged.error);
    }
    auto psbt = account::services::toBytes(merged.psbt);
    if (psbt == m_psbt) {
        return TR("send-no-new-signature");
    }
    m_psbt = psbt;
    return {};
}

void SpSigning::failSigning(const QString &error) {
    if (m_several) {
        pauseSigning(TR("send-signatures-left"));
    } else {
        dropTransaction();
    }
    AppController::execModal(new catalog::MessageModal(TR("send-signing-failed"), error));
}

void SpSigning::disconnectSigner() const {
    if (auto *keys = Host::get()->keys(SpModule::get()); keys != nullptr) {
        disconnect(keys, &IKeys::signed_, this, &SpSigning::onSignerSigned);
        disconnect(keys, &IKeys::error, this, &SpSigning::onSignerError);
        disconnect(keys, &IKeys::cancelled, this, &SpSigning::onSignerCancelled);
    }
}

void SpSigning::updateButtons() {
    bool isSigned = !m_signed_tx_hex.isEmpty();
    bool imported = !m_imported_psbt.isEmpty();
    bool signable = !m_tx_template.has_value() && m_tx.has_value();
    m_signed_pill->setVisible(isSigned);
    m_cancel_btn->setVisible(isSigned || imported || m_paused);
    m_sign_btn->setVisible(!isSigned);
    m_broadcast_btn->setVisible(isSigned);
    m_export_btn->setVisible(!isSigned);
    m_import_btn->setVisible(!isSigned && (!imported || m_paused));
    m_sign_btn->setEnabled(signable || m_paused);
    m_export_btn->setEnabled(signable || m_paused);
    m_import_btn->setEnabled(!m_tx_template.has_value() || m_paused);
}

auto SpSigning::unsignedPsbt() -> std::optional<QByteArray> {
    if (m_paused) {
        return m_psbt;
    }
    if (!m_imported_psbt.isEmpty()) {
        return m_imported_psbt;
    }
    if (!m_tx.has_value()) {
        return std::nullopt;
    }
    m_finalize_error.clear();
    return m_services.transaction->finalize(m_tx.value());
}

void SpSigning::restoreImported(const rust::Vec<SavedPsbtInput> &foreign) {
    auto *send =
        qobject_cast<account::view::Send *>(m_controller->screen("send").value_or(nullptr));
    if (send == nullptr || !m_tx.has_value()) {
        return;
    }
    QList<backend::Coin> inputs;
    for (const auto &coin : host::ask(m_services.blockchain, &backend::IBlockchain::coins)) {
        if (m_tx->inputs.contains(coin.outpoint)) {
            inputs.append(coin);
        }
    }
    for (const auto &input : foreign) {
        inputs.append(
            {.outpoint = account::services::toQString(input.outpoint), .amount = input.value});
    }
    send->restoreTransaction(*m_tx, inputs, QString());
}

void SpSigning::dropTransaction() {
    disconnectSigner();
    m_signed_tx_hex.clear();
    m_recipient_labels.clear();
    m_imported_psbt.clear();
    m_psbt.clear();
    m_tx_template = std::nullopt;
    m_several = false;
    m_paused = false;
    m_skipped_keys.clear();
    m_status_label->setVisible(false);
    m_sign_req_id = 0;
    m_broadcast_req = 0;
    updateButtons();
    emit lockedChanged(false);
}

// ===== Slots =====

void SpSigning::onSignClicked() {
    qDebug() << "SpSigning::onSignClicked()";
    if (m_paused) {
        showSignerStep();
        return;
    }
    if (m_tx_template.has_value()) {
        return;
    }
    if (!m_tx.has_value()) {
        AppController::execModal(
            new catalog::MessageModal(TR("common-error"), TR("send-invalid-transaction-template")));
        return;
    }

    // The imported PSBT, or the crafted transaction finalized on the main thread: pure
    // computation. Its reason, on failure, comes as error() during the call.
    auto psbt = unsignedPsbt();
    if (!psbt.has_value()) {
        AppController::execModal(
            new catalog::MessageModal(TR("send-prepare-failed"), failureText(m_finalize_error)));
        return;
    }

    auto &account = m_controller->getAccount();
    if (!account.has_value()) {
        AppController::execModal(
            new catalog::MessageModal(TR("common-error"), TR("send-no-account-loaded")));
        return;
    }

    // Kept for validation, signing and logging
    m_psbt = *psbt;
    m_tx_template = m_tx;
    updateButtons();
    emit lockedChanged(true);

    // Run PSBT validation on background thread before showing confirm modal
    const Account *workerAccount = &*account.value();
    auto *thread = QThread::create([this, workerAccount, psbt = m_psbt]() {
        auto result = workerAccount->validate_unsigned_psbt(account::services::toSlice(psbt));
        emit validationReady(result);
    });
    m_controller->startWorker(thread);
}

void SpSigning::onBroadcastClicked() {
    m_broadcast_btn->setEnabled(false);
    m_cancel_btn->setEnabled(false);
    m_status_label->setText(TR("confirm-send-broadcasting"));
    m_status_label->setVisible(true);
    m_broadcast_req = account::nextRequestId();
    // Registered before the request: the answer may come during the call.
    host::request(m_services.blockchain, &backend::IBlockchain::broadcast, m_broadcast_req,
                  QByteArray::fromHex(m_signed_tx_hex.toLatin1()));
}

void SpSigning::onCancelClicked() {
    if (!m_signed_tx_hex.isEmpty() || !m_imported_psbt.isEmpty() || m_paused) {
        dropTransaction();
    }
}

void SpSigning::onExportClicked() {
    auto psbt = unsignedPsbt();
    if (!psbt.has_value()) {
        AppController::execModal(
            new catalog::MessageModal(TR("send-prepare-failed"), failureText(m_finalize_error)));
        return;
    }
    auto exported = ::export_psbt(account::services::toSlice(*psbt));
    if (!exported.is_ok) {
        AppController::execModal(new catalog::MessageModal(
            TR("common-error"), account::services::toQString(exported.error)));
        return;
    }
    AppController::execModal(new account::ExportPsbt(account::services::toQString(exported.base64),
                                                     account::services::toQString(exported.txid)));
}

void SpSigning::onImportClicked() {
    auto *modal = new account::ImportPsbt;
    m_import = modal;
    connect(modal, &account::ImportPsbt::textChosen, this, &SpSigning::onImportText,
            qontrol::UNIQUE);
    AppController::execModal(modal);
}

void SpSigning::onImportText(const QByteArray &text) {
    if (m_import == nullptr) {
        return;
    }
    auto &wallet = m_controller->getAccount();
    if (!wallet.has_value()) {
        m_import->showError(TR("send-no-account-loaded"));
        return;
    }
    if (m_paused) {
        auto error = mergeAnswer(text);
        if (!error.isEmpty()) {
            m_import->showError(error);
            return;
        }
        m_import->accept();
        showSignerStep();
        return;
    }
    auto result = wallet.value()->import_psbt(account::services::toSlice(text));
    if (!result.is_ok) {
        m_import->showError(account::services::toQString(result.error));
        return;
    }
    m_imported_psbt = account::services::toBytes(result.psbt);
    m_tx = account::services::fromTemplate(result.tx_template);
    restoreImported(result.foreign_inputs);
    updateButtons();
    emit lockedChanged(true);
    // Done: the transaction shows in Send.
    m_import->accept();
}

void SpSigning::onValidationResult(PsbtValidation result) {
    qDebug() << "SpSigning::onValidationResult() is_ok:" << result.is_ok
             << "is_valid:" << result.is_valid;

    if (m_psbt.isEmpty() || !m_tx_template.has_value()) {
        return;
    }

    if (!result.is_ok) {
        // Connection/protocol error: warn but don't block
        auto error = QString::fromStdString(std::string(result.error.c_str()));
        auto text = mapBackendErrorSummary(::validation_error_kind(result)) + "\n\n" +
                    formatBackendErrorDetails(error);
        AppController::execModal(new catalog::MessageModal(TR("send-validation-error"), text));
        // Fall through and let the user confirm the transaction anyway
    } else if (result.spent_input_count > 0) {
        // Spent inputs: block the transaction
        auto issues = QString::fromStdString(std::string(result.issues.c_str()));
        AppController::execModal(new catalog::MessageModal(
            TR("common-error"), TR("send-inputs-already-spent").arg(issues)));
        dropTransaction();
        return;
    } else if (result.reused_output_count > 0) {
        // Address reuse: warn and ask user via accept/reject modal
        if (!showReuseWarning(result)) {
            dropTransaction();
            return;
        }
    }

    if (m_psbt.isEmpty() || !m_tx_template.has_value()) {
        return;
    }

    showSignerStep();
}

void SpSigning::onSignerSigned(ReqId req_id, const QString &psbt_v2_hex) {
    if (m_sign_req_id == 0 || req_id != m_sign_req_id) {
        return;
    }

    if (!m_controller->getAccount().has_value()) {
        dropTransaction();
        return;
    }
    auto answer = QByteArray::fromHex(psbt_v2_hex.toLatin1());
    if (!m_several) {
        m_psbt = answer;
        finalizeSigned();
        return;
    }
    m_sign_req_id = 0;
    auto error = mergeAnswer(answer);
    if (!error.isEmpty()) {
        m_skipped_keys.append(m_asked_key);
        failSigning(error);
        return;
    }
    m_skipped_keys.removeAll(m_asked_key);
    showSignerStep();
}

void SpSigning::onSignerError(std::optional<ReqId> req_id, const QString &message) {
    if (m_sign_req_id == 0 || !req_id.has_value() || req_id.value() != m_sign_req_id) {
        return;
    }

    disconnectSigner();
    m_skipped_keys.append(m_asked_key);
    failSigning(message);
}

void SpSigning::onSignerCancelled(ReqId req_id) {
    if (m_sign_req_id == 0 || req_id != m_sign_req_id) {
        return;
    }
    if (m_several) {
        m_skipped_keys.append(m_asked_key);
        pauseSigning(TR("send-signatures-left"));
        return;
    }
    dropTransaction();
}

void SpSigning::onSignResult(TxResult result) {
    qDebug() << "SpSigning::onSignResult() ok:" << result.is_ok;
    disconnectSigner();

    if (!result.is_ok) {
        failSigning(QString::fromStdString(std::string(result.error.c_str())));
        return;
    }

    m_signed_tx_hex = QString::fromStdString(std::string(result.value.c_str()));
    auto &wallet = m_controller->getAccount();
    if (wallet.has_value() && m_tx_template.has_value()) {
        for (const auto &label : wallet.value()->recipient_labels(
                 account::services::toTemplate(*m_tx_template), account::services::toSlice(m_psbt),
                 rust::Str(result.value))) {
            m_recipient_labels.append(account::services::toLabel(label));
        }
    }
    m_psbt.clear();
    m_sign_req_id = 0;
    m_broadcast_btn->setEnabled(true);
    m_cancel_btn->setEnabled(true);
    updateButtons();
}

void SpSigning::onBroadcastFinished(backend::RequestId request_id,
                                    const backend::BroadcastResult &result) {
    if (request_id == 0 || request_id != m_broadcast_req) {
        return;
    }
    for (const auto &warning : result.warnings) {
        qWarning() << "SpSigning: broadcast" << result.txid << warning;
    }
    // Only an accepted transaction is sent; a rejected or unknown fate is a failure.
    finishBroadcast(result.outcome == backend::BroadcastOutcome::Accepted ? QString()
                                                                          : result.error);
}

void SpSigning::onBroadcastError(backend::RequestId request_id, const QString &message) {
    if (request_id == 0 || request_id != m_broadcast_req) {
        return;
    }
    finishBroadcast(message);
}

void SpSigning::onTransactionError(backend::RequestId request_id, const QString &message) {
    if (request_id == 0) {
        m_finalize_error = message;
    }
}

void SpSigning::onLabelError(backend::RequestId request_id, const QString &message) {
    if (m_label_requests.remove(request_id)) {
        qWarning() << "SpSigning: a recipient's description is not saved:" << message;
    }
}

auto SpSigning::failureText(const QString &reason) -> QString {
    auto summary = operationFailedSummary();
    return reason.isEmpty() ? summary
                            : summary + QStringLiteral("\n\n") + formatBackendErrorDetails(reason);
}

void SpSigning::saveRecipientLabels() {
    m_label_requests.clear();
    for (const auto &label : m_recipient_labels) {
        auto request = account::nextRequestId();
        m_label_requests.insert(request);
        host::request(m_services.labels, &backend::ILabels::setLabel, request, label.key,
                      label.text);
    }
}

void SpSigning::finishBroadcast(const QString &error) {
    qDebug() << "SpSigning::finishBroadcast() error:" << error;
    m_broadcast_req = 0;
    m_status_label->setVisible(false);
    m_broadcast_btn->setEnabled(true);
    m_cancel_btn->setEnabled(true);
    bool accepted = error.isEmpty();

    if (!accepted && m_tx_template.has_value() && !m_signed_tx_hex.isEmpty()) {
        auto &wallet = m_controller->getAccount();
        if (wallet.has_value()) {
            wallet.value()->log_failed_broadcast(account::services::toTemplate(*m_tx_template),
                                                 m_signed_tx_hex.toStdString());
        }
    }

    if (accepted) {
        saveRecipientLabels();
    }
    dropTransaction();

    if (accepted) {
        // Before the modal: Send must not show the payment again behind it.
        emit sent();
        AppController::execModal(new catalog::MessageModal(
            TR("send-sent-title"), TR("send-sent-message"), catalog::MessageModal::Tone::Success));
    } else {
        AppController::execModal(
            new catalog::MessageModal(TR("common-error"), TR("confirm-send-failed").arg(error)));
    }

    // Refresh coin state
    m_controller->pollCoins();
}
