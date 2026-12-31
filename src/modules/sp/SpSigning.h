#pragma once

#include "account/SendSigning.h"
#include "account/Services.h"
#include "interfaces/backend/types.h"
#include "interfaces/types.h"

#include <QByteArray>
#include <QPointer>
#include <QString>
#include <QStringList>
#include <optional>
#include <reckless.h>

class AccountController;
class IKeys;

namespace account {
class ImportPsbt;
} // namespace account

namespace catalog {
class Button;
class Label;
} // namespace catalog

// The signing step of an sp account's Send: Sign finalizes the crafted transaction into
// a PSBT (ITransaction::finalize()) and has the keys module sign it at once, then
// Broadcast sends it (IBlockchain::broadcast()), or Cancel lets it go. Export, in the
// actions, hands that PSBT out as base64; Import, under them, takes one in, shown in Send
// as if crafted here, Sign signing it in place of the crafted one.
class SpSigning final : public account::SendSigning {
    Q_OBJECT

public:
    SpSigning(AccountController *controller, const account::Services &services);

    [[nodiscard]] auto actions() -> QWidget * override;
    [[nodiscard]] auto coinsWidget() -> QWidget * override;
    void setTransaction(const std::optional<backend::TransactionTemplate> &tx,
                        const QStringList &outpoints) override;
    [[nodiscard]] auto estimatesFee() const -> bool override;

signals:
    // Emitted from the worker threads; queued to the GUI thread receivers.
    void validationReady(PsbtValidation result);
    void signReady(TxResult result);

public slots:
    void onSignClicked();
    void onBroadcastClicked();
    void onCancelClicked();
    void onExportClicked();
    void onImportClicked();
    void onImportText(const QByteArray &text);
    void onValidationResult(PsbtValidation result);
    void onSignerSigned(ReqId req_id, const QString &psbt_v2_hex);
    void onSignerError(std::optional<ReqId> req_id, const QString &message);
    void onSignerCancelled(ReqId req_id);
    void onSignResult(TxResult result);
    void onBroadcastFinished(backend::RequestId request_id, const backend::BroadcastResult &result);
    void onBroadcastError(backend::RequestId request_id, const QString &message);
    void onLabelError(backend::RequestId request_id, const QString &message);
    // A finalize() failure gives its reason as error() of request 0.
    void onTransactionError(backend::RequestId request_id, const QString &message);

protected:
    void init();
    void doConnect();
    void view();
    // Warns about address reuse and asks to go on. false when the user cancelled
    // (the transaction is dropped).
    static auto showReuseWarning(PsbtValidation result) -> bool;
    // Has the keys module ask the next key for its shares or signatures, one after the
    // other, then finalizes. Stops with what is left when only keys Reckless has not remain.
    void showSignerStep();
    void requestSignature(IKeys *keys, const SpSignRequest &request);
    void finalizeSigned();
    // Keeps the shares and signatures got so far, when other wallets sign too: Sign goes on
    // with the keys left, Export and Import have the others sign elsewhere.
    // `status` says what is missing.
    void pauseSigning(const QString &status);
    // Adds the signatures of `answer` to the PSBT being signed. Its error, empty when done.
    auto mergeAnswer(const QByteArray &answer) -> QString;
    void failSigning(const QString &error);
    // Stops listening to the keys module once the signing request has its answer.
    void disconnectSigner() const;
    // Sign, Export and Import before signing, the signed pill, Cancel and Broadcast
    // after. Cancel also lets go of an imported PSBT, or of a paused transaction.
    void updateButtons();
    // The PSBT Sign would sign: the paused one, the imported one, else the crafted transaction
    // finalized (its reason, on failure, in m_finalize_error).
    auto unsignedPsbt() -> std::optional<QByteArray>;
    // Shows the imported transaction in Send, frozen, with its inputs of other wallets.
    void restoreImported(const rust::Vec<SavedPsbtInput> &foreign);
    // Lets go of the prepared or signed transaction, and Send of its payments.
    void dropTransaction();
    // A prepare failure as the user reads it: what failed, then why when known.
    [[nodiscard]] static auto failureText(const QString &reason) -> QString;
    void saveRecipientLabels();
    // The broadcast answered: `error` is empty once the network accepted it.
    void finishBroadcast(const QString &error);

private:
    AccountController *m_controller = nullptr;
    account::Services m_services;
    QWidget *m_actions = nullptr;
    QWidget *m_signed_pill = nullptr;
    catalog::Button *m_cancel_btn = nullptr;
    catalog::Button *m_sign_btn = nullptr;
    catalog::Button *m_broadcast_btn = nullptr;
    catalog::Button *m_export_btn = nullptr;
    catalog::Button *m_import_btn = nullptr;
    catalog::Label *m_status_label = nullptr;
    QPointer<account::ImportPsbt> m_import;
    // The PSBT imported and held, empty when none: m_tx is the transaction it states.
    QByteArray m_imported_psbt;
    // The transaction Send forms now.
    std::optional<backend::TransactionTemplate> m_tx = std::nullopt;
    // The transaction being signed or held signed, and its PSBTv2 with the signatures got so
    // far, until it is finalized.
    std::optional<backend::TransactionTemplate> m_tx_template = std::nullopt;
    QByteArray m_psbt;
    // Coins of other wallets are spent too.
    bool m_several = false;
    bool m_paused = false;
    // The key asked now, and those that did not sign when asked: asked again last.
    QString m_asked_key;
    QStringList m_skipped_keys;
    QString m_signed_tx_hex;
    // The descriptions given to its recipients, saved once it is broadcast.
    QList<backend::Label> m_recipient_labels;
    ReqId m_sign_req_id = 0;
    backend::RequestId m_broadcast_req = 0;
    QSet<backend::RequestId> m_label_requests;
    QString m_finalize_error;
};
