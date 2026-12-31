#include "SignModal.h"
#include "account/InterfaceEnums.h"
#include "account/RequestId.h"

#include "AppController.h"
#include "catalog/Button.h"
#include "catalog/ClearRows.h"
#include "catalog/SelectRow.h"
#include "catalog/Variants.h"
#include "catalog/containers/ModalActions.h"
#include "catalog/display/Badge.h"
#include "catalog/display/Label.h"
#include "catalog/display/RouteIcons.h"
#include "catalog/display/WizardSteps.h"
#include "catalog/feedback/Notice.h"
#include "host/PluginGuard.h"
#include "i18n/Tr.h"
#include "interfaces/backend/blockchain.h"
#include "interfaces/host.h"
#include "interfaces/keys.h"
#include "interfaces/signer.h"
#include "modules/keys/DeviceName.h"
#include "modules/keys/KeysModule.h"
#include "modules/multikey/MusigAccountController.h"
#include "modules/multikey/MusigModule.h"
#include "theme/Palette.h"

#include <QByteArray>
#include <QDebug>
#include <QDialog>
#include <QEvent>
#include <QHash>
#include <QPushButton>
#include <QSet>
#include <QThread>
#include <Qontrol>
#include <algorithm>
#include <common.h>
#include <initializer_list>
#include <memory>
#include <utility>

namespace musig {

namespace {

const char *const K_FINGERPRINT = "fingerprint";
const char *const K_WALLET = "wallet";

auto toQString(const rust::String &value) -> QString {
    return QString::fromUtf8(value.data(), static_cast<qsizetype>(value.size()));
}

// A key's row: its route icon, its alias (its fingerprint when it has none), the
// fingerprint under it, and `pill`.
auto keyRow(const KeyEntry &entry, const QString &fingerprint, catalog::Badge *pill)
    -> catalog::SelectRow * {
    auto *row = new catalog::SelectRow;
    row->setIcon(catalog::routeIcon(*account::toBridge(entry.route)));
    row->setTitle(entry.alias.isEmpty() ? fingerprint : entry.alias);
    row->setSub(fingerprint);
    row->setStatus(pill);
    row->setChevron(false);
    row->setClickable(false);
    row->setProperty(K_FINGERPRINT, fingerprint);
    return row;
}

// A row that cannot sign, greyed out, the reason on its row just left of its pill.
void greyRow(catalog::SelectRow *row, const QString &why) {
    row->setEnabled(false);
    row->setNote(why);
}

// Whether a wallet of the transaction at `own` and `external` is at one of `rounds`.
auto anyAt(const MusigRoundStatus &own, const QList<MusigExternalWallet> &external,
           std::initializer_list<MusigRound> rounds) -> bool {
    auto at = [&rounds](const MusigRoundStatus &status) {
        return std::ranges::find(rounds, status.round) != rounds.end();
    };
    return at(own) || std::ranges::any_of(external, at, &MusigExternalWallet::round);
}

auto waitsForPreimage(const QList<MusigExternalWallet> &external) -> bool {
    auto waits = [](const MusigExternalWallet &wallet) {
        return !std::ranges::all_of(wallet.preimages, &MusigPreimage::known);
    };
    return std::ranges::any_of(external, waits);
}

} // namespace

ConfirmSigningReset::ConfirmSigningReset() {
    init();
    doConnect();
    view();
}

void ConfirmSigningReset::init() {
    m_message_label = new catalog::Label;
    m_message_label->setWordWrap(true);
    m_confirm_btn = catalog::btnConfirmResetSigning();
    m_cancel_btn = catalog::btnCancel();
    m_actions = new catalog::ModalActions;
    m_actions->addAction(m_cancel_btn);
    m_actions->addAction(m_confirm_btn);
}

void ConfirmSigningReset::doConnect() {
    connect(m_confirm_btn, &QPushButton::clicked, this, &ConfirmSigningReset::onConfirmClicked,
            qontrol::UNIQUE);
    connect(m_cancel_btn, &QPushButton::clicked, this, &QDialog::reject, qontrol::UNIQUE);
}

void ConfirmSigningReset::view() {
    setBody(m_message_label);
    setFooter(m_actions);
    retranslateUi();
}

void ConfirmSigningReset::changeEvent(QEvent *event) {
    if (event->type() == QEvent::LanguageChange) {
        retranslateUi();
    }
    catalog::Modal::changeEvent(event);
}

void ConfirmSigningReset::retranslateUi() {
    setWindowTitle(TR("psbt-reset-title"));
    m_message_label->setText(TR("psbt-reset-message"));
    m_cancel_btn->setText(TR("common-cancel"));
    m_confirm_btn->setText(TR("psbt-reset-confirm"));
}

void ConfirmSigningReset::onConfirmClicked() {
    emit confirmed();
    accept();
}

SignModal::SignModal(MusigAccountController *controller, backend::IBlockchain *blockchain,
                     QString path_name)
    : m_controller(controller),
      m_blockchain(blockchain),
      m_path_name(std::move(path_name)) {
    // Reopened past its nonces, the session goes on with the partial signatures.
    auto status = m_controller->roundStatus();
    const auto &external = m_controller->externalWallets();
    m_partial = !anyAt(status, external, {MusigRound::Nonces}) &&
                anyAt(status, external, {MusigRound::PartialSigs, MusigRound::Ready});
    init();
    doConnect();
    view();
}

void SignModal::init() {
    m_steps =
        new catalog::WizardSteps({TR("musig-sign-step-nonces"), TR("musig-sign-step-partial")});
    m_notice = new catalog::Notice;
    m_notice->setVisible(false);
    m_save_warning_label = new catalog::Label(catalog::LabelRole::Caption);
    m_save_warning_label->setWordWrap(true);
    onSaveWarningChanged(m_controller->saveWarning());
    m_path_label = new catalog::Label(catalog::LabelRole::Subheading);
    m_path_label->setTextFormat(Qt::PlainText);
    m_path_label->setWordWrap(true);
    m_path_label->setVisible(!m_path_name.isEmpty());
    m_lead = new catalog::Label(catalog::LabelRole::Body);
    m_lead->setWordWrap(true);
    m_rows = new qontrol::Column;
    m_rows->spacing(resolve(Spacing::XS));
    m_continue_btn = catalog::btnContinue();
    m_broadcast_btn = catalog::btnBroadcast();
    m_retry_btn = catalog::btnResetSigning();
    m_retry_btn->setVisible(false);
    m_actions = new catalog::ModalActions;
    m_actions->setBack(catalog::ModalActions::Back::None);
    m_actions->addAction(m_continue_btn);
    m_actions->addAction(m_broadcast_btn);
    m_actions->addLeadingAction(m_retry_btn);
}

void SignModal::doConnect() {
    connect(m_controller, &MusigAccountController::signingPlanReady, this, &SignModal::onPlanReady,
            qontrol::UNIQUE);
    connect(m_controller, &MusigAccountController::signingReset, this, &SignModal::onSigningReset,
            qontrol::UNIQUE);
    connect(m_controller, &MusigAccountController::saveWarningChanged, this,
            &SignModal::onSaveWarningChanged, qontrol::UNIQUE);
    connect(m_controller, &QObject::destroyed, this, &QDialog::reject, qontrol::UNIQUE);
    connect(Host::get()->events(), &HostEvents::instanceRegistered, this,
            &SignModal::onDevicesChanged, qontrol::UNIQUE);
    connect(Host::get()->events(), &HostEvents::instanceRemoved, this, &SignModal::onDevicesChanged,
            qontrol::UNIQUE);
    connect(m_continue_btn, &QPushButton::clicked, this, &SignModal::onContinueClicked,
            qontrol::UNIQUE);
    connect(m_broadcast_btn, &QPushButton::clicked, this, &SignModal::onBroadcastClicked,
            qontrol::UNIQUE);
    connect(m_retry_btn, &QPushButton::clicked, this, &SignModal::onRetryClicked, qontrol::UNIQUE);
    connect(m_controller, &MusigAccountController::roundChanged, this, &SignModal::onRoundChanged,
            qontrol::UNIQUE);
    connect(m_controller, &MusigAccountController::transactionReady, this,
            &SignModal::onTransactionReady, qontrol::UNIQUE);
    connect(m_controller, &MusigAccountController::signingFailed, this, &SignModal::onSigningFailed,
            qontrol::UNIQUE);
    connect(m_controller, &MusigAccountController::finalizeFailed, this,
            &SignModal::onFinalizeFailed, qontrol::UNIQUE);
    connect(m_blockchain.data(), &backend::IBlockchain::broadcastFinished, this,
            &SignModal::onBroadcastFinished, qontrol::UNIQUE);
    connect(m_blockchain.data(), &backend::IService::error, this, &SignModal::onBroadcastError,
            qontrol::UNIQUE);
    // The account closing takes its services with it.
    connect(m_blockchain.data(), &QObject::destroyed, this, &QDialog::reject, qontrol::UNIQUE);
}

void SignModal::view() {
    setWidth(ModalWidth::Wizard);
    setWizardHeight(true);
    setHeader(m_steps);
    setWideBody((new qontrol::Column)
                    ->spacing(resolve(Spacing::S))
                    ->push(m_notice)
                    ->push(m_save_warning_label)
                    ->push(m_path_label)
                    ->push(m_lead)
                    ->push(m_rows)
                    ->pushSpacer());
    setFooter(m_actions);
    retranslateUi();
}

void SignModal::changeEvent(QEvent *event) {
    if (event->type() == QEvent::LanguageChange) {
        retranslateUi();
    }
    catalog::Modal::changeEvent(event);
}

void SignModal::retranslateUi() {
    setWindowTitle(TR("musig-sign-title"));
    m_path_label->setText(TR("musig-review-path").arg(TR("musig-send-spend-path"), m_path_name));
    m_continue_btn->setText(TR("btn-continue"));
    m_broadcast_btn->setText(TR("common-broadcast"));
    m_retry_btn->setText(TR("psbt-reset"));
    m_notice->setTitle(failureTitle());
    refresh();
}

void SignModal::refresh() {
    requestPlan();
    render(m_controller->roundStatus());
}

void SignModal::requestPlan() {
    if (!m_controller->finalizedTx().isEmpty()) {
        return;
    }
    m_plan_ready = false;
    if (m_plan_loading) {
        m_plan_dirty = true;
        return;
    }
    m_plan_loading = true;
    m_plan_dirty = false;
    m_plan_psbt = m_controller->psbtInFlight();
    m_plan = std::make_shared<SigningPlan>();
    m_plan_req_id = m_controller->requestSigningPlan();
    if (m_plan_req_id == 0) {
        m_plan_loading = false;
    }
}

void SignModal::render(const MusigRoundStatus &status) {
    // clear() also resets the layout spacing.
    catalog::clearRows(m_rows);
    m_rows->spacing(resolve(Spacing::XS));
    if (!refreshKeys()) {
        return;
    }
    if (!m_controller->finalizedTx().isEmpty()) {
        renderFinalized();
        return;
    }
    m_retry_btn->setVisible(m_controller->noncesAllocated() || m_controller->restartPending());
    m_retry_btn->setEnabled(!m_controller->isRestarting() && m_controller->signingKeys().isEmpty());
    if (m_controller->restartPending() && !m_controller->isRestarting() &&
        m_failure == Failure::None) {
        showFailure(Failure::SessionLost, TR("psbt-session-restart-needed"));
    }
    if (!status.is_ok) {
        showFailure(Failure::Sign, toQString(status.error));
        m_continue_btn->setVisible(false);
        m_broadcast_btn->setEnabled(false);
        return;
    }
    if (!m_plan_ready) {
        m_lead->setText(TR("pill-checking"));
        m_continue_btn->setEnabled(false);
        m_broadcast_btn->setEnabled(false);
        return;
    }
    const auto &external = m_controller->externalWallets();
    // Keys that sign on their own do it once, with no MuSig2 rounds.
    bool single =
        !anyAt(status, external, {MusigRound::Nonces, MusigRound::PartialSigs, MusigRound::Ready});
    bool partial = single || m_partial;
    m_steps->setVisible(!single);
    m_steps->setCurrent(partial ? 1 : 0);
    if (single) {
        m_lead->setText(m_controller->signaturesRequired() > 1 || !external.isEmpty()
                            ? TR("musig-sign-lead-several")
                            : TR("musig-sign-lead-single"));
    } else {
        m_lead->setText(partial ? TR("musig-sign-lead-partial") : TR("musig-sign-lead-nonce"));
    }

    Progress progress;
    // A wallet that signs with no MuSig2 has nothing to do on the nonce step.
    if (partial || status.round != MusigRound::NotMusig) {
        pushWalletName(0);
        pushRows(signerRows(0, status, partial, progress));
        pushRows(otherRows(m_controller->spendSigners()));
    }
    bool elsewhere = false;
    for (int i = 0; i < external.size(); ++i) {
        if (external[i].signers.empty()) {
            elsewhere = true;
            continue;
        }
        if (!partial && external[i].round.round == MusigRound::NotMusig) {
            continue;
        }
        pushWalletName(i + 1);
        pushRows(signerRows(i + 1, external[i].round, partial, progress));
    }
    pushRows(strangerRows());

    QString reason;
    if (progress.device_signing) {
        reason = TR("musig-sign-reason-on-device");
    } else if (progress.hot_signing) {
        reason = TR("musig-sign-reason-signing");
    } else if (progress.left == 1) {
        reason = TR("musig-sign-reason-one");
    } else if (progress.left > 1) {
        reason = TR("musig-sign-reason").arg(progress.left);
    } else if (elsewhere && partial) {
        reason = TR("musig-sign-reason-elsewhere");
    } else if (partial && waitsForPreimage(external)) {
        reason = TR("sign-preimage-left");
    }
    m_actions->setReason(reason);
    auto busy = m_controller->signingKeys();
    bool idle = busy.isEmpty() && m_plan->is_ok && !m_controller->restartPending() &&
                !m_controller->isRestarting();
    m_continue_btn->setVisible(!partial);
    m_continue_btn->setEnabled(idle && progress.left == 0);
    m_broadcast_btn->setVisible(partial);
    // Broadcast opens once the transaction is finalized.
    m_broadcast_btn->setEnabled(false);
}

// ===== Rows =====

auto SignModal::planOf(int wallet) const -> const SigningPlan & {
    static const SigningPlan none{};
    if (wallet == 0) {
        return *m_plan;
    }
    return wallet <= m_external_plans.size() ? m_external_plans[wallet - 1] : none;
}

void SignModal::pushRows(const QList<catalog::SelectRow *> &rows) {
    for (auto *row : rows) {
        m_rows->push(row);
        row->show();
    }
}

void SignModal::pushWalletName(int wallet) {
    if (m_controller->externalWallets().isEmpty()) {
        return;
    }
    auto *label = new catalog::Label(catalog::LabelRole::Subheading);
    label->setTextFormat(Qt::PlainText);
    label->setText(m_controller->walletName(wallet));
    m_rows->push(label);
    label->show();
}

auto SignModal::shownSigners(int wallet, const MusigRoundStatus &status, bool partial) const
    -> QStringList {
    QStringList signers;
    if (!partial) {
        for (const auto &cosigner : status.cosigners) {
            signers.append(toQString(cosigner.fingerprint));
        }
        return signers;
    }
    if (wallet == 0) {
        return m_controller->spendSigners();
    }
    for (const auto &fingerprint : m_controller->externalWallets()[wallet - 1].signers) {
        signers.append(toQString(fingerprint));
    }
    return signers;
}

auto SignModal::signedKeys(int wallet) const -> QSet<QString> {
    QSet<QString> keys;
    if (wallet == 0) {
        for (const auto &fingerprint : m_controller->signersDone()) {
            keys.insert(fingerprint.toLower());
        }
        return keys;
    }
    for (const auto &fingerprint : m_controller->externalWallets()[wallet - 1].signers_done) {
        keys.insert(toQString(fingerprint).toLower());
    }
    return keys;
}

auto SignModal::signerRows(int wallet, const MusigRoundStatus &status, bool partial,
                           Progress &progress) -> QList<catalog::SelectRow *> {
    const auto &plan = planOf(wallet);
    auto entries = keyEntries();
    QHash<QString, SigningCandidate> candidates;
    if (plan.is_ok) {
        for (const auto &candidate : plan.candidates) {
            auto fingerprint = toQString(candidate.fingerprint).toLower();
            auto entry = entries.value(fingerprint);
            candidates.insert(fingerprint, candidate);
            entry.can_sign = candidate.can_sign;
            if (candidate.route != KeyRouteKind::Unknown) {
                entry.route = account::toPublic<plugin::KeyRouteKind>(candidate.route);
            }
            entry.on_device =
                entry.on_device && entry.route == plugin::KeyRouteKind::Usb && entry.can_sign;
            entries.insert(fingerprint, entry);
        }
    }
    // The keys asked to sign now, for any wallet, each on its device (or in its window).
    auto busy = m_controller->signingKeys();
    auto signers = shownSigners(wallet, status, partial);
    auto done = signedKeys(wallet);
    QList<catalog::SelectRow *> ready;
    QList<catalog::SelectRow *> unusable;
    int left = 0;
    for (const auto &fingerprint : signers) {
        auto candidate = candidates.value(fingerprint.toLower());
        // Whether it gave its part of the step shown.
        bool in = partial ? done.contains(fingerprint.toLower()) : candidate.nonces_done;
        auto entry = entries.value(fingerprint.toLower());
        // On the nonce step a key whose session is already cached has nothing to do: it
        // counts as done.
        bool cached = !in && !partial && candidate.cache_ready && candidate.cache_supported;
        if (!in && !cached) {
            ++left;
        }
        bool signing = !in && m_controller->signsFor(fingerprint, wallet);
        if (signing && entry.route == plugin::KeyRouteKind::Hot) {
            progress.hot_signing = true;
        } else if (signing) {
            progress.device_signing = true;
        }
        // A signer still to sign that cannot: no connected device or route, or a MuSig2
        // round on a device that does not sign MuSig2. Greyed, its reason on its row.
        QString why;
        catalog::Badge *pill = nullptr;
        // The account's own plan that failed says nothing of a key: its error is the
        // notice's. That of another wallet has keys Reckless does not know.
        if (!in && (plan.is_ok || wallet > 0)) {
            auto unusableReason = candidates.contains(fingerprint.toLower())
                                      ? candidate.unusable
                                      : KeyUnusableReason::NotRegistered;
            switch (unusableReason) {
            case KeyUnusableReason::None:
                break;
            case KeyUnusableReason::DeviceNotConnected:
                why = TR("musig-sign-why-disconnected");
                pill = catalog::pillSignerDisconnected();
                break;
            case KeyUnusableReason::UnsupportedMusig:
                why = TR("musig-sign-why-unsupported");
                pill = catalog::pillSignerUnsupported();
                break;
            default:
                why = TR("musig-sign-why-no-route");
                pill = catalog::pillSignerNoRoute();
                break;
            }
        }
        bool usable = why.isEmpty();
        if (usable) {
            if (signing) {
                pill = entry.route == plugin::KeyRouteKind::Hot ? catalog::pillMusigSigning()
                                                                : catalog::pillMusigOnDevice();
            } else if (cached) {
                pill = catalog::pillMusigCached();
            } else if (!in) {
                pill = catalog::pillMusigNeeded();
            } else if (partial) {
                pill = catalog::pillSignerSigned();
            } else {
                pill = catalog::pillMusigNonceAdded();
            }
        }
        auto *row = keyRow(entry, fingerprint, pill);
        // Each key answers one request at a time; the others stay clickable meanwhile.
        row->setProperty(K_WALLET, wallet);
        row->setClickable(!in && usable && !busy.contains(fingerprint.toLower()) && !cached &&
                          plan.is_ok && !m_controller->restartPending() &&
                          !m_controller->isRestarting());
        if (!usable) {
            greyRow(row, why);
        }
        connect(row, &catalog::SelectRow::clicked, this, &SignModal::onCosignerClicked,
                qontrol::UNIQUE);
        (usable ? ready : unusable).append(row);
    }
    if (wallet == 0 && partial) {
        // Of a threshold's signers, only the signatures still missing count.
        left = std::max(0, m_controller->signaturesRequired() - m_controller->signaturesComplete());
    }
    progress.left += left;
    return ready + unusable;
}

// Finalized: the spend path's keys, each with the signature known to be in, then Broadcast.
void SignModal::renderFinalized() {
    auto signers = m_controller->spendSigners();
    const auto &external = m_controller->externalWallets();
    bool single = signers.size() == 1 || !external.isEmpty();
    // The finalized transaction does not tell which signers of a threshold signed.
    bool allSigned = m_controller->everySignerSigns();
    m_steps->setVisible(!single && allSigned);
    m_steps->setCurrent(1);
    m_lead->setText(TR("psbt-finalized"));
    auto entries = keyEntries();
    QList<catalog::SelectRow *> rows;
    for (const auto &fingerprint : signers) {
        auto *pill = allSigned ? catalog::pillSignerSigned() : nullptr;
        rows.append(keyRow(entries.value(fingerprint.toLower()), fingerprint, pill));
    }
    pushWalletName(0);
    pushRows(rows + otherRows(signers));
    for (int i = 0; i < external.size(); ++i) {
        if (external[i].signers.empty()) {
            continue;
        }
        pushWalletName(i + 1);
        for (const auto &signer : external[i].signers) {
            auto fingerprint = toQString(signer);
            pushRows({keyRow(entries.value(fingerprint.toLower()), fingerprint,
                             catalog::pillSignerSigned())});
        }
    }
    pushRows(strangerRows());
    // A finalized transaction is not reset.
    m_retry_btn->hide();
    m_continue_btn->hide();
    m_broadcast_btn->show();
    m_broadcast_btn->setEnabled(true);
    m_actions->setReason(QString());
}

auto SignModal::keyEntries() const -> QHash<QString, KeyEntry> {
    return m_key_entries;
}

auto SignModal::refreshKeys() -> bool {
    auto *keys = Host::get()->keys(MusigModule::get());
    auto result = keys != nullptr && m_controller->hasAccountMetadata()
                      ? keys->keys(account::toPublic<plugin::Network>(m_controller->network()))
                      : KeyListResult{.error = TR("musig-send-no-keys")};
    m_key_entries.clear();
    if (!result.is_ok) {
        catalog::clearRows(m_rows);
        showFailure(Failure::Sign, result.error);
        m_continue_btn->setEnabled(false);
        m_broadcast_btn->setEnabled(false);
        return false;
    }
    for (const auto &entry : result.entries) {
        m_key_entries.insert(entry.fingerprint.toLower(), entry);
    }
    m_controller->nameAbsentKeys(m_key_entries);
    return true;
}

auto SignModal::otherRows(const QStringList &signers) const -> QList<catalog::SelectRow *> {
    auto entries = keyEntries();
    QList<catalog::SelectRow *> rows;
    for (const auto &fingerprint : m_controller->cosignerFingerprints()) {
        if (signers.contains(fingerprint, Qt::CaseInsensitive)) {
            continue;
        }
        auto *row = keyRow(entries.value(fingerprint.toLower()), fingerprint,
                           catalog::pillSignerNotInPath());
        greyRow(row, TR("musig-sign-why-not-in-path"));
        rows.append(row);
    }
    return rows;
}

auto SignModal::strangerRows() const -> QList<catalog::SelectRow *> {
    auto entries = keyEntries();
    QList<catalog::SelectRow *> rows;
    auto wallet = m_controller->cosignerFingerprints();
    for (const auto &external : m_controller->externalWallets()) {
        for (const auto &fingerprint : external.signers) {
            wallet.append(toQString(fingerprint));
        }
    }
    for (const auto &device : Host::get()->signers()) {
        if (device.signer == nullptr) {
            continue;
        }
        auto fingerprint = host::ask(device.signer, &ISigner::fingerprint);
        if (fingerprint.isEmpty() || wallet.contains(fingerprint, Qt::CaseInsensitive)) {
            continue;
        }
        auto entry = entries.value(fingerprint.toLower());
        entry.route = plugin::KeyRouteKind::Usb;
        if (entry.alias.isEmpty()) {
            entry.alias = keys::deviceName(*device.signer);
        }
        auto *row = keyRow(entry, fingerprint, catalog::pillSignerNotInWallet());
        greyRow(row, TR("musig-sign-why-not-in-wallet"));
        rows.append(row);
    }
    return rows;
}

void SignModal::showFailure(Failure failure, const QString &text) {
    m_failure = failure;
    m_notice->setTone(failure == Failure::SessionLost ? catalog::Notice::Tone::Warning
                                                      : catalog::Notice::Tone::Error);
    m_notice->setTitle(failureTitle());
    m_notice->setText(text);
    m_notice->setVisible(true);
}

auto SignModal::onDevice(const QString &fingerprint) const -> bool {
    auto entries = keyEntries();
    return std::ranges::any_of(entries, [&fingerprint](const KeyEntry &entry) {
        return entry.on_device && entry.fingerprint.compare(fingerprint, Qt::CaseInsensitive) == 0;
    });
}

auto SignModal::failureTitle() const -> QString {
    switch (m_failure) {
    case Failure::SessionLost:
        return TR("musig-sign-session-lost-title");
    case Failure::Finalize:
        return TR("musig-send-finalize-failed");
    case Failure::None:
    case Failure::Sign:
        return {};
    }
    return {};
}

// ===== Slots =====

void SignModal::onPlanReady(uint64_t req_id, const SigningPlan &plan,
                            const QList<SigningPlan> &external) {
    if (req_id != m_plan_req_id) {
        return;
    }
    *m_plan = plan;
    m_external_plans = external;
    m_plan_loading = false;
    if (m_plan_dirty || m_plan_psbt != m_controller->psbtInFlight()) {
        refresh();
        return;
    }
    m_plan_ready = true;
    if (!m_plan->is_ok) {
        // An attempt waiting on its reset has no plan: render() says to reset it.
        if (!m_controller->restartPending()) {
            showFailure(Failure::Sign, toQString(m_plan->error));
        }
    } else if (!m_partial && everyPendingCached()) {
        // Every required signer holds a usable cached session: the nonce step has
        // nothing to prepare, and the display moves on without taking any session.
        m_partial = true;
    }
    render(m_controller->roundStatus());
}

// Whether every signer that still owes a contribution already holds a usable cached
// session. A signer that cannot sign at all keeps the nonce step on display.
auto SignModal::everyPendingCached() const -> bool {
    bool pending = false;
    for (int wallet = 0; wallet <= m_external_plans.size(); ++wallet) {
        for (const auto &candidate : planOf(wallet).candidates) {
            if (!candidate.can_sign || candidate.musig_done) {
                continue;
            }
            pending = true;
            if (!candidate.cache_ready) {
                return false;
            }
        }
    }
    return pending;
}

void SignModal::onDevicesChanged() {
    refresh();
}

void SignModal::onRetryClicked() {
    auto *confirmation = new ConfirmSigningReset;
    connect(confirmation, &ConfirmSigningReset::confirmed, this, &SignModal::onResetConfirmed,
            qontrol::UNIQUE);
    connect(m_controller, &QObject::destroyed, confirmation, &QDialog::reject, qontrol::UNIQUE);
    AppController::execModal(confirmation);
}

void SignModal::onResetConfirmed() {
    m_controller->restartRounds();
}

void SignModal::onSigningReset() {
    m_notice->setVisible(false);
    m_failure = Failure::None;
    m_partial = false;
    refresh();
}

void SignModal::onCosignerClicked() {
    if (!refreshKeys()) {
        return;
    }
    if (!m_plan_ready || !m_plan->is_ok || m_plan_psbt != m_controller->psbtInFlight() ||
        m_controller->restartPending()) {
        return;
    }
    auto fingerprint = sender()->property(K_FINGERPRINT).toString();
    auto wallet = sender()->property(K_WALLET).toInt();
    bool usable = false;
    bool cacheSupported = false;
    bool cacheReady = false;
    for (const auto &candidate : planOf(wallet).candidates) {
        if (toQString(candidate.fingerprint).compare(fingerprint, Qt::CaseInsensitive) == 0) {
            // The MuSig2 part of a key is not all it signs when the coins take several paths.
            bool in = m_partial ? signedKeys(wallet).contains(fingerprint.toLower())
                                : candidate.musig_done;
            usable = candidate.can_sign && !in;
            cacheSupported = candidate.cache_supported;
            cacheReady = candidate.cache_ready;
            break;
        }
    }
    if (!usable) {
        return;
    }
    m_notice->setVisible(false);
    // The nonce step only fills the cache: one session for this key, bound to no
    // transaction. A key whose device cannot prepare stays on transaction-bound
    // rounds, exactly as it always signed.
    if (!m_partial) {
        if (cacheSupported && cacheReady) {
            return;
        }
        if (cacheSupported) {
            m_controller->prepareNonces(fingerprint, wallet);
            refresh();
            return;
        }
    }
    // A key on its connected USB device signs in place, its row On Device while every
    // other key can be asked too; another route runs in its own window, over this one.
    if (onDevice(fingerprint)) {
        m_controller->signRoundOnDevice(fingerprint, wallet);
        refresh();
        return;
    }
    // Returns once the flow's window has closed, its answer delivered.
    m_controller->signRound(fingerprint, wallet);
    refresh();
}

void SignModal::onContinueClicked() {
    if (!refreshKeys()) {
        return;
    }
    m_partial = true;
    refresh();
}

void SignModal::onBroadcastClicked() {
    if (!refreshKeys()) {
        return;
    }
    auto transaction = QByteArray::fromHex(m_controller->finalizedTx().toLatin1());
    if (transaction.isEmpty() || m_blockchain == nullptr) {
        return;
    }
    m_broadcast_btn->setEnabled(false);
    m_broadcast_req = account::nextRequestId();
    // Registered before the request: the answer may come during the call.
    host::request(m_blockchain.data(), &backend::IBlockchain::broadcast, m_broadcast_req,
                  transaction);
}

void SignModal::onRoundChanged(const MusigRoundStatus &status) {
    // A single-key path has no rounds to say who signed: the key asked did.
    requestPlan();
    render(status);
}

// Finalized once every partial signature is in: Broadcast opens.
void SignModal::onTransactionReady([[maybe_unused]] const QString &tx_hex) {
    refresh();
}

void SignModal::onSigningFailed(const QString &message, plugin::SignError kind) {
    if (kind == plugin::SignError::MusigSession) {
        showFailure(Failure::SessionLost,
                    TR("psbt-session-restart-needed") + QStringLiteral("\n") + message);
    } else {
        showFailure(Failure::Sign, message);
    }
    refresh();
}

// Finalizing is pure computation over the PSBT: retrying gives the same error.
void SignModal::onFinalizeFailed(const QString &message) {
    showFailure(Failure::Finalize, message);
    refresh();
}

void SignModal::onBroadcastFinished(backend::RequestId request_id,
                                    const backend::BroadcastResult &result) {
    if (request_id == 0 || request_id != m_broadcast_req) {
        return;
    }
    m_broadcast_req = 0;
    for (const auto &warning : result.warnings) {
        qWarning() << "SignModal: broadcast" << result.txid << warning;
    }
    // Only an accepted transaction is sent; a rejected or unknown fate is a failure.
    if (result.outcome == backend::BroadcastOutcome::Accepted) {
        emit sent();
        accept();
        return;
    }
    // The reject reason of a transaction whose timelock is not met yet.
    if (result.error.contains(QStringLiteral("non-final")) ||
        result.error.contains(QStringLiteral("non-BIP68-final"))) {
        showFailure(Failure::Sign, TR("musig-sign-too-early"));
        refresh();
        return;
    }
    showFailure(Failure::Sign, TR("confirm-send-failed").arg(result.error));
    refresh();
}

void SignModal::onBroadcastError(backend::RequestId request_id, const QString &message) {
    if (request_id == 0 || request_id != m_broadcast_req) {
        return;
    }
    m_broadcast_req = 0;
    showFailure(Failure::Sign, TR("confirm-send-failed").arg(message));
    refresh();
}

void SignModal::onSaveWarningChanged(const QString &message) {
    m_save_warning_label->setText(TR("psbt-save-warning").arg(message));
    m_save_warning_label->setVisible(!message.isEmpty());
}

} // namespace musig
