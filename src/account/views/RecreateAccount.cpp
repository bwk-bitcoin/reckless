#include "account/views/RecreateAccount.h"

#include "catalog/Button.h"
#include "catalog/Variants.h"
#include "catalog/containers/ModalActions.h"
#include "catalog/display/Label.h"
#include "catalog/feedback/ModalStatus.h"
#include "catalog/feedback/Notice.h"
#include "i18n/Tr.h"
#include "theme/Palette.h"

#include <QPushButton>
#include <Qontrol>
#include <common.h>

namespace account::view {

RecreateAccount::RecreateAccount(const QString &name) : m_name(name) {
    init();
    doConnect();
    view();
}

void RecreateAccount::init() {
    initOffer();
    initBusy();
    initDone();
}

void RecreateAccount::doConnect() {
    connectOffer();
    connectDone();
}

void RecreateAccount::view() {
    m_offer = viewOffer();
    viewBusy();
    m_done = viewDone();
    hideBusy();
    hideDone();
    retranslateUi();
    showOffer();
}

void RecreateAccount::changeEvent(QEvent *event) {
    if (event->type() == QEvent::LanguageChange) {
        retranslateUi();
    }
    catalog::Modal::changeEvent(event);
}

void RecreateAccount::retranslateUi() {
    setWindowTitle(TR("account-load-failed-title"));
    m_offer_text->setText(TR("recreate-text").arg(m_name));
    m_busy->setTitle(TR("recreate-busy"));
    m_done_notice->setText(TR("recreate-done"));
    m_labels_notice->setText(TR("recreate-labels-lost"));
    m_psbts_notice->setText(TR("recreate-psbts-lost"));
}

// ===== Offer view =====

void RecreateAccount::initOffer() {
    m_offer_text = new catalog::Label(catalog::LabelRole::Body);
    m_offer_text->setTone(catalog::LabelTone::Secondary);
    m_offer_text->setWordWrap(true);
    m_offer_error = new catalog::Notice(catalog::Notice::Tone::Error);
    m_offer_error->setVisible(false);
    m_close = catalog::btnClose();
    m_recreate = catalog::btnRecreateAccount();
    m_offer_actions = new catalog::ModalActions;
    m_offer_actions->addAction(m_close);
    m_offer_actions->addAction(m_recreate);
}

void RecreateAccount::connectOffer() {
    connect(m_close, &QPushButton::clicked, this, &QDialog::reject, qontrol::UNIQUE);
    connect(m_recreate, &QPushButton::clicked, this, &RecreateAccount::onNextClicked,
            qontrol::UNIQUE);
}

auto RecreateAccount::viewOffer() -> QWidget * {
    return (new qontrol::Column)
        ->spacing(resolve(Spacing::M))
        ->push(m_offer_text)
        ->push(m_offer_error);
}

void RecreateAccount::showOffer() {
    m_view = View::Offer;
    setHeader(nullptr);
    setBody(m_offer);
    setFooter(m_offer_actions);
    setWidth(ModalWidth::M);
}

void RecreateAccount::hideOffer() {
    keep(m_offer);
    keep(m_offer_actions);
}

// ===== Busy view =====

void RecreateAccount::initBusy() {
    m_busy = new catalog::ModalStatus;
    m_busy->setSpinner();
    m_busy->setPadding(resolve(Spacing::L), resolve(Spacing::L));
}

auto RecreateAccount::viewBusy() -> QWidget * {
    return m_busy;
}

void RecreateAccount::showBusy() {
    m_view = View::Busy;
    setHeader(nullptr);
    setBody(m_busy);
    setFooter(nullptr);
    setWidth(ModalWidth::M);
}

void RecreateAccount::hideBusy() {
    keep(m_busy);
}

// ===== Done view =====

void RecreateAccount::initDone() {
    m_done_notice = new catalog::Notice(catalog::Notice::Tone::Success);
    m_labels_notice = new catalog::Notice(catalog::Notice::Tone::Warning);
    m_labels_notice->setVisible(false);
    m_psbts_notice = new catalog::Notice(catalog::Notice::Tone::Warning);
    m_psbts_notice->setVisible(false);
    m_done_button = catalog::btnDone();
    m_done_actions = new catalog::ModalActions;
    m_done_actions->addAction(m_done_button);
}

void RecreateAccount::connectDone() {
    connect(m_done_button, &QPushButton::clicked, this, &RecreateAccount::onNextClicked,
            qontrol::UNIQUE);
}

auto RecreateAccount::viewDone() -> QWidget * {
    return (new qontrol::Column)
        ->spacing(resolve(Spacing::M))
        ->push(m_done_notice)
        ->push(m_labels_notice)
        ->push(m_psbts_notice);
}

void RecreateAccount::showDone(const AccountRecreation &result) {
    m_view = View::Done;
    m_labels_notice->setVisible(result.labels_lost);
    m_psbts_notice->setVisible(result.psbts_lost);
    setHeader(nullptr);
    setBody(m_done);
    setFooter(m_done_actions);
    setWidth(ModalWidth::M);
}

void RecreateAccount::hideDone() {
    keep(m_done);
    keep(m_done_actions);
}

// ===== Slots =====

void RecreateAccount::onNextClicked() {
    switch (m_view) {
    case View::Offer:
        m_offer_error->setVisible(false);
        showBusy();
        emit recreateRequested();
        break;
    case View::Busy:
        break;
    case View::Done:
        accept();
        break;
    }
}

void RecreateAccount::onRecreated(const AccountRecreation &result) {
    if (!result.is_ok) {
        m_offer_error->setText(
            TR("recreate-failed")
                .arg(QString::fromUtf8(result.error.data(),
                                       static_cast<qsizetype>(result.error.size()))));
        m_offer_error->setVisible(true);
        showOffer();
        return;
    }
    if (result.labels_lost || result.psbts_lost) {
        showDone(result);
        return;
    }
    accept();
}

} // namespace account::view
