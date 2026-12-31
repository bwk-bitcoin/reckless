#pragma once

#include "catalog/containers/Modal.h"

#include <QEvent>
#include <QString>
#include <cstdint>
#include <reckless.h>

namespace catalog {
class Button;
class Label;
class ModalActions;
class ModalStatus;
class Notice;
} // namespace catalog

namespace account::view {

// Tells that the saved state of the account `name` can no longer be read, and offers to
// recreate it: recreateRequested() asks for it, onRecreated() answers. Closes once
// recreated, unless something was left out, which it tells.
class RecreateAccount final : public catalog::Modal {
    Q_OBJECT

public:
    explicit RecreateAccount(const QString &name);

signals:
    void recreateRequested();

public slots:
    void onNextClicked();
    void onRecreated(const AccountRecreation &result);

protected:
    enum class View : std::uint8_t { Offer, Busy, Done };

    void init();
    void doConnect();
    void view();
    void changeEvent(QEvent *event) override;
    void retranslateUi();

    // Offer view
    void initOffer();
    void connectOffer();
    auto viewOffer() -> QWidget *;
    void showOffer();
    void hideOffer();

    // Busy view
    void initBusy();
    auto viewBusy() -> QWidget *;
    void showBusy();
    void hideBusy();

    // Done view
    void initDone();
    void connectDone();
    auto viewDone() -> QWidget *;
    void showDone(const AccountRecreation &result);
    void hideDone();

private:
    QString m_name;
    View m_view = View::Offer;

    QWidget *m_offer = nullptr;
    catalog::Label *m_offer_text = nullptr;
    catalog::Notice *m_offer_error = nullptr;
    catalog::Button *m_close = nullptr;
    catalog::Button *m_recreate = nullptr;
    catalog::ModalActions *m_offer_actions = nullptr;

    catalog::ModalStatus *m_busy = nullptr;

    QWidget *m_done = nullptr;
    catalog::Notice *m_done_notice = nullptr;
    catalog::Notice *m_labels_notice = nullptr;
    catalog::Notice *m_psbts_notice = nullptr;
    catalog::Button *m_done_button = nullptr;
    catalog::ModalActions *m_done_actions = nullptr;
};

} // namespace account::view
