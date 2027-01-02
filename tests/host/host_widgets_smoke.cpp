// ws-plaude/silent#121: the host gives plugins Reckless's QR display, scan progress and
// step trail through the plugin interface (interfaces/widgets.h), made by Host and
// drawn in the live theme; #127 its confirmation modal (Host::createConfirmModal).
#include "catalog/Button.h"
#include "catalog/CopyButton.h"
#include "catalog/SelectRow.h"
#include "catalog/Table.h"
#include "catalog/containers/Card.h"
#include "catalog/containers/Modal.h"
#include "catalog/containers/ScrollArea.h"
#include "catalog/containers/Tabs.h"
#include "catalog/display/Badge.h"
#include "catalog/display/Label.h"
#include "catalog/display/WizardSteps.h"
#include "catalog/feedback/Notice.h"
#include "catalog/feedback/ProgressBar.h"
#include "catalog/feedback/ScanProgress.h"
#include "catalog/inputs/Checkbox.h"
#include "catalog/inputs/ComboBox.h"
#include "catalog/inputs/Input.h"
#include "interfaces/host.h"
#include "interfaces/widgets.h"
#include "qr/QrDisplay.h"
#include "theme/Theme.h"

#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QDialog>
#include <QElapsedTimer>
#include <QIcon>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QMouseEvent>
#include <QObject>
#include <QPlainTextEdit>
#include <QPointer>
#include <QProgressBar>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollArea>
#include <QTabWidget>
#include <QThread>
#include <QWidget>

#include <common.h>

#include <algorithm>
#include <memory>

namespace smoke {
namespace {

void require(bool condition, const char *message) {
    if (!condition) {
        qFatal("host widgets smoke: %s", message);
    }
}

void pump(int ms) {
    QElapsedTimer timer;
    timer.start();
    while (timer.elapsed() < ms) {
        QApplication::processEvents(QEventLoop::AllEvents, 20);
        QThread::msleep(5);
    }
}

auto hasLabel(QWidget *widget, const QString &text) -> bool {
    auto labels = widget->findChildren<QLabel *>();
    return std::ranges::any_of(labels,
                               [&text](const QLabel *label) { return label->text() == text; });
}

auto dots(QWidget *widget) -> int {
    int count = 0;
    for (auto *label : widget->findChildren<QLabel *>()) {
        count += label->property("class").toString() == QStringLiteral("wizard-dot") ? 1 : 0;
    }
    return count;
}

// What a plugin hears back from a confirmation modal, or a click on a row.
class ConfirmProbe : public QObject {
    Q_OBJECT

public:
    int confirmed = 0;
    int cancelled = 0;

public slots:

    void onAccepted() {
        ++confirmed;
    }

    void onRejected() {
        ++cancelled;
    }
};

auto button(QDialog *modal, const QString &text) -> catalog::Button * {
    for (auto *candidate : modal->findChildren<catalog::Button *>()) {
        if (candidate->text() == text && candidate->isVisible()) {
            return candidate;
        }
    }
    return nullptr;
}

// Opens a confirmation over `page` as a plugin does and checks it is Reckless's.
auto openConfirm(QWidget *page, ConfirmProbe &probe, bool destructive) -> QPointer<QDialog> {
    QPointer<QDialog> modal = Host::get()->createConfirmModal(
        page, {.title = QStringLiteral("Reset all results"),
               .message = QStringLiteral("Every saved result of the conformance run is deleted.\n"
                                         "<b>This cannot be undone.</b>"),
               .confirmLabel = QStringLiteral("Reset all results"),
               .destructive = destructive});
    require(modal != nullptr, "the host makes a confirmation modal");
    QObject::connect(modal, &QDialog::accepted, &probe, &ConfirmProbe::onAccepted);
    QObject::connect(modal, &QDialog::rejected, &probe, &ConfirmProbe::onRejected);
    modal->open();
    pump(100);
    require(modal->isVisible() && modal->parentWidget() == page->window() &&
                modal->windowModality() == Qt::WindowModal,
            "the modal opens window-modal over the plugin's window");
    require(qobject_cast<catalog::Modal *>(modal.data()) != nullptr,
            "the confirmation is Reckless's own catalog::Modal");
    require(modal->windowTitle() == QStringLiteral("Reset all results"),
            "the plugin's title is the modal's");
    auto labels = modal->findChildren<QLabel *>();
    require(std::ranges::any_of(labels,
                                [](const QLabel *label) {
                                    return label->textFormat() == Qt::PlainText &&
                                           label->text().contains(QStringLiteral("<b>"));
                                }),
            "the message shows as plain text, never as rich text");
    auto *cancel = button(modal, QStringLiteral("Cancel"));
    auto *confirm = button(modal, QStringLiteral("Reset all results"));
    require(cancel != nullptr && confirm != nullptr, "Cancel and the plugin's button show");
    require(confirm->role() ==
                (destructive ? catalog::ButtonRole::Destructive : catalog::ButtonRole::Primary),
            "a destructive confirmation has the red button, else the accent one");
    require(cancel->mapTo(modal, QPoint()).x() < confirm->mapTo(modal, QPoint()).x(),
            "Cancel sits before the confirm button, as in DisablePlugin");
    return modal;
}

void confirmModal() {
    auto page = std::make_unique<QWidget>();
    page->resize(800, 600);
    page->show();
    pump(50);
    // Confirm: accepted, once, and the modal is gone.
    {
        ConfirmProbe probe;
        auto modal = openConfirm(page.get(), probe, true);
        button(modal, QStringLiteral("Reset all results"))->click();
        pump(50);
        require(probe.confirmed == 1 && probe.cancelled == 0, "confirming answers confirmed");
        require(modal.isNull(), "a closed confirmation deletes itself");
    }
    // Cancel, Escape and the titlebar's close each answer cancelled.
    for (int way = 0; way < 3; ++way) {
        ConfirmProbe probe;
        auto modal = openConfirm(page.get(), probe, way == 1);
        if (way == 0) {
            button(modal, QStringLiteral("Cancel"))->click();
        } else if (way == 1) {
            QKeyEvent escape(QEvent::KeyPress, Qt::Key_Escape, Qt::NoModifier);
            QApplication::sendEvent(modal, &escape);
        } else {
            modal->close();
        }
        pump(50);
        require(probe.confirmed == 0 && probe.cancelled == 1,
                "Cancel, Escape and closing the window answer cancelled");
        require(modal.isNull(), "a cancelled confirmation deletes itself");
    }
    // The answer is also the dialog's result, what exec() returns.
    {
        QPointer<QDialog> modal =
            Host::get()->createConfirmModal(page.get(), {.title = QStringLiteral("Forget"),
                                                         .message = QStringLiteral("Forget it?"),
                                                         .confirmLabel = QStringLiteral("Forget")});
        modal->open();
        pump(50);
        button(modal, QStringLiteral("Forget"))->click();
        require(modal->result() == QDialog::Accepted, "a confirmed modal's result is Accepted");
        pump(50);
        require(modal.isNull(), "a confirmed modal deletes itself");
    }
}

// The components of a page are Reckless's own, in the role asked.
void components(QWidget *page) {
    auto *host = Host::get();
    auto *label = qobject_cast<catalog::Label *>(host->createLabel(plugin::TextRole::Mono, page));
    require(label != nullptr && label->role() == catalog::LabelRole::Mono &&
                label->textFormat() == Qt::PlainText,
            "a label is Reckless's, in its role, and never reads rich text");
    auto *button =
        qobject_cast<catalog::Button *>(host->createButton(plugin::ButtonRole::Destructive, page));
    require(button != nullptr && button->role() == catalog::ButtonRole::Destructive,
            "a button is Reckless's, in its role");
    auto *unknown =
        qobject_cast<catalog::Button *>(host->createButton(static_cast<plugin::ButtonRole>(99)));
    require(unknown != nullptr && unknown->role() == catalog::ButtonRole::Default,
            "an unknown role gives the plain button");
    delete unknown;
    require(qobject_cast<catalog::Input *>(host->createInput(page)) != nullptr &&
                qobject_cast<catalog::ComboBox *>(host->createComboBox(page)) != nullptr &&
                qobject_cast<catalog::ScrollArea *>(host->createScrollArea(page)) != nullptr,
            "inputs, combo boxes and scroll areas are Reckless's");
    auto *content = new QWidget;
    auto *card = host->createCard(content, page);
    require(qobject_cast<catalog::Card *>(card) != nullptr && card->isAncestorOf(content),
            "a card is Reckless's and takes its content");
    auto *notice = host->createNotice(page);
    notice->setMessage(plugin::NoticeTone::Error, QStringLiteral("It failed"));
    auto *block = notice->findChild<catalog::Notice *>();
    require(block != nullptr && hasLabel(notice, QStringLiteral("It failed")) &&
                block->property("tone").toString() == QStringLiteral("error"),
            "a notice is Reckless's, with the tone and the text given");
    auto *field = host->createCopyField(page);
    field->setValue(QStringLiteral("abcd"));
    auto *copy = field->findChild<catalog::CopyButton *>();
    require(copy != nullptr, "a copy field has Reckless's copy button");
    copy->click();
    require(QApplication::clipboard()->text() == QStringLiteral("abcd"),
            "the button copies the value");
}

// The mouse on the middle of `widget`.
void clickOn(QWidget *widget) {
    QPointF at = widget->rect().center();
    for (auto type : {QEvent::MouseButtonPress, QEvent::MouseButtonRelease}) {
        QMouseEvent event(type, at, widget->mapToGlobal(at), Qt::LeftButton,
                          type == QEvent::MouseButtonPress ? Qt::LeftButton : Qt::NoButton,
                          Qt::NoModifier);
        QApplication::sendEvent(widget, &event);
    }
}

void selectRow(QWidget *page) {
    auto *row = Host::get()->createSelectRow(page);
    row->setTitle(QStringLiteral("<b>Ledger</b>"));
    row->setSub(QStringLiteral("Nano X"));
    row->show();
    pump(50);
    require(hasLabel(row, QStringLiteral("<b>Ledger</b>")), "a row shows its title");
    for (const auto *label : row->findChildren<catalog::Label *>()) {
        require(label->textFormat() == Qt::PlainText, "a row never reads rich text");
    }
    auto *own = row->findChild<catalog::SelectRow *>();
    require(own != nullptr, "a row is Reckless's");
    ConfirmProbe probe;
    QObject::connect(row, &QAbstractButton::clicked, &probe, &ConfirmProbe::onAccepted,
                     qontrol::UNIQUE);
    clickOn(own);
    require(probe.confirmed == 1, "a click on the row is a click on the button");
    QKeyEvent enter(QEvent::KeyPress, Qt::Key_Return, Qt::NoModifier);
    QApplication::sendEvent(own, &enter);
    require(probe.confirmed == 2, "Enter on the row is a click too");
    row->setCheckable(true);
    clickOn(own);
    require(row->isChecked() && own->property("selected").toBool(),
            "a clicked choice is checked and shown so");
    row->setChecked(false);
    require(!own->property("selected").toBool(), "a choice is shown unchecked again");
    row->setEnabled(false);
    clickOn(own);
    require(probe.confirmed == 3, "a disabled row takes no click");
}

void moreComponents(QWidget *page) {
    auto *host = Host::get();
    require(qobject_cast<catalog::Checkbox *>(host->createCheckBox(page)) != nullptr &&
                qobject_cast<catalog::Tabs *>(host->createTabs(page)) != nullptr,
            "check boxes and tabs are Reckless's");
    auto *area = host->createTextArea(page);
    require(area->property("class").toString() == QStringLiteral("textedit") &&
                area->property("role").toString() == QStringLiteral("mono"),
            "a text area has Reckless's look");
    auto *bar = host->createProgressBar(page);
    require(qobject_cast<catalog::ProgressBar *>(bar) != nullptr && bar->maximum() == 0,
            "a progress bar is Reckless's and slides until it has a range");
    auto *label = host->createLabel(plugin::TextRole::Body, page);
    host->setLabelTone(label, plugin::Tone::Error);
    require(label->property("tone").toString() == QStringLiteral("error"),
            "a label takes the tone given");
    QLabel foreign;
    host->setLabelTone(&foreign, plugin::Tone::Error);
    require(!foreign.property("tone").isValid(), "another label is left alone");
    require(!host->icon(plugin::IconName::Undo).pixmap(16, 16).isNull() &&
                !host->icon(static_cast<plugin::IconName>(999)).pixmap(16, 16).isNull(),
            "an icon is drawn, an unknown one as well");
    auto *badge = host->createBadge(page);
    badge->setStatus(plugin::NoticeTone::Warning, QStringLiteral("Locked"));
    auto *pill = badge->findChild<catalog::Badge *>();
    require(pill != nullptr && pill->role() == catalog::Badge::Role::Warning &&
                pill->text() == QStringLiteral("Locked"),
            "a badge is Reckless's, with the tone and the text given");
    auto *notice = host->createNotice(page);
    auto *action = host->createButton(plugin::ButtonRole::Inline);
    notice->setAction(action);
    require(notice->isAncestorOf(action), "a notice takes its action");
    auto *table = host->createTable(page);
    table->setColumns({{.title = QStringLiteral("Coin"), .isMono = true},
                       {.title = QStringLiteral("Value"), .width = 120}});
    table->setRows({{QStringLiteral("aa:0"), QStringLiteral("0.5")}});
    page->show();
    pump(100);
    require(table->findChild<catalog::Table *>() != nullptr &&
                hasLabel(table, QStringLiteral("aa:0")) && hasLabel(table, QStringLiteral("0.5")),
            "a table is Reckless's and shows its rows");
    table->setRows({});
    pump(100);
    require(!hasLabel(table, QStringLiteral("aa:0")), "the rows given replace the former ones");
    selectRow(page);
}

} // namespace

void hostWidgetsSmoke() {
    for (auto mode : {ThemeMode::Light, ThemeMode::Dark}) {
        Theme::get()->setMode(mode);
        Theme::get()->apply();
        auto page = std::make_unique<QWidget>();
        auto *host = Host::get();

        // The QR display: Reckless's QrDisplay, cycling the payload's BBQR parts.
        QPointer<IQrDisplayWidget> display = host->createQrDisplay(page.get());
        require(display != nullptr && display->parent() == page.get(),
                "the QR display is made as a child of the plugin's widget");
        require(display->findChild<qr::QrDisplay *>() != nullptr,
                "the QR display is Reckless's own");
        display->setCodeSize(240);
        display->setPayload(QByteArray(1200, 'x'));
        page->show();
        pump(1500);
        static const QRegularExpression part(QStringLiteral("^Part \\d+ / \\d+$"));
        auto labels = display->findChildren<QLabel *>();
        require(
            std::ranges::any_of(
                labels, [](const QLabel *label) { return part.match(label->text()).hasMatch(); }),
            "a multi-part payload shows Reckless's part count");
        display->stop();

        // The scan progress: Reckless's ScanProgress and its caption.
        auto *progress = host->createScanProgress(page.get());
        require(progress->findChild<catalog::ScanProgress *>() != nullptr,
                "the scan progress is Reckless's own");
        progress->setProgress(0, 0);
        require(hasLabel(progress, QStringLiteral("Waiting for the first part…")),
                "nothing received yet waits for the first part");
        progress->setProgress(2, 5);
        require(hasLabel(progress, QStringLiteral("2 of 5 parts")), "the parts are counted");

        // The step trail: Reckless's WizardSteps, growing while the flow runs.
        auto *trail = host->createStepTrail(page.get());
        trail->setSteps({QStringLiteral("Device"), QStringLiteral("Wallet")});
        trail->setCurrent(1);
        pump(50);
        require(trail->findChild<catalog::WizardSteps *>() != nullptr && dots(trail) == 2,
                "the trail shows its two named steps");
        trail->setSteps(
            {QStringLiteral("Device"), QStringLiteral("Wallet"), QStringLiteral("Check")});
        pump(50);
        require(dots(trail) == 3 && hasLabel(trail, QStringLiteral("Check")),
                "a longer list grows the trail");
        // ws-plaude/silent#133: a step's state stays through a longer list.
        trail->setStepState(1, plugin::StepState::Failed);
        trail->setSteps({QStringLiteral("Device"), QStringLiteral("Wallet"),
                         QStringLiteral("Check"), QStringLiteral("Done")});
        pump(50);
        require(trail->findChild<catalog::WizardSteps *>()->stepState(1) ==
                    plugin::StepState::Failed,
                "a step's state is kept when the plugin grows the list");
        trail->setStepCount(4);
        pump(50);
        require(dots(trail) == 4, "a count without names numbers its steps");

        components(page.get());
        moreComponents(page.get());

        page.reset();
        require(display.isNull(), "the plugin's widget owns what the host made for it");

        confirmModal();
    }
}

} // namespace smoke

#include "host_widgets_smoke.moc"
