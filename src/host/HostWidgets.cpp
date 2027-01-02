#include "HostWidgets.h"

#include "catalog/SelectRow.h"
#include "catalog/Table.h"
#include "catalog/Variants.h"
#include "catalog/containers/ModalActions.h"
#include "catalog/display/Badge.h"
#include "catalog/display/CopyField.h"
#include "catalog/display/WizardSteps.h"
#include "catalog/feedback/Notice.h"
#include "catalog/feedback/ScanProgress.h"
#include "i18n/Tr.h"
#include "modules/keys/flow/QrSettings.h"
#include "qr/QrDisplay.h"
#include "qr/QrTypes.h"
#include "qr/bbqr/BbqrDisplayEngine.h"
#include "theme/Palette.h"

#include <QEvent>
#include <QVBoxLayout>
#include <Qontrol>
#include <algorithm>
#include <common.h>
#include <utility>

namespace {

// A bare column holding the one wrapped widget, centred.
auto column(QWidget *owner) -> QVBoxLayout * {
    auto *layout = new QVBoxLayout(owner);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);
    return layout;
}

auto noticeTone(plugin::NoticeTone tone) -> catalog::Notice::Tone {
    switch (tone) {
    case plugin::NoticeTone::Info:
        break;
    case plugin::NoticeTone::Success:
        return catalog::Notice::Tone::Success;
    case plugin::NoticeTone::Warning:
        return catalog::Notice::Tone::Warning;
    case plugin::NoticeTone::Error:
        return catalog::Notice::Tone::Error;
    }
    return catalog::Notice::Tone::Info;
}

auto badgeRole(plugin::NoticeTone tone) -> catalog::Badge::Role {
    switch (tone) {
    case plugin::NoticeTone::Info:
        break;
    case plugin::NoticeTone::Success:
        return catalog::Badge::Role::Success;
    case plugin::NoticeTone::Warning:
        return catalog::Badge::Role::Warning;
    case plugin::NoticeTone::Error:
        return catalog::Badge::Role::Error;
    }
    return catalog::Badge::Role::Neutral;
}

} // namespace

auto labelRole(plugin::TextRole role) -> catalog::LabelRole {
    switch (role) {
    case plugin::TextRole::Body:
        break;
    case plugin::TextRole::Title:
        return catalog::LabelRole::Title;
    case plugin::TextRole::Heading:
        return catalog::LabelRole::Heading;
    case plugin::TextRole::Caption:
        return catalog::LabelRole::Caption;
    case plugin::TextRole::Name:
        return catalog::LabelRole::InfoLabel;
    case plugin::TextRole::Mono:
        return catalog::LabelRole::Mono;
    case plugin::TextRole::Subheading:
        return catalog::LabelRole::Subheading;
    }
    return catalog::LabelRole::Body;
}

auto buttonRole(plugin::ButtonRole role) -> catalog::ButtonRole {
    switch (role) {
    case plugin::ButtonRole::Default:
        break;
    case plugin::ButtonRole::Primary:
        return catalog::ButtonRole::Primary;
    case plugin::ButtonRole::Destructive:
        return catalog::ButtonRole::Destructive;
    case plugin::ButtonRole::Icon:
        return catalog::ButtonRole::Icon;
    case plugin::ButtonRole::InlineIcon:
        return catalog::ButtonRole::InlineIcon;
    case plugin::ButtonRole::Inline:
        return catalog::ButtonRole::Inline;
    }
    return catalog::ButtonRole::Default;
}

auto labelTone(plugin::Tone tone) -> catalog::LabelTone {
    switch (tone) {
    case plugin::Tone::Default:
        break;
    case plugin::Tone::Secondary:
        return catalog::LabelTone::Secondary;
    case plugin::Tone::Muted:
        return catalog::LabelTone::Muted;
    case plugin::Tone::Accent:
        return catalog::LabelTone::Accent;
    case plugin::Tone::Success:
        return catalog::LabelTone::Success;
    case plugin::Tone::Warning:
        return catalog::LabelTone::Warning;
    case plugin::Tone::Error:
        return catalog::LabelTone::Error;
    }
    return catalog::LabelTone::Default;
}

auto iconColor(plugin::Tone tone) -> IconColor {
    switch (tone) {
    case plugin::Tone::Default:
        break;
    case plugin::Tone::Secondary:
        return IconColor::Secondary;
    case plugin::Tone::Muted:
        return IconColor::Muted;
    case plugin::Tone::Accent:
        return IconColor::Accent;
    case plugin::Tone::Success:
        return IconColor::Success;
    case plugin::Tone::Warning:
        return IconColor::Warning;
    case plugin::Tone::Error:
        return IconColor::Error;
    }
    return IconColor::Default;
}

auto iconFn(plugin::IconName name) -> IconFn {
    switch (name) {
    case plugin::IconName::Alert:
        return ::icon::alert;
    case plugin::IconName::ArrowDown:
        return ::icon::arrowDown;
    case plugin::IconName::ArrowUp:
        return ::icon::arrowUp;
    case plugin::IconName::Check:
        return ::icon::check;
    case plugin::IconName::ChevronDown:
        return ::icon::chevronDown;
    case plugin::IconName::ChevronLeft:
        return ::icon::chevronLeft;
    case plugin::IconName::ChevronRight:
        return ::icon::chevronRight;
    case plugin::IconName::Coins:
        return ::icon::coins;
    case plugin::IconName::Copy:
        return ::icon::copy;
    case plugin::IconName::Cross:
        return ::icon::x;
    case plugin::IconName::Download:
        return ::icon::download;
    case plugin::IconName::Folder:
        return ::icon::folder;
    case plugin::IconName::Info:
        break;
    case plugin::IconName::Key:
        return ::icon::key;
    case plugin::IconName::Lock:
        return ::icon::lock;
    case plugin::IconName::LockOpen:
        return ::icon::lockOpen;
    case plugin::IconName::Minus:
        return ::icon::minus;
    case plugin::IconName::Pencil:
        return ::icon::pencil;
    case plugin::IconName::Plus:
        return ::icon::plus;
    case plugin::IconName::Qr:
        return ::icon::qr;
    case plugin::IconName::Redo:
        return ::icon::redo;
    case plugin::IconName::Refresh:
        return ::icon::refresh;
    case plugin::IconName::Settings:
        return ::icon::settings;
    case plugin::IconName::Trash:
        return ::icon::trash;
    case plugin::IconName::Undo:
        return ::icon::undo;
    case plugin::IconName::Upload:
        return ::icon::upload;
    case plugin::IconName::Usb:
        return ::icon::usb;
    }
    return ::icon::info;
}

// ===== QR display =====

HostQrDisplay::HostQrDisplay(QWidget *parent) : IQrDisplayWidget(parent) {
    m_display = new qr::QrDisplay(this);
    m_engine = new qr::BbqrDisplayEngine(this);
    // The tuning the user picked in Reckless, as for its own QR codes.
    keys::flow::applyQrLevels(m_engine);
    connect(m_engine, &qr::QrDisplayEngine::frame, m_display, &qr::QrDisplay::frame,
            qontrol::UNIQUE);
    column(this)->addWidget(m_display, 0, Qt::AlignHCenter);
}

HostQrDisplay::~HostQrDisplay() {
    m_engine->stop();
}

void HostQrDisplay::setPayload(const QByteArray &payload) {
    m_engine->request(qr::QrRequest{.payload = payload});
}

void HostQrDisplay::setCodeSize(int size) {
    m_display->setSize(size);
}

void HostQrDisplay::stop() {
    m_engine->stop();
}

// ===== Scan progress =====

HostScanProgress::HostScanProgress(QWidget *parent) : IScanProgressWidget(parent) {
    m_progress = new catalog::ScanProgress(this);
    column(this)->addWidget(m_progress);
}

void HostScanProgress::setProgress(int received, int total) {
    m_progress->setProgress(std::max(0, received), std::max(0, total));
}

// ===== Step trail =====

HostStepTrail::HostStepTrail(QWidget *parent) : IStepTrailWidget(parent) {
    m_layout = column(this);
    rebuild();
}

void HostStepTrail::setSteps(const QStringList &names) {
    m_names = names;
    rebuild();
}

void HostStepTrail::setStepCount(int count) {
    QStringList names;
    for (int i = 0; i < std::max(0, count); ++i) {
        names.append(QString());
    }
    m_names = names;
    rebuild();
}

void HostStepTrail::setCurrent(int index) {
    m_current = std::max(0, index);
    if (m_trail != nullptr) {
        m_trail->setCurrent(m_current);
    }
}

void HostStepTrail::setStepState(int index, plugin::StepState state) {
    if (index < 0 || index >= m_names.size() || !plugin::enumToWire(state).has_value()) {
        return;
    }
    m_states[index] = state;
    if (m_trail != nullptr) {
        m_trail->setStepState(index, state);
    }
}

void HostStepTrail::rebuild() {
    if (m_trail != nullptr) {
        m_layout->removeWidget(m_trail);
        delete m_trail;
    }
    // The steps kept keep their states; new ones start Pending.
    m_states.resize(m_names.size(), plugin::StepState::Pending);
    m_trail = new catalog::WizardSteps(m_names, this);
    for (int i = 0; i < m_states.size(); ++i) {
        m_trail->setStepState(i, m_states.at(i));
    }
    m_trail->setCurrent(m_current);
    m_layout->addWidget(m_trail);
}

// ===== Notice =====

HostNotice::HostNotice(QWidget *parent) : INoticeWidget(parent) {
    m_notice = new catalog::Notice(catalog::Notice::Tone::Info, this);
    column(this)->addWidget(m_notice);
}

void HostNotice::setMessage(plugin::NoticeTone tone, const QString &text) {
    m_notice->setTone(noticeTone(tone));
    m_notice->setText(text);
}

void HostNotice::setAction(QWidget *action) {
    m_notice->setAction(action);
}

// ===== Copy field =====

HostCopyField::HostCopyField(QWidget *parent) : ICopyFieldWidget(parent) {
    m_field = new catalog::CopyField(QString(), this);
    column(this)->addWidget(m_field);
}

void HostCopyField::setValue(const QString &value) {
    // The clipboard may outlive the plugin, whose QStringLiteral points into its library.
    auto copy = value;
    copy.detach();
    m_field->setValue(copy);
}

// ===== Badge =====

HostBadge::HostBadge(QWidget *parent) : IBadgeWidget(parent) {
    m_badge = new catalog::Badge(catalog::Badge::Role::Neutral, this);
    column(this)->addWidget(m_badge);
    setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
}

void HostBadge::setStatus(plugin::NoticeTone tone, const QString &text) {
    m_badge->setRole(badgeRole(tone));
    m_badge->setText(text);
}

// ===== Select row =====

HostSelectRow::HostSelectRow(QWidget *parent) : ISelectRowWidget(parent) {
    m_row = new catalog::SelectRow(this);
    for (auto *label : m_row->findChildren<catalog::Label *>()) {
        // A plugin's texts may come from anywhere: never read as rich text. A long title is
        // cut, and does not widen the list.
        label->setTextFormat(Qt::PlainText);
        if (label->role() == catalog::LabelRole::Body) {
            label->setMinimumWidth(1);
        }
    }
    column(this)->addWidget(m_row);
    setFocusPolicy(Qt::NoFocus);
    setFocusProxy(m_row);
    connect(m_row, &catalog::SelectRow::clicked, this, &QAbstractButton::click, qontrol::UNIQUE);
    connect(this, &QAbstractButton::toggled, m_row, &catalog::SelectRow::setSelected,
            qontrol::UNIQUE);
}

void HostSelectRow::setTitle(const QString &title) {
    m_row->setTitle(title);
    m_row->setAccessibleName(title);
    m_row->setToolTip(title);
}

void HostSelectRow::setSub(const QString &sub) {
    m_row->setSub(sub);
}

void HostSelectRow::setMeta(const QString &meta) {
    m_row->setMeta(meta);
}

void HostSelectRow::setIcon(plugin::IconName icon) {
    m_row->setIcon(iconFn(icon));
}

void HostSelectRow::setStatusWidget(QWidget *status) {
    m_row->setStatus(status);
}

void HostSelectRow::paintEvent([[maybe_unused]] QPaintEvent *event) {
    // The row draws itself.
}

void HostSelectRow::checkStateSet() {
    // Told of a choice set to what it already is too: it then shows no chevron.
    if (isCheckable()) {
        m_row->setSelected(isChecked());
    }
}

// ===== Table =====

HostTable::HostTable(QWidget *parent) : ITableWidget(parent) {
    m_table = new catalog::Table(this);
    column(this)->addWidget(m_table);
}

void HostTable::setColumns(const QList<plugin::TableColumn> &columns) {
    m_table->clearColumns();
    for (const auto &column : columns) {
        m_table->addColumn(
            {.title = column.title,
             .width = column.width > 0 ? column.width : width::NONE,
             .role = column.isMono ? catalog::DisplayRole::Outpoint : catalog::DisplayRole::Default,
             .grow = column.width <= 0});
    }
}

void HostTable::setRows(const QList<QStringList> &rows) {
    m_table->clearRows();
    for (qsizetype row = 0; row < rows.size(); ++row) {
        m_table->addRow(QString::number(row), rows.at(row));
    }
}

// ===== Confirmation modal =====

HostConfirmModal::HostConfirmModal(QWidget *over, plugin::Confirmation request)
    : m_request(std::move(request)) {
    // A plugin's QStringLiteral points into its library: the modal keeps its own copies.
    m_request.title.detach();
    m_request.message.detach();
    m_request.confirmLabel.detach();
    // Over the window holding the plugin's tab, centred there; without one, over the
    // active window as any modal.
    if (over != nullptr) {
        setParent(over->window(), windowFlags());
        connect(over, &QObject::destroyed, this, &HostConfirmModal::onOverDestroyed,
                qontrol::UNIQUE);
    }
    setAttribute(Qt::WA_DeleteOnClose);
    init();
    doConnect();
    view();
}

void HostConfirmModal::init() {
    m_message = new catalog::Label(QString(), catalog::LabelRole::Body);
    m_message->setTextFormat(Qt::PlainText);
    m_message->setWordWrap(true);
    m_cancel_btn = catalog::btnCancel();
    m_confirm_btn =
        new catalog::Button(QString(), m_request.destructive ? catalog::ButtonRole::Destructive
                                                             : catalog::ButtonRole::Primary);
    // The plugin's label sets its width, never under Reckless's own buttons'.
    m_confirm_btn->setWidth(BtnWidth::Auto);
    m_confirm_btn->setMinimumWidth(resolve(BtnWidth::M));
}

void HostConfirmModal::doConnect() {
    connect(m_confirm_btn, &QPushButton::clicked, this, &HostConfirmModal::onConfirmClicked,
            qontrol::UNIQUE);
    connect(m_cancel_btn, &QPushButton::clicked, this, &HostConfirmModal::onCancelClicked,
            qontrol::UNIQUE);
}

void HostConfirmModal::onConfirmClicked() {
    accept();
}

void HostConfirmModal::onCancelClicked() {
    reject();
}

void HostConfirmModal::onOverDestroyed() {
    // The tab is mid-destruction, its children already deleted: the plugin hears nothing
    // back, the modal only closes.
    disconnect(this, &QDialog::finished, nullptr, nullptr);
    disconnect(this, &QDialog::accepted, nullptr, nullptr);
    disconnect(this, &QDialog::rejected, nullptr, nullptr);
    reject();
}

void HostConfirmModal::view() {
    auto *actions = new catalog::ModalActions;
    actions->addAction(m_cancel_btn);
    actions->addAction(m_confirm_btn);
    setBody((new qontrol::Column)->push(m_message));
    setFooter(actions);
    setWidth(ModalWidth::S);
    retranslateUi();
}

void HostConfirmModal::changeEvent(QEvent *event) {
    if (event->type() == QEvent::LanguageChange) {
        retranslateUi();
    }
    catalog::Modal::changeEvent(event);
}

void HostConfirmModal::retranslateUi() {
    // The plugin's own text stays as it gave it; Cancel follows Reckless's language.
    m_message->setText(m_request.message);
    m_confirm_btn->setText(m_request.confirmLabel);
    m_cancel_btn->setText(TR("common-cancel"));
    setWindowTitle(m_request.title);
    adjustSize();
}
