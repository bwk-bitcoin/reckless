#pragma once

#include "catalog/Button.h"
#include "catalog/containers/Modal.h"
#include "catalog/display/Label.h"
#include "interfaces/types.h"
#include "interfaces/widgets.h"
#include "theme/Icon.h"

namespace catalog {
class Badge;
class CopyField;
class Notice;
class ScanProgress;
class SelectRow;
class Table;
class WizardSteps;
} // namespace catalog

namespace qr {
class BbqrDisplayEngine;
class QrDisplay;
} // namespace qr

class QEvent;
class QVBoxLayout;

// The host's widgets behind interfaces/widgets.h (ws-plaude/silent#121): Reckless's own
// QR display, scan progress and step trail, wrapped for plugins, and its confirmation
// modal (#127).

// An unknown role, from a plugin built for another version, is the plain one.
[[nodiscard]] auto labelRole(plugin::TextRole role) -> catalog::LabelRole;
[[nodiscard]] auto buttonRole(plugin::ButtonRole role) -> catalog::ButtonRole;
[[nodiscard]] auto labelTone(plugin::Tone tone) -> catalog::LabelTone;
[[nodiscard]] auto iconColor(plugin::Tone tone) -> IconColor;
// An unknown name gives the info icon.
[[nodiscard]] auto iconFn(plugin::IconName name) -> IconFn;

class HostQrDisplay final : public IQrDisplayWidget {
public:
    explicit HostQrDisplay(QWidget *parent = nullptr);
    ~HostQrDisplay() override;
    HostQrDisplay(const HostQrDisplay &) = delete;
    auto operator=(const HostQrDisplay &) -> HostQrDisplay & = delete;
    HostQrDisplay(HostQrDisplay &&) = delete;
    auto operator=(HostQrDisplay &&) -> HostQrDisplay & = delete;

    void setPayload(const QByteArray &payload) override;
    void setCodeSize(int size) override;
    void stop() override;

private:
    qr::QrDisplay *m_display = nullptr;
    qr::BbqrDisplayEngine *m_engine = nullptr;
};

class HostScanProgress final : public IScanProgressWidget {
public:
    explicit HostScanProgress(QWidget *parent = nullptr);
    ~HostScanProgress() override = default;
    HostScanProgress(const HostScanProgress &) = delete;
    auto operator=(const HostScanProgress &) -> HostScanProgress & = delete;
    HostScanProgress(HostScanProgress &&) = delete;
    auto operator=(HostScanProgress &&) -> HostScanProgress & = delete;

    void setProgress(int received, int total) override;

private:
    catalog::ScanProgress *m_progress = nullptr;
};

class HostStepTrail final : public IStepTrailWidget {
public:
    explicit HostStepTrail(QWidget *parent = nullptr);
    ~HostStepTrail() override = default;
    HostStepTrail(const HostStepTrail &) = delete;
    auto operator=(const HostStepTrail &) -> HostStepTrail & = delete;
    HostStepTrail(HostStepTrail &&) = delete;
    auto operator=(HostStepTrail &&) -> HostStepTrail & = delete;

    void setSteps(const QStringList &names) override;
    void setStepCount(int count) override;
    void setCurrent(int index) override;
    void setStepState(int index, plugin::StepState state) override;

private:
    // WizardSteps takes its steps once: a new list builds a new trail in its place,
    // with the states of the steps it keeps.
    void rebuild();

    QVBoxLayout *m_layout = nullptr;
    catalog::WizardSteps *m_trail = nullptr;
    QStringList m_names;
    QList<plugin::StepState> m_states;
    int m_current = 0;
};

class HostNotice final : public INoticeWidget {
public:
    explicit HostNotice(QWidget *parent = nullptr);
    ~HostNotice() override = default;
    HostNotice(const HostNotice &) = delete;
    auto operator=(const HostNotice &) -> HostNotice & = delete;
    HostNotice(HostNotice &&) = delete;
    auto operator=(HostNotice &&) -> HostNotice & = delete;

    void setMessage(plugin::NoticeTone tone, const QString &text) override;
    void setAction(QWidget *action) override;

private:
    catalog::Notice *m_notice = nullptr;
};

class HostCopyField final : public ICopyFieldWidget {
public:
    explicit HostCopyField(QWidget *parent = nullptr);
    ~HostCopyField() override = default;
    HostCopyField(const HostCopyField &) = delete;
    auto operator=(const HostCopyField &) -> HostCopyField & = delete;
    HostCopyField(HostCopyField &&) = delete;
    auto operator=(HostCopyField &&) -> HostCopyField & = delete;

    void setValue(const QString &value) override;

private:
    catalog::CopyField *m_field = nullptr;
};

class HostBadge final : public IBadgeWidget {
public:
    explicit HostBadge(QWidget *parent = nullptr);
    ~HostBadge() override = default;
    HostBadge(const HostBadge &) = delete;
    auto operator=(const HostBadge &) -> HostBadge & = delete;
    HostBadge(HostBadge &&) = delete;
    auto operator=(HostBadge &&) -> HostBadge & = delete;

    void setStatus(plugin::NoticeTone tone, const QString &text) override;

private:
    catalog::Badge *m_badge = nullptr;
};

// The row inside takes the mouse and the keyboard, the button around it tells of the click.
class HostSelectRow final : public ISelectRowWidget {
public:
    explicit HostSelectRow(QWidget *parent = nullptr);
    ~HostSelectRow() override = default;
    HostSelectRow(const HostSelectRow &) = delete;
    auto operator=(const HostSelectRow &) -> HostSelectRow & = delete;
    HostSelectRow(HostSelectRow &&) = delete;
    auto operator=(HostSelectRow &&) -> HostSelectRow & = delete;

    void setTitle(const QString &title) override;
    void setSub(const QString &sub) override;
    void setMeta(const QString &meta) override;
    void setIcon(plugin::IconName icon) override;
    void setStatusWidget(QWidget *status) override;

protected:
    void paintEvent(QPaintEvent *event) override;
    void checkStateSet() override;

private:
    catalog::SelectRow *m_row = nullptr;
};

class HostTable final : public ITableWidget {
public:
    explicit HostTable(QWidget *parent = nullptr);
    ~HostTable() override = default;
    HostTable(const HostTable &) = delete;
    auto operator=(const HostTable &) -> HostTable & = delete;
    HostTable(HostTable &&) = delete;
    auto operator=(HostTable &&) -> HostTable & = delete;

    void setColumns(const QList<plugin::TableColumn> &columns) override;
    void setRows(const QList<QStringList> &rows) override;

private:
    catalog::Table *m_table = nullptr;
};

// Reckless's confirmation, laid out like RemovePlugin and DisablePlugin
// (ws-plaude/silent#127): the plugin's message over Cancel and its confirm button.
class HostConfirmModal final : public catalog::Modal {
    Q_OBJECT

public:
    HostConfirmModal(QWidget *over, plugin::Confirmation request);

public slots:
    void onConfirmClicked();
    void onCancelClicked();
    // The plugin's tab went (its plugin disabled or removed): nothing is left to
    // confirm, and the modal closes without answering.
    void onOverDestroyed();

protected:
    void init();
    void doConnect();
    void view();
    void changeEvent(QEvent *event) override;
    void retranslateUi();

private:
    plugin::Confirmation m_request;
    catalog::Label *m_message = nullptr;
    catalog::Button *m_cancel_btn = nullptr;
    catalog::Button *m_confirm_btn = nullptr;
};
