#pragma once

#include <QString>
#include <cstdint>
#include <qevent.h>
#include <reckless.h>

#include "catalog/containers/Modal.h"

namespace catalog {
class Button;
class Label;
class Notice;
} // namespace catalog

namespace modal {

// Warns before a plugin nobody trusted reviewed is installed, or before one an alert
// stopped runs again. Cancel, or closing it, changes nothing.
class PluginWarning : public catalog::Modal {
    Q_OBJECT

public:
    enum class Kind : std::uint8_t { InstallExternal, InstallUnsigned, RunMalicious, RunKey };

    PluginWarning(Kind kind, QString name, QString version);
    [[nodiscard]] static auto installing(PluginTrust trust) -> Kind;
    [[nodiscard]] static auto running(PluginStop stop) -> Kind;

signals:
    void confirmed();

public slots:
    void onConfirmClicked();
    void onCancelClicked();

protected:
    void init();
    void doConnect();
    void view();
    void changeEvent(QEvent *event) override;
    void retranslateUi();
    [[nodiscard]] auto installs() const -> bool;
    [[nodiscard]] auto reason() const -> QString;

private:
    Kind m_kind;
    QString m_name;
    QString m_version;
    catalog::Label *m_reason = nullptr;
    catalog::Notice *m_risk = nullptr;
    catalog::Button *m_cancel_btn = nullptr;
    catalog::Button *m_confirm_btn = nullptr;
};

} // namespace modal
