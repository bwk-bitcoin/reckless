#include "PluginWarning.h"

#include "catalog/Button.h"
#include "catalog/Variants.h"
#include "catalog/containers/ModalActions.h"
#include "catalog/display/Label.h"
#include "catalog/feedback/Notice.h"
#include "i18n/Tr.h"
#include "theme/Palette.h"

#include <Qontrol>
#include <common.h>
#include <utility>

namespace modal {

PluginWarning::PluginWarning(Kind kind, QString name, QString version)
    : m_kind(kind),
      m_name(std::move(name)),
      m_version(std::move(version)) {
    init();
    doConnect();
    view();
}

auto PluginWarning::installing(PluginTrust trust) -> Kind {
    return trust == PluginTrust::Unsigned ? Kind::InstallUnsigned : Kind::InstallExternal;
}

auto PluginWarning::running(PluginStop stop) -> Kind {
    return stop == PluginStop::Malicious ? Kind::RunMalicious : Kind::RunKey;
}

void PluginWarning::init() {
    m_reason = new catalog::Label(QString(), catalog::LabelRole::Body);
    m_reason->setWordWrap(true);
    m_risk = new catalog::Notice(catalog::Notice::Tone::Warning);
    m_cancel_btn = catalog::btnCancel();
    m_confirm_btn = installs() ? catalog::btnInstallAnyway() : catalog::btnRunAnyway();
}

void PluginWarning::doConnect() {
    connect(m_confirm_btn, &QPushButton::clicked, this, &PluginWarning::onConfirmClicked,
            qontrol::UNIQUE);
    connect(m_cancel_btn, &QPushButton::clicked, this, &PluginWarning::onCancelClicked,
            qontrol::UNIQUE);
}

void PluginWarning::view() {
    auto *actions = new catalog::ModalActions;
    actions->addAction(m_cancel_btn);
    actions->addAction(m_confirm_btn);
    setBody((new qontrol::Column)->spacing(resolve(Spacing::M))->push(m_reason)->push(m_risk));
    setFooter(actions);
    setWidth(ModalWidth::S);
    retranslateUi();
}

void PluginWarning::onConfirmClicked() {
    emit confirmed();
    accept();
}

void PluginWarning::onCancelClicked() {
    reject();
}

void PluginWarning::changeEvent(QEvent *event) {
    if (event->type() == QEvent::LanguageChange) {
        retranslateUi();
    }
    catalog::Modal::changeEvent(event);
}

auto PluginWarning::installs() const -> bool {
    return m_kind == Kind::InstallExternal || m_kind == Kind::InstallUnsigned;
}

auto PluginWarning::reason() const -> QString {
    switch (m_kind) {
    case Kind::InstallExternal:
        return TR("plugin-warning-external");
    case Kind::InstallUnsigned:
        return TR("plugin-warning-unsigned");
    case Kind::RunMalicious:
        return TR("plugin-warning-malicious");
    case Kind::RunKey:
        break;
    }
    return TR("plugin-warning-key");
}

void PluginWarning::retranslateUi() {
    setWindowTitle(installs() ? TR("plugin-warning-install-title")
                              : TR("plugin-warning-run-title"));
    m_reason->setText(reason().arg(m_name, m_version));
    m_risk->setText(TR("plugin-warning-risk"));
    m_cancel_btn->setText(TR("common-cancel"));
    m_confirm_btn->setText(installs() ? TR("btn-install-anyway") : TR("btn-run-anyway"));
    adjustSize();
}

} // namespace modal
