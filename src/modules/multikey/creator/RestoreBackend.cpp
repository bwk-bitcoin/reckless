#include "modules/multikey/creator/RestoreBackend.h"

#include "AppController.h"
#include "account/Extensions.h"
#include "account/RequestId.h"
#include "account/Services.h"
#include "catalog/Button.h"
#include "catalog/ClearRows.h"
#include "catalog/Variants.h"
#include "catalog/display/Label.h"
#include "catalog/feedback/Notice.h"
#include "catalog/form/EndpointRow.h"
#include "catalog/form/FieldNote.h"
#include "catalog/inputs/ComboBox.h"
#include "catalog/inputs/Input.h"
#include "host/Host.h"
#include "host/PluginGuard.h"
#include "i18n/Tr.h"
#include "interfaces/backend/account.h"
#include "interfaces/backend/settings.h"

#include <QDebug>
#include <QJsonArray>
#include <QLineEdit>
#include <QPushButton>
#include <Qontrol>
#include <algorithm>
#include <common.h>
#include <utility>

namespace musig {

RestoreBackend::RestoreBackend(backend::IAccountBackend *target) : m_target(target) {
    init();
    doConnect();
    view();
}

RestoreBackend::~RestoreBackend() = default;

void RestoreBackend::init() {
    m_title = new catalog::Label(TR("musig-settings-backend"), catalog::LabelRole::Eyebrow);
    m_title->setTone(catalog::LabelTone::Muted);
    m_picker = new catalog::ComboBox;
    m_picker->setWidth(Size::L);
    m_settings_text = new catalog::Label;
    m_settings_text->setTone(catalog::LabelTone::Secondary);
    m_settings_text->setWordWrap(true);
    m_endpoints = new qontrol::Column;
    m_notice = new catalog::Notice(catalog::Notice::Tone::Warning);
    setVisible(false);
}

void RestoreBackend::doConnect() {
    connect(m_target, &backend::IService::valueEvent, this, &RestoreBackend::onTargetEvent,
            qontrol::UNIQUE);
    connect(m_target, &backend::IAccountBackend::backupInspected, this,
            &RestoreBackend::onBackupInspected, qontrol::UNIQUE);
    connect(m_picker, qOverload<int>(&QComboBox::activated), this, &RestoreBackend::onBackendPicked,
            qontrol::UNIQUE);
}

void RestoreBackend::view() {
    (new qontrol::Column)
        ->spacing(resolve(Spacing::S))
        ->push(m_title)
        ->push(m_picker)
        ->push(m_settings_text)
        ->push(m_endpoints)
        ->push(m_notice)
        ->into(this);
}

void RestoreBackend::onTargetEvent(const QString &operation, const QJsonValue &payload) {
    if (operation == account::extension::RESTORE_BACKEND) {
        m_backup = payload.toObject();
    } else if (operation == account::extension::RESTORED_ACCOUNT) {
        auto restored = payload.toObject();
        onAccountRestored(restored.value(QStringLiteral("backendSaved")).toBool());
    }
}

void RestoreBackend::onBackupInspected([[maybe_unused]] backend::RequestId request_id,
                                       const backend::BackupInfo &info) {
    // Several backups may be restored one after the other.
    m_restored = false;
    m_account = info.account;
    m_network = info.network;
    showBackend();
}

void RestoreBackend::showBackend() {
    closeSettings();
    choose(QJsonValue());
    showNotice(QString());
    m_title->setVisible(false);
    m_picker->setVisible(false);
    setVisible(!m_backup.isEmpty());
    if (m_backup.isEmpty()) {
        return;
    }
    auto moduleId = m_backup.value(QStringLiteral("moduleId")).toString();
    auto pluginId = m_backup.value(QStringLiteral("pluginId")).toString();
    auto name = m_backup.value(QStringLiteral("name")).toString();
    auto *registry = AppController::get()->pluginRegistry();
    auto backends = registry != nullptr ? registry->blockchainBackends()
                                        : QList<PluginRegistry::BlockchainBackend>();
    auto isOn = std::ranges::any_of(
        backends, [&moduleId](const auto &backend) { return backend.moduleId == moduleId; });
    if (isOn) {
        listBackends(backends);
        return;
    }
    // An older backup may name no plugin.
    auto isInstalled =
        pluginId.isEmpty() || (registry != nullptr && registry->isPluginInstalled(pluginId));
    showNotice(isInstalled ? TR("musig-restore-backend-off").arg(name)
                           : TR("musig-restore-backend-not-installed").arg(name, pluginId));
}

void RestoreBackend::listBackends(const QList<PluginRegistry::BlockchainBackend> &backends) {
    m_picker->clear();
    m_picker->addItem(TR("musig-backend-electrum"), QString());
    for (const auto &backend : backends) {
        m_picker->addItem(backend.name, backend.moduleId);
    }
    m_title->setVisible(true);
    m_picker->setVisible(true);
    auto index = m_picker->findData(m_backup.value(QStringLiteral("moduleId")).toString());
    m_picker->setCurrentIndex(index);
    onBackendPicked(index);
}

void RestoreBackend::showNotice(const QString &text) {
    m_notice->setText(text);
    m_notice->setVisible(!text.isEmpty());
}

void RestoreBackend::choose(const QJsonValue &backend) {
    if (m_target != nullptr) {
        m_target->value(account::nextRequestId(), account::extension::RESTORE_BACKEND, backend);
    }
}

void RestoreBackend::onBackendPicked(int index) {
    closeSettings();
    auto moduleId = m_picker->itemData(index).toString();
    choose(QJsonValue());
    showNotice(QString());
    auto *registry = AppController::get()->pluginRegistry();
    if (moduleId.isEmpty() || registry == nullptr) {
        return;
    }
    for (const auto &backend : registry->blockchainBackends()) {
        if (backend.moduleId == moduleId) {
            if (!askAccess(backend)) {
                return;
            }
            choose(QJsonObject{{QStringLiteral("moduleId"), moduleId},
                               {QStringLiteral("pluginId"), backend.pluginId}});
            openSettings(backend.module, moduleId);
            return;
        }
    }
}

auto RestoreBackend::askAccess(const PluginRegistry::BlockchainBackend &backend) -> bool {
    auto *registry = AppController::get()->pluginRegistry();
    auto declared = registry->pluginAccess(backend.pluginId);
    auto self = QPointer<RestoreBackend>(this);
    auto granted = Host::get()->requestAccess(backend.module, declared);
    // The question runs an event loop.
    if (self == nullptr || m_picker->currentData().toString() != backend.moduleId) {
        return false;
    }
    auto isOn =
        std::ranges::any_of(registry->blockchainBackends(), [&backend](const auto &candidate) {
            return candidate.module == backend.module;
        });
    if (isOn && declared.state && !granted.state) {
        showNotice(TR("musig-restore-backend-no-saved-data").arg(backend.name));
    }
    return isOn;
}

void RestoreBackend::openSettings(IModule *module, const QString &module_id) {
    if (!m_network.has_value()) {
        return;
    }
    auto result = account::assembleServices({.account = m_account,
                                             .network = *m_network,
                                             .account_backend = host::Unsupported{},
                                             .blockchain = host::Unsupported{},
                                             .transaction = host::Unsupported{},
                                             .labels = host::Unsupported{},
                                             .settings = host::IfSupplied{module},
                                             .watch = std::nullopt});
    if (result.assembly == nullptr) {
        qWarning() << "RestoreBackend: plugin settings refused:" << result.error;
        return;
    }
    m_assembly = std::move(result.assembly);
    connect(m_assembly.get(), &host::ServiceAssembly::retired, this,
            &RestoreBackend::onSettingsRetired, qontrol::UNIQUE);
    auto *service = settings();
    connect(service, &backend::IBackendSettings::endpointTested, this,
            &RestoreBackend::onEndpointTested, qontrol::UNIQUE);
    connect(service, &backend::IBackendSettings::settingsChanged, this,
            &RestoreBackend::onSettingsChanged, qontrol::UNIQUE);
    connect(service, &backend::IService::error, this, &RestoreBackend::onSettingsError,
            qontrol::UNIQUE);

    m_is_backed_up = module_id == m_backup.value(QStringLiteral("moduleId")).toString();
    m_endpoints->spacing(resolve(Spacing::XS));
    for (const auto &endpoint :
         host::ask(service, &backend::IBackendSettings::settings).endpoints) {
        auto info = host::ask(service, &backend::IBackendSettings::endpointInfo, endpoint.id);
        Row row{.endpoint = offered(endpoint),
                .label = new catalog::Label(catalog::LabelRole::Eyebrow),
                .field = std::make_unique<catalog::EndpointRow>()};
        row.label->setTone(catalog::LabelTone::Muted);
        row.label->setText(info.label.isEmpty() ? endpoint.name : info.label);
        row.field->input()->setPlaceholderText(info.placeholder);
        row.field->input()->setText(row.endpoint.url);
        row.field->setState(catalog::EndpointRow::State::Untested);
        connect(row.field->input(), &QLineEdit::textEdited, this, &RestoreBackend::onEndpointEdited,
                qontrol::UNIQUE);
        connect(row.field->testButton(), &QPushButton::clicked, this,
                &RestoreBackend::onTestClicked, qontrol::UNIQUE);
        m_endpoints->push(row.label)->push(row.field->control())->push(row.field->note());
        m_rows.push_back(std::move(row));
    }
    m_settings_text->setText(TR("musig-restore-settings-text").arg(m_picker->currentText()));
    m_settings_text->setVisible(!m_rows.empty());
    m_endpoints->setVisible(!m_rows.empty());
    for (auto &row : m_rows) {
        test(row);
    }
}

void RestoreBackend::closeSettings() {
    m_rows.clear();
    catalog::clearRows(m_endpoints);
    m_endpoints->setVisible(false);
    m_settings_text->setVisible(false);
    m_save_req = 0;
    if (m_assembly == nullptr) {
        return;
    }
    disconnect(settings(), nullptr, this, nullptr);
    disconnect(m_assembly.get(), nullptr, this, nullptr);
    // Its plugin may be the caller.
    m_assembly.release()->deleteLater();
}

auto RestoreBackend::offered(const backend::Endpoint &endpoint) const -> backend::Endpoint {
    auto isUnset =
        host::ask(settings(), &backend::IBackendSettings::endpointInfo, endpoint.id).unset;
    return m_is_backed_up && isUnset ? backedUp(endpoint) : endpoint;
}

auto RestoreBackend::settings() const -> backend::IBackendSettings * {
    return m_assembly == nullptr ? nullptr : m_assembly->settings();
}

auto RestoreBackend::backedUp(const backend::Endpoint &endpoint) const -> backend::Endpoint {
    auto prefilled = endpoint;
    for (const auto &value : m_backup.value(QStringLiteral("endpoints")).toArray()) {
        auto saved = value.toObject();
        if (saved.value(QStringLiteral("id")).toString() == endpoint.id) {
            prefilled.url = saved.value(QStringLiteral("url")).toString();
            prefilled.verifyCertificate = saved.value(QStringLiteral("verifyCertificate")).toBool();
        }
    }
    return prefilled;
}

void RestoreBackend::test(Row &row) {
    row.endpoint.url = row.field->input()->text().trimmed();
    if (row.endpoint.url.isEmpty()) {
        return;
    }
    row.test_req = account::nextRequestId();
    row.field->setState(catalog::EndpointRow::State::Testing);
    host::request(settings(), &backend::IBackendSettings::testEndpoint, row.test_req, row.endpoint);
}

auto RestoreBackend::rowOfRequest(backend::RequestId request_id) -> Row * {
    auto row = std::ranges::find_if(m_rows, [request_id](const Row &candidate) {
        return request_id != 0 && candidate.test_req == request_id;
    });
    return row == m_rows.end() ? nullptr : &*row;
}

// The answer to a test of the former text no longer counts.
void RestoreBackend::onEndpointEdited() {
    for (auto &row : m_rows) {
        if (row.field->input() == sender()) {
            row.test_req = 0;
            row.edited = true;
            row.endpoint.url = row.field->input()->text().trimmed();
            row.field->setState(catalog::EndpointRow::State::Untested);
        }
    }
}

void RestoreBackend::onTestClicked() {
    for (auto &row : m_rows) {
        if (row.field->testButton() == sender()) {
            test(row);
        }
    }
}

void RestoreBackend::onEndpointTested(backend::RequestId request_id) {
    auto *row = rowOfRequest(request_id);
    if (row == nullptr) {
        return;
    }
    row->test_req = 0;
    row->field->setState(catalog::EndpointRow::State::Ok);
}

void RestoreBackend::onSettingsChanged() {
    if (m_restored) {
        return;
    }
    for (const auto &saved :
         host::ask(settings(), &backend::IBackendSettings::settings).endpoints) {
        auto endpoint = offered(saved);
        auto row = std::ranges::find_if(m_rows, [&endpoint](const Row &candidate) {
            return candidate.endpoint.id == endpoint.id;
        });
        if (row == m_rows.end() || row->edited ||
            (row->endpoint.url == endpoint.url &&
             row->endpoint.verifyCertificate == endpoint.verifyCertificate)) {
            continue;
        }
        row->endpoint = endpoint;
        row->field->input()->setText(endpoint.url);
        test(*row);
    }
}

void RestoreBackend::onSettingsError(backend::RequestId request_id, const QString &message) {
    if (request_id != 0 && request_id == m_save_req) {
        m_save_req = 0;
        showNotice(TR("musig-restore-settings-failed").arg(m_picker->currentText(), message));
        return;
    }
    auto *row = rowOfRequest(request_id);
    if (row == nullptr) {
        return;
    }
    row->test_req = 0;
    row->field->setState(catalog::EndpointRow::State::Failed, message);
}

void RestoreBackend::onSettingsRetired() {
    if (m_restored) {
        closeSettings();
        return;
    }
    showBackend();
}

void RestoreBackend::onAccountRestored(bool backend_saved) {
    m_restored = true;
    if (!backend_saved) {
        showNotice(TR("musig-restore-backend-unsaved"));
    } else if (settings() != nullptr) {
        saveSettings();
    }
    m_title->setVisible(false);
    m_picker->setVisible(false);
    m_settings_text->setVisible(false);
    m_endpoints->setVisible(false);
}

// A plugin may share its settings between its accounts: what passed no test is never saved.
void RestoreBackend::saveSettings() {
    auto saved = host::ask(settings(), &backend::IBackendSettings::settings);
    auto changed = false;
    for (auto &endpoint : saved.endpoints) {
        auto row = std::ranges::find_if(m_rows, [&endpoint](const Row &candidate) {
            return candidate.endpoint.id == endpoint.id;
        });
        if (row == m_rows.end() ||
            (row->endpoint.url == endpoint.url &&
             row->endpoint.verifyCertificate == endpoint.verifyCertificate)) {
            continue;
        }
        if (row->field->state() != catalog::EndpointRow::State::Ok) {
            showNotice(TR("musig-restore-settings-unsaved").arg(m_picker->currentText()));
            return;
        }
        endpoint = row->endpoint;
        changed = true;
    }
    if (!changed) {
        return;
    }
    m_save_req = account::nextRequestId();
    host::request(settings(), &backend::IBackendSettings::save, m_save_req, saved);
}

} // namespace musig
