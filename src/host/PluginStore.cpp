#include "PluginStore.h"

#include "PluginMetadata.h"
#include "PluginRegistry.h"

#include <QThread>
#include <algorithm>
#include <common.h>
#include <string>
#include <utility>

namespace {

constexpr int REFRESH_INTERVAL_MS = 10 * 60 * 1000;

} // namespace

PluginStore::PluginStore(PluginRegistry *registry, QObject *parent)
    : QObject(parent),
      m_registry(registry) {
    m_refresh_timer.setInterval(REFRESH_INTERVAL_MS);
    connect(&m_refresh_timer, &QTimer::timeout, this, &PluginStore::onRefreshTick, qontrol::UNIQUE);
    read();
}

auto PluginStore::view() const -> const std::optional<PluginStoreView> & {
    return m_view;
}

auto PluginStore::pending(Kind kind) const -> const Request * {
    auto request = std::ranges::find(m_requests, kind, &Request::kind);
    return request != m_requests.end() ? &*request : nullptr;
}

auto PluginStore::refreshing() const -> bool {
    return pending(Kind::Refresh) != nullptr;
}

auto PluginStore::installing() const -> QString {
    const auto *request = pending(Kind::Install);
    return request != nullptr ? request->plugin_id : QString();
}

auto PluginStore::error() const -> QString {
    return m_error;
}

auto PluginStore::settingsError() const -> QString {
    return m_settings_error;
}

void PluginStore::read() {
    add({.kind = Kind::Read});
}

void PluginStore::refresh() {
    if (!refreshing()) {
        add({.kind = Kind::Refresh});
    }
}

void PluginStore::setSettings(StoreRefresh refresh, bool allow_unreviewed) {
    StoreSettings settings{.refresh = refresh, .allow_unreviewed = allow_unreviewed};
    // Shown while it is saved. The answer tells what was.
    if (m_view.has_value()) {
        m_view->settings = settings;
    }
    add({.kind = Kind::Settings, .settings = settings});
}

void PluginStore::install(const QString &plugin_id, const QString &version,
                          const QString &confirmed) {
    if (installing().isEmpty()) {
        add({.kind = Kind::Install,
             .plugin_id = plugin_id,
             .version = version,
             .confirmed = confirmed});
    }
}

void PluginStore::add(const Request &request) {
    m_requests.append(request);
    startNext();
    emit changed();
}

void PluginStore::startNext() {
    if (m_answer != nullptr || m_requests.isEmpty()) {
        return;
    }
    m_answer = std::make_shared<Answer>();
    auto *thread = QThread::create(
        [request = m_requests.first(), answer = m_answer] { run(request, *answer); });
    connect(thread, &QThread::finished, this, &PluginStore::onRequestFinished, qontrol::UNIQUE);
    connect(thread, &QThread::finished, thread, &QThread::deleteLater, qontrol::UNIQUE);
    thread->start();
}

void PluginStore::run(const Request &request, Answer &answer) {
    rust::String error;
    switch (request.kind) {
    case Kind::Read:
        break;
    case Kind::Refresh:
        error = ::plugin_store_refresh();
        break;
    case Kind::Settings:
        error = ::plugin_store_set_settings(request.settings);
        break;
    case Kind::Install:
        answer.installed =
            ::plugin_store_install(rust::String(request.plugin_id.toStdString()),
                                   rust::String(request.version.toStdString()),
                                   rust::String(request.confirmed.toStdString()), pluginHost());
        break;
    }
    answer.error = QString::fromStdString(std::string(error));
    answer.view = ::plugin_store_view(pluginHost());
}

void PluginStore::schedule() {
    auto refreshes = m_view->settings.refresh;
    if (refreshes != StoreRefresh::Periodic) {
        m_refresh_timer.stop();
    } else if (!m_refresh_timer.isActive()) {
        m_refresh_timer.start();
    }
    if (!std::exchange(m_scheduled, true) && refreshes != StoreRefresh::Manual) {
        refresh();
    }
}

void PluginStore::onRefreshTick() {
    refresh();
}

void PluginStore::onRequestFinished() {
    auto answer = std::exchange(m_answer, nullptr);
    auto request = m_requests.takeFirst();
    m_view = std::move(answer->view);
    for (const auto &waiting : std::as_const(m_requests)) {
        if (waiting.kind == Kind::Settings) {
            m_view->settings = waiting.settings;
        }
    }
    if (request.kind == Kind::Refresh) {
        m_error = answer->error;
    } else if (request.kind == Kind::Settings) {
        m_settings_error = answer->error;
    }
    if (m_view->is_ok) {
        schedule();
    }
    startNext();
    // Its alerts, and what it lists, tell on the plugins installed.
    bool rescans = request.kind == Kind::Install
                       ? answer->installed.is_ok
                       : request.kind == Kind::Refresh && m_error.isEmpty();
    if (rescans) {
        m_registry->rescanDiscoveredPlugins();
    }
    emit changed();
    // Last: who listens may show a modal.
    if (request.kind == Kind::Install) {
        emit installFinished(answer->installed);
    }
}
