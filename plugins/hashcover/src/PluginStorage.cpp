#include "PluginStorage.h"

#include <QJsonArray>
#include <QJsonDocument>

#include <Qontrol>
#include <common.h>

#include <interfaces/host.h>
#include <interfaces/storage.h>

namespace hashcover {

namespace {

constexpr quint64 OPEN_ID = 0;

auto op(const QString &name, const QString &path) -> QJsonObject {
    return {{QStringLiteral("op"), name}, {QStringLiteral("path"), path}};
}

} // namespace

PluginStorage::PluginStorage(IModule *owner) : m_owner(owner) {
}

auto PluginStorage::read(const QString &path) -> quint64 {
    return enqueue(op(QStringLiteral("read"), path));
}

auto PluginStorage::write(const QString &path, const QByteArray &data) -> quint64 {
    auto request = op(QStringLiteral("write"), path);
    request.insert(QStringLiteral("data"), QString::fromLatin1(data.toBase64()));
    request.insert(QStringLiteral("mode"), QStringLiteral("upsert"));
    return enqueue(request);
}

auto PluginStorage::mkdir(const QString &path) -> quint64 {
    return enqueue(op(QStringLiteral("mkdir"), path));
}

auto PluginStorage::list(const QString &path) -> quint64 {
    return enqueue(op(QStringLiteral("list"), path));
}

auto PluginStorage::remove(const QString &path) -> quint64 {
    auto request = op(QStringLiteral("remove"), path);
    request.insert(QStringLiteral("recursive"), true);
    return enqueue(request);
}

auto PluginStorage::idle() const -> bool {
    return m_queue.isEmpty() && m_running.isEmpty();
}

auto PluginStorage::enqueue(QJsonObject request) -> quint64 {
    ++m_next_id;
    m_queue.append({m_next_id, std::move(request)});
    sendNext();
    return m_next_id;
}

void PluginStorage::sendNext() {
    if (!m_running.isEmpty() || m_queue.isEmpty()) {
        return;
    }
    if (m_storage == nullptr) {
        m_storage = Host::get()->storage(m_owner);
        if (m_storage == nullptr) {
            auto failed = m_queue;
            m_queue.clear();
            for (const auto &[id, request] : failed) {
                emit done(id, QStringLiteral("unavailable"), {});
            }
            emit drained();
            return;
        }
        connect(m_storage, &IStorage::completed, this, &PluginStorage::onCompleted,
                qontrol::UNIQUE);
    }
    QJsonObject request;
    if (m_handle.isEmpty()) {
        m_opening = true;
        m_running_id = OPEN_ID;
        request = {{QStringLiteral("op"), QStringLiteral("open")},
                   {QStringLiteral("storage"), QStringLiteral("private")}};
    } else {
        auto [id, queued] = m_queue.takeFirst();
        m_running_id = id;
        request = queued;
        request.insert(QStringLiteral("storage"), m_handle);
    }
    m_running = QString::number(m_running_id) + QStringLiteral("-") +
                QString::number(reinterpret_cast<quintptr>(this));
    request.insert(QStringLiteral("id"), m_running);
    m_storage->request(QJsonDocument(request).toJson(QJsonDocument::Compact));
}

void PluginStorage::onCompleted(const QByteArray &message) {
    auto answer = QJsonDocument::fromJson(message).object();
    if (answer.value(QStringLiteral("id")).toString() != m_running) {
        return;
    }
    m_running.clear();
    auto error = answer.value(QStringLiteral("error")).toString();
    if (m_opening) {
        m_opening = false;
        if (!error.isEmpty()) {
            auto failed = m_queue;
            m_queue.clear();
            for (const auto &[id, request] : failed) {
                emit done(id, error, {});
            }
            emit drained();
            return;
        }
        m_handle = answer.value(QStringLiteral("storage")).toString();
    } else {
        emit done(m_running_id, error, answer);
    }
    sendNext();
    if (idle()) {
        emit drained();
    }
}

} // namespace hashcover
