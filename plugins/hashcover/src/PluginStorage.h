#pragma once

#include <QByteArray>
#include <QJsonObject>
#include <QList>
#include <QObject>
#include <QString>

class IModule;
class IStorage;

namespace hashcover {

// The plugin's private storage, one request at a time: opened on first use, every
// request answered once by done(). Paths are logical paths of the storage (storage.h).
class PluginStorage : public QObject {
    Q_OBJECT

public:
    explicit PluginStorage(IModule *owner);

    // Each returns the id done() answers it with.
    auto read(const QString &path) -> quint64;
    auto write(const QString &path, const QByteArray &data) -> quint64;
    auto mkdir(const QString &path) -> quint64;
    auto list(const QString &path) -> quint64;
    auto remove(const QString &path) -> quint64;

    // No request waits or runs.
    [[nodiscard]] auto idle() const -> bool;

signals:
    // `error` is empty on success; `answer` is the host's answer (data, entries...).
    void done(quint64 id, QString error, QJsonObject answer);
    void drained();

public slots:
    void onCompleted(const QByteArray &message);

protected:
    auto enqueue(QJsonObject request) -> quint64;
    void sendNext();

private:
    IModule *m_owner = nullptr;
    IStorage *m_storage = nullptr;
    QString m_handle;
    QList<QPair<quint64, QJsonObject>> m_queue;
    quint64 m_next_id = 0;
    QString m_running;
    quint64 m_running_id = 0;
    bool m_opening = false;
};

} // namespace hashcover
