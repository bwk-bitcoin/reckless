#pragma once

#include <QHash>
#include <QList>
#include <QObject>
#include <QString>
#include <QTimer>
#include <cstdint>
#include <memory>
#include <optional>
#include <reckless.h>

class PluginRegistry;

// The plugin store as last downloaded, and the work on it: one request at a time, each on
// its own thread. Nothing waits for a download, quitting included.
class PluginStore final : public QObject {
    Q_OBJECT

public:
    explicit PluginStore(PluginRegistry *registry, QObject *parent = nullptr);

    // Empty until the first read answered.
    [[nodiscard]] auto view() const -> const std::optional<PluginStoreView> &;
    // The list is being downloaded, or is about to be.
    [[nodiscard]] auto refreshing() const -> bool;
    // The plugin being installed, or about to be, empty for none.
    [[nodiscard]] auto installing() const -> QString;
    // Why the last download of the list failed.
    [[nodiscard]] auto error() const -> QString;
    // Why the settings were not saved.
    [[nodiscard]] auto settingsError() const -> QString;
    // Reads the store again: what is installed changed.
    void read();
    void refresh();
    void setSettings(StoreRefresh refresh, bool allow_unreviewed);
    // `confirmed` is the digest of a build the user was warned about.
    void install(const QString &plugin_id, const QString &version, const QString &confirmed = {});

signals:
    void changed();
    void installFinished(const PluginInstallResult &result);

public slots:
    void onRefreshTick();
    void onRequestFinished();

protected:
    enum class Kind : std::uint8_t { Read, Refresh, Settings, Install };

    struct Request {
        Kind kind = Kind::Read;
        StoreSettings settings{};
        QString plugin_id;
        QString version;
        QString confirmed;
    };

    // Only copied values cross to the thread, which may outlive this object.
    struct Answer {
        PluginStoreView view{};
        QString error;
        PluginInstallResult installed{};
    };

    void add(const Request &request);
    void startNext();
    static void run(const Request &request, Answer &answer);
    [[nodiscard]] auto pending(Kind kind) const -> const Request *;
    // Follows the settings just read: the periodic downloads, and the one at startup.
    void schedule();

private:
    PluginRegistry *m_registry = nullptr;
    std::optional<PluginStoreView> m_view;
    QString m_error;
    QString m_settings_error;
    // The first one is running while `m_answer` is set.
    QList<Request> m_requests;
    std::shared_ptr<Answer> m_answer;
    bool m_scheduled = false;
    QTimer m_refresh_timer;
};
