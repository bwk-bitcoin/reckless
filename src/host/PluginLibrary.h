#pragma once

#include <QByteArray>
#include <QObject>
#include <QPointer>
#include <QString>

// An external plugin's library, loaded from bytes held in memory: the bytes opened
// from the app state, the ones the host hashed (ws-plaude/silent#41). Never from a
// path another process could swap.
//
// Linux: the bytes go to an anonymous memory file (memfd_create) and the library is
// opened from /proc/self/fd/N, its Qt entry point called by hand. macOS and Windows:
// a temporary file in a private directory, removed once loaded where the system lets a
// loaded library's file go (not Windows).
//
// A library stays mapped until Reckless exits, whatever becomes of its root object: a
// plugin leaves callbacks into its code in libraries the whole process shares (OpenSSL's
// ex_data), which would run unmapped code. The same bytes loaded again get a new root
// object from the mapping already there; other bytes, a new version, get their own.
class PluginLibrary final {
public:
    PluginLibrary() = default;
    ~PluginLibrary();
    PluginLibrary(const PluginLibrary &) = delete;
    auto operator=(const PluginLibrary &) -> PluginLibrary & = delete;
    PluginLibrary(PluginLibrary &&) = delete;
    auto operator=(PluginLibrary &&) -> PluginLibrary & = delete;

    // Loads `bytes`, a library named `name` (for its type), and creates its root
    // object. False with errorString() set when it does not load. GUI thread.
    auto load(const QByteArray &bytes, const QString &name) -> bool;
    // The plugin's root object, null until loaded.
    [[nodiscard]] auto instance() const -> QObject *;
    // Deletes the root object; the library stays mapped.
    void deleteInstance();
    [[nodiscard]] auto errorString() const -> QString;
    // The sha256, in hex, of the library `object` or its nearest parent that is a plugin's
    // comes from; empty for the host's own. Any thread, on that thread's objects.
    [[nodiscard]] static auto owner(const QObject *object) -> QString;

private:
    QString m_error;
    QPointer<QObject> m_instance;
};
