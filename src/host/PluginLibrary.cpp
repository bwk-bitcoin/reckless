#include "PluginLibrary.h"
#include "PluginMetadata.h"
#include "interfaces/module.h"

#include <QCryptographicHash>
#include <QObject>
#include <QString>
#include <QStringLiteral>
#include <QtCore/qconfig.h>
#include <QtPlugin>
#include <QtTypes>
#include <cstddef>
#include <cstdint>
#include <map>
#include <reckless.h>

#ifdef Q_OS_LINUX
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>
#else
#include <QFile>
#include <QPluginLoader>
#include <QTemporaryDir>
#include <memory>
#endif

auto hostArchRequirements() -> quint8 {
    auto requirements = QPluginMetaData::archRequirements();
#ifdef Q_PROCESSOR_X86_64
    // Test the CPU, not just the instruction set used to compile the host.
    requirements = (requirements & 0x80) | ::host_cpu_level();
#endif
    return requirements;
}

auto pluginMetadataError(const QByteArray &bytes, const QString &expected_iid) -> QString {
    auto error = ::plugin_admission(
        rust::Slice<const std::uint8_t>(reinterpret_cast<const std::uint8_t *>(bytes.constData()),
                                        bytes.size()),
        rust::String(expected_iid.toStdString()), QT_VERSION_MAJOR, QT_VERSION_MINOR,
        hostArchRequirements());
    return QString::fromUtf8(error.data(), error.size());
}

auto installPluginBundle(const QString &path) -> PluginInstallResult {
    return ::plugin_install(rust::String(path.toStdString()), rust::String(RECKLESS_IPlugin_IID),
                            QT_VERSION_MAJOR, QT_VERSION_MINOR, hostArchRequirements());
}

namespace {

#ifdef Q_OS_LINUX

// The entry point Q_PLUGIN_METADATA exports: the plugin's root object, a new one once the
// last was deleted.
using PluginInstanceFn = QObject *(*)();
using LibraryEntry = PluginInstanceFn;

auto createRoot(LibraryEntry entry) -> QObject * {
    return entry();
}

// Null with `error` set when the library does not map.
auto mapLibrary(const QByteArray &bytes, const QString &name, QString &error) -> LibraryEntry {
    int fd = memfd_create(name.toUtf8().constData(), MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0) {
        error = QStringLiteral("memfd_create failed");
        return nullptr;
    }
    qsizetype written = 0;
    while (written < bytes.size()) {
        ssize_t n = ::write(fd, bytes.constData() + written,
                            static_cast<std::size_t>(bytes.size() - written));
        if (n <= 0) {
            ::close(fd);
            error = QStringLiteral("could not write the library to memory");
            return nullptr;
        }
        written += n;
    }
    if (fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) < 0) {
        ::close(fd);
        error = QStringLiteral("could not seal the admitted library bytes");
        return nullptr;
    }
    QByteArray path = QStringLiteral("/proc/self/fd/%1").arg(fd).toUtf8();
    auto *handle = dlopen(path.constData(), RTLD_NOW | RTLD_LOCAL);
    if (handle == nullptr) {
        const char *reason = dlerror();
        error = QString::fromUtf8(reason != nullptr ? reason : "dlopen failed");
        ::close(fd);
        return nullptr;
    }
    // Mapped: `fd` stays open with it. dlopen caches names, so reusing /proc/self/fd/N
    // could return this library for another.
    auto entry = reinterpret_cast<PluginInstanceFn>(dlsym(handle, "qt_plugin_instance"));
    if (entry == nullptr) {
        error = QStringLiteral("not a Qt plugin: no qt_plugin_instance");
    }
    return entry;
}

#else

using LibraryEntry = QPluginLoader *;

auto createRoot(LibraryEntry entry) -> QObject * {
    return entry->instance();
}

// Null with `error` set when the library does not map.
auto mapLibrary(const QByteArray &bytes, const QString &name, QString &error) -> LibraryEntry {
    QTemporaryDir directory;
    if (!directory.isValid()) {
        error = directory.errorString();
        return nullptr;
    }
    QFile file(directory.filePath(name));
    if (!file.open(QIODevice::WriteOnly) || file.write(bytes) != bytes.size()) {
        error = file.errorString();
        return nullptr;
    }
    file.close();
    auto loader = std::make_unique<QPluginLoader>(file.fileName());
    if (!loader->load()) {
        error = loader->errorString();
        return nullptr;
    }
    // Never deleted: it holds the mapping.
    return loader.release();
}

#endif

struct MappedLibrary {
    LibraryEntry entry = nullptr;
    QPointer<QObject> root;
};

// Every library mapped since Reckless started, by the sha256 of its bytes.
auto mappedLibraries() -> std::map<QByteArray, MappedLibrary> & {
    static std::map<QByteArray, MappedLibrary> libraries;
    return libraries;
}

} // namespace

PluginLibrary::~PluginLibrary() {
    deleteInstance();
}

auto PluginLibrary::instance() const -> QObject * {
    return m_instance.data();
}

auto PluginLibrary::errorString() const -> QString {
    return m_error;
}

auto PluginLibrary::load(const QByteArray &bytes, const QString &name) -> bool {
    m_error = pluginMetadataError(bytes, QString::fromLatin1(RECKLESS_IPlugin_IID));
    if (!m_error.isEmpty()) {
        return false;
    }
    auto &library = mappedLibraries()[QCryptographicHash::hash(bytes, QCryptographicHash::Sha256)];
    // It would answer this same root object, another plugin's.
    if (library.root != nullptr) {
        m_error = QStringLiteral("the library is already loaded");
        return false;
    }
    if (library.entry == nullptr) {
        library.entry = mapLibrary(bytes, name, m_error);
    }
    if (library.entry == nullptr) {
        return false;
    }
    library.root = createRoot(library.entry);
    if (library.root == nullptr) {
        m_error = QStringLiteral("the plugin created no instance");
        return false;
    }
    m_instance = library.root;
    return true;
}

void PluginLibrary::deleteInstance() {
    delete m_instance.data();
}
