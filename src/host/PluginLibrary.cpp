#include "PluginLibrary.h"
#include "PluginGuard.h"
#include "PluginMetadata.h"
#include "interfaces/module.h"

#include <QCryptographicHash>
#include <QHash>
#include <QMetaObject>
#include <QMutex>
#include <QMutexLocker>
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
#include <QLibrary>
#include <QTemporaryDir>
#ifdef Q_OS_WIN
#include <qt_windows.h>
#else
#include <dlfcn.h>
#endif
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

auto pluginHost() -> PluginHost {
    return {.iid = rust::String(RECKLESS_IPlugin_IID),
            .qt_major = QT_VERSION_MAJOR,
            .qt_minor = QT_VERSION_MINOR,
            .arch_requirements = hostArchRequirements()};
}

auto installPluginBundle(const QString &path, const QString &confirmed) -> PluginInstallResult {
    return ::plugin_install(rust::String(path.toStdString()), rust::String(confirmed.toStdString()),
                            pluginHost());
}

namespace {

// The entry point Q_PLUGIN_METADATA exports: the plugin's root object, a new one once the
// last was deleted.
using PluginInstanceFn = QObject *(*)();

#ifdef Q_OS_LINUX

// Null with `error` set when the library does not map.
auto mapLibrary(const QByteArray &bytes, const QString &name, QString &error) -> PluginInstanceFn {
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

// Null with `error` set when the library does not map. Not through QPluginLoader: it loads
// nothing in a static Qt, the one of the releases.
auto mapLibrary(const QByteArray &bytes, const QString &name, QString &error) -> PluginInstanceFn {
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
    QLibrary library(file.fileName());
    // Never unmapped, and a symbol the host lacks is an error here, not a crash later.
    library.setLoadHints(QLibrary::PreventUnloadHint | QLibrary::ResolveAllSymbolsHint);
    if (!library.load()) {
        error = library.errorString();
        return nullptr;
    }
    auto entry = reinterpret_cast<PluginInstanceFn>(library.resolve("qt_plugin_instance"));
    if (entry == nullptr) {
        error = QStringLiteral("not a Qt plugin: no qt_plugin_instance");
    }
    return entry;
}

#endif

struct MappedLibrary {
    PluginInstanceFn entry = nullptr;
    QPointer<QObject> root;
};

// Every library mapped since Reckless started, by the sha256 of its bytes.
auto mappedLibraries() -> std::map<QByteArray, MappedLibrary> & {
    static std::map<QByteArray, MappedLibrary> libraries;
    return libraries;
}

// The image `address` is mapped from, null when none is.
auto imageOf(const void *address) -> const void * {
#ifdef Q_OS_WIN
    HMODULE module = nullptr;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       reinterpret_cast<LPCWSTR>(address), &module);
    return module;
#else
    Dl_info info{};
    return dladdr(address, &info) != 0 ? info.dli_fbase : nullptr;
#endif
}

// Which library each class met so far comes from. Nothing here goes stale: no library is
// ever unmapped.
struct ClassOwners {
    QMutex mutex;
    QHash<const void *, QString> libraries;
    QHash<const QMetaObject *, QString> classes;
};

auto classOwners() -> ClassOwners & {
    static ClassOwners owners;
    return owners;
}

void addLibrary(const QObject &root, const QString &hash) {
    auto &owners = classOwners();
    QMutexLocker lock(&owners.mutex);
    if (const auto *image = imageOf(root.metaObject()); image != nullptr) {
        owners.libraries.insert(image, hash);
    }
    // The classes its constructor used were met before the library was known.
    owners.classes.clear();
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
    auto hash = QCryptographicHash::hash(bytes, QCryptographicHash::Sha256);
    auto &library = mappedLibraries()[hash];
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
    try {
        library.root = library.entry();
    } catch (...) {
        m_error = host::thrownText();
        return false;
    }
    if (library.root == nullptr) {
        m_error = QStringLiteral("the plugin created no instance");
        return false;
    }
    m_instance = library.root;
    addLibrary(*library.root, QString::fromLatin1(hash.toHex()));
    return true;
}

auto PluginLibrary::owner(const QObject *object) -> QString {
    auto &owners = classOwners();
    QMutexLocker lock(&owners.mutex);
    if (owners.libraries.isEmpty()) {
        return {};
    }
    for (const auto *current = object; current != nullptr; current = current->parent()) {
        const auto *type = current->metaObject();
        auto known = owners.classes.constFind(type);
        if (known == owners.classes.constEnd()) {
            known = owners.classes.insert(type, owners.libraries.value(imageOf(type)));
        }
        if (!known->isEmpty()) {
            return *known;
        }
    }
    return {};
}

void PluginLibrary::deleteInstance() {
    delete m_instance.data();
}
