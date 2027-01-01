#pragma once

#include <QList>
#include <QString>
#include <cstdint>

class IModule;
class QObject;
class QWidget;

namespace catalog {
class Button;
} // namespace catalog

namespace views {

// An instance a module can start, the creators left out: the Account Type modal lists them.
struct LauncherEntry {
    IModule *module = nullptr;
    QString id;
    QString name;
};

// By IModule::keepsAccounts(): the launcher lists the accounts, the Plugins tab the others.
enum class EntryKind : std::uint8_t { Account, Plugin };

// The entries of the enabled modules, as the registry last got them.
[[nodiscard]] auto launcherEntries(EntryKind kind) -> QList<LauncherEntry>;
// The button of `entry`, whose click is passed to openLauncherEntry().
[[nodiscard]] auto launcherButton(const LauncherEntry &entry) -> catalog::Button *;
// Starts the entry of the clicked `button`. One still closing is told under `closing_title`.
void openLauncherEntry(const QObject *button, const QString &closing_title);
// Dims the `row` of an entry open or closing. An open one can't be clicked; a closing one
// can, to tell why it does not open yet.
void dimUnavailable(QWidget *row, const LauncherEntry &entry);

} // namespace views
