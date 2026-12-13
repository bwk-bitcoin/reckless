#pragma once

#include <QString>
#include <QtGlobal>

#include <interfaces/enums.h>
#include <interfaces/types.h>

#define RECKLESS_PLUGIN_ID "hashcover"
#include <interfaces/tr.h>

#include "hashcover/lib.rs.h"

namespace hashcover {

inline constexpr const char *PLUGIN_ID = "hashcover";
inline constexpr const char *CREATE_INSTANCE_ID = "hashcover.create";
inline constexpr const char *ACCOUNTS_DIR = "accounts";
inline constexpr const char *CONFIG_FILE = "config.json";

// A request id of this plugin, never 0.
auto nextReqId() -> ReqId;

auto toRust(plugin::Network network) -> Network;
auto fromRust(Network network) -> plugin::Network;
auto networkName(plugin::Network network) -> QString;

auto toQString(const rust::String &text) -> QString;
auto toRust(const QString &text) -> rust::String;

// The label of a backup path, in the current language.
auto backupLabel(Backup backup) -> QString;

auto formatBtc(quint64 sats) -> QString;

} // namespace hashcover
