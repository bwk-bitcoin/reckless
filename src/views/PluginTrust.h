#pragma once

#include <QString>
#include <reckless.h>

namespace catalog {
class Badge;
} // namespace catalog

// How a plugin's signatures and the store's alerts are told, the same in the Plugin
// Manager, in the store and in the warnings.
namespace views {

auto trustPill(PluginTrust trust) -> catalog::Badge *;
// Why an alert stops a plugin, empty for none.
auto stopReason(PluginStop stop) -> QString;
// Why a plugin may not be installed, empty when it may.
auto refusal(PluginAdmission admission, bool from_store) -> QString;

} // namespace views
