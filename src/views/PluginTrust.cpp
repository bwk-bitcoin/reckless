#include "PluginTrust.h"

#include "catalog/Variants.h"
#include "i18n/Tr.h"

namespace views {

auto trustPill(PluginTrust trust) -> catalog::Badge * {
    switch (trust) {
    case PluginTrust::Reviewed:
        return catalog::pillPluginReviewed();
    case PluginTrust::External:
        return catalog::pillPluginExternal();
    case PluginTrust::Unsigned:
        break;
    }
    return catalog::pillPluginUnsigned();
}

auto stopReason(PluginStop stop) -> QString {
    switch (stop) {
    case PluginStop::Malicious:
        return TR("plugin-stop-malicious");
    case PluginStop::Key:
        return TR("plugin-stop-key");
    case PluginStop::None:
        break;
    }
    return {};
}

auto refusal(PluginAdmission admission, bool from_store) -> QString {
    switch (admission) {
    case PluginAdmission::Malicious:
        return TR("plugin-refused-malicious");
    case PluginAdmission::Unreviewed:
        return from_store ? TR("plugin-refused-unsigned") : TR("plugin-refused-unreviewed");
    case PluginAdmission::OtherAuthor:
        return TR("plugin-refused-author");
    case PluginAdmission::Install:
    case PluginAdmission::Confirm:
        break;
    }
    return {};
}

} // namespace views
