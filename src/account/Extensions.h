#pragma once

#include <QString>

// The value extension operations of the built-in SP and Multikey providers that the shared
// account views use when a provider answers them. A provider that does not answers error(),
// and the view goes without what the extension adds.
namespace account::extension {

// IBlockchain::value(), payload the txid: what the details of a fetched transaction leave
// out, as {"version": int, "lockTime": int, "chainTip": int (absent when unknown),
// "scripts": {"<output index>": "<script>"} for the outputs that pay no address}.
inline const QString TRANSACTION_EXTRAS = QStringLiteral("reckless.transactionExtras");

// The endpoint of a BlindBit server, the one ENDPOINT_CAPABILITIES tells of.
inline const QString BLINDBIT_ENDPOINT = QStringLiteral("blindbit");

// IBackendSettings::value(), payload the endpoint id: what that server reports it serves, as
// {"tweaksOnly", "tweaksFullBasic", "tweaksFullWithDustFilter",
// "tweaksCutThroughWithDustFilter"}, each a bool.
inline const QString ENDPOINT_CAPABILITIES = QStringLiteral("reckless.endpointCapabilities");

// IAccountBackend::value(), no payload: the title of the list of each address kind's
// addresses awaiting payment, as {"<kind id>": text in the current language}. A kind left
// out is titled by its name.
inline const QString ADDRESS_KIND_TITLES = QStringLiteral("reckless.addressKindTitles");

// IAccountBackend::value(), no payload: how long each spend path still has to wait for each
// unspent coin, as {"paths": [{"name": text, empty for none, "signers": [names], "threshold":
// int, "relative": blocks after the coin confirms, "absolute": height, 0 for none}], "coins":
// {"<txid:vout>": [{"timelocked": bool, "blocks": left before it can spend the coin, absent
// when not known} per path]}}, empty for an account whose coins have no spend path to choose.
// The same value comes as a valueEvent() of this name whenever it changes.
inline const QString COIN_LOCKS = QStringLiteral("reckless.coinLocks");

// IBackendSettings::value(), no payload: whether an endpoint operation (a test, a save, a
// connection change) runs, as a bool. The same value comes as a valueEvent() of this name
// whenever it changes.
inline const QString ENDPOINTS_BUSY = QStringLiteral("reckless.endpointsBusy");

// A built-in restore target's (IAccountBackend) valueEvent(), before each backupInspected():
// the blockchain backend plugin the backed up account synced from, as {"moduleId",
// "pluginId" (empty when unknown), "name", "endpoints": [{"id", "url", "verifyCertificate"}]},
// null for Electrum. value(), payload {"moduleId", "pluginId"}, null for Electrum: the
// backend the next restore() saves for the account.
inline const QString RESTORE_BACKEND = QStringLiteral("reckless.restoreBackend");

// A built-in restore target's (IAccountBackend) valueEvent(), before restored(): the account
// made, as {"account": id, "backendSaved": bool (the backend set through RESTORE_BACKEND is
// the account's), "psbtsLeft": how many of the backup's PSBTs the account did not take}.
inline const QString RESTORED_ACCOUNT = QStringLiteral("reckless.restoredAccount");

} // namespace account::extension
