# Reckless Plugin System

Reckless is extensible through plugins. External logic (new account kinds, data
feeds, extra tabs, settings sections, themes) can be imported as a single ZIP bundle
and enabled at runtime without rebuilding the app.

This document describes the architecture and the contract a plugin author works
against. It is the design reference; implementation lands incrementally.

## Core Model: Plugin, Module, Instance, Capabilities

There is **no taxonomy of module "types".** There are three levels and a single
invariant:

- **Plugin**: a bundle containing a native **library** (`.so`/`.dll`/`.dylib`),
  manifest metadata and optional translations. A plugin **contains one or more modules** and exposes them to the host
  (`modules() -> [IModule*]`). It is the unit of distribution, discovery, and
  enable/disable; it is not itself a module.
- **Module** (`IModule`): a unit of functionality inside a plugin. It owns its
  instances and their IDs: `list()` asks for the instances it **can start** as
  `(id, name)` pairs (the launcher renders one button per entry, labelled by name),
  and `startInstance(id)` brings one up. The module manages any persistence; the host
  does not own instance state.
- **Instance** (`IInstance`): a configured, running entity created from a module.
  **The invariant: every instance is an `IInstance`.** An `IInstance` exposes the
  **data** capabilities (`IAccount`, `IFeed`, `ISigner`, `IThemeProvider`) as
  sub-objects; which ones a given instance actually offers is decided **per
  capability** by `implemented()`.

`implemented()` is a **hardcoded, compile-time constant** (`const`): a capability is
either built into this instance or it is not. If `implemented()` is `false` the
capability is **inert**: its methods do nothing and it **never emits a result
signal**. Discovery is therefore just "check `implemented()`": no registrar, no
`qobject_cast` probing.

**UI is not a capability; it is pushed.** An instance does not expose tab/settings/
wizard interfaces for the host to pull. Instead the instance **calls the host** to
register a widget and gets back an id it later uses to update or remove it:
`openTab(widget, this) -> TabId`, `addSettingSection(widget, this) -> SectionId`,
`openWizard(widget, this) -> WizardId` (with `close`/`del` counterparts). A headless
instance (e.g. a feed) simply never calls them.

Cardinality follows from the invariant: each data capability appears **once per
instance**. More of something means more instances. A wallet module with three
accounts is **three instances**, each an `IInstance` whose account capability is
`implemented()`. A price-feed instance has its feed `implemented()` and pushes no UI.

| Data capability  | What it provides                                       |
|------------------|-------------------------------------------------------|
| `IAccount`       | An account: coins, addresses, balance                 |
| `IFeed`          | Pushed data: fee rate, conversion rate, raw bytes     |
| `ISigner`        | Full interface to a signing device                    |
| `IThemeProvider` | Named color palettes selectable in Settings           |

An "account type" (SP, miniscript, Liana, bark) is a module whose instances have the
account capability implemented and that push a tab (and usually a create wizard);
signing is a **separate** capability (`ISigner`), not part of the account. A
price-feed module's instances have the feed capability implemented and push no UI. An
aggregated-graph instance has no data capability implemented, pushes a tab, and
*consumes* other instances' accounts + feeds. Nothing is special-cased.

```
   app start: the launcher asks every enabled module what it can start:
             module->list()  -> instances(req, [(id, name)])  // startable, not live
             launcher renders one button per (id, name)

   user clicks a button:
             module->startInstance(id)
             module constructs the IInstance and calls
                 host->registerInstance(id, instance, module)
             the instance then PUSHES any UI it wants:
                 host->openTab(widget, instance)            -> TabId
                 host->addSettingSection(widget, instance)  -> SectionId
                 host->openWizard(widget, instance)         -> WizardId
             and exposes data via its capabilities, gated by implemented():
                 instance->account()->implemented()  -> true / false
                 (false => inert: no-op, never emits a result signal)
```

> A **plugin** is one delivery vehicle for modules; the modules it contains
> implement `IModule` / `IInstance` exactly like built-in ones.

## Built-in vs External Modules

Modules reach the app two ways; the module/instance/capability contract is identical
either way.

- **Built-in**: shipped in mainline Reckless, **statically linked** into the binary
  (e.g. the Silent Payments module). Trusted, always enabled. Registered via
  `Q_IMPORT_PLUGIN`.
- **External (a plugin)**: an imported bundle encrypted in the application's state
  under `~/.reckless/plugins/`. One plugin **contains one or more modules**. Disabled by
  default; the user enables the plugin, which brings up all of its modules.

## Distribution unit: one ZIP bundle

Distribute one ZIP file. `.reckless` is a conventional filename suffix, not a format
requirement. The importer detects ZIP contents; the same bytes work with a renamed
or extensionless filename. Drop the bundle on Settings to import it. Directories,
loose native libraries and standalone JSON files are rejected even when matching
sidecars are nearby. The distributable is not encrypted with a user's installation
key.

The ZIP has a fixed root manifest and declared payload paths:

```text
manifest.json
payload/libmyplugin.so
i18n/reckless_en.lang          # optional
i18n/reckless_fr.lang          # optional
i18n/app/reckless_nl.lang      # optional, translates the app itself
signatures.json                # optional, added by `reckless-plugin`
```

Only declared files are allowed. Do not include directory records, source files,
sidecars, links, or alternate libraries. A Windows bundle names a `.dll`; a macOS
bundle names a `.dylib`. Build one bundle for each supported native target.

The manifest is a strict typed JSON object. Example for a Linux x86-64 library
built with Qt 6.8 and baseline x86-64 requirements:

```json
{
  "format_version": 1,
  "id": "myplugin",
  "name": "My plugin",
  "version": "0.1.0",
  "description": "Example plugin",
  "author": "Plugin author",
  "capabilities": ["feed"],
  "access": [],
  "entry": {
    "kind": "native",
    "library": "payload/libmyplugin.so",
    "compatibility": {
      "iid": "dev.reckless.IPlugin/1.0",
      "target_os": "linux",
      "target_arch": "x86_64",
      "qt_major": 6,
      "qt_minor": 8,
      "arch_requirements": 1
    }
  },
  "translations": ["i18n/reckless_en.lang", "i18n/reckless_fr.lang"],
  "app_translations": []
}
```

Use the actual build's Qt version and embedded architecture requirements, not the
example values. `format_version` versions the container contract, `version` is a
display/release version, and `iid` versions the public plugin ABI. They are separate.
All fields are required; the arrays may be empty. Unknown fields, duplicate
JSON keys, invalid field types, unsupported entry kinds and incompatible platforms
are rejected. `entry.kind` is `native`, or `translation` for a bundle without a
library. A future process entry can use the same outer container; no process runner
or OS sandbox is implemented here.

`app_translations` is for a bundle that translates the app, see
[Translating the app](#translating-the-app).

`access` lists what the plugin asks the user for, each once, see
[Callers and access](#callers-and-access): `accounts`, `labels`
and `psbts` (both only with `accounts`), `keys`, `saved_data`.

Import reads the manifest and library without loading plugin code. Native admission
checks the exact payload bytes against the host's actual Qt/build capabilities and
requires manifest/library agreement before replacing encrypted installed data.
Duplicate or case-ambiguous names, traversal, absolute paths, backslashes, links,
missing files and undeclared extra entries fail. Archive input and decoded data are
bounded; no archive paths are extracted to the host filesystem. Supported ZIP
entries use stored or deflate compression. ZIP64, encryption, multi-disk archives,
archive comments, overlapping records, local/central header disagreement and
unaccounted leading/trailing bytes are rejected.

The importer accepts at most 272 MiB of input, 131 entries, a 64 KiB manifest,
a 256 MiB native library, and 64 catalogs of the plugin and 64 of the app of at
most 1 MiB each.
Total decoded data is limited to 272 MiB. Decompression output is bounded while
reading and must match each entry's declared size and CRC; a forged small size
does not permit an unbounded decoded stream. Manifest text fields are limited
to 4096 bytes and cannot be empty, padded or contain control characters.

The installed bundle is sealed with the application state key, under an opaque
filename in `~/.reckless/plugins/`, with its digest and its signatures. Import replaces only the plugin bundle,
not its #60 private logical storage or per-library-hash grants. A changed library
hash gets its own grant decisions. An invalid replacement leaves the installed
bundle unchanged. If a plugin is already running, the new library is used after
disabling and enabling it; import itself never loads code.

### Signatures

`signatures.json` holds the signatures: the author's, then any number of reviewers'. They are
BIP340 (Schnorr) signatures made by signing devices: no private key is ever on the computer.

```json
{
  "author": { "key": "<x-only public key>", "signature": "<BIP340, hex>" },
  "reviews": [{ "key": "<x-only public key>", "signature": "<BIP340, hex>" }]
}
```

- The **digest** of a bundle is a BIP340 tagged hash, tag `reckless/plugin/content`, over
  every file but `signatures.json`, sorted by path: the length of the path (8 bytes,
  little endian), the path, the length of the content (the same way) and its SHA-256. It
  names a build whoever signed it: a review added later changes the file, not the digest.
- The author's **statement** is the tagged hash `reckless/plugin/author` of the digest.
- A reviewer's is the tagged hash `reckless/plugin/review` of the digest and the author's
  key: a reviewed bundle cannot be given another author.
- One signature can cover up to 8 bundles, those of a version for each platform: its entry
  then has `"batch": ["<digest>", ...]`, the digests of all of them, sorted, the same in each
  bundle. The statement is made with the tagged hash `reckless/plugin/batch` of these digests
  in place of the bundle's own, which must be one of them.
- Devices sign transactions, so a statement is signed as one that can never be valid: version
  2, locktime 0, one input spending output 0 of the transaction whose id is the statement
  (internal byte order, final sequence), a Taproot coin of 1,000 sats of the signer's key, and
  one output of 1,000 sats to the P2WSH address of the script `OP_RETURN <statement>`. No
  transaction has that id, so there is nothing to spend.
- The **key** is the output key of that Taproot coin, and the signature its key path
  signature (BIP341, default sighash). The Plugin Signer uses the first address of
  `tr()` at `m/86'/0'/1936225652'/<number>'`, Reckless's magic then the number of the key.
- A bundle with a signature that is not valid is refused. Without `signatures.json` it is
  unsigned.

The [Plugin Signer](https://github.com/bwk-bitcoin/reckless-signer) plugin makes them, with any
signing device Reckless has in its Keys tab, over each way Reckless reaches it. The device shows
the address of the output: compare it with the one the plugin shows, or with the one of
`reckless-plugin inspect myplugin.reckless`.

For a manual package, `zip -X -D myplugin.reckless manifest.json payload/libmyplugin.so
i18n/reckless_en.lang` omits directory records. Prefer the producer's CMake bundle
target, which also derives compatibility from the actual built library.

With `RECKLESS_BUILD_HOST_SMOKE=ON`, the real importer/registry consumer accepts one
producer bundle per run. Give it an isolated HOME and run offscreen:

```sh
HOME=<empty-test-home> QT_QPA_PLATFORM=offscreen build/host_smoke \
  --plugin-bundle <producer-bundle>
```

It checks metadata before enable, the actual loaded library and feed capabilities,
translations, renamed/extensionless reimport, enabled/disabled replacement and
invalid replacement. The example's separate legacy-state/storage consumer runs with
`RECKLESS_HOST_SMOKE=<absolute-host-smoke> RECKLESS_EXAMPLE_PLUGIN=<absolute-example-bundle>
cargo test --manifest-path reckless/Cargo.toml --test storage_example -- --ignored`.

The legacy installed-format gate has a separate driver:
`RECKLESS_HOST_SMOKE=<absolute-host-smoke> cargo test --manifest-path reckless/Cargo.toml
--test plugin_legacy_abi -- --ignored`. It seeds installed bundles for
ABIs 2 through 12, then verifies registry refusal, expected/found
diagnostics, retained metadata and absence of initializer/constructor side effects.
The `--plugin-abi` host smoke uses ABI 1 as its accepted control and verifies that
refused imports preserve its installed bytes. ABIs 2 through 11 use frozen declarations from
`tests/host/legacy/ModuleV2.h`, not the current root header; ABI 12 is the current header
under the root IID of the previous snapshot. Each `plugin_abi<N>_fixture` declares
`dev.reckless.IPlugin/<N>.0`. The compiled-fixture Rust
tests expect `RECKLESS_ABI_FIXTURE_PATH` to point to `libplugin_abi1_fixture.so`.

### Plugin store

The plugins of the [plugin repo](https://github.com/bwk-bitcoin/reckless-plugins) are listed on
bwk-bitcoin.com and by **Get Plugins**, in the Plugin Manager of Settings. To submit one or a
new version of it, open a pull request there: its `README.md` says how.

`GET https://bwk-bitcoin.com/plugins/api/list` answers the plugins, the keys disabled because
they may be stolen and the digests of the malicious builds. Reckless asks for the whole list and
sends nothing about itself. It downloads it when the user presses **Update Plugins List**; a
setting can make it at startup, or every 10 minutes. The last list is kept in the encrypted
state, and a failed download changes nothing.

Who signed a bundle decides what may be done with it. *Reviewed* is signed by a key built in
Reckless (`TRUSTED_KEYS`, `plugin-format/src/trusted.rs`), as its author or as a reviewer:

| Bundle | From the store | Dropped on Settings |
|---|---|---|
| Reviewed | installed | installed |
| Signed by no trusted key | installed once the user is warned | needs **Allow unreviewed plugins**, then a warning |
| Unsigned | refused | needs **Allow unreviewed plugins**, then a warning |
| Update signed by another author, not reviewed | refused | refused |
| Reported as malicious | refused | refused |

- A signature by a disabled key counts for nothing. A key once disabled stays so, whatever a
  later list says.
- A bundle downloaded must have the size, SHA-256, digest, id, version and author the list
  gives. A version is installed only when it was built for exactly this plugin interface version
  and for this system. None is installed by itself.
- A version with `frozen = true` in the plugin repo is shown and not installed from the store, nor
  offered as an update. It keeps running where it is installed.
- A new plugin is added off. An update of one that runs is used once it is turned off and on.
- A malicious build is stopped, and so is one whose review or author signature was made by a key
  now disabled, unless another trusted key signed it. That happens when a list arrives, and at
  startup before any plugin is loaded. Its data is kept. The user may run it all the same, after
  a warning: this holds for that build and that reason only.
- A plugin from the store that it lists no more is marked, and keeps running.
- A plugin not reviewed has a warning icon on its button and its tab while it runs.

The rules are in `reckless/src/plugin_store.rs`, `PluginStore` runs them off the GUI thread and
`PluginRegistry` stops the plugins.

To try a store of your own, run `just run` in `bwk-plugins` and start Reckless with:

```sh
RECKLESS_LOCAL_STORE=http://127.0.0.1:8092/plugins/api/list just run
```

Only an `http://127.0.0.1:` address is taken.

### Out-of-tree Plugin Repo Pattern

Plugin projects live in their own repositories and build against a pinned snapshot
of Reckless's public SDK. The example, fee and fiat producers vendor this small
closure rather than an application checkout or generated Rust/CXX headers.

Recommended layout:

```text
my-plugin-repo/
  CMakeLists.txt
  src/
    MyPlugin.cpp
    myplugin.json            # build-time source metadata, packaged into manifest.json
    i18n/
      reckless_en.lang
  scripts/
    bundle.py
    verify-sdk.py
  sdk/
    SHA256SUMS
    include/src/interfaces/
    include/src/theme/
```

The plugin build includes headers from:

```text
sdk/include/src
```

The local reference producer is `~/silent-plugin`. Its SDK records host commit
`53a5b96` and checks every copied public file against the committed source. The
public upstream repository is:

```text
https://github.com/pythcoiner/silent-plugin
```

#### Release assets

Every plugin repo builds its release the same way, whatever it is made with: `just build-all`
leaves one bundle per platform in `release_assets/`, at the root of the repo. The Plugin Signer
takes the repo and signs them together, and refuses a folder laid out otherwise.

```text
my-plugin-repo/
  release_assets/
    reckless-myplugin-1.2.0-x86_64-linux-gnu.reckless
    reckless-myplugin-1.2.0-x86_64-windows.reckless
    reckless-myplugin-1.2.0-aarch64-macos.reckless
    reckless-myplugin-1.2.0-x86_64-macos.reckless
    reckless-myplugin-1.2.0-shasums.txt           # written once they are signed
    LICENSE                                       # optional
```

- A bundle is named `reckless-<id>-<version>-<platform>.reckless`: the `id` and the `version` of
  its manifest, then the platform as Reckless names its own releases, `x86_64-linux-gnu`,
  `x86_64-windows`, `aarch64-macos` or `x86_64-macos`. A bundle with no library, which only
  translates the app, ends with `any`.
- All are the same version, with the same access, one per platform. A plugin may leave a platform
  out.
- Nothing else in the folder ends with `.reckless`.
- `just build` builds for Linux alone, to try the plugin: what it makes is not a release.

The steps of a release:

1. Set the version, commit, and tag the commit `v<version>`.
2. `just build-all`.
3. In the Plugin Signer, choose the repo, then **Sign as Author**.
4. `just shasums`: the signature changes the files, so the hashes come last.
5. Publish `release_assets/`, then add the bundles to the
   [plugin repo](https://github.com/bwk-bitcoin/reckless-plugins#add-a-plugin).

`contrib/release/` of the [Plugin Signer](https://github.com/bwk-bitcoin/reckless-signer) has the
scripts to copy: `release.sh`, `version.sh` and `shasums.sh`.

#### External plugin repo layout

An out-of-tree plugin repo follows this baseline:

- Put plugin source under `src/` or `cpp/`.
- Pin the complete public SDK header closure and record its source commit and file
  checksums. Copy all public `src/interfaces/*.h` and their public dependencies,
  not just `module.h` or an updated IID string. Do not vendor Rust build targets.
- Consume the headers from `sdk/include/src`. Use the producer's SDK verifier
  against the committed host checkout when refreshing the snapshot.
- Public implementation files needed for Windows import discovery are part of the
  snapshot too. Compile them only for export-symbol discovery, not into the plugin.
- i18n: author `.lang` sources; do not treat JSON as the source of truth. When JSON
  is needed it is generated at build / pre-compile time. See [I18N.md](I18N.md).
- Build: provide a reproducible Nix build target whose naming aligns with Reckless's, and the
  [release assets](#release-assets).

The host **reads the installed manifest metadata before the library is ever loaded.** This
read-before-load ordering is the load-time boundary: a disabled plugin is
*discovered* (its metadata is listed in Settings) but its library is **never
`dlopen`'d** and **no plugin code runs** until the user enables it.

The manifest remains available for metadata display while disabled or after a
load failure. Packaging and admission checks do not prove that native code is
truthful or safe, and do not replace the public ABI contract or the second
`qobject_cast` gate at enable time.

## Lifecycle: Discover, Enable, Activate

1. **Discover.** On startup the host scans the encrypted installed bundles under
   `~/.reckless/plugins/`, reads their metadata and lists every plugin in global Settings. Newly imported
   plugins are **disabled by default**. Discovery is metadata-only (no `dlopen`),
   so it is cheap and side-effect free. A **Rescan** button in global Settings
   re-runs it on demand. Dropping a ZIP bundle on Settings imports it and refreshes
   the list without a restart. Rescan only updates the discovered list; it never
   loads or unloads code or changes the enabled state of plugins already present.
2. **Enable** (user action in Settings). The host `dlopen`s the library
   (`PluginLibrary::load()`) and asks the plugin for its modules
   (`modules() -> [IModule*]`). For each module the host calls `autoStart()`
   (starting those instances at once) and `list()` (the launcher renders a button per
   entry for the rest); see "Instance lifecycle". This happens **live, in-session,
   with no restart**: launcher buttons, tabs, settings sections, and themes appear
   immediately.
3. **Disable.** The host stops every instance of every module in the plugin (each
   removes its pushed UI, stops its thread, withdraws its capabilities from
   discovery) then deletes its objects. The library stays mapped until Reckless exits
   and is reused when the plugin is enabled again ([PLUGIN_REMOVAL.md](PLUGIN_REMOVAL.md)).

### Instance lifecycle

The **module owns its instances and their IDs.** It is free to persist them however
it likes (the SP module, for example, keeps `~/.reckless/<id>/config.json`); the host
keeps no instance state. The module exposes:

- `list()`: asks for the instances this module **can start**, delivered as
  `(id, name)` pairs on the `instances(ReqId, ...)` signal. These are not live
  instances; the launcher renders one button per entry, labelled by name. A module that
  cannot read them answers `error(ReqId, ...)` with that id. One that can read only some
  answers `error` first, then `instances` with those: the launcher shows them, and
  `Host::accountIds()` stays unknown until a listing succeeds.
- `autoStart()`: asks for the ids the host must start **immediately after the module
  loads**, delivered on the `autoStart(ReqId, ...)` signal (e.g. feeds, signing-device
  modules).
- `startInstance(id)`: bring an instance up. The module constructs the `IInstance`
  (on its own thread), calls `host->registerInstance(id, instance, this)`, and the instance
  then pushes any UI it wants and exposes its `implemented()` capabilities. The host
  starts launcher/auto-start instances through the registry so each is **attributed to
  its owning plugin**; that ownership is what lets the host tear them down cleanly on
  disable.
- `deleteInstance(id)`: release runtime ownership only. It must preserve saved data.
- `instanceClosing(id)`: true while a closed instance still winds down and cannot start
  again. The launcher dims it and tells the user instead of starting it, and refreshes
  once the module calls `host->refreshLauncher()`. Default false.
- `deleteAccount(req_id, id)`: explicit persisted deletion after UI confirmation.
  The registry supplies a nonzero request ID and records it before dispatch. The
  module answers `accountDeleted(req_id, id, error)` exactly once, including refusal;
  an empty error means success. The result may arrive inside the call. Default is
  an explicit unsupported error, not successful no-op deletion.
- `keepsAccounts()`: whether the instances the module lists are accounts. The launcher
  lists accounts and offers to delete them; the instances of any other module are listed
  in the Plugins tab, beside the Keys tab, shown only while it lists one. Constant,
  default true: a plugin with no account returns false.

A module is **not limited to the host-driven path**: it may call
`host->registerInstance(id, instance, this)` and `host->removeInstance(id, this)` at any
time, for example one instance per connected device, registered on plug and dropped on
unplug. Both calls are ownership-checked, so a module only ever drops its own instances,
and an instance can retire itself with `host->retireInstance(this)`. Dropping an instance
stops it and closes its pushed UI but **never touches persisted state**. Only confirmed
`deleteAccount` removes saved data. The module frees its own `IInstance` from its
`instanceRemoved` handler.

### Account deletion and built-in logical persistence

The launcher always sends the owning module and stable account ID through the
registry. There is no built-in versus external persistence branch. The registry
validates ownership against discovery and live registration, correlates completion,
blocks reopen and plugin unload during deletion, and relists only after success.
Failures are displayed and remain in the last discovered list.

The owning module validates the stored identity, blocks new account operations,
requests shutdown and waits for every accepted worker, queued persistence operation,
notification receiver and Rust backend to finish. Host removal and a disappeared tab
are not this barrier. SP/MuSig track closing controllers separately from live instances.
Shutdown flush failures prevent removal. An account closed with a flush failure can
be reopened to recover its saved state before another deletion attempt.

SP and MuSig now store their account files through the #60 engine, beneath their
private `sp` and `musig` logical roots. Each account owns
`accounts/<sha256 of stable account ID>/`: `config.json`, `backend-config.json`,
wallet row stores and `saved_psbts.json`.
SP's `sub-0`, `sub-1`, etc. keep the upstream descriptor indexes separate.
Built-in creation reserves the global instance ID through an internal SP-context
lifetime lease and refuses a config already present in either module; the module's
payload is still written only to its own tree.
The module's factory validates every upstream `BackendIdentity` and keeps opaque row
bytes unchanged in versioned whole-file documents. `flush_batch` loads, changes and
atomically replaces one complete logical store file under the storage engine's lock.
Opaque row bytes are base64 strings, not expanded JSON integer arrays.
The Rust config callbacks cannot overwrite Reckless's separate config file.

The validated block headers belong to no account: the SP and MuSig accounts on the same
network, server and certificate check share one chain (`reckless/src/shared_headers.rs`),
kept in a directory of its own below the `headers` logical root. It follows the server from
the first account connected to the last, and an account deleted leaves it. An account that
lost its connection opens a new one for all of them, unless another just did.

Trusted built-in Rust workers have fixed caller contexts for those three roots. They
reuse #60 authorization, encryption, path checks, interprocess tree exclusion and
durable publication. Private host-local logical lifetime leases preserve single-owner
account use across processes; no physical path, native lock or encryption key is
exposed by `IStorage`. Closing a factory fences reopen/recovery requests and drains
all its backend objects before releasing ownership. Removal uses the same authorized
logical recursive-remove operation as other storage clients, not a host account-path
or deletion-specific filesystem API.
Native lock/lease sentinels are storage-engine metadata, not account payload files.

bwk opens an account's stores all or nothing: one row it no longer parses refuses the
account, which `load_failure()` tells as `Corrupted`. `recreate_account()` then takes what
a scan cannot find again (config, labels, saved PSBTs, address indexes, SP start block),
moves the account's directory to `corrupted/<sha256 of stable account ID>-<unix time>/`
and writes a new one holding only that, in one tree publication. It refuses, changing
nothing, without a readable network and descriptors. `corrupted/` is never listed or
opened, and deleting the account leaves it. State written by a newer version is `TooNew`:
it is not recreated. The account controllers tell these failures once the account is loaded
(`AccountLifecycle::warnLoadFailure()`), offer the recreation of a corrupted one
(`account::view::RecreateAccount`) and load the account again after it.

This is a whole-file adapter, not a database filesystem or completed external
SP/MuSig plugin deployment. The built-in workers' fixed caller contexts are not held
to the `IStorage` bound on file size: a wallet or header store grows with the
wallet, each file sealed in its own blob, so a flush rewrites that store's blob and the
tree index only. A module tree is still limited to 4096 entries. The native built-in lifetime
coordinator and its host-local leases are not an external IPC lease protocol. No OS
sandbox or secure-erasure guarantee is claimed.

Deleting an account removes only its logical subtree. It preserves other accounts,
shared signer keys, nonce/session history and the application unlock key. Normal tab
close, plugin disable and unload preserve account storage. The unreleased former
built-in account layout is not migrated; #60's separate legacy external-plugin blob
migration remains unchanged, including its no-overwrite and import-once behavior.

(`meta()` is `IModule`'s only synchronous method: a hardcoded `const`, like a
capability's `implemented()`. Everything else on a module is a request, `ReqId` +
signal. On `IPlugin`, `meta()` and `modules()` are likewise synchronous `const`
accessors.)

An instance is brought up by one of:

- **Auto-start on load**: right after a module loads, the host calls `autoStart()`
  and starts every id it returns. Used for headless modules (feeds, signing devices)
  that should come up without a user click.
- **The launcher**: the user clicks a button from the `instances` list, which calls
  `startInstance(id)`. Creating a *new* instance is the same path: the module offers a
  "create" entry in that list; clicking it starts an instance that pushes a create
  wizard (`host->openWizard(...)`), persisting itself on finish, discarding on cancel.
  Once the new instance is on disk the wizard calls `Host::get()->refreshLauncher()`:
  the host asks every enabled module to `list()` again and the launcher shows the new
  entry. The new instance is not started; the user opens it from the launcher.
  The launcher lists the account types in its Account Type picker, one row each with
  the icon its module names in `meta()` under `icon` (`reckless`, `users`), a puzzle
  piece when it names none. A type is a module's "<type>.create" entry and its
  "<type>.restore" one, named after the create entry (`PluginRegistry::creatorLaunchers()`).
  Picking a type that has both offers Create or Restore, each starting its entry; a type
  with one entry starts it at once.
  Every other entry has a button to delete it. The entries of a module whose
  `keepsAccounts()` is false are not there: the Plugins tab has a button for each.
- **Another instance**: an instance may ask a module to start further instances.

Because instances appear and disappear at runtime, **discovery is dynamic**:
consumers must not cache the account/feed/signer set at startup. Subscribe to the
host's events (below) and re-query when they fire.

## The Host

The host is a **singleton**, reached via `Host::get()`. It is the single
read/discovery point into the rest of the app: a module registers its instances,
anyone enumerates the live instances, an instance pushes UI, and code reaches
translations and events. Nothing is passed an `IHost*`; code calls `Host::get()`
directly.

```cpp
class Host {
public:
    static Host *get();                       // singleton accessor

    // a module calls this when it instantiates an instance, so the host can
    // track it. The module owns the id; the host records the owning module.
    void registerInstance(const QString &id, IInstance *instance, IModule *owner);

    // teardown, both ownership-checked: a module drops one of its own instances, or
    // an instance retires itself. Either way the instance is stopped, its pushed UI
    // closed, and instanceRemoved fired. Persisted state is untouched.
    void removeInstance(const QString &id, IModule *owner);
    void retireInstance(IInstance *self);

    // discovery: the live instances, as the calling module sees them. A consumer
    // gates each capability on its implemented() (e.g.
    // inst->account()->implemented()). Each account() is a handle that stamps the
    // caller on every IAccount call and checks its access (see "Callers and access").
    QList<IInstance*> instances(IModule *caller);

    // the live signers, sorted by instanceId: the pre-filtered form of that walk.
    // Every device a module can see is listed, usable or not; check state().
    QList<plugin::SignerEntry> signers() const;

    // Cached global price selection, GUI thread only. rate is nullopt when unavailable.
    // PriceSource has id, name and currencies; SelectedPrice has source, currency, rate.
    auto priceSources() const -> QList<PriceSource>;
    auto selectedPrice() const -> SelectedPrice;
    void selectPrice(const QString &source, const QString &currency);

    // the keys module, as the calling module sees it: a handle that stamps the caller
    // on every IKeys call and checks its access. Null until the keys module registered.
    IKeys *keys(IModule *caller);

    // what the calling module may use: asks the user for the grants in `wanted` an
    // external plugin has no answer for yet. GUI thread only.
    plugin::Access requestAccess(IModule *caller, plugin::Access wanted);

    // the calling module's storage: its plugin's private file tree, through an IStorage
    // bound to the caller (see "Plugin storage"). The same one every call; null when the
    // caller is no active module or storage is unavailable. GUI thread only.
    IStorage *storage(IModule *caller);

    // a module states whether it needs signing devices polled. One flag per module,
    // ORed: polling runs while any module wants it. Asking twice is asking once.
    void requestSignerPolling(IModule *requester, bool enabled);

    // has the devices left alone while a module talks to one by itself: no polling until
    // every pause ends, whatever the requests. One flag per module.
    void pauseSignerPolling(IModule *requester, bool paused);

    // asks every enabled module to list() again, so the launcher and account
    // discovery see an instance a module just persisted. Starts nothing.
    void refreshLauncher();

    // the accounts that exist, open or not; nullopt while one may be missing (see
    // "Which accounts exist"). Needs the Accounts grant. GUI thread only, a cached read.
    std::optional<QStringList> accountIds(IModule *caller);

    // Reckless's own components (see "The look of a page"). GUI thread only.
    QLabel           *createLabel(plugin::TextRole role, QWidget *parent = nullptr);
    QPushButton      *createButton(plugin::ButtonRole role, QWidget *parent = nullptr);
    QLineEdit        *createInput(QWidget *parent = nullptr);
    QComboBox        *createComboBox(QWidget *parent = nullptr);
    QWidget          *createCard(QWidget *content, QWidget *parent = nullptr);
    QScrollArea      *createScrollArea(QWidget *parent = nullptr);
    INoticeWidget    *createNotice(QWidget *parent = nullptr);
    ICopyFieldWidget *createCopyField(QWidget *parent = nullptr);
    QCheckBox        *createCheckBox(QWidget *parent = nullptr);
    QPlainTextEdit   *createTextArea(QWidget *parent = nullptr);
    QProgressBar     *createProgressBar(QWidget *parent = nullptr);
    QTabWidget       *createTabs(QWidget *parent = nullptr);
    IBadgeWidget     *createBadge(QWidget *parent = nullptr);
    ISelectRowWidget *createSelectRow(QWidget *parent = nullptr);
    ITableWidget     *createTable(QWidget *parent = nullptr);
    void              setLabelTone(QLabel *label, plugin::Tone tone);
    QIcon             icon(plugin::IconName name, plugin::Tone tone = plugin::Tone::Default);

    // UI is PUSHED by the instance: it supplies a widget + itself, gets back an id,
    // and later updates or removes the widget by that id. The host owns the
    // id -> widget map. All of an instance's UI is removed on its teardown.
    using TabId = quint64;  using SectionId = quint64;  using WizardId = quint64;

    // a registered settings section, as returned by settingSections()
    struct SettingSectionView {
        SectionId id = 0;          // the id returned by addSettingSection
        QWidget  *content = nullptr;
        QString   title;           // empty when none was given
    };

    enum class PagePlacement : quint8 { Normal = 0, Module = 1 };
    TabId     openTab(QWidget *content, IInstance *owner,
                      PagePlacement placement = PagePlacement::Normal); // at most one/instance
    void      showInstanceTab(const QString &instance_id);
    void      setTabTitle(TabId tab, const QString &title);          // dynamic, any time
    void      closeTab(TabId tab);

    // global Settings lists the title with a button; the widget is shown only while
    // the modal that button opens is up, so a section can gate work on being visible
    SectionId addSettingSection(QWidget *content, IInstance *owner,
                                const QString &title = QString());
    void      delSettingSection(SectionId section);
    QList<SettingSectionView> settingSections() const;              // live sections

    WizardId  openWizard(QWidget *content, IInstance *owner);        // modal-ish flow
    void      closeWizard(WizardId wizard);

    HostI18n   *i18n();                       // translations (see i18n section)
    HostEvents *events();                     // event bus: NAMED slots (never lambdas)
};

class HostEvents : public QObject {
    Q_OBJECT
signals:
    void instanceRegistered(QString id);
    void instanceRemoved(QString id);
    void settingSectionsChanged();   // a section was added or removed
    void signerPollingChanged(bool enabled);  // the global flag, only when it flips
    void launcherRefreshRequested();  // refreshLauncher() was called
    void accountIdsChanged();        // accountIds() may answer something else
    void priceSourcesChanged();      // available sources or offered currencies changed
    void selectedPriceChanged();     // selection, rate or availability changed
};
```

### The look of a page

A plain Qt widget in a plugin's page does not look like Reckless: the style sheet only
covers Reckless's own components. Make them with the host's create functions:

- `createLabel()`, `createButton()`, `createInput()`, `createComboBox()`, `createCheckBox()`,
  `createTextArea()`, `createProgressBar()`, `createTabs()`, `createCard()` and
  `createScrollArea()` give the component as its Qt class;
- `createNotice()`, `createCopyField()`, `createBadge()`, `createSelectRow()` and
  `createTable()`, with `createQrDisplay()`, `createScanProgress()` and `createStepTrail()`,
  give the classes of `interfaces/widgets.h`;
- `createConfirmModal()` gives the confirmation modal;
- `icon()` gives Reckless's icons, for a button (`ButtonRole::Icon`) or a label, and
  `setLabelTone()` changes the colour of a label.

Draw only what Reckless has no component for, with the colours of the application's palette.
The content of `openWizard()` shows no title and no close button of its own: the window has
both, its title is the one the content gives with `window()->setWindowTitle()`.

They follow the theme. The plugin owns them, as any child of its page, and sets their texts
again when the language changes. `theme/Palette.h` has the spacings: `resolve(Spacing::M)`.

### Which accounts exist

`instances()` gives the open accounts only, and `instanceRemoved` fires when an account is
closed as when it is deleted. A module that keeps data about accounts reads
`Host::get()->accountIds(this)` to forget the deleted ones, and again on
`accountIdsChanged`: the `IInstance::id()` of every account of every module whose
`keepsAccounts()` is true. An account that is closed, that cannot be opened or whose deletion
failed is in it. Closing an account changes nothing; deleting one sends one
`accountIdsChanged`, once its data is removed, after its `instanceRemoved` if it was open.

The list is never partial, so an account missing from it is gone. `nullopt` means not known:
keep everything. That is the answer:

- until every enabled module keeping accounts has answered `list()`, and after one failed to
  (a `list()` returning 0 included) or could not read one of its accounts;
- while an installed plugin is disabled, failed to load or is being removed, unless it kept
  no accounts when it last ran, which Reckless saves. So a module with no account returns
  false from `keepsAccounts()`, and one that has some answers `list()` only once it read them
  all;
- while the state is locked or the plugins are not loaded yet;
- without the Accounts grant, which `accountIds()` never asks the user for: use
  `requestAccess()` or declare it in the manifest's `access`. `accountIdsChanged` also
  follows a change of that grant.

### Callers and access

A module reaches the accounts and the keys only through the handles the host gives it:
`Host::get()->instances(this)` and `Host::get()->keys(this)`, passing its own
`IModule *`. Every request through a handle is stamped with its caller, which the
account or the keys module reads with `caller()` at the start of the request:

```cpp
struct Caller {
    QString moduleId;   // the module's meta() "id"
    QString pluginId;
    bool external;      // loaded at run time from a plugin library
    QString pluginHash; // sha256 of the plugin library, empty for an internal module
};
```

The host itself calls accounts directly: a request with an empty `moduleId` comes from
the host. A handle passes on only the answers to its own requests (the ids it got
back, or allocated with `newRequest()`); updates an account pushes with `ReqId == 0`, and
errors tied to no request, go to every caller allowed to use accounts (or keys).

The host hashes an external plugin's library before `PluginLibrary::load()`, so a plugin
update has a new hash. Built-in modules may use everything. An external plugin needs
separate grants, kept in `~/.reckless/app.json` per library hash: **Accounts** (`IAccount`,
on every account), **Labels** (`IAccount::setLabel()`) and **PSBTs**
(`IAccount::savedPsbts()`, `savedPsbt()`, `addPsbt()`, `updatePsbt()`, `setPsbtTemplate()`,
`openSpendPsbt()`, and the `spendSaved()` and `spendClosed()` of `openSpend()`), which both
need Accounts too, **Keys** (`IKeys`) and **Saved Data** (`storage()`). The manifest's `access` declares those it needs: the host asks the user for them in one prompt
(Allow / Deny) when the plugin is enabled, before its modules start, and keeps the answer. A
grant whose prompt was closed is asked again on the first call needing it; a denied grant is
not. One the manifest does not declare is refused, never asked. An update signed by the same
author and declaring the same access keeps the answers; any other is asked again, the prompt
marking what was added and removed since the version the user answered last. A refused request answers `error()` (IKeys) or returns `0` and
answers `error(std::nullopt, ...)` (IAccount). A plugin can ask up front, at a moment it
picks, with `requestAccess()`. The user changes or forgets the answers in global
Settings, Plugin Manager, Access, per library hash.

An account can enforce a finer whitelist of its own on top, since it knows the caller.

### Plugin storage

A plugin persists its own data through the host rather than writing files of its own:
`Host::get()->storage(this)` gives the calling module an `IStorage`
(`interfaces/storage.h`). The plugin picks its own layout of logical files and
directories and its own format for their bytes; it never sees a physical path, a file
descriptor or the encryption.

```cpp
class IStorage : public QObject {
    Q_OBJECT
public:
    virtual void request(const QByteArray &message) = 0;  // one JSON request
    virtual void cancel(const QString &id) = 0;
signals:
    void completed(QByteArray message);                   // one JSON answer per request
};
```

Each message is one JSON object, so the same contract can later run over an IPC
connection to a sandboxed plugin process (bwk-bitcoin/silent#78). A message never names
its sender: the host binds the caller to the `IStorage` it handed out, from the identity
the plugin registry recorded when it loaded the library (plugin id, library hash,
built-in or not). Over IPC the identity comes from the authenticated connection.

```json
{"id": "1", "op": "open", "storage": "private"}
{"id": "1", "error": "", "storage": "<opaque handle>"}
{"id": "2", "op": "write", "storage": "<handle>", "path": "settings/example.json",
 "data": "<base64>", "mode": "upsert"}
{"id": "2", "error": ""}
```

Operations: `discover` (the storages the caller may open, today only
`{"id": "private", "name": "Private plugin storage"}`), `open`, `inspect`, `list`
(paged by `after` / `limit`), `mkdir`, `read`, `write` (`create`, `replace` or
`upsert`), `rename` (never replaces), `remove` (`recursive` for a non-empty directory)
and `migrate`. `interfaces/storage.h` lists every field, answer and error code. A field
the op does not take, an unknown op or a malformed message answers `invalid_request`.

- **Paths.** Logical paths are names joined by `/`, relative to the storage root. A name
  is 1 to 255 UTF-8 bytes, not `.` or `..`, without `/`, `\`, `:` or control
  characters. Names are case-sensitive and never Unicode-normalized; a path is at
  most 4096 bytes. The empty path is the root, taken only by `inspect` and `list`. An
  entry is created in an existing directory: `mkdir` does not create parents.

- **Whole files.** A read answers the whole file and a write replaces it whole: a write
  leaves the previous or the new complete file, never a part of one. No offsets, no
  random access, no chunks.
- **Backend.** The logical request/result contract does not depend on the physical
  filesystem or its layout. The backend keeps one encrypted index of the tree and one
  encrypted blob per file: a change rewrites the index and the blobs of the files it
  writes, never the other files. An embedded filesystem backend is deferred, not
  implemented here; changing the backend must not expose its paths or handles to
  plugins.
- **Limits.** A file holds at most 16 MiB before base64, a message at most 24 MiB of JSON
  and an id at most 256 bytes. A list page holds at most 128 entries. A storage holds at
  most 4096 entries; the size of all its files is not bounded. At most 8 requests are outstanding
  per `IStorage`, a cancelled one counted until it stopped running: one more answers
  `busy`. Every `IStorage` keeps these bounds, a built-in module's included; only the
  SP and MuSig wallet stores, written by the host's own workers outside `IStorage`,
  keep the entry bound only.
- **Scope.** The modules of one plugin share its storage, each through its own
  `IStorage`; a handle opened by one does not work on another (`invalid_handle`).
  Active caller identity is stamped from the installed registry record and loaded
  library hash at activation, not re-read from plugin or module metadata. A library
  claiming a different installed ID is refused before module activation; changing
  metadata later cannot change its identity, grants or storage root. The same
  caller identity is used for Account and Keys access.
- **On disk.** The storage lives under `.reckless/<plugin_id>/` in the configured data
  directory, sealed with BIP138 to the app state's unlock key like the rest of
  `~/.reckless/` (ws-plaude/silent#37): the index `tree.bip138` (paths, kinds, file sizes
  and blob ids) and one `<random id>.blob` per file holding its data. The plugin id is
  visible; file names, directories and contents are not, and a blob name tells nothing
  of the file it holds. A plugin whose id names a directory the host keeps
  there (`keys`, `plugins`, `plugin-state`, `musig-sessions`, `locked`), a reserved
  application file extension or an opaque account directory gets no storage
  (`storage()` answers null). Each document is bound to its exact plugin ID, so
  different IDs cannot silently share a root on case-insensitive filesystems.
  On Linux and macOS the files are opened relative to directory handles without
  following links. On Windows, handle-relative opens and replacement reject reparse
  points. Other platforms answer `unavailable`. The configured data directory itself
  is trusted host configuration and may be a link. A change first writes each new file
  to a new private blob and syncs it and the directory. The index replacement then
  writes and syncs a private temp, rechecks authorization, renames it and syncs the
  containing directory. Last, the blobs the index no longer names are removed. An error
  after rename can leave the complete new version published. Blobs an interrupted
  change left are removed by the next change, or when the storage is next opened. An
  index from before blobs, version 1 with every file's data in it, is read as it is
  and moves to blobs on its first change.
  A persistent, no-follow `tree.lock` is held from loading the tree through mutation,
  replacement, blob removal and migration readback. It uses an exclusive native lock through fs2
  on Unix and Windows; contention answers `busy` without waiting, and other lock
  failures are explicit errors. The lock is never replaced or unlinked. The same
  root handle is used for loading and publication, so a second process cannot
  overwrite a newer tree or publish another process's partial temp.
  The storage stays across plugin updates, while the
  Saved Data grant stays per library hash: an update is asked again, unless its author and
  its access are the same, and a rollback to a version allowed before finds its data again.
- **Grant.** `storage()` answers null unless the manifest declares `saved_data`. It asks for the Saved Data grant when the library has no answer
  yet; every request checks it again and answers `denied` without it, or `locked` while
  the app state is locked. An answer computed before the grant was withdrawn or the
  state locked is delivered as that error, never with its data.
  Final write authorization and rename hold the state publication barrier. Key
  changes and grant updates take its exclusive side before any key/session locks.
  Grant persistence and generation invalidation finish together after any already
  authorized rename; no older, not-yet-authorized write can publish afterwards.
  A failed grant save is logged and leaves the stored grant and generation unchanged.
  Other app-state updates use the same barrier before loading their snapshot, so
  settings persistence cannot restore a stale grant. A key/grant transition that
  completes before authorization prevents publication.
- **Asynchronous.** An accepted request runs off the GUI thread, one at a time per
  `IStorage`, and its `completed()` comes after `request()` returned, on the GUI thread.
  A request refused before it is accepted (`too_large`, `invalid_request`, `busy`,
  `revoked`) answers from inside `request()`, so a caller flooding past the bound
  piles up nothing; connect `completed()` before sending. `cancel()` answers the
  request `cancelled` from inside the call and drops its result: a request that had not
  started changes nothing, one already running may still complete.
- **Revocation.** When the plugin is disabled or unloaded the host revokes its
  `IStorage`: outstanding requests get no answer, later ones answer `revoked`.
  Session revocation and cancellation do not drain workers or wait for disk I/O.
  They prevent publication if completed before the final lifecycle check, including
  for requests queued behind another operation. A commit that passed this check may
  still finish; its response is suppressed. They are not backend-shutdown fences.
- **Migration.** `migrate` copies the plugin's single saved blob of the former
  `loadState()` / `saveState()` API to the new logical file `path`, without reading its
  format, and reads it back. It answers `migrated: false` when there is no such blob
  (`reason: "absent"`), or when migration already completed (`reason: "completed"`).
  Before completion, an existing destination answers `already_exists` and is never
  overwritten. The completion marker and file are committed together; the legacy
  envelope is retained unchanged. Removing the new file afterwards never imports the
  old blob again.

Plugins run in Reckless's process: a hostile plugin can bypass the handles. The access
check gates well-behaved plugins, it is not a security boundary.

## Threading Model

**Each instance lives in its own `QThread`.** Consequently **no interface method
blocks and no method returns mutable instance state synchronously** (reading that
state from another thread would be a data race).

- `registerInstance`, `removeInstance`, `retireInstance` and `refreshLauncher` are
  callable **from any thread**. The host marshals to the GUI thread itself, so a
  module reacting to a device thread (a hotplug event) just calls them. Off the GUI thread the call is asynchronous:
  it returns before the work happens, so read the result on `instanceRegistered` /
  `instanceRemoved`, never on return. The instance must outlive that hop: do not delete
  an instance inside `retireInstance`, and do not free one you have just asked the host
  to drop. Free it from `instanceRemoved`.
- The **only** synchronous methods are the ones that never touch mutable state:
  `implemented()` on each capability, `meta()` on a plugin/module, `modules()` on a
  plugin, and `id()` on an instance (set once at instantiation, immutable thereafter).
  These are safe to call directly across the thread boundary.
- **Every other method is a request**: it returns a `ReqId` immediately, the work
  runs on the instance's (or module's) thread, and the result is delivered later by a
  **signal** carrying that same `ReqId`. Because *every* such method is a request,
  method names carry **no `request` prefix**: `coins()`, `signWithDescriptor(...)`,
  `list()` are all requests by definition.
- Plugins should emit request results asynchronously (for example, `QTimer::singleShot(0, ...)`)
  so callers can register pending `ReqId` state first. The host is defensive and also
  tolerates accidental synchronous emissions.

```cpp
using ReqId = quint64;   // correlates a request with its result signal
```

**Signals live on the capability** that owns the request, not on the host. A request
method and its result signal **share a name**, distinguished by signature: the method
takes the inputs and returns a `ReqId`; the signal carries the `ReqId` plus the
result (method `coins()` -> signal `coins(ReqId, QList<...>, tip)`; connect with
`qOverload`). The consumer **connects its own named slot directly to the capability
object** and matches emissions by `ReqId` (`if (req == mine)`). **The host does not
route responses**: there is no `ReqId -> slot` table; correlation is the caller's,
via the id carried in the signal. Consumers may **unregister** when done (named slots
only, never lambdas; `qontrol::UNIQUE`). Streaming updates (e.g. coins, balance, fee
rate) use the same signals: connect once and every update arrives; a `ReqId` of 0
marks an unsolicited push not tied to a specific request. If a capability's
`implemented()` is `false`, calling its methods is a no-op and **no result signal is
ever emitted**. Results are delivered to the GUI thread via queued signals.

### Exceptions

An exception a plugin lets out ends the whole process, unless something catches it first.
The host catches what it can and shows it as the plugin's error, in its row in Settings:

- every call the host makes into a plugin: its root object, modules, instances, account
  services, feeds, signers and theme providers. A shutdown that throws counts as refused,
  a deletion that throws as failed, a service or signer request that throws is answered
  with `error()`, and a getter that throws reads as empty;
- every event delivered to one of the plugin's objects, or to a host object below one of
  them: a click in its widget, its timer, a queued call, in the GUI thread or in a
  `QThread` that runs an event loop.

What only the plugin can catch, because it never passes through the host's code:

- **a thread of its own**: wrap the whole body given to `QThread::create`, `std::thread`,
  `QtConcurrent` or a thread pool in `try` / `catch (...)`, and report the failure with
  the capability's `error()`;
- a slot it connects straight to a host signal (`HostEvents`), which runs inside the host's
  own event: catch there too;
- **a Rust panic**: `cxx` turns one that reaches C++ into an abort. Use
  `std::panic::catch_unwind` inside the Rust function.

Nothing catches a crash, an `abort()`, a failed assertion, or an exception leaving a
destructor or a `noexcept` function: a plugin runs in Reckless's process, and these end it.

## Capability Interfaces

These are the **data** capabilities only; **UI is pushed to the host** (see The
Host), not exposed as an interface. Each capability is its own `QObject` (so it can
carry its own methods *and* signals), pure-virtual, declared with
`Q_DECLARE_INTERFACE`, using only Qt/std types across the boundary (see ABI rules).
**Each carries its own `implemented()`** (a hardcoded, compile-time `const`, the only
synchronous method). Every other method is a request (returns a `ReqId`; result on
that capability's matching signal).

> Because a class cannot multiply-inherit `QObject`, `IInstance` does **not** inherit
> the capabilities; it **composes** them, exposing each as a sub-object accessor
> (`account()`, `feed()`, `signer()`, `theme()`). Each sub-object lives in the
> instance's thread and emits its own signals.

The host is a **singleton** (`Host::get()`), so methods never take an `IHost*`.
Sketches:

```cpp
// The plugin: the loaded library. Contains one or more modules. This is the type
// qt_plugin_instance() answers (Q_PLUGIN_METADATA); the host asks it for its modules.
class IPlugin {
public:
    virtual ~IPlugin() = default;
    virtual QMap<QString,QString> meta() const = 0;     // plugin id, name, version...
    virtual QList<IModule*> modules() const = 0;        // one or more
};

// A module: a unit of functionality inside a plugin. Owns its instances and their
// IDs (+ persistence). A QObject so it can deliver results by signal.
class IModule : public QObject {
    Q_OBJECT
public:
    virtual QMap<QString,QString> meta() const = 0;     // hardcoded const: sync
    virtual ReqId list()      = 0;          // -> instances(req, [(id, name)])
    virtual ReqId autoStart() = 0;          // -> autoStart(req, [id]) to start on load
    virtual void  startInstance(const QString &id) = 0;  // construct + register it
    virtual void  deleteInstance(const QString &id) {}   // runtime release only
    virtual void  deleteAccount(ReqId req_id, const QString &id); // explicit deletion
    virtual bool  keepsAccounts() const { return true; }  // else in the Plugins tab
    // the host's side of the polling switch; default no-op for modules that poll nothing
    virtual void  setSignerPolling(bool enabled) {}
    virtual bool  instanceClosing(const QString &id) const { return false; } // winding down
signals:
    void accountDeleted(ReqId req_id, QString id, QString error);
    void instances(ReqId, QList<QPair<QString,QString>>);  // (id, name) it can start
    void autoStart(ReqId, QStringList);                    // ids to start immediately
    // error carries an OPTIONAL ReqId: set when the error answers a specific
    // request, empty for a spontaneous/connection error not tied to one.
    void error(std::optional<ReqId>, QString message);
};

// Each capability is a QObject: implemented() (sync const) + request methods + the
// result signals for those requests. implemented()==false => inert (no-op, never
// emits). Method and result signal share a name (distinguished by signature).
// EVERY capability also exposes:
//   - raw(QByteArray) -> raw(ReqId, QByteArray): a generic escape hatch for
//     custom, capability-defined calls not covered by the typed methods.
//   - error(std::optional<ReqId>, QString): failures; the ReqId is set when the
//     error answers a specific request, empty for a spontaneous error.

// An account: coins, addresses, balance. Signing is NOT part of this capability;
// external signing goes through the caller-scoped IKeys service.
class IAccount : public QObject {
    Q_OBJECT
public:
    virtual bool  implemented() const = 0;
    virtual ReqId name()    = 0;
    virtual ReqId info()    = 0;       // kind, displayName...
    virtual ReqId coins()   = 0;
    virtual ReqId balance() = 0;
    virtual ReqId newReceiveAddress() = 0;
    virtual ReqId newChangeAddress()  = 0;
    virtual ReqId descriptors() = 0;   // every descriptor of the account
    virtual ReqId registrations() = 0;                       // how devices know its wallets
    virtual ReqId transactionIds() = 0;                      // every txid of the account
    virtual ReqId transaction(const QString &txid) = 0;      // one of them, in full
    virtual ReqId setLabel(plugin::LabelKind, const QString &id, const QString &text) = 0;
    virtual ReqId savedPsbts() = 0;                          // the PSBTs it saves
    virtual ReqId addPsbt(const QString &psbt_v2_hex) = 0;     // saves one to sign
    // merges the signatures of a PSBT into the saved one `id`, or replaces it whole
    virtual ReqId updatePsbt(const QString &id, const QString &psbt_v2_hex,
                             bool overwrite = false) = 0;
    // builds and saves a transaction, in place of the saved PSBT `id` if any
    virtual ReqId setPsbtTemplate(const QString &id, const backend::TransactionTemplate &) = 0;
    virtual ReqId raw(const QByteArray &request) = 0;   // custom, on demand
    virtual ReqId openSpend(const backend::TransactionTemplate &) = 0;  // to change and sign
    virtual ReqId openSpendPsbt(const QString &psbt_v2_hex) = 0;        // to sign
    virtual ReqId savedPsbt(const QString &id) = 0;          // one of savedPsbts()
signals:
    void name(ReqId, QString);
    void info(ReqId, QMap<QString,QString>);
    void coins(ReqId, QList<plugin::Coin>, std::optional<plugin::ChainTip> tip);
    void balance(ReqId, plugin::Balance);
    void receiveAddress(ReqId, QString address);
    void changeAddress(ReqId, QString address);
    void descriptor(ReqId, QString descriptor);
    void registrations(ReqId, QList<plugin::WalletRegistration>);
    void transactionIds(ReqId, QStringList txids);
    void transaction(ReqId, plugin::TransactionDetails);
    void labelSaved(ReqId);
    void savedPsbts(ReqId, QList<plugin::SavedPsbt>);
    void savedPsbt(ReqId, plugin::SavedPsbt);
    void psbtSaved(ReqId, QString id);
    void psbtChanged(QString id);                            // pushed
    void spendOpened(ReqId);
    void spendSaved(ReqId, QString id);
    void spendClosed(ReqId, QString id, bool own_signed);
    void raw(ReqId, QByteArray response);
    void error(std::optional<ReqId>, QString message);
};

// A data feed. No subtypes: one capability that pushes typed updates (whichever a
// given feed produces), typically with ReqId 0 (unsolicited push).
class IFeed : public QObject {
    Q_OBJECT
public:
    virtual bool  implemented() const = 0;
    virtual ReqId raw(const QByteArray &request) = 0;   // custom, on demand
    virtual auto currencies() -> ReqId;                // default 0: no price capability
    virtual auto requestRates(const QStringList &currencies) -> ReqId; // default 0
signals:
    virtual auto feeCapabilities() -> ReqId; // default 0
    virtual auto requestDefaultFeeRate() -> ReqId; // default 0
    virtual auto requestSmartFeeRates() -> ReqId; // default 0
    void feeCapabilities(ReqId, bool has_default, bool has_smart);
    void defaultFeeRate(ReqId, double default_satvb);
    void smartFeeRates(ReqId, double low_satvb, double medium_satvb, double fast_satvb);
    void currencies(ReqId, QStringList currencies);
    void conversionRate(ReqId, QString currency, double value);
    void raw(ReqId, QByteArray response);
    void error(std::optional<ReqId>, QString message);
};

// A signer, the Qt/std projection of bwk's `Signer` trait as implemented by
// `HwSigner` (over the lower-level `HWI` device trait). Descriptor-based, not
// policy-based. id/fingerprint/wallet_name are set at construction and immutable
// (sync-safe); everything else talks to the device and is a request. None of the
// three identifies the entry: several live signers can share a fingerprint, and
// id() is module-defined. Host::signers() hands back the identity.
class ISigner : public QObject {
    Q_OBJECT
public:
    virtual bool    implemented() const = 0;
    // immutable accessors (set at construction; sync-safe)
    virtual QString id()          const = 0;
    virtual QString fingerprint() const = 0;   // master fingerprint; NOT unique
    virtual QString walletName()  const = 0;
    virtual plugin::SignerState state() const = 0;  // Ready / Locked / Unsupported
    virtual QString stateDetail() const = 0;   // why it is not Ready, in one line
    virtual auto capabilities() const -> plugin::SignerCapabilities = 0;
    // requests (touch the device): result on the matching signal
    virtual ReqId init() = 0;                                       // open/handshake
    virtual ReqId info() = 0;                                       // device kind, version...
    virtual ReqId getXpub(const QString &derivationPath) = 0;
    virtual ReqId isDescriptorRegistered(const QString &descriptor) = 0;
    virtual ReqId registerDescriptor(const QString &descriptor) = 0;
    // One round per call: a PSBT returned with only MuSig2 nonces added is success;
    // the caller calls again for the next round. A device with no matching session
    // answers error() with SignError::MusigSession.
    virtual ReqId signWithDescriptor(const QString &psbtBase64,
                                     const QString &descriptor) = 0;  // -> updated PSBT
    virtual ReqId raw(const QByteArray &request) = 0;              // custom, on demand
signals:
    void initialized(ReqId);
    void info(ReqId, QMap<QString,QString>);     // device kind, version...
    void xpub(ReqId, QString xpub);
    void descriptorRegistered(ReqId, bool ok);
    void descriptorIsRegistered(ReqId, bool isRegistered);
    void signed_(ReqId, QString psbtBase64);     // PSBT signed with the descriptor
    void raw(ReqId, QByteArray response);
    void error(std::optional<ReqId>, QString message,
               plugin::SignError kind = plugin::SignError::Other);
};

class IThemeProvider : public QObject {      // named palettes
    Q_OBJECT
public:
    virtual bool  implemented() const = 0;
    virtual ReqId themes() = 0;
    virtual ReqId palette(const QString &name) = 0;
    virtual ReqId raw(const QByteArray &request) = 0;   // custom, on demand
signals:
    void themes(ReqId, QStringList);
    void palette(ReqId, theme::Palette);
    void raw(ReqId, QByteArray response);
    void error(std::optional<ReqId>, QString message);
};

// THE INVARIANT: every instance is an IInstance. It composes the capabilities
// (each a QObject living in the instance's own QThread) and exposes them by
// accessor. A capability is active iff its implemented() is true; otherwise it is
// inert and never emits. (UI is pushed to the host, not exposed here.)
class IInstance {
public:
    virtual ~IInstance() = default;
    virtual QString id() const = 0;       // set at instantiation; immutable (sync-safe)
    virtual void    stop() = 0;           // teardown (pushed UI removed, thread stopped)

    virtual IAccount       *account() = 0;
    virtual IFeed          *feed()    = 0;
    virtual ISigner        *signer()  = 0;
    virtual IThemeProvider *theme()   = 0;
};
```

`ISigner::capabilities()` returns immutable `plugin::SignerCapabilities` metadata:
`ordinary`, `taproot`, `musig2` and `silentPayments`, each explicitly
`plugin::Support::Supported` or `Unsupported`. Omitted fields mean Unsupported.
Serialize each field separately as an unsigned byte, 0 for Unsupported and 1 for
Supported, not the C++ struct layout. This describes the operations exposed by this
signer, not a guarantee that a particular descriptor or request will succeed.
Metadata-only route adapters and offline stand-ins explicitly advertise no signing
operations; IKeys drives those routes separately. A provider replaces its signer
instance when metadata changes. HWI network configuration remains provider-owned.
All four fields reach Rust's live-device list as bwk-qr bits 0 through 3. HWI derives
ordinary support from its supported record and Taproot support from its provider's
kind/version compatibility metadata. The legacy SP/MuSig2 bit meanings are unchanged.
Signing candidates select a USB device supporting the operations requested of that
fingerprint by the PSBT, not merely a connected device. Mixed ordinary/Taproot inputs
require both capabilities. Unsupported operations are refused again before device
dispatch. Hot routes use their own signing implementation; cached offline MuSig2
nonce publication does not require a live device.

`Host::openTab()` defaults to `PagePlacement::Normal`, the closable account strip.
`Module` publishes a non-closable page in the right strip before Plugins and the gear,
in publication order, without changing the current page. Wire values are unsigned
bytes 0 and 1; other values are refused with TabId 0, leaving ownership with the
caller. `showInstanceTab(id)` activates a live instance's page and ignores removed
IDs. Both placements use the same instance teardown and title update contract.
Keys auto-starts its `keys` instance and publishes its page through this contract;
the shell does not create or obtain a concrete Keys widget. Removing the instance
destroys its page; starting it again creates a fresh one. These are in-process UI
contracts, not proof of sandbox isolation.

With `RECKLESS_BUILD_HOST_SMOKE=ON`, run `build/host_smoke --keys-contract` under
`QT_QPA_PLATFORM=offscreen` and a fresh HOME. An optional second argument names an
existing screenshot directory. It checks public non-HWI capability combinations,
page publication failures, placement, Settings visibility and instance recreation.

A consumer reaches a capability via its accessor and gates on `implemented()`, e.g.
`instance->account()->implemented()`; if true it issues requests and connects that
capability's signals to named slots. The host needed by any of this is reached
through the singleton `Host::get()`, not passed in.

Neutral data types crossing the boundary live in the SDK (no Rust types, see ABI
rules):

```cpp
namespace plugin {
struct Coin    { QString outpoint; quint64 value; quint32 height;
                 QString label; bool spent; QString accountType; };
struct Balance { quint64 confirmed; quint64 unconfirmed; };
enum class SignerState { Ready, Locked, Unsupported };
// one live signer: which entry it is, where it came from, how to reach it
struct SignerEntry { QString instanceId; IModule *module; ISigner *signer; };
// why a sign request failed, beyond its message
enum class SignError : std::uint32_t {
    Other = 0,
    MusigSession = 1,
    InvalidRequest = 2,
    DeviceRefused = 3
};
}
```

### Accounts are uniform

`IAccount` is one interface for **every** account kind; the kind ("sp", "miniscript",
"liana", "bark") is just `info()` metadata, not a subtype. Code that drives sibling
accounts treats them all the same. The account capability covers coins, addresses,
and balance; it **does not include signing methods** (signing is the separate
`ISigner` capability, see below). Fine-grained, kind-specific extension capabilities
can be added later if a real cross-account kind-specific operation appears.

`descriptors()` answers **every** descriptor of the account on `descriptors(ReqId,
QStringList)`: the sp() descriptor of an sp account (its scan key and spend public key),
then its segwit wpkh() and taproot tr() ones when it has them, or the single descriptor of
a Multikey account. Whoever holds them can scan the account, so an external plugin calls it
only with the Accounts grant (see "Callers and access").

### Feeds

A feed is a single capability (`IFeed`), no subtypes. It pushes up to four kinds of
update on its own signals (typically with `ReqId == 0`, since these are unsolicited
pushes a consumer subscribes to):

- `defaultFeeRate(ReqId, double default_satvb)`: default recommended sat/vB.
- `smartFeeRates(ReqId, double low_satvb, double medium_satvb, double fast_satvb)`:
  Low, Medium and Fast recommended sat/vB. Each invalid value withdraws that tier.
- `conversionRate(ReqId, QString currency, double value)`: BTC/FIAT price.
- `raw(ReqId, QByteArray data)`: feed-defined raw bytes for anything not covered by
  the typed signals.

Prices go through the host's internal coordinator, not direct consumer subscriptions.
On instance registration, including startup and late plugin loading, it connects to
the feed before calling `currencies()`. Reply with the offered currency codes through
`currencies(req_id, codes)`. This operation only discovers currencies, not rates.
Fee discovery is separate from prices: implement `feeCapabilities()` and emit
`feeCapabilities(req_id, has_default, has_smart)`. The same internal coordinator calls
`requestDefaultFeeRate()` and/or `requestSmartFeeRates()` only for offered capabilities.
Connect before requesting, since replies may be synchronous. Later recommendations
are pushed by the provider; there is no host polling or automatic expiry.

`Host::feeSources()` lists each source's Default/Smart capabilities.
`Host::selectedFees()` returns cached optional recommendations and `FeePreferences`:
`mode` Manual/Default/Smart and one `source` ID. `selectFees(preferences)` persists only
mode and source globally for all networks. Settings offers one provider picker of the
loaded providers and None; a saved provider that is not loaded shows as None, with the
mode Manual, and is listed again once it loads. Default, Low, Medium and
Fast recommendations all come from that one source, regardless of mode. Missing
capabilities or rates remain unavailable; another provider never supplies a substitute.
`HostEvents::feeSourcesChanged` and `selectedFeesChanged` notify consumers. Missing
sources retain their configured IDs; the host never automatically selects another.
Disabling or removing a plugin clears a saved provider of that plugin to no provider,
Manual (`HostImpl::forgetFeeProvider`); quitting does not.
Invalid or withdrawn rates are unavailable, not zero-fee recommendations.

Global Settings shows the fee mode and the provider on one row and no rate: the
recommendations `selectedFees()` holds are a cache, used by Send only. With no provider
selected the mode is Manual and cannot change, and choosing None selects Manual. Both
fee notifications refresh the pickers from `selectedFees()` without requesting provider
data or saving preferences.

`selectFees(preferences)` applies the runtime coordinator selection immediately and
queues persistence on a Host-owned worker in FIFO order. Only fee-preference writes
become asynchronous; price persistence is unchanged. Write failures emit `qWarning`
and keep the current runtime choice, never rolling back a newer selection. The old
saved preference may remain until a later selection is saved successfully. Host
drains accepted writes on application quit and in its destructor.

Legacy preferences migrate only when deserializing persisted state. An explicit new
`source` wins, including an empty string. Without it, Default keeps `default_source`
and Smart keeps `smart_source`. Manual keeps the sole nonempty source, or the common
source when both are equal; different nonempty sources leave no selection. Provider
availability never determines migration. Old stored tiers are ignored, and subsequent
writes contain only mode and source.

New Send transactions follow their selected recommendation while editable. A manual
rate or absolute-fee override stops following. Each new Smart Send starts at Medium.
Low/Medium/Fast is a per-Send choice, not a global preference; recommendation updates
do not reset that local tier. Missing recommendations fall back to
Manual at 1 sat/vB, even after recovery; a new transaction can use the configured
preference again. Prepared/signing/restored transactions keep their actual fees.
Positive fractional rates are supported at milli-sat/vB precision by both builders.

The coordinator separately calls `requestRates(codes)` for the initial quotes. Reply
with `conversionRate(req_id, currency, value)`, in fiat units per BTC. Both synchronous
and asynchronous replies work. Subsequent quotes are pushed by the feed; the host
does not poll or expire them. Non-positive or non-finite quotes withdraw that
currency's rate. An empty currency list withdraws the price capability. Null,
unimplemented and default inert price interfaces are ignored.

For example, a provider backed by its own non-blocking transport can implement:

```cpp
auto Prices::currencies() -> ReqId {
    auto reqId = nextRequest();
    emit IFeed::currencies(reqId, m_offered_currencies);
    return reqId;
}

auto Prices::requestRates(const QStringList &currencies) -> ReqId {
    auto reqId = nextRequest();
    m_transport->requestPrices(reqId, currencies);
    return reqId;
}

void Prices::onQuote(ReqId req_id, const QString &currency, double value) {
    emit conversionRate(req_id, currency, value);
}
```

Caches are separate per source, even for the same currency and colliding request
ids. Source IDs are compact JSON arrays of plugin ID, module ID and registered
instance ID. These IDs must remain stable across plugin reloads. Library paths,
hashes, versions and pointers are not identities. Removing an instance disconnects
its feed and clears its cache before stopping it. A reload starts with fresh quotes.
Cached currency codes and the retained selection own their string storage, never a
plugin's literals.
Price signals first enter a per-registration host receiver through direct named
slots. It copies the list and every string while the emitter is still running;
only owned payloads and that registration's ID cross the queued connection to the
coordinator. Stale registrations are rejected before their payloads are inspected,
including when the same feed QObject is registered again. Removal disconnects the
receiver and retains it until `IInstance::stop()` returns. Stop must join all feed
emitters before returning, so no plugin code is running when the plugin is deleted.

Global Settings offers explicit source and currency choices only while a provider
advertises currencies. Neither is selected automatically. The encrypted global app
state retains the selection even if the provider disappears or stops offering that
currency. There is no fallback to another source or a fixed price.

Consumers use cached `Host::selectedPrice()` and listen for
`HostEvents::selectedPriceChanged()`:

```cpp
connect(Host::get()->events(), &HostEvents::selectedPriceChanged,
        this, &MyWidget::onPriceChanged, qontrol::UNIQUE);
onPriceChanged();

void MyWidget::onPriceChanged() {
    auto price = Host::get()->selectedPrice();
    m_fiat->setVisible(price.rate.has_value());
    if (price.rate.has_value()) {
        m_fiat->setText(QStringLiteral("%1 %2")
                           .arg(QString::number(m_btc * price.rate.value(), 'f', 2),
                                price.currency));
    }
}
```

Price changes are display-only. In Send, only an explicit fiat input edit converts
fiat to BTC. Refreshing a rate never changes a BTC payment, MAX, a fee, or a locked
or restored PSBT. Unavailable prices hide fiat displays and fiat entry.

Mainline Reckless ships **no feeds**. Fee rate and conversion rate arrive as plugins;
UI that consumes them must degrade gracefully when none is present.

### Signing devices are a separate capability

`ISigner` is the full interface to a signer, a distinct capability separate from
`IAccount` (the account capability has no signing methods). `Host::get()->signers()` is the
pre-filtered form of the walk used for the other capabilities: one `plugin::SignerEntry` per
live instance whose `signer()->implemented()` is true, sorted by `instanceId`. It is not
cached; re-query it on `instanceRegistered` / `instanceRemoved`.

**A fingerprint is not an identity.** It identifies a seed, not a device, so several live
entries can carry the same one:

- the same seed loaded on two devices, or a device and its backup;
- two modules exposing the same physical device (a USB module and an airgap module);
- one module holding several devices that share a seed.

**Every device a module can see is listed, usable or not.** A locked device, one whose
Bitcoin app is closed, one on the wrong network: leaving those out of `signers()` tells the
user nothing, so they are listed and `state()` says why they cannot be used. A consumer that
wants a signature keeps the `Ready` ones; a picker shows the rest disabled with
`stateDetail()` next to them, which is how the user learns there is something to unlock.
Requests on a signer that is not `Ready` answer with `error()` rather than going quiet.

`state()` is immutable like the other accessors: a module whose device changes state drops
the instance and registers a fresh one, so a reader never sees it change underneath.

So a consumer that needs a signature filters `signers()` by `fingerprint()` to get
**candidates**, expects more than one, picks one (asking the user when the choice is
theirs, which is what a signer picker is for), and routes the PSBT plus the relevant
descriptor through that entry's `signer`. The three parts of an entry have three jobs:

- `instanceId` is the **identity**: unique across live instances, enforced by the host,
  and the string to persist when a chosen device must be remembered across restarts;
- `module` is the **discriminator**: it says which module produced the entry, which is what
  separates two entries carrying the same key. `IModule::meta()` is synchronous, so a
  picker can label the row with the module name without issuing a request;
- `signer` is the **routing handle** for this session.

A signing-device module typically runs **one instance per connected device**: it registers
an instance when a device shows up and drops it when the device goes away, so `signers()`
tracks what is actually plugged in.

### Signing through the keys module (IKeys)

An account never picks a signer. It calls `Host::get()->keys(module)->sign(...)` with the PSBT
and its descriptors, and the keys module owns the picker and every route step (USB, QR,
hot key, SD card). Each request answers exactly once: `signed_`, `error` or `cancelled`.

A request is **one round per call**. A MuSig2 PSBT takes two calls: the first gathers
every cosigner's nonce and is answered `signed_` with only nonces added, the second
gathers the partial signatures. The caller calls `sign()` again for the next round.

`error` carries a kind next to its message:

```cpp
void error(std::optional<ReqId> req_id, QString message,
           plugin::SignError kind = plugin::SignError::Other, quint8 device_code = 0);
```

The kinds (ws-plaude/silent#126):
- `DeviceRefused`: the signing device refused the request itself. `device_code` is its
  bipqr error code (`0x01` declined to `0x0F`, `0xFF` vendor) and `message` its reason;
  a USB device's rejection is `0x01`. A caller can tell the device's answer from
  Reckless's own failures by the kind alone, never by the message text.
- `MusigSession`: Reckless lost the MuSig2 session (a hot key, a USB device's session
  state, the nonce cache). A device's own `0x0C` is `DeviceRefused` with code `0x0C`.
  Either way (`plugin::musigSessionLost(kind, device_code)`) the caller drops every
  nonce and partial signature and starts again from round 1.
- `InvalidRequest`: a request Reckless cannot take.
- `Other`: any other failure of Reckless's.

`device_code` is 0 unless the kind is `DeviceRefused`.

`exchange(req_id, plugin::KeyExchange)` gives the caller each bipqr message of its call
with a QR device, as it happens (ws-plaude/silent#134): every request Reckless showed in
its keys QR window and every reply it read, in order, as the whole message bytes before
BBQR framing. A reply Reckless refused (another request's `REQUEST_ID`, a malformed or
wrong kind of answer) has `accepted` false and `note` saying why; a device's own error
reply decodes, so it is accepted and its refusal also comes through `error`. Only the
caller of `req_id` gets them, until the call answers. A USB route has no bipqr messages.

`keys(network)` lists the registered keys as `KeyEntry` rows. Before asking
`verifyAddress()`, a caller checks `can_show_address`: true when the key has a USB or QR
route, a device with a screen that can show the address. A hot key, an SD card only key
or a key with no route cannot.

`registerDescriptor()` records the descriptor on the key and also registers it on the
key's connected USB device (checked first, registered when the device does not have it);
it answers once the device has, or at once when no device is connected. The proof a
device returns for a registration (the Ledger's wallet HMAC) lives on the key record, per
key and descriptor: `storeRegistrationHmac()` writes it, called by the device module when
a registration answers with one, and `registrationHmac()` reads it back, called by the
device module for every request scoped to that wallet (sign, show an address, and the
registration check, which a stored proof answers without asking a Ledger).

A device knows a wallet by the alias it was registered under, and a Ledger's proof covers it.
The alias is computed once, when the descriptor is first recorded on the key
(`hwi::wallet_name()`), and stored with it (`DescriptorEntry::alias`): every request, USB or
QR, a registration made again included, reads the stored one (`stored_wallet_name()`,
`QrSession::set_wallet_aliases()`), and nothing replaces it. Its computation may therefore
change without an effect on the accounts already registered.

### Polling is off until a module asks for it

Watching a USB bus is expensive, so it does not run just because the app is open. Any module
calls `Host::get()->requestSignerPolling(this, true)` while it needs devices and `false` when
it stops. The host keeps **one flag per module** and ORs them: polling runs while any module
wants it. Because the requester is named rather than counted, asking twice is the same as
asking once and there is nothing to balance; a module that is disabled has its request
dropped for it.

The keys module asks while the Keys tab is visible **or** while any key of the current network
has a USB route: signing, address checks, xpub fetches and registrations with such a key need
its device already listed when their flow opens, from whatever tab they start. So polling stays
on for as long as a USB key exists, by design.

A module that talks to a device by itself, to update its firmware for example, first calls
`Host::get()->pauseSignerPolling(this, true)`, and `false` once done. The polling stops until
no module pauses it, and the requests stand meanwhile. The listing thread sees it after a sleep
of up to 2 seconds, and an exchange it started then still has to end: wait before using the
device. A module that is disabled has its pause dropped for it.

When the global flag flips, **every** module is told through `IModule::setSignerPolling`,
whether or not it asked for anything, and a module enabled later is told the current value as
it activates. A module that owns a device service starts or stops it there; one that polls
nothing leaves the default no-op alone. A module told to stop drops its device instances
along with its service, so `signers()` never reports a device nobody is watching.

`ISigner` mirrors bwk's **`Signer`** trait as implemented by `HwSigner` (which itself
sits over the lower-level `HWI` device trait). It is **descriptor-based**:
- `id()`, `fingerprint()` and `walletName()` are immutable, set at construction. None of
  them is the entry's identity: `id()` is module-defined and carries no uniqueness
  guarantee, `fingerprint()` is shared by every device holding the seed, and `walletName()`
  is a label. Address an entry by its `instanceId`;
- requests `init()`, `info()` (device kind / version), `getXpub(path)`,
  `isDescriptorRegistered(descriptor)`, `registerDescriptor(descriptor)`,
  `signWithDescriptor(psbt, descriptor)` and `displayAddress(descriptor, path, address)`.
  The last two are scoped to the registered wallet of `descriptor`.

Every request talks to a physical device, so (per the Threading Model) it returns a
`ReqId` and the result arrives on the matching signal. The C++ interface is the
Qt/std projection of the trait across the module boundary; a signer module typically
wraps a `bwk` `HwSigner` internally via CXX.

## Account UI Services

The generic account UI reads an account through the headers under `interfaces/backend/`,
apart from the public `IAccount` other accounts use, which they leave unchanged:

| Header          | Interface                                                           | IID                                       |
|-----------------|---------------------------------------------------------------------|-------------------------------------------|
| `types.h`       | Payload structs, `backend::Network`, `backend::RequestId`           |                                           |
| `service.h`     | `IService`: byte (`raw`) and Qt JSON (`value`) extensions, `error()` | none, base class only                     |
| `account.h`     | `IAccountBackend`: identity, receiving, backup and restore          | `dev.reckless.backend.IAccountBackend/1.0`  |
| `blockchain.h`  | `IBlockchain`: scanning, coins, owned outputs, history, broadcast   | `dev.reckless.backend.IBlockchain/1.0`      |
| `transaction.h` | `ITransaction`: crafting, unsigned PSBTs, coin selection            | `dev.reckless.backend.ITransaction/1.0`     |
| `labels.h`      | `ILabels`                                                           | `dev.reckless.backend.ILabels/1.0`          |
| `settings.h`    | `IBackendSettings`: network and endpoints                           | `dev.reckless.backend.IBackendSettings/1.0` |
| `provider.h`    | `IServiceProvider`: optional `IModule` facet supplying the others   | `dev.reckless.backend.IServiceProvider/1.0` |

Getters read local state under short locks: no network I/O, persistence or worker join.
Commands are slots taking a `RequestId` scoped to the receiving object. They return at once
and answer with their result signal or `error()`, possibly inline, so connect and record the
request before calling. An unsupported request answers `error()`, never nothing.
Notifications (`historyChanged()`, ...) only say state changed: polling the same getters works
without subscribing.

The moc code of these classes is compiled into the host and exported with the other
interfaces (`--export-dynamic` on Linux, the curated export table on Windows). A plugin
compiles the headers without running moc on them. The host registers every payload type for
queued delivery before any module activates.

### Supplying services

A module supplies services by also implementing `backend::IServiceProvider`, declared with
`Q_INTERFACES`:

```cpp
class ChainModule final : public IModule, public backend::IServiceProvider {
    Q_OBJECT
    Q_INTERFACES(backend::IServiceProvider)

public:
    auto service(const QString &account, backend::Network network, backend::ServiceKind kind,
                 const std::optional<backend::AccountWatch> &watch)
        -> backend::IService * override {
        if (kind != backend::ServiceKind::Blockchain) {
            return nullptr; // this module supplies the blockchain only
        }
        return new ChainBlockchain(account, network, watch, this);
    }

    void releaseService(backend::IService *service) override {
        service->deleteLater();
    }
    // meta(), list(), autoStart(), startInstance(), shutdown() as for any module.
};

class ChainBlockchain final : public backend::IBlockchain {
    Q_OBJECT
    Q_INTERFACES(backend::IBlockchain)

public:
    ChainBlockchain(QString account, backend::Network network,
                    std::optional<backend::AccountWatch> watch, QObject *parent);

    // Getters copy local state: no I/O, no lock held for long.
    auto history() const -> QList<backend::Transaction> override {
        return m_history;
    }
    // state(), coins(), balance(), transactionDetails(), ownedOutputs(), usedIndexes()
    // alike; empty data is a valid answer.

    // A request answers once, possibly during the call.
    void refreshTip(backend::RequestId request_id, QString connection_id) override {
        m_pending.insert(request_id, connection_id); // answered by completed() later
    }

    // Unsupported: error(), never silence.
    void rescan(backend::RequestId request_id, std::optional<quint64>) override {
        emit error(request_id, QString::fromLatin1("rescan is not supported"));
    }

    // Extensions are namespaced by the provider and own their payloads.
    void value(backend::RequestId request_id, QString operation, QJsonValue payload) override {
        if (operation != QString::fromLatin1("chain.feeHistogram")) {
            emit error(request_id, QString::fromLatin1("unknown operation"));
            return;
        }
        emit valueResult(request_id, histogram(payload));
    }
    // raw() alike with bytes; rawEvent() and valueEvent() publish unrequested updates.

    // start(), stop(), setConnected(), fetchTransactionDetails(), broadcast(), reveal() as
    // above.
};
```

It builds against the SDK alone, as an out-of-tree plugin vendors it (`sdk/include/src`:
`interfaces/` and `theme/Palette.h`), with Qt Core headers and no Qt library of its own:

```cmake
qt_add_library(chain MODULE src/ChainPlugin.cpp)
target_include_directories(chain PRIVATE sdk/include/src
    $<TARGET_PROPERTY:Qt6::Core,INTERFACE_INCLUDE_DIRECTORIES>)
target_compile_definitions(chain PRIVATE
    $<TARGET_PROPERTY:Qt6::Core,INTERFACE_COMPILE_DEFINITIONS>)
```

`tests/host/ServiceProviderPlugin.cpp` is a complete provider of all five services, built
this way (the host smoke build lays the SDK out under `build-smoke/sdk/include/src`).

- `service()` answers this provider's service of one kind for an account (its instance id) on
  a network, or null. GUI thread, no I/O. Each non-null answer is handed back exactly once
  through `releaseService()`, which destroys it, at once or later (`deleteLater()`, a timer):
  the plugin is not deleted while a service it was handed back still lives.
- `watch` is set only for the Blockchain kind of a descriptor-based account: a
  `backend::AccountWatch` holding the account's public BIP-380 descriptors (checksummed, a
  multipath `<0;1>/*` one standing for each of its branches), its birthday height and time
  when known, and the gap limit (20 unless the account says otherwise). The blockchain then
  reports what it found for them: `ownedOutputs()`, every output paying one of the scripts,
  spent ones included, with its descriptor (an index into `descriptors`), branch, derivation
  index, height, coinbase flag and spending txid; `usedIndexes()`, the last used derivation
  index of each branch. Both change with `coinsChanged()`. `reveal()` watches a branch up to
  an index past the gap limit, acknowledged by `completed()`. Without a watch both getters
  answer empty lists.
- Each service class declares `Q_INTERFACES` for its interface. The host checks the kind and
  its IID version with `qobject_cast`, so a service built against another version is refused.
- The facet is optional. `IPlugin`, `IModule`, `IInstance` and the root plugin IID are
  unchanged: a module without the facet supplies nothing.
- Values, results and events own their data. Never hand out a `QStringLiteral` or other data
  borrowed from the library: a consumer may keep it.

### Assembly

The host assembles the services of one account UI with `HostImpl::assembleServices()`. The
request names the account, its network and, for each of the five services, its source: a
provider module, or `host::Unsupported`, the host's explicit implementation whose getters
answer empty data (the account id and network for identity) and whose requests answer
`error()`, or `host::IfSupplied`, a provider module the unsupported implementation stands in
for when it supplies no service of that kind. Sources are independent: the account from its own module, the blockchain from
another plugin, the settings from a built-in module. The request's optional `watch` is
handed to the blockchain provider only; every other provider is asked with none.

Assembly is all or nothing. It is refused, handing back every service already obtained, when a
source is not an active module or is stopping, does not implement the facet, supplies no
service of that kind or one of another interface version, or when the account service reports
another account id or network. A missing provider is never replaced by another one, nor by
the unsupported implementation unless the request says `host::IfSupplied`.

The result attributes each service to its supplier: `supplier(kind)` gives the plugin id,
module id, external flag and library hash the registry holds, empty for the unsupported
implementation. Every getter answers a live object. Providers own their services; the
assembly owns only the unsupported ones and never stops a provider.

### Retention

A supplying plugin stays loaded while an assembly uses its services. When it starts stopping
(disable or remove), every assembly using it emits `retired()`. The consumer then drops every
use of the services and deletes the assembly (`deleteLater()` is fine), which hands each
service back to its provider. The registry asks the plugin's modules to shut down only once no
assembly using them is left, a deferred deletion included, so a provider's `shutdown()` never
runs with services still out. Its objects are deleted only once every service it was handed
back is destroyed too: a provider may delete one later than its release. The other providers
of a retired assembly keep running.

`host_smoke --account-services` loads two provider plugins built against the SDK only
(`tests/host/ServiceProviderPlugin.cpp`, whose include path holds the SDK layout and the
guard headers that fail on generated Rust/CXX includes, nothing else of `src/`). It checks
one-provider and split-provider assembly, attribution, the byte and JSON results and events
of a plugin, the account watch reaching the blockchain provider intact and no other one, the
owned outputs and used indexes it reports and a reveal it acknowledges or refuses, the
unsupported implementation, refusals and retention through a plugin stop,
a service its provider deletes a while after its release included, and the payloads a
plugin handed out read once it is gone. The account shell runs over one plugin
supplying all five services and over two, its History and Settings showing the data of the
plugin each service comes from.

### Built-in providers

The SP and Multikey modules supply all five services of their open accounts (the shared
`account::AccountModule` implements the facet). `service()` answers null for an account that
is not open, still loading, being deleted, or on another network: a Rust network has no
Testnet4, so no built-in account is supplied on it. Each service is its own QObject over the
account's `account::ServiceContext`, which the account controller owns:

- The context publishes the coins, balance, history, labels, receive addresses, connection
  state and endpoint settings as the controller changes them, whether or not anyone listens.
  Getters copy them under a short lock and never reach the Rust account. The funds are read
  and converted on a worker the controller waits for before it drops the account, one read
  at a time (a change during a read is read again after it), and published on the GUI
  thread. Every getter and request of a built-in service is GUI thread only.
- A coin is spendable when a spend path can spend it now: a Multikey coin whose only paths
  are timelocked is not, until the validated tip meets the lock. Send's spend path picker
  follows the tip too: a block that meets a lock unlocks its path, no coin changing.
  Settings' "Timelocked spend paths" toggle, off by default and saved in the account's config
  as `allow_locked_paths`, lets a path still locked be picked there and for a coin of another
  account, to sign in advance: the network refuses the transaction until the lock is met, so
  it waits in the PSBT tab. An SP account, whose own coins have no lock, has no toggle.
- "Spend path of each coin", next to it and off by default too (`allow_coin_paths`), lists
  under Send's picker each of the coins spent, when several are, with a path of its own to
  pick. The transaction stays one signing session: `adopt_transaction()` restricts each input
  to its path, and the saved PSBT keeps in `coin_paths` the ones that are not `spend`.
- A coin may be published before the transaction funding it is written (the pinned bwk SP
  scanner notifies coins first). Such a read is not taken as complete: the context reads the
  funds again every second, for up to two minutes or until the history covers every coin,
  and publishes the history before `historyChanged()`.
- `craft()` and `finalize()` run on RAM state. Without inputs a template stays incomplete and
  `finalize()` builds nothing: only `selectCoins()` picks coins. A complete crafted template
  states the whole transaction: its inputs, the MAX amount resolved and the absolute fee it
  pays (`fee`, which overrides `feeRate`). A Multikey PSBT pays change to the change index
  after the registered tip and leaves it unregistered; the signing owner
  (`MusigAccount::adopt_transaction`, which the Multikey Send step calls with the bytes of
  `finalize()`) registers it durably when it takes that exact PSBT, and refuses it with a
  craft-again error when another adoption took the index first, or when the PSBT does not pay
  its template: every recipient its amount (a MAX one what is left) and nothing else but the
  account's change, which must carry the derivation fields of its index (internal key, key
  origins, tap tree, MuSig participants) so signers can verify it.
- `setLabel()` with an empty text removes the label. A save failing after the RAM edit
  publishes the edit (`labelsChanged()`) and answers `error()`, not `saved()`.
- `broadcast()` takes consensus-encoded transaction bytes. It answers `Rejected` when the
  transaction never reached a server or the server refused it, `Unknown` when it was sent with
  no usable answer, and `Accepted` with warnings when recording it locally then failed. A
  server answering that it already holds the transaction accepts it. A transaction never sent
  says so in its error, with the `InvalidInput` or `Network` kind, never `Broadcast`. A
  Multikey broadcast runs through the account's signing owner, behind its saved progress
  writes: it is refused while a reset, a restart, an endpoint change or another broadcast
  runs, and the finalized transaction in flight, once accepted, ends its signing session.
- `testEndpoint()` saves nothing and leaves the live connection alone; `save()` writes the
  endpoints to the account config untested, an endpoint just tested on the transport its
  test found. Both count as an endpoint operation while they run, and both answer `error()`
  while another runs or while the account would refuse an endpoint change.
  `IBlockchain::setConnected()`, `start()` and `stop()` drive the live connections.
- `backup()` makes the account's backup, encrypted to its keys, and `inspectBackup()` reads
  one, both on a worker (see Backup and restore below). `restore()` on an open account answers
  `error()`: a restore makes a new account, through the module's restore target.
- `rescan()`, `reveal()` and every `raw()` operation answer `error()` for now. A built-in
  account scans its own scripts: it is given no watch and `ownedOutputs()` and
  `usedIndexes()` answer empty lists. The
  `value()` operations below are the only ones the built-in services answer; each is listed
  in `src/account/Extensions.h`:

| Service            | Operation                        | Payload        | Answer                                                         |
|--------------------|----------------------------------|----------------|----------------------------------------------------------------|
| `IBlockchain`      | `reckless.transactionExtras`       | txid           | `{version, lockTime, chainTip?, scripts}` of a fetched transaction, `scripts` by output index for outputs paying no address |
| `IBackendSettings` | `reckless.endpointCapabilities`    | endpoint id    | the BlindBit server's `{tweaksOnly, tweaksFullBasic, tweaksFullWithDustFilter, tweaksCutThroughWithDustFilter}` |
| `IBackendSettings` | `reckless.endpointsBusy`           | none           | whether an endpoint operation runs; also sent as a `valueEvent()` of that name when it changes |
| `IAccountBackend`  | `reckless.addressKindTitles`       | none           | per address kind id: the title of its list of addresses awaiting payment, in the current language |
| `IAccountBackend`  | `reckless.coinLocks`               | none           | `{paths, coins}`: each spend path's `{name, signers, threshold, relative, absolute}`, and per unspent coin outpoint, for each path in that order, `{timelocked, blocks?}`, `blocks` left before it can spend the coin, absent when not known; empty for an SP account; also sent as a `valueEvent()` of that name when it changes |
| `IAccountBackend`, a restore target | `reckless.restoreBackend` | module id | none: the blockchain backend the next `restore()` saves, empty for Electrum; also sent as a `valueEvent()` of that name before `backupInspected()`, with the backup's backend `{moduleId, pluginId, name, endpoints}`, null for Electrum |

A restore target also sends `reckless.restoredAccount` as a `valueEvent()` before
`restored()`: `{account, backendSaved, psbtsLeft}`, `psbtsLeft` counting the backup's PSBTs
the account did not take.

`finalize()` returns no reason: a built-in provider whose `finalize()` builds nothing logs why
and reports it as `error()` with request id 0, during the call. The kinds' names are
published again when the language changes.

`host_smoke --backend-services` assembles both providers over Regtest fixture accounts and
checks a history published after its coin through the same getters for a polling and a
notified consumer, and `reckless.endpointsBusy` as a `value()` answer and as the
`valueEvent()` around an endpoint operation. `reckless/tests/account_services.rs` checks the
Rust rules: no selection while crafting or finalizing, independent templates finalized side
by side, change adoption, labels kept in RAM, broadcast outcomes and endpoint settings.
`reckless/tests/validate_psbt.rs` takes the bytes of an SP `finalize()` through the signing
flow: validation, the hot key's signature and the account's finalization.

### The shared account views

The account panels (`src/account/views/`: History, Coins, transaction details, Receive, Send
and Settings) take an `account::Services`, one pointer per interface, and use nothing else of
the account: no Rust account, controller or worker, nor any header that reaches the generated
`reckless.h`. They show their modals with `qontrol::Controller::execModal()`. The views name no
backend: what differs between providers comes from the provider (address kinds and their
titles, endpoints and their presentation), and the amount and fee rules from
`account/Money.h`.

- History, Coins and the coin and transaction details read `IBlockchain` and refresh on its
  change signals. A row of Coins opens the coin's details, which open its transaction. The
  timelocks of both come from `reckless.coinLocks` when the provider answers it. The details show at once what the account already fetched of the transaction,
  loading otherwise, then fetch it again; the version and lock time come from
  `reckless.transactionExtras` when the provider answers it.
- Receive lists `addressKinds()`, titled by their names: a reusable kind shows its address
  from `addresses()`, the others are generated with `newAddress()`.
- Settings lists the endpoints of `IBackendSettings::settings()`, shown as
  `endpointInfo()` says: their texts, their SSL and certificate toggles. Test runs `testEndpoint()`, saves the tested endpoint alone with `save()`,
  then disconnects it with `IBlockchain::setConnected()`, so the account reopens on it. A
  built-in account refuses the test and the save up front while it would refuse that
  disconnect (a Multikey signing step running), so nothing is saved it cannot reopen on.
  Connect and Disconnect and the heights use `IBlockchain`, the capabilities and the busy
  state the extensions above. Heights and capabilities are asked again when a connection or a
  saved endpoint changes, not on scan or tip updates.
- Send crafts the template its payments, fee and coins form: `craft()` over coins picked by
  hand, `selectCoins()` otherwise (an older answer is dropped). The account's signing step
  (`account::SendSigning`, the module's own) takes the crafted template, finalizes it with
  `finalize()` and signs through the keys module: an SP account at once, a Multikey account
  through its signing owner, which adopts the PSBT and keeps Reset and the nonce allocation.
  Both save the PSBT when its signing starts, and each signature it gets. The signed transaction goes out with `IBlockchain::broadcast()`; only
  `Accepted` is shown sent. The step also exports the PSBT it would sign as base64 text
  (a `.psbt` file or the clipboard, `account::ExportPsbt`) and imports one
  (`account::ImportPsbt`) through the account itself, not a service: it is saved once it spends
  one of the account's unspent coins at least and, for a Multikey account, tells the spend path
  of each of them, or merged into the saved PSBT of the same transaction.
- A saved PSBT opened from the PSBT tab (`SavedPsbts`, over `SavedPsbtAccount`, for both kinds of
  account), or imported in an SP account's Send, shows there frozen (`restoreTransaction()`),
  to go on signing or to broadcast. Cancel lets go of it, still saved, and Send can edit it: the
  coins of other accounts find their account back when it is open, and keep their path.
- Send also spends coins of other accounts (`account::view::ExternalCoins`). Its picker lists
  what `Host::instances()` gives the account's module: the accounts holding an unspent coin
  on the same network, the coins, then the spend path when a coin has several. A path still
  timelocked cannot be picked, unless Settings allows it. One that needs a hash preimage can:
  the transaction then waits for it once signed. The coin goes in `externalInputs` with its
  account's `registrations()`, whatever the selection mode: the account's own coins complete
  the amount. A coin with several paths can take another one from the list, with the same
  limits. A coin its account pushes as spent leaves the transaction, with a message.
- Settings ends with Backup, which opens `account::view::BackupAccount` over
  `IAccountBackend` (see Backup and restore).
- History, Coins and the transaction details keep their rows while a label is being edited
  or a details modal is open: a change meanwhile is shown once the edit is done.

`host_smoke --account-views` runs the views over the built-in adapters of a scripted
account: reads by polling and by notification around a funds read answered later, coin
selection answered inline, later and stale, two Send views with their own templates, a
label kept in RAM when its save fails, a label edit kept through a funds change, and the
broadcast outcomes the SP signing step shows. `host_smoke --dashboard-fit` hosts the
Multikey and SP pages in the real window, in every language, at its minimum width and at
980px: nothing is cut on the right of a dashboard.

### The account shell

`account::AccountShell` (`src/account/AccountShell.h`) is the account page every account kind
shares: the menu, the status bar and the panels. It is UI composition, not a plugin
interface, and depends on no controller nor on `AccountLifecycle`.

- `assemble()` takes a `host::AssemblyRequest`: each service from its own source, which the
  shell neither owns nor parents. It keeps the assembly, and only that. The built-in
  controllers name their own module for all five (`account::moduleServices()`); another
  account kind may name several providers.
- `openSettings()` builds Settings over the services, with the module's own widget under the
  endpoints (a Multikey account's policy and descriptor); `openFunds()` builds History,
  Coins, Receive and Send, Send signing with the module's `account::SendSigning`.
  `insertPanel()` adds a panel of the module's own, named as its menu entry (the PSBT tab of
  the built-in accounts). The module decides when each is built: the built-in ones build Settings once
  the account has loaded, the funds panels once its first funds read has answered, so none
  opens on an empty read.
- The menu entries are `account::accountMenuEntries()`, plus the module's own. The status bar
  is the shell's (a top separator, its height and padding), the details in it the module's:
  the SP status bar (BlindBit scanning, Electrum) and the Multikey one (Electrum) read their
  controller, which no domain interface carries.
- `showPanel()` shows a panel at once or as soon as it is built.
- When a supplier retires the assembly, the shell deletes every panel, then the assembly
  (`deleteLater()`), and assembles nothing again. Deleting the shell deletes the panels first
  too; the built-in pages delete it before their controller, which the signing steps use.
- `release()` deletes every panel and hands the assembly back the same way, retired or not:
  the next `assemble()` asks the providers again.

### A Multikey account's blockchain backend

A Multikey account takes its blockchain service from Multikey (Electrum) or from a plugin.
A module offers itself as a blockchain backend by answering true to
`backend::IServiceProvider::watchesDescriptors()`, asked
once at activation (`src/interfaces/backend/provider.h`); the registry lists the enabled
ones not stopping (`PluginRegistry::blockchainBackends()`). The account's Settings shows a
Blockchain backend picker above its policy: Electrum, then each such module by its plugin's
name, listed again when a plugin is enabled or disabled.

- The choice is saved in the account's config as `blockchain_backend`, the module's `meta()`
  id, and `blockchain_backend_plugin`, its plugin's id; absent means Electrum.
- With a plugin chosen, the settings come from that module too, so Settings shows its
  endpoints and no Electrum server: a module that supplies no settings shows none. The
  account, transaction and labels services still come from Multikey; the
  blockchain comes from that module, its `AccountWatch` holding the account's descriptor
  (checksummed, multipath) and its `birthdayTime` when the account records one. A Multikey
  account created from now on records its creation time, in unix seconds, as
  `birthday_time` in its config; an older or restored one has none. A restored one keeps
  the backup's `birth_block` as `birthday_height`, handed as `birthdayHeight` and written
  back as `birth_block` in its backups. A created one records its Electrum server's tip as
  `birthday_height`, for its backups and the rescan field: the backend is handed its time.
- While the chosen plugin supplies the blockchain, Settings shows "Rescan from height" under
  the picker: a block height field, starting at the account's birthday height, empty
  when it records none, and
  Rescan, which calls `IBlockchain::rescan()` from that height. Its `completed()` shows
  that the backend scans again from that block, its `error()` the plugin's message. It is
  hidden with Electrum chosen or the chosen plugin missing.
- Changing the choice saves it, then the controller releases the shell and assembles again
  over the new backend, the old services handed back.
- A chosen module no enabled plugin supplies leaves the blockchain the host's unsupported
  implementation, never Electrum, and Settings without a server: the account opens on Settings, which names the module
  id, and opens no funds panel. Once a plugin supplying it is enabled, or it is disabled
  while in use, the services are assembled again.

`host_smoke --blockchain-backend` opens a Multikey account choosing the `services.chain`
fixture (which advertises watching descriptors, `services.full` does not) before it is
installed, then installs it, switches to Electrum and back, and disables it. Its watch has
no birthday; a second account, created as the creator does, hands the fixture its
birthday time, its rescan field empty; a third, restored from a backup with a birth
block, hands it that height, its rescan field starting at that height. Settings offers the rescan with the fixture chosen alone: a rescan reaches
the fixture's blockchain with the height entered, and its refusal shows.

With a plugin chosen, the account syncs from that plugin's blockchain alone:

- `musig::MusigServices::attachChain()` takes the assembled blockchain. On attach and on
  every `coinsChanged()` and `stateChanged()` it hands the Rust account what the service
  reports (`MusigAccount::set_chain_view()`, bridge type `ChainView`): `ownedOutputs()`,
  `usedIndexes()`, `state().tip` and the watch's gap limit. Qt only forwards them; the
  wallet rules are Rust's (`reckless/src/chain_view.rs`). Electrum chosen again, the account
  goes back to its scanner (`clear_chain_view()`).
- Rust refuses the whole report when it names another descriptor than the account's, a
  branch other than receive or change, an outpoint twice, or an output whose script is not
  the one its branch and index derive: the account then crafts nothing until a report
  passes.
- `craft()`, `selectCoins()` and `finalize()` build from the reported outputs: each input's
  `witness_utxo` is the reported amount and script, its derivation the reported branch and
  index. Coin selection and an explicit input take an output only unspent, and a coinbase
  only once mature at the reported tip. The change goes past both the change index the
  service reports used and the last one the account registered.
- The spending export (`IAccount::coins()`, `MusigAccount::spending_coins()`) and balance
  read the same outputs, their maturity read at the reported tip: its `ChainTip` holds that
  height alone, no hash or median-time-past, which the service does not report.
- A receive address goes past both the index the service reports used and the last one
  the account handed out (`next_chain_receive()`). When the service does not watch it yet
  (past the gap limit's unused indexes after the last used one), `reveal()` is asked
  first, and the address is handed out (`take_chain_receive()`, saved) once it is
  acknowledged; an `error()` fails the request. The Electrum `new_receive_address()` and
  `new_addr()` refuse while the account syncs from a plugin.
- A broadcast goes through the plugin's `broadcast()`: the Sign modal is given the
  assembled blockchain. Once the service answers `Accepted`, the account marks the saved
  transaction of that txid broadcast (`record_broadcast()`) and ends the signing session it
  finalized. Its own Electrum broadcast refuses.
- No Electrum connection opens: no probe at load, no reconnect, a connect request refused.
  Choosing a plugin disconnects a running Electrum connection; choosing Electrum again
  probes it as at load. The status bar shows the plugin's first `Connection` (name and
  state, its error as tooltip, toggled from the plugin itself), the plugin's name when it
  reports none, and that it is not installed when it is missing. The Electrum endpoint
  stays saved, back in Settings when Electrum is chosen again.
- The labels stay Multikey's `ILabels`: the account views show them on the coins and
  transactions the plugin reports without one.
- `spend_leaves()`, adoption, export and `import_psbt()` resolve the spend paths of the
  reported coins and restrict a PSBT to one through bwk's `spend_leaves_for()` and
  `restrict_spend_path_for()`, given those coins and the reported tip: a timelocked path
  is spendable only once met at that tip, and with no tip reported it is not. The funds
  snapshot lists the reported coins, spendable now when unspent, mature and on a path
  spendable at that tip.
- Adoption, export and import take as change every change index up to the last one the
  service watches (its gap limit past the change index it reports used) or the next one
  the account would pay, not only the scanner's look-ahead, and register it.
- A change past what the service watches, as after more adopted or exported transactions
  than its gap limit with none broadcast, is revealed to it before adoption or export
  hands the PSBT out: `chain_change()` (bridge type `ChainChange`) names the change's
  branch and index and whether it needs a reveal, `MusigServices::revealChange()` asks
  `reveal()`, and adoption or export goes on once it is acknowledged; an `error()` fails
  it with the service's message.

`host_smoke --chain-spend` opens a Multikey account on the `services.chain` fixture with an
Electrum server saved, checks that no Electrum connection opens and the status bar shows
the plugin, crafts and finalizes a spend from the coin the fixture reports (its
`fixtureOutputs`, `fixtureUsed` and `fixtureTip` properties, its used change index past
the scanner's look-ahead), exports it once per change index the fixture watches, none
revealed, then adopts it on the leaf of a hot key of the policy, its change revealed first,
signs it with that key and imports the answer until the account finalizes it, hands out
receive addresses until the one the fixture reveals, then chooses Electrum again.

The built-in SP and Multikey services (`account::AccountServices`) read and work on the
controller's Rust account directly: funds, history, transaction details, labels, receive
addresses, crafting and broadcast, notified by the controller's `updateCoins()`. A sync holds
the coins' lock while it saves, so what follows its notifications (coins, balance, funds,
receive addresses, spend paths) is read on workers, one read of each at a time. Only the
connections go through `AccountLifecycle` (`src/modules/shared/AccountLifecycle.h`), the
controllers' shared base inside their modules: the account's load and shutdown that
`account::AccountModule` watches, its workers, and its endpoint connections (the BlindBit
scanner, the Electrum probe and reconnect, endpoint changes, settings tests) that the
status details drive and read. It carries no coin, history, details or label. Neither the
shell nor the views use it, and `reckless/tests/account_boundary.rs` keeps it that way.

### Backup and restore

A backup is opaque bytes: the generic flows only hand them over.
`IAccountBackend::backupDescription()` says what the account's backup holds and what opens
it, for its own kind (`BackupDescription`: a summary for the Settings backup section, details
for the Backup modal; a built-in account's controller gives its kind's).
`IAccountBackend::descriptor()` is the account's descriptor, which Settings
copies from its backup section, empty for an account with none to give. `backup()` makes
one, answered with the keys it is not encrypted to; `inspectBackup()` answers what a
file holds (`BackupInfo`: the kind of account, its id and network, what it includes, what a
restore needs, warnings), or `backupLocked()` with the derivation paths of the keys that may
open an encrypted one when none of the xpubs or the mnemonic given does; `restore()` makes
the account it holds, under the name and on the network the restore picks when the backup
names none. A mnemonic lives in the generic UI only from its entry to the request that
takes it, the keys that opened a backup from then to the restore; neither is logged nor
saved.

- `account::view::BackupAccount` (from Settings): Save Backup, then `backup()`, then the
  file the user picks (`.bip138`). Its saved view names the keys the backup is not
  encrypted to, as BIP138 asks.
- `account::view::RestoreAccount`: the backup files, restored one after the other, each
  skippable while another follows: for each, `inspectBackup()`; an encrypted one
  asks for a key, as Liana's decrypt modal does (`liana-gui/src/installer/decrypt.rs` at
  liana `69657b0`): each connected signing device (`Host::signers()`) is listed, a ready one
  asked its xpub at each path the backup names (`ISigner::getXpub()`) and tried with them, a
  locked one asked to be unlocked; the device that opens the backup is named in the review.
  A backup that names no path may be an SP account's made without its key's xpub, or one
  encrypted to xpubs at common paths, which BIP138 leaves out: it is tried at those and at
  the BIP352 scan paths, for ten accounts. No connected device gives a silent payment scan
  key (`ISigner` has no such request, and bwk-hwi reports silent payments for no USB
  device): the keys of Keys that can (a QR or hot route, `KeyEntry::descriptor_route`) are
  then the ones listed, and a click asks one for its silent payment account
  (`IKeys::spDescriptor()`, its QR exchange or its password): the sp() descriptor it answers
  is tried, its scan secret the key. A QR device whose reported bits lack silent payment
  accounts gives none. Under Other options: the paths the backup names, an xpub pasted or
  imported from a file, and a mnemonic, typed once its risk is acknowledged, which gives its
  scan secret at a scan path and its public key elsewhere. An invalid xpub or mnemonic, and
  one that cannot decrypt the backup, are said under its field. Then the review, with the
  account's name (and its network when the backup does not tell it), then `restore()`. The
  module that opens it asks for the devices to be polled while they are listed. It runs over
  a module's restore target: an `IAccountBackend` with no account behind it, so no account
  is opened nor scanned to restore one. A restore made through an open account's own service
  answers `error()`.
- The restore is the module's: each built-in module lists `<id>.restore` among its creators
  (`sp.restore` in the SP module, `musig.restore` in the Multikey creator), which the account
  type picker offers as Restore once its type is picked. `PluginRegistry::isCreatorInstanceId()` takes
  `.restore` ids as creators. Its restore target is `account::restoreTarget()`; once restored,
  the module refreshes the launcher, which lists the account.

The built-in backups (`reckless/src/account_backup.rs`) are a BIP139 wallet backup document
(`reckless/src/bip139.rs`) encrypted with BIP138 (`reckless/src/backup.rs`, the `bip138`
crate) through its ll layer, its payload padded. A Multikey account is encrypted to its
policy's keys as BIP138 picks them, any one of their xpubs opening it, their derivation
paths in the clear part. An SP account is encrypted to its scan secret, the 32 bytes taken
as a BIP138 key, and to its key's xpub at `m/45'/1936225652'/0'` (`sp_backup_key_path()`),
which any device of the seed gives and no wallet exports. The clear part names that path
alone, as one there is that of a public key. Keys caches the xpub as a hot key gives its
sp() descriptor; one it lacks is asked of the key when the account is backed up
(`SpServices::backup()`), and without it the backup is encrypted to the scan secret alone,
names no path and says so among the keys left out. Neither the spend key, which the SP
address shows, nor the sub-accounts' xpubs, shared more widely, open it. The sp() descriptor
it holds carries the scan secret, and BIP138 asks to remove private material and to key by
public keys: the SP backup departs from both, knowingly, so that it restores the account and
opens only for whoever can already see its payments. The document holds:

| Covered                  | In the document                                                    |
|--------------------------|--------------------------------------------------------------------|
| Descriptors              | `accounts`: the sp() one (`bip392`), its sub-accounts or the policy (`bip380`) |
| Derivation state         | each sub-account's or policy's `receive_index` and `change_index`  |
| SP scan start            | the SP account's `birth_block`                                     |
| Multikey birthday        | the Multikey account's `birth_block`: its birthday height (its Electrum server's tip as it was created, or a restored backup's `birth_block`), else on mainnet and testnet3 its creation time as a height, estimated from the genesis block at ten minutes a block; its first coin's height when lower or when it records neither, else 0 |
| Height synced to         | `last_height` of the first account: the SP scan's, the blockchain backend plugin's tip, or the tip of the headers validated from its Electrum server; a restore scans again and reads none |
| Labels                   | `labels` (BIP329) of the first account, RAM edits included           |
| Key names                | `keys` of the first account: `{fingerprint: {key, alias}}` for each of its keys Keys has a name for |
| Registrations            | each account's `name`: the alias the devices know it by; `proof_of_registration` in its `keys`: the proofs that hold for it; `registered`, `descriptor_checksum` and `descriptor_stored` of the `signers`' devices |
| Exporter                 | `exporter`: `Reckless <version>`                                   |
| Transactions             | `transactions`: `{txid: {hex, blockheight?, block_time?}}`, their txids on the first account |
| Saved PSBTs              | `psbts`: `{txid: base64 PSBT v0}`, their txids on the first account, but those with a silent payment output, which PSBT v0 cannot hold; the whole records in `proprietary.silent.saved_psbts` |
| Signing devices          | `signers`: the devices of each of the account's keys; with its descriptors, their aliases and registrations in `proprietary.silent.keys`, `{fingerprint: {devices, registrations}}` |
| Servers and settings     | `proprietary.silent`: module, BlindBit and Electrum servers, certificate check, dust limit, spend path names, `allow_locked_paths`, `allow_coin_paths` |
| Blockchain backend       | `proprietary.silent.blockchain_backend`, with a plugin chosen: `{module_id, plugin_id, name, endpoints: [{id, url, verify_certificate}]}`, the plugin on or off |

and leave out, as `BackupInfo` says:

- the signing keys: they stay in Keys, which the restored account needs (`requirements`
  names their fingerprints);
- coins: the restored account finds them again by scanning;
- signing sessions (`warnings`): restoring one could bring back a round whose nonces a
  signer already used. A PSBT still to sign with MuSig2 starts over, at the backup and at the
  restore: its nonces, partial signatures and earlier attempts are removed, its other
  signatures stay.

A backend's endpoint is written only when its plugin declares it fit for a backup (`backup` in
its `IBackendSettings::endpointInfo()`) and its URL is an absolute path or holds neither
`@` nor `?`, where credentials go: nothing else of the plugin's settings is. In
`proprietary.silent`, an entry missing, malformed or unknown is ignored.

A restore names the account's keys as the backup's aliases do: a key in Keys is renamed,
unless another key has that name; the name of one not in Keys is kept (a removed key's record,
which makes no key), shown by the account and offered when that key is added. No key is
created, and a name that cannot be set keeps no account from being restored. The keys take the
backup's devices, and its registrations of the account's descriptors, the same way: what Keys
already has stays.

The confirmed transactions that pay the account or spend its coins are put in its Electrum
scanners, unconfirmed until the server proves them. An unconfirmed one is not: it may have been
replaced since, and would mark its inputs spent. bwk gives no access to the store of an SP
account's silent payment transactions: its scan finds them again. A saved PSBT the account
cannot take is counted (`psbtsLeft`) and keeps no account from being restored.

A restore never waits for the blockchain backend (`musig::RestoreBackend`, under the review):

- its plugin on: a picker selects it, Electrum beside it, over the plugin's own settings,
  tested. A plugin's settings may be shared by its accounts (the Bitcoin Core datadir): one
  already set on this computer is kept, the backup's filled in only for an endpoint the
  plugin says is `unset` (`endpointInfo()`), again each time its settings change. Once the account is restored, the settings that
  differ from the plugin's are saved in it when they passed their test; otherwise they are
  not and a notice says so;
- its plugin off, or not installed: the account is restored on Electrum, and a notice says to
  turn on or install the plugin, then to pick it in the account's Settings.

A restore reads, from the file's contents and in this order: BIP138(BIP139),
BIP138(descriptor), a plain BIP139 document, a plain descriptor, and restores what each
carries: a descriptor alone restores the account scanning from the network's default start,
on the servers the network's last account used; a BIP139 document from another wallet keeps
the BIP329 labels Reckless has (`addr`, `output`, `tx`), its confirmed transactions, its
signing devices and, for a Multikey account, its PSBTs, imported as from a file. The review
warns of what it holds that is not restored: an SP account's PSBTs, and proofs of registration
of a wallet other than Liana and Reckless. A proof only holds for the alias it was registered
under, which BIP139 has no field for: a document whose `exporter` is `Liana <version>` or
`Reckless <version>` gives it as its account's `name`, and its proofs are restored with it. A
document needs the fields BIP139 makes mandatory and the version `BIP139-1`; an account of
type `multi_bip380` or `bip388`, or the networks `testnet4` and `mutinynet`, are
`Unsupported`. Anything else is refused as `Unknown`,
the error naming the formats read. An encrypted backup none of the keys given opens is
`Locked`; a damaged one `Malformed`; an invalid xpub or mnemonic `InvalidXpub` or
`InvalidMnemonic`; a decrypted one holding neither a document nor a descriptor
`UnsupportedContent`, a descriptor no Reckless account takes `InvalidDescriptor`; another
kind of account or a network Reckless has not `Unsupported`. A restore never replaces an
account: one of the same name refuses it (`Exists`). It creates the account as account
creation does, then puts the indexes, transactions, labels and PSBTs in it; when that fails, the account it created
is removed, so nothing partial is listed. A backup records the scan start bwk persisted for
the account (`Account::scan_start()`), and a restored SP account scans from it: the config's
`scan_start` seeds its fresh store.

`host_smoke --account-shell` checks the shell over services of two providers and its
retirement, the Backup modal and its refusal, and over the real SP and Multikey accounts a
backup through the account service. The SP backup names no path; a fake connected device is
listed and asked nothing until clicked, the spend path's xpub cannot decrypt it, and of the
keys of a fake Keys, one answering another key's sp() descriptor fails and the SP key's
opens it, named in the review. The Multikey backup is opened by a fake signing device
(listed, asked its xpub at the backup's path, named in the review) while another fake device
holding no key of the account fails; an invalid xpub, an xpub that cannot decrypt it and an
invalid mnemonic are refused. Each is then opened with its key (the SP one's mnemonic, a
Multikey xpub pasted) through another kind's restore target, over an existing account, and
once the account is gone, which then opens.
`reckless/tests/account_backup.rs` checks both kinds' round trips and the BIP139 fields they
write, an SP backup opening with the scan secret (its key's mnemonic, its sp() descriptor)
and never with the spend public key the SP address shows, the spend path's xpub, a
sub-account xpub or another key, a restore from each of the four formats, a file in none of them refused naming them,
existing accounts, another kind, and a restore failing once the account is created, which
leaves no account. `reckless/tests/account_services.rs` restores a Multikey backup made while
a PSBT was saved and active: the restored account holds neither.

## Inter-Account Operation: Send To / Spend From Siblings

A key use case is moving funds between sibling accounts (e.g. a consolidation or
swap plugin). Accounts export spending data; external coordination signs through
the caller-scoped `IKeys` from `Host::keys(this)`, not through account controllers.

- **Send TO a sibling**: pick a recipient instance from `Host::get()->instances(this)`
  (gated on `account()->implemented()`), call `account()->newReceiveAddress()`, and
  read the address off its `receiveAddress(ReqId, ...)` signal.
- **Spend FROM siblings**: request their coins, choose one variant per input,
  assemble a PSBTv2, and call `IKeys::coordinate`. Finalize and submit through
  `Host::transactions(this)`. These operations take no account owner pointer.
  Coordination PSBTs are hex-encoded PSBTv2, not base64 PSBTv0.

### Public spending exports

`IAccount::coins()` returns typed network and status, optional confirmation height,
and independent `SpendVariant` values per coin. Persist the instance ID, outpoint
and `pathId`, never an owning account pointer. Descriptor path IDs come from bwk's
underived policy and satisfaction alternative, not a derived tapleaf hash.
`keychain` and `derivationIndex` identify the concrete derivation separately.
`display` is for the user only: the name given to the path in the account, or what the
path needs ("Alice + Bob, after 144 blocks") when it has none. It can change with the
language or a key's name, so a path is never looked up by it.

Each `psbtV2Hex` is a construction envelope: one populated input and no outputs.
It carries the prevout, origins, scripts and required SP/MuSig metadata, but no
signature, nonce, signing-attempt ID or transaction-dependent SP contribution.
Decode each envelope, append its input to the new transaction, and merge global
maps by key. Equal key/value pairs may be shared; a key with different values is
an error. Do not combine the envelopes as complete PSBTs. Counts, transaction
version, nLockTime, per-input nSequence and outputs belong to the assembled PSBT.

`descriptor` contains the full public Miniscript policy for registration. For SP,
it is empty and `spSpendKey` identifies the public spend policy instead. This is
not an `sp()` descriptor and must not be passed to a descriptor parser. The scan
secret is never exported by `coins()`. Required keys retain origin/derivation
expressions. Preimage requirements use `sha256:`, `hash256:`, `ripemd160:` or
`hash160:` followed by the digest, not the secret preimage.
Before coordination, the builder may supply matching preimages, a full previous
transaction matching the exported prevout, and a sighash type where the envelope
does not prescribe one. Hashes and prevouts are checked. These additions become
immutable request metadata; a signer response cannot replace them.

Absolute locks distinguish heights from Unix times. Relative locks distinguish
blocks from 512-second units; convert these units to the BIP68 sequence encoding.
CSV requires transaction version at least 2. CLTV requires a non-final input
sequence and a compatible transaction nLockTime. Incompatible absolute units
cannot share a transaction. Relative units are independent between inputs.

`satisfactionWu` is a conservative added weight in weight units over an input
with empty scriptSig/witness, including witness count, scripts and control block.
It excludes the base input, transaction marker/flag and outputs. It allows a
non-default sighash byte, not an annex. Alternative satisfactions within one
script use that script's maximum, not a guessed minimum.

The `coins` signal carries the `ChainTip` the answer was computed against: height,
block hash and BIP113 median-time-past, read from the account's validated header
chain in one view. Maturity holds for the block after that tip. A coordinator picks
nLockTime from it (a height lock at most `height`, a time lock below
`medianTimePast`) without a chain connection of its own. `tip` is absent while the
account has no validated chain; `medianTimePast` is absent when the chain does not
hold the 11 blocks it is computed over (just above a sparse anchor).

`maturity` describes timelocks only: CLTV against the tip height or MTP, CSV against
the funding confirmation height or the MTP of the block before it. A confirmation on
a block the tip's chain does not hold is not trusted. `Unknown` means the data is
genuinely missing (no tip, no MTP, an unplaced confirmation), `Immature` a known
unmet lock. Unlocked variants are `Mature`. `availability` adds the coin's state:
spent/being-spent inputs are `Spent`; otherwise immature locks or a coinbase below
100 confirmations are `Immature`, mature locks on a non-coinbase input or a coinbase
with 100 confirmations are `Available`, and anything unknown is `Unknown`. SP
outputs are never coinbase. Spent and offline-signable variants remain in the
export. The account emits `coins` again with req_id 0 when its coins, their labels, what
spends them or its chain change, reorgs included.
An export failure answers `error`, never a successful empty list.
Legacy non-Segwit coins are unsupported when the full previous transaction is
unavailable; a witness-UTXO-only template is not exported as a complete legacy
construction envelope.

### Registrations

A signing device signs for a wallet it registered, under the name it was registered with.
`IAccount::registrations()` answers how devices know the wallets of the account's coins: the
descriptor, spelled as in `SpendVariant::descriptor`, the name, and each device with its
proof of registration if it gave one (a Ledger's HMAC over `Usb`, the proof of a `Qr`
device) or whether it keeps the wallet itself. A wallet registered under several names has
one entry per name: a proof holds for its name only. An SP account answers an empty list.

Hand these entries with the coins they are for: in `SigningRequest::registrations`, in
`backend::ExternalInput::registrations`, or to `IKeys::recordRegistrations()` before another
signing request. Reckless records what it lacks on the keys it has. A registration already
held is never replaced, and a proof is checked for its form only: a device refusing it is
offered to register the wallet again.

### Account transactions

`Coin::spentBy` is the txid spending the coin, confirmed or not, empty while it is
unspent. It is empty on a spent coin too when the spender is unknown: an SP scan tells
only the block of a spend, and the account finds the transaction through its Electrum
server once connected, then emits `coins` again. An SP account with only its silent payment
address never connects to it: `spentBy` stays empty for a spend the account did not make.

`IAccount::transactionIds()` lists the txid of every transaction of the account, in no
particular order: those creating or spending one of its coins. `transaction(txid)`
answers one of them with all its inputs and outputs, in order. A height or a time not
known, or a transaction not confirmed, leaves them unset.

`transaction()` also answers a transaction funding one of these, one whose output it spends,
which `transactionIds()` does not list. One level only: the input amounts and the fee of a
funding transaction are unset unless the account knows them.

An account may not hold all of this: an SP scan finds a payment without its transaction, and
a payment from outside spends outputs the account never saw. The transaction and those
funding it are fetched once from the account's own Electrum server, then kept in its
storage. While the server is not connected, or gives no answer, the amounts of the inputs
concerned and the fee are unset, a later call trying again, and a transaction not held at all
answers `error`. So does any other transaction, which is never asked to the server. An SP
account with only its silent payment address keeps no connection to its server: it is
reached for these requests alone. Ask for as many as needed at once: the
account reads them in turn, off the GUI thread, a batch over one connection.
A Multikey account syncing from a blockchain backend plugin answers both from that plugin.

### Labels and saved PSBTs

`setLabel(kind, id, text)` sets the label of an address, a `txid:vout` outpoint or a txid,
an empty text removing it, and answers `labelSaved`. The account's own views show it, and
`coins` is emitted again. The label is held by the account, over a blockchain backend plugin
too. `transaction()` gives the labels back: `TransactionIo::label` is the outpoint's and
`addressLabel` the one of the address, of the account or not.

`savedPsbts()` answers the PSBTs an account saves, those being signed or signed, newest first,
each with its transaction as a `backend::TransactionTemplate`, and `savedPsbt(id)` one of them.
Each of the requests below answers `psbtSaved` with the id of the PSBT saved; none signs or
broadcasts, which the user does in Reckless.

`SavedPsbt::id` names one saved PSBT: it stays the same whatever becomes of its content, its
transaction included, and across restarts. Every request and signal uses it, and no request
takes a txid: two saved PSBTs may be of the same transaction. `SavedPsbt::txid` is there to be
shown. A silent payment output has no script until every input gave its share, so its
transaction has no txid yet: `txid` is then its BIP-375 unique id, hex too. Such a PSBT stays a
PSBTv2 (BIP-370, BIP-375) everywhere.

- `addPsbt()` saves a PSBT to sign. At least one input must spend a coin of the account, and
  each of a Multikey account's inputs is spent on one spend path, told by its timelock or its
  signatures. The other inputs may be of other wallets: each must carry the output it spends,
  and the transaction is complete once their owners' signatures are merged too. A PSBT whose
  transaction is already saved is merged into it, the newest not finalized when several are.
- `updatePsbt(id, psbt)` merges the signatures, the MuSig2 data, the silent payment shares and proofs and
  the hash preimages of a PSBT into the saved PSBT `id`, which must be of the same transaction,
  and changes nothing else of it. A preimage is taken
  when it matches a hash the script of its input checks: a plugin that knows it reads
  `requiredPreimages` in the `externalInputs` of `savedPsbts()`, puts it in the input's
  PSBT field of its hash and hands the PSBT back. A script of the account that checks a hash
  takes its preimage the same way. An input finalized elsewhere is not taken:
  hand its signatures.
- `updatePsbt(id, psbt, true)` puts a PSBTv2 in place of the saved PSBT `id`, to edit any field
  of it: read it with `savedPsbt(id)`, change it, and hand it back. Nothing is merged: a field
  taken out is gone, signatures included, and a field Reckless does not know is kept as given.
  The transaction may change, and with it the txid. The id, the label and the creation date stay.
  So does what Reckless knew of the parts that did not change: a recipient keeps its description
  while its address is paid, whatever the amount, and a coin of another account its
  `externalInputs` entry, with its path and devices, while it is spent on the same path. Another
  script, leaf or timelock for the input is another path; a signature or a key origin taken out
  is not. The rules of `addPsbt()` apply to the PSBT, except that its coins may be spent already.
  An output with no address is accepted when it is an `OP_RETURN` of one piece
  of data, its hex told as the address in `transaction`, on an account that can pay one. The
  signatures are not checked against a changed transaction: a stale one is told when it is
  finalized. MuSig2 signing starts over: the nonces and partial signatures of the PSBT given are
  left out, and those of the former one can't be used any more. It is refused on a finalized
  PSBT and on the one the user has open to sign, and a refused PSBT leaves the saved one as it
  was.
- `setPsbtTemplate(id, transaction)` builds a transaction from recipients, inputs and a fee,
  the account picking its coins when no input is named, and saves its PSBT. With an empty
  `id` it is a new one. Otherwise it takes the place of the saved PSBT `id`, to edit
  what `savedPsbts()` gave: the label and the spend paths stay, the signatures, the silent
  payment shares, proofs and scripts are dropped and the txid changes. With `inputs` and a fee
  but no `outputs`, everything goes to the account's change: a consolidation. It is refused on a finalized PSBT and on the one the user has open to
  sign. `inputs` are coins of the account, one at least, and `externalInputs` coins of other
  accounts: each names a path its account exports in `Coin::variants`, which the account
  checks against its descriptor. They are spent whatever inputs are picked, and the change
  goes to the account. A path may need hash preimages, its variant's
  `requiredPreimages`: the transaction waits for them once signed.

`psbtChanged(id)` is emitted when a saved PSBT is created, signed, changed, labelled,
finalized, broadcast or deleted, whether by the user or by a plugin, to the plugins holding
the PSBTs grant, once for each change. It carries no PSBT: `savedPsbt(id)` tells what it is now,
and answers `error` once it is gone.

### Opening the spend panel

Both bring the account's tab and its Send panel forward, which names the plugin. Only an open
account has an `IAccount`, and its panel takes one request at a time.

- `openSpend(transaction)` fills the panel with a template the user can change, sign and send:
  nothing is saved or signed by the call, so the Accounts grant is enough. What the template
  leaves out is left to the user or to the account: no `inputs` has the coins picked, neither
  `fee` nor `feeRate` takes the user's own fee, an empty address or amount is entered by them.
  `spendOpened` tells it is shown, then `spendSaved` its id once the user starts to sign,
  with the PSBTs grant only.
- `openSpendPsbt(psbt)` saves a PSBT as `addPsbt()` does, then opens it at the signing step.
  The signatures it holds are kept, so its payments cannot be changed. `spendOpened` and
  `spendSaved` come together.

`spendClosed(id, own_signed)` is the last answer to both, with the PSBTs grant only: the user
is done with the transaction in the panel. They sent it, closed it, deleted it or opened
another one. `own_signed` tells whether every signature the account's own coins need is in,
whatever the coins of other accounts still wait for. `savedPsbt(id)` tells whether it is
`finalized` or `broadcast`, or that it is gone. The user can open it again later, which
`psbtChanged` tells if they sign. Nothing is told when the account closes meanwhile.

`error` answers while the account is signing another transaction, or when an input is not an
unspent coin of the account. The PSBT of `openSpendPsbt()` is saved even then. When the user
is entering a payment, they are asked before it is replaced. `cancelled` answers when they
refuse, or when the panel starts over before the transaction is saved.

To have a transaction signed by several accounts:

1. call `openSpend()` on the first one, the coins of the others in `externalInputs`, and keep
   the id `spendSaved` gives: each account has its own for the transaction;
2. once `spendClosed` tells `own_signed`, read the PSBT with `savedPsbt(id)` and hand it to
   `openSpendPsbt()` of the next account. Not `own_signed`, the user stopped before the end;
3. hand what the last one saved to `updatePsbt(id, psbt)` of the first, with the id of step 1,
   or broadcast it from the last.

When it pays a silent payment address, no account signs before every one that owes a share of
the output gave it: `own_signed` may then be false on a first pass, and the PSBT goes to the
others, then back to it.

### Signing and contribution stages

Allocate `newRequest()` before calling `IKeys::coordinate(reqId, request)`; connect
named slots first because some answers are synchronous. `SigningRequest` carries
the explicit network, PSBTv2 and one `SelectedInput` per input. Each selection has
its input index, network and exported variant. Multiple descriptors and independent
paths are allowed. The optional fingerprint selects one key instead of opening
the picker. Policy/path IDs, derivations, input metadata and typed locks are checked
before signing. A variant within a script with multiple satisfactions remains
exported, but current signing routes report `Unsupported` rather than pretending
to enforce that alternative.

| Stage | Permitted result changes |
|---|---|
| `Signatures` | Add ordinary signatures only. MuSig inputs require their explicit rounds. |
| `MusigNonces` | Add public nonces and ordinary signatures; never MuSig partial signatures. |
| `MusigSignatures` | Add signatures/partials; nonce maps and attempt identity cannot change. |
| `SpContributions` | Independent share/proof production is explicitly unsupported by current routes. |
| `VerifySpContributions` | Read-only verification of present DLEQ proofs; reports partial coverage or complete coverage. |
| `CompleteSpOutputs` | Verify shares/proofs, fill missing SP scripts, freeze transaction modification flags. |
| `SpCompleteAndSign` | Supported combined single-key SP route: add shares/proofs, fill missing SP scripts and add signatures. |
| `Release` | Retire local allocations, clear MuSig round data and return a fresh attempt identity. |

Transaction version, locks, input/output order, prevouts, amounts, existing scripts,
policy metadata and existing signatures cannot change in a signer response. Only
the combined SP stage may fill previously absent SP scripts, verified against its
shares/proofs. Existing merge/integrity checks reject substitutions and conflicting
nonce data. Every received public nonce is parsed as curve points using bwk's
NonceAgg backend, even before other nonces arrive. Every present MuSig partial is
verified with bwk's partial-verification helper against the complete nonce
transcript, policy tweaks and slot sighash. Missing or invalid transcript data is
an integrity error, not successful partial progress. Complete outputs before ordinary/MuSig signing. Changing a transaction
requires releasing its old attempt and starting again, not editing nonce-bearing
PSBTs. A nonce stage can also collect ordinary signatures for mixed inputs.

`coordinated` is a successful operation, not necessarily a completed transaction:
`Partial` means more contributions are needed; `StageComplete` completes only the
nonce/proof/output/release stage; `Complete` means aggregation and finalization
checks succeeded. Finalization errors other than missing satisfactions are errors,
not partial success. `coordinationError` distinguishes unsupported requests, invalid
requests, integrity failures, lost sessions and permission failures. Multiple SP
owners and combined SP/MuSig signing are currently unsupported. The combined SP
route requires one identifiable signing fingerprint; that is a backend limitation,
not a restriction on the request types. A nonce request with one MuSig policy
already ready for signatures and another still missing nonces is also
`Unsupported`: current routes cannot honor that stage without potentially
consuming the ready policy's nonce. This refusal happens before signer selection,
cache allocation or a password/device interaction, not after a signer response.

Runtime `sessionId` identifies a MuSig attempt and is also carried in its PSBT.
Persist both if retaining progress. A supplied session ID must match the PSBT.
It never appears in reusable coin templates. Session loss requires `Release` and
fresh nonces, not retrying a partial signature with changed transaction data.

`coordinationStarted` is nonterminal: the request passed preparation and a route
may allocate nonces. The caller handle retains that initial snapshot, then updates
it only with successfully validated progress. Preparation refusals and failed
Release requests never erase the last valid snapshot. A request error alone does
not confirm cleanup: `attemptRetirement` reports `Pending`, `Retired` or `Failed`
separately. Post-route failures start cleanup; only its confirmed `Retired` result
or completed signing drops the retained attempt. Failed cleanup is reported and
keeps the valid snapshot for retry. Caller teardown keeps the handle host-owned
until cleanup succeeds; a cleanup failure is logged and retained, not deleted
along with the caller.

### Finalization, broadcast and lifetime

`ITransactions::finalize` checks the selected paths, verifies SP proofs, aggregates
MuSig partial signatures, finalizes all inputs and returns PSBTv2, transaction hex
and txid. It does not require the inputs to belong to one account.
`broadcast(reqId, network, endpoint, txHex)` checks the endpoint's genesis header
and submits on that same connection, checking the returned txid. It uses no account
bookkeeping; scanners discover the spend independently. Both run off the GUI thread
and use the caller's account grant. Signing uses the keys grant.

Handles allocate and correlate their own requests. A caller cannot submit another
caller's keys request. An in-flight keys request cannot be submitted twice.
Transaction handles ignore duplicate in-flight submissions, including a different
operation using the same ID, without emitting a competing terminal error.
Subsequent newly allocated IDs work normally. Account
replies are consumed once, including synchronous replies held during forwarding.
Permission is checked at submission and before delivering private results.

`cancelRequest` immediately suppresses late replies. Already-running I/O may finish;
a broadcast already sent cannot be recalled. Cancelling signing starts durable
nonce retirement in the background. Use a `Release` request when the coordinator
needs acknowledgement of retirement before restarting. Caller removal retires
outstanding requests and retained MuSig attempts. Removing the keys service reports
lost sessions. Account removal cancels pending account replies and emits the host's
`instanceRemoved`; discard that instance handle and rediscover by its stable ID.
Exported value snapshots remain usable without the account. Account removal does
not cancel an independent transaction service operation.

### Conformance checks

`reckless/tests/external_spend.rs` composes independently exported templates, rejects
global-map conflicts and incompatible typed locks, signs real funded BIP32/Multikey
inputs with hot keys, and exercises MuSig rounds, SP proofs, SP input/output spending
and a reorg. It checks malformed nonce points and an invalid first partial before
the other cosigner contributes. It uses public bridge operations, not private wallet stores.
`tests/host/ExternalSpendConsumer.*` imports only public interfaces and Qt. It
discovers those funded accounts through Host, signs through the real IKeys hot
route, finalizes/submits through ITransactions, and checks denied access, duplicate
in-flight requests and late reply suppression. A second real-IKeys scenario checks
pre-route refusal of unequal nonce progress with cached A nonces and a
password-needed B policy, followed by successful use of the unconsumed nonces in
the Rust signing test. This does not claim that the public IKeys route supports
that unequal-progress combination. The host smoke executable supplies normal module startup.

The real-IKeys lifecycle checks allocate nonce progress through the hot route,
request a premature signature round, then run the same caller teardown path used
by plugin unloading. The Rust driver verifies that the old allocation can no
longer publish nonces. A second case sends an invalid Release, checks its explicit
cleanup-failure status, retries with the retained valid snapshot and verifies
retirement. The consumer uses public interfaces; host/registry startup and caller
teardown belong to the test driver.

Run the combined test against an already-built host smoke executable:

```sh
RECKLESS_HOST_SMOKE="$PWD/build/host_smoke" cargo test --manifest-path reckless/Cargo.toml \
  --test external_spend -- --include-ignored
```

Bitcoin Core, electrs and the existing BlindBit test harness are required. No device
is used. Without `RECKLESS_HOST_SMOKE`, the Rust public-interface tests still run but
the Qt consumer is not launched. Deferred device mocks explicitly reject coordination;
they are not evidence of a supported funded signing combination.

## ABI & Linking Rules (Plugin Authors Must Read)

The current plugin IID is `dev.reckless.IPlugin/1.0`, the module IID is
`dev.reckless.IModule/1.0`, the signer IID is `dev.reckless.ISigner/1.0`, the account IID
is `dev.reckless.IAccount/1.0`, the keys IID is `dev.reckless.IKeys/1.0`, the transaction
service IID is `dev.reckless.ITransactions/1.0`, the theme provider IID is
`dev.reckless.IThemeProvider/1.0` and the feed IID is `dev.reckless.IFeed/1.0`. The account
UI services carry their own IIDs (see Account UI Services). Public Keys and spending
enums are SDK-owned, not generated Rust types. Rebuild plugins against this checkout
and use `RECKLESS_IPlugin_IID` in plugin metadata. Include both `src` only for public
interfaces; generated `lib/include` and CXX headers are not needed. Only the exact
root IID is accepted: a plugin declaring any other root IID, such as the 2.0 to 12.0
of earlier snapshots, is refused rather than called through incompatible vtables.

Reckless is in prototype development: the interfaces change freely and no interface IID
is raised until this stage ends.

`interfaces/enums.h` defines the shared `plugin::Network`, `plugin::KeyRouteKind`
and spending/coordination enums. Network wire integers are Bitcoin=0, Testnet=1,
Signet=2, Regtest=3. Route integers are Unknown=0, Hot=1, Usb=2, Qr=3, SdCard=4.
Unknown means no configured route, not an unrecognized protocol value. The other
wire integers are explicit in that header. Encode with `plugin::enumToWire()` and
decode unsigned 32-bit integers with `plugin::enumFromWire<Enum>()`. Both return
`std::nullopt` on invalid values; a transport must reject these as protocol errors,
not substitute a default or narrow an integer before decoding. Serialize integers
with the transport's integer encoding, never enum object bytes. Keys rejects invalid
networks with `SignError::InvalidRequest`; synchronous lookups return that typed
failure in `KeyListResult`. Coordination and transaction services use `SpendError::InvalidRequest`.
Bridge conversions are internal. This contract is transport-ready, not OS sandboxing.

`IKeys::keys()` returns `KeyListResult`, not an ambiguous empty list. Its non-virtual
public entry point validates both route fields with the pure public
`plugin::validateKeyEntry()` before returning any records. Providers implement the
protected `readKeys()` hook. A malformed record rejects the entire list with
`SignError::InvalidRequest`; `entries` is empty on failure. Valid `Unknown` still
means no configured route. Consumers must check `is_ok` and present `error` rather
than rendering failure as ordinary no-route metadata. Caller handles recheck
metadata before signing, coordination or registration dispatch.

The independent check needs Qt Core and a C++20 compiler, no Rust build:
`cmake -S tests/interfaces -B <build-dir>`, then build and run CTest in that directory.
Its include guards deliberately fail if public headers include generated Rust/CXX headers.

Reckless statically links Qt, and the host binary acts as the **single Qt provider**:
plugins link **no Qt of their own** and resolve Qt symbols against the host at load
time. This keeps one Qt in the process so signals, meta-types, and singletons stay
unified. Consequences:

- **Toolchain lock.** A plugin must be built against the **same Qt version and a
  compatible compiler ABI** as the host. Before loading code, Reckless inspects native
  ELF, PE or Mach-O metadata sections from the same bytes it hashes and loads.
  Admission requires the current root plugin IID, Qt metadata format 1, the host's
  Qt major and no newer Qt minor, supported CPU requirements, and on Windows a
  matching debug/release build. This cannot verify the compiler ABI or prevent
  crashes from a plugin that lies about compatibility. `qobject_cast<IPlugin *>`
  remains a second gate before interface calls. In-process admission is not a sandbox.
- **Boundary types are Qt/std only.** Everything crossing the host/plugin boundary
  uses C++ virtual interfaces and `QString`/`QList`/PODs/base64 strings, **never
  `rust::*` types.** A plugin may use Rust internally and bridge it with CXX
  *inside* its own library; that Rust never crosses the boundary.
- **Supported Qt surface is fixed at host build.** A plugin may use **no more Qt
  than the host embeds.** The default supported surface is **Qt Core, Gui, Widgets,
  Svg + the qontrol framework.** Using Qt machinery the host did not link will fail
  to resolve at load time. Extending the surface requires a host change (an anchor
  upstreamed into the host build) and ships with the next host release. Plugins are
  runtime-loadable, but the Qt surface is build-time-fixed. This is intentional for
  a security-sensitive wallet.

### Non-executing import admission

Rust importers use `reckless_plugin_format::admission::inspect(library_bytes, &host, Some(&manifest))`
before replacing an installed bundle. `Compatibility` describes the root `iid`,
`target_os` (`linux`, `windows`, `macos`), `target_arch` (`x86_64`, `aarch64`, `x86`),
Qt major/minor and Qt `arch_requirements` byte (CPU level plus debug bit).
The host supplies its supported build requirements; the manifest describes the
plugin's actual requirements. The returned metadata must agree with every manifest
field, not just be compatible with the host. Release/display and bundle-format
versions are not ABI declarations. This API does no I/O, loading or construction,
and returns no Qt plugin objects or host-bound user identifiers. The loader's CXX
entry point delegates to the same reader. ZIP import validates the manifest and
passes the declared compatibility to this reader before encrypted replacement.
The encrypted installed-bundle reader is unchanged.

Inspection bounds library size to 256 MiB, metadata sections to 1 MiB and native
sections to 4096. Mach-O universal libraries select exactly one matching host slice.
Missing, malformed and ambiguous metadata fail before loading. Marker text and
complete records nested inside a CBOR value remain data, not independent records.
Metadata must agree with the image's physical and virtual mappings, flags and
alignment. An ELF Qt note must start at an actual `PT_NOTE` record boundary, not
inside another note's descriptor. PE section mappings must fit the image/header
bounds without physical or virtual overlaps. Mach-O sections must agree with their
declaring load-command segments. Appending a current metadata record cannot rescue
an inconsistent section pointer or replace the mapped metadata.
Conflicting page mappings, PE sub-page section alignment and unaligned Mach-O
segment starts are refused. A final Mach-O segment may have an unrounded size.
ELF mappings must be consistent at their declared alignment, at least 4 KiB
(64 KiB for AArch64); Mach-O uses 4 KiB on x86 and 16 KiB on AArch64.

Both `qt_plugin_instance` and `qt_plugin_query_metadata_v2` must be defined exports
into mapped executable function sections. ELF uses the `PT_DYNAMIC` symbol/string
bindings and runtime GNU/SysV hash lookup; an imported name is not a definition.
PE uses its export address/name tables; Mach-O uses its mapped dyld export trie.
Required PE forwarders, Mach-O reexports/resolvers, ELF IFUNCs and versioned ELF Qt
entry exports are unsupported and refused before loading. Mach-O files without a
dyld export trie are also refused. Export inspection allows 65536 symbols, with
1 MiB budgets for section/export names, ELF dynamic strings/hash windows and Mach-O tries.

GNU hash bloom counts must be nonzero powers of two. Bloom shifts are limited to
0 through 31 because GNU hashes are 32-bit on both ELF classes. The complete
bloom/bucket/chain layout is bounded by the actual dynamic-symbol count. Every
bucket start, chain terminator, symbol-name hash, bucket assignment and bloom
membership is checked, including buckets not used by the Qt entries. A match on
an early Qt symbol does not skip validation of the rest of the table. This is a
GNU-table check, not a complete ELF loader validator.

CBOR maps reject duplicate keys at every depth, including non-IID root fields,
nested maps and maps inside arrays or tags. Decoding is bounded to nesting depth 32,
16384 items (keys, values and tags included) and a 1 MiB input/string-byte budget.
Declared collection lengths do not cause unbounded preallocation.

The reported incompatible-plugin crash has not been reproduced: its binary and
backtrace were not supplied. Out-of-process isolation remains separate work.
These checks validate declarations and inspected native image ranges, not that
arbitrary native entry code will truthfully return that metadata or execute safely.

## Plugin Translations (i18n)

Modules reuse Reckless's existing `.lang` translation system (see
[I18N.md](I18N.md)): same catalog format, same author scripts.

- **Delivery.** Ship `.lang` catalogs in the bundle as `i18n/reckless_<locale>.lang`,
  declared in the manifest's `translations`. On enable, the host loads the current
  locale's catalog; on language change it reloads, so plugin text switches **live** like
  host text.
- **Namespacing.** Plugin keys are automatically prefixed with the plugin id, so a
  plugin's `TR("send-title")` becomes `"<id>.send-title"` internally and cannot
  collide with host or sibling-plugin keys. Authors write **unprefixed** keys and
  `.lang` files exactly as in mainline.
- **Description.** The plugin list shows the manifest's `description`. A catalog can
  translate it with the entry `plugin-description`: one line of plain text, no `<`, `>`
  or `&`. A language without it shows the manifest's text.
- **Macro.** The SDK provides a plugin-side `TR(...)` that injects the id prefix;
  call sites read identically to host code.

### Translating the app

A plugin can also add a language to the app itself, or complete or replace entries of
one it has. Each language is one entry of `app_translations`, with its catalog at
`i18n/app/reckless_<locale>.lang`:

```json
{
  "format_version": 1,
  "id": "dutch",
  "name": "Nederlands",
  "version": "0.1.0",
  "description": "Dutch translation of Reckless",
  "author": "Reckless",
  "capabilities": [],
  "access": [],
  "entry": { "kind": "translation" },
  "translations": ["i18n/reckless_nl.lang"],
  "app_translations": [{ "locale": "nl", "autonym": "Nederlands" }]
}
```

This is `tests/plugins/translation/`, a whole plugin. A `translation` entry has no
library: `capabilities` and `access` are empty and `app_translations` is not. A `native` plugin can
declare `app_translations` too, `[]` if it has none.

- `locale` is `ll`, `ll_RR`, `ll_Ssss` or `ll_Ssss_RR` (`nl`, `pt_BR`, `zh_Hant`).
  `autonym` is the language's own name, at most 40 characters, for the selector. A
  built-in language keeps its own.
- The catalog holds the app's own ids, unprefixed. It cannot name an entry of a plugin,
  whose ids hold a dot. Ids this version of the app does not have are ignored, so one
  catalog can serve several versions.
- The import refuses the bundle, naming the entry, when a text is empty, over 4096 bytes,
  holds `<`, `>`, `&`, a control or text direction character, does not hold the same
  placeholders as the English text (`%1`, `%L1`, `%n`), or adds a line break or a web
  address the English text does not have. The entries are checked again on load: one that
  no longer fits the English text of a newer app is dropped, and shows in English.
- Only an enabled plugin's catalogs are used. When two plugins give the same entry of a
  language, the first by plugin id has it.
- A new bundle imported over an enabled plugin is used once it is disabled and enabled,
  or at the next start.

The `--translation-plugin` host smoke drives this example through the registry.

## Authoring Checklist

1. Implement `IPlugin` and its `IModule`(s); each module's `IInstance` composes the
   capability objects you need (leave the rest `implemented() == false`). Push UI to
   the host (`openTab` / `addSettingSection` / `openWizard`).
2. Follow the project [code guidelines](../CODE_GUIDELINES.md): named slots (no
   lambdas in `connect`), three-phase widget lifecycle (`init`/`doConnect`/`view`),
   `screen::`/`modal::` namespaces, `m_` members, composite widgets exposing
   `widget()`, toggles via `&QCheckBox::toggled`.
3. Build against the plugin SDK headers; link no Qt of your own; match the host Qt
   version/toolchain.
4. Ship one ZIP bundle with `manifest.json`, the declared `payload/` library and
   optional declared `i18n/` catalogs. Import this file through Settings;
   do not copy loose files into the installation directory.
5. The plugin installs disabled; enable it from global Settings.
