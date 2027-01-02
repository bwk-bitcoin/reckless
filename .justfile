qontrol_repo := "https://github.com/pythcoiner/qontrol.git"
qontrol_commit := "dfc65d1"

nix := env("NIX", "nix")
nix_flags := "--extra-experimental-features 'nix-command flakes'"
lint_base_commit := "401356d"

# Build Linux
build: (_nix-build "linux")

# Build the release assets of all targets (Linux + Windows + macOS) into release_assets/
build-all: (_nix-cache "linux") (_nix-cache "windows") (_nix-cache "aarch64-apple-darwin") (_nix-cache "x86_64-apple-darwin")
    ./contrib/release/release.sh

# Build Windows (MinGW cross-compilation)
build-win: (_nix-build "windows")

# Build macOS (ARM + x86_64)
build-apple: build-apple-arm build-apple-x86

# Build macOS ARM only
build-apple-arm: (_nix-build "aarch64-apple-darwin")

# Build macOS x86_64 only
build-apple-x86: (_nix-build "x86_64-apple-darwin")

# Build the Qt and Rust dependencies of a target, rooted in .cache/nix against `nix store gc`
_nix-cache target:
    mkdir -p .cache/nix
    {{nix}} {{nix_flags}} build .#{{target}}-cache --out-link .cache/nix/{{target}}

# Install Reckless and its menu entry on this computer: Arch, Debian, Ubuntu, NixOS, macOS, Windows
[linux]
install:
    ./contrib/install/linux.sh

# Install Reckless in /Applications
[macos]
install:
    ./contrib/install/macos.sh

# Install Reckless and its Start Menu shortcut. just has no sh to run a recipe with on Windows
[windows]
install:
    #!cmd.exe /c
    @powershell.exe -NoProfile -ExecutionPolicy Bypass -File contrib\install\windows.ps1

_nix-build target: (_nix-cache target)
    {{nix}} {{nix_flags}} build .#{{target}}

# Fetch and build qontrol into lib/qontrol
qontrol:
    rm -rf lib/qontrol
    git clone {{qontrol_repo}} lib/qontrol
    cd lib/qontrol && git checkout {{qontrol_commit}}
    rm -rf lib/qontrol/.git

# Build the Rust binding (runs build.sh)
binding:
    bash build.sh

# Build the full project locally (binding + cmake, no nix)
build-local: binding
    if [ -f build/CMakeCache.txt ]; then \
      cache_src="$(sed -n 's#^CMAKE_HOME_DIRECTORY:INTERNAL=##p' build/CMakeCache.txt | head -n1)"; \
      if [ -n "$cache_src" ] && [ "$cache_src" != "$PWD" ]; then \
        echo "Resetting stale build cache from $cache_src"; \
        rm -rf build; \
      fi; \
    fi
    cmake -S . -B build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DRECKLESS_MOCK_UI=OFF
    cmake --build build -j$(nproc)
    cp -f build/compile_commands.json ./compile_commands.json

# Build locally on mock account data (UI preview, no backend/FFI)
build-mock: binding
    cmake -S . -B build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DRECKLESS_MOCK_UI=ON
    cmake --build build -j$(nproc)
    cp -f build/compile_commands.json ./compile_commands.json

# Run reckless
run:
    ./build/reckless

# Build locally + run
br: build-local
    just run

# Format all C++ source files
format:
    find src -name '*.cpp' -o -name '*.h' | xargs clang-format -i

# Lint Rust binding
lint-rust:
    cargo fmt --all --manifest-path reckless/Cargo.toml -- --check
    cargo clippy --workspace --all-features --manifest-path reckless/Cargo.toml -- -D warnings

# Lint Rust on each commit in a range
lint-rust-commits range="HEAD~1...HEAD":
    scripts/lint/rust_lint_commits.sh {{range}}

# Lint full C++ app codebase (clang-tidy)
lint-cpp-full:
    if [ ! -f lib/include/reckless.h ]; then just binding; fi
    if [ ! -f build/compile_commands.json ]; then cmake -B build .; fi
    bash -o pipefail -c "start=\$(date +%s%3N); if command -v run-clang-tidy >/dev/null 2>&1; then run-clang-tidy -p build -j\$(nproc) -quiet -header-filter='^src/.*' -source-filter='^src/.*' 'src/.*\\.cpp$'; else find src -type f -name '*.cpp' ! -path 'src/resources/*' -print0 | xargs -0 -P\$(nproc) -n1 clang-tidy -p build --quiet --warnings-as-errors='*' --header-filter='^src/.*'; fi 2>&1 | { rg -v '^[0-9]+ warnings generated\\.$' || true; }; rc=\${PIPESTATUS[0]}; end=\$(date +%s%3N); elapsed=\$((end-start)); printf 'Lint full (%s files) in %d.%03dS\n' \"\$(find src -type f -name '*.cpp' ! -path 'src/resources/*' | wc -l)\" \$((elapsed/1000)) \$((elapsed%1000)); exit \$rc"

# Lint C++ only on per-commit diff
lint-cpp:
    if [ ! -f build/compile_commands.json ]; then cmake -B build .; fi
    scripts/lint/clang_tidy_diff_commits.sh "HEAD~1...HEAD" --worktree

# Ultra-fast local C++ lint on uncommitted changes only
lint-cpp-fast:
    if [ ! -f build/compile_commands.json ]; then cmake -B build .; fi
    scripts/lint/clang_tidy_diff_commits.sh "HEAD~1...HEAD" --worktree --worktree-only

# Fast lint (Rust + C++ commit diff)
lint: lint-rust lint-cpp

# Full-repo lint (Rust + full C++)
lint-full: lint-rust lint-cpp-full

# Simulate CI lint job locally
ci-lint:
    scripts/lint/rust_lint_commits.sh "{{lint_base_commit}}...HEAD"
    if [ ! -f lib/include/reckless.h ]; then bash build.sh; fi
    cmake -B build .
    scripts/lint/clang_tidy_diff_commits.sh "{{lint_base_commit}}...HEAD"
    python3 scripts/i18n/sync_lang.py --lang-dir i18n --check
    python3 scripts/i18n/generate_ts.py --out-dir /tmp/opencode/i18n-ci-check

# Simulate full CI pipeline locally (lint + tests + local build)
ci: ci-lint
    cargo test --workspace --all-features --manifest-path reckless/Cargo.toml
    just build-local

# Auto-fix clang-tidy warnings
fix:
    find src -name '*.cpp' | xargs -P$(nproc) -n1 clang-tidy -p build --header-filter='^{{justfile_directory()}}/src/.*' --quiet --fix

# Clean all build artifacts (Rust + C++)
clean:
    cargo clean --manifest-path reckless/Cargo.toml
    rm -rf build
    rm -f lib/libreckless.* lib/libtemplar.*
    rm -rf lib/include

# Add i18n language boilerplate (locale + autonym)
add-lang locale autonym:
    python3 scripts/i18n/add_lang.py {{quote(locale)}} {{quote(autonym)}}

# Add new i18n id + NONE placeholders for locales
add-i18n id text:
    python3 scripts/i18n/add_entry.py {{quote(id)}} {{quote(text)}}

# List pending untranslated locale entries (NONE)
i18n-pending:
    rg -B2 '=> "NONE"(;;)?$' i18n/ || echo "No untranslated entry"
