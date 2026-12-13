cmake_minimum_required(VERSION 3.27)
project(reckless_hashcover VERSION 0.1.0 LANGUAGES CXX)

# The hashcover plugin: mr() accounts over bwk built with its hashcover feature, which
# the host is not. One library linking its own Rust staticlib, every symbol but the Qt
# plugin entry points kept local so its bwk never meets the host's. Qt, qontrol and the
# SDK resolve against the host at load time.

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR "The hashcover plugin builds for Linux only for now")
endif()

find_package(Qt6 REQUIRED COMPONENTS Core Gui Widgets)
find_package(Python3 REQUIRED COMPONENTS Interpreter)

# The SDK is the host checkout's src/interfaces and src/theme/Palette.h, included as
# <interfaces/...>; qontrol's headers come from the host's lib/qontrol.
set(RECKLESS_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." CACHE PATH "The Reckless host checkout")
set(RECKLESS_SDK_DIR "${RECKLESS_ROOT}/src")
set(QONTROL_DIR "${RECKLESS_ROOT}/lib/qontrol" CACHE PATH "qontrol headers")
if(NOT EXISTS "${QONTROL_DIR}/include/Qontrol")
    message(FATAL_ERROR "qontrol headers not found in ${QONTROL_DIR}")
endif()
file(STRINGS "${RECKLESS_SDK_DIR}/interfaces/module.h" RECKLESS_IID_DEFINE
     REGEX "^#define RECKLESS_IPlugin_IID ")
string(REGEX REPLACE "^#define RECKLESS_IPlugin_IID \"([^\"]+)\"$" "\\1" RECKLESS_PLUGIN_IID
       "${RECKLESS_IID_DEFINE}")

# ===== Rust =====

set(HASHCOVER_RUST_DIR "${CMAKE_CURRENT_SOURCE_DIR}/rust")
set(HASHCOVER_CARGO_TARGET_DIR "${CMAKE_CURRENT_BINARY_DIR}/cargo" CACHE PATH
    "The cargo target directory of the plugin's Rust crate")
set(HASHCOVER_RUST_LIB "${HASHCOVER_CARGO_TARGET_DIR}/release/libreckless_hashcover.a")
set(HASHCOVER_CXX_DIR "${CMAKE_CURRENT_BINARY_DIR}/cxx")
set(HASHCOVER_BRIDGE_HEADER "${HASHCOVER_CXX_DIR}/hashcover/lib.rs.h")
set(HASHCOVER_CXX_RUNTIME "${HASHCOVER_CXX_DIR}/rust/cxx.h")
file(GLOB HASHCOVER_RUST_SOURCES CONFIGURE_DEPENDS "${HASHCOVER_RUST_DIR}/src/*.rs")

# cxx-build leaves the generated bridge under OUT_DIR/cxxbridge: copied out by the
# script below so the C++ side includes it as <hashcover/lib.rs.h>.
add_custom_command(
    OUTPUT ${HASHCOVER_RUST_LIB} ${HASHCOVER_BRIDGE_HEADER} ${HASHCOVER_CXX_RUNTIME}
    COMMAND ${CMAKE_COMMAND} -E env CARGO_TARGET_DIR=${HASHCOVER_CARGO_TARGET_DIR}
            cargo build --release --manifest-path ${HASHCOVER_RUST_DIR}/Cargo.toml
    COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/scripts/copy_bridge.py
            ${HASHCOVER_CARGO_TARGET_DIR}/release/build ${HASHCOVER_CXX_DIR}
    DEPENDS ${HASHCOVER_RUST_SOURCES} ${HASHCOVER_RUST_DIR}/Cargo.toml
            ${HASHCOVER_RUST_DIR}/build.rs
    WORKING_DIRECTORY ${HASHCOVER_RUST_DIR}
    USES_TERMINAL
    VERBATIM
)
add_custom_target(hashcover_rust DEPENDS ${HASHCOVER_RUST_LIB} ${HASHCOVER_BRIDGE_HEADER})

# ===== Plugin library =====

add_library(hashcover SHARED
    src/AccountBackend.cpp
    src/AccountPage.cpp
    src/Common.cpp
    src/CreateWizard.cpp
    src/Instance.cpp
    src/KeyStore.cpp
    src/Module.cpp
    src/Plugin.cpp
    src/PluginStorage.cpp
    src/QrExchange.cpp
    src/SignerFlow.cpp
    src/Inert.h
    src/hashcover.json
)
add_dependencies(hashcover hashcover_rust)
set_target_properties(hashcover PROPERTIES
    OUTPUT_NAME hashcover
    AUTOMOC ON
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
    LINK_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/exports.map"
)
target_compile_definitions(hashcover PRIVATE
    HASHCOVER_VERSION="${PROJECT_VERSION}"
)
target_include_directories(hashcover PRIVATE
    ${RECKLESS_SDK_DIR}
    ${QONTROL_DIR}/include
    ${QONTROL_DIR}/src
    ${HASHCOVER_CXX_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(hashcover PRIVATE
    $<COMPILE_ONLY:Qt6::Widgets>
    ${HASHCOVER_RUST_LIB}
    # The Electrum client's TLS: the system's OpenSSL, not the host's copy.
    ssl
    crypto
    pthread
    dl
    m
)
target_link_options(hashcover PRIVATE
    "-Wl,--allow-shlib-undefined"
    "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/src/exports.map"
    "-Wl,--exclude-libs,ALL"
    "$<$<CONFIG:Release>:-Wl,--strip-all>"
)

# ===== Bundle =====

set(HASHCOVER_TRANSLATIONS
    ${CMAKE_CURRENT_SOURCE_DIR}/i18n/reckless_en.lang
    ${CMAKE_CURRENT_SOURCE_DIR}/i18n/reckless_fr.lang
)
list(TRANSFORM HASHCOVER_TRANSLATIONS PREPEND "--translation=" OUTPUT_VARIABLE
     HASHCOVER_TRANSLATION_ARGS)
set(HASHCOVER_BUNDLE "${CMAKE_BINARY_DIR}/hashcover.reckless")
set(HASHCOVER_QT_VERSION "${Qt6Core_VERSION_MAJOR}.${Qt6Core_VERSION_MINOR}")
set(HASHCOVER_BUNDLE_SCRIPT "${CMAKE_CURRENT_SOURCE_DIR}/scripts/bundle.py")

# The manifest compatibility is read back from the built library's Qt metadata.
add_custom_command(
    OUTPUT ${HASHCOVER_BUNDLE}
    COMMAND Python3::Interpreter -I ${HASHCOVER_BUNDLE_SCRIPT}
            --metadata ${CMAKE_CURRENT_SOURCE_DIR}/src/hashcover.json
            --version ${PROJECT_VERSION}
            --library $<TARGET_FILE:hashcover>
            --iid ${RECKLESS_PLUGIN_IID}
            --qt-version ${HASHCOVER_QT_VERSION}
            --target-os linux
            ${HASHCOVER_TRANSLATION_ARGS}
            --output ${HASHCOVER_BUNDLE}
    DEPENDS
        hashcover
        $<TARGET_FILE:hashcover>
        ${HASHCOVER_BUNDLE_SCRIPT}
        ${CMAKE_CURRENT_SOURCE_DIR}/src/hashcover.json
        ${HASHCOVER_TRANSLATIONS}
    VERBATIM
)
add_custom_target(hashcover_bundle ALL DEPENDS ${HASHCOVER_BUNDLE})
