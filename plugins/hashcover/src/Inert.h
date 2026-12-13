#pragma once

#include <interfaces/feed.h>
#include <interfaces/signer.h>
#include <interfaces/theme.h>

namespace hashcover {

// The capabilities an mr() account does not offer: implemented() is false.
class NullFeed final : public IFeed {
    Q_OBJECT

public:
    using IFeed::IFeed;

    [[nodiscard]] auto implemented() const -> bool override {
        return false;
    }

    auto raw([[maybe_unused]] const QByteArray &request) -> ReqId override {
        return 0;
    }
};

class NullSigner final : public ISigner {
    Q_OBJECT

public:
    using ISigner::ISigner;

    [[nodiscard]] auto capabilities() const -> plugin::SignerCapabilities override {
        return {};
    }

    [[nodiscard]] auto implemented() const -> bool override {
        return false;
    }

    [[nodiscard]] auto id() const -> QString override {
        return {};
    }

    [[nodiscard]] auto fingerprint() const -> QString override {
        return {};
    }

    [[nodiscard]] auto walletName() const -> QString override {
        return {};
    }

    [[nodiscard]] auto brand() const -> QString override {
        return {};
    }

    [[nodiscard]] auto model() const -> QString override {
        return {};
    }

    [[nodiscard]] auto serial() const -> QString override {
        return {};
    }

    [[nodiscard]] auto state() const -> plugin::SignerState override {
        return plugin::SignerState::Unsupported;
    }

    [[nodiscard]] auto stateDetail() const -> QString override {
        return {};
    }

    auto init() -> ReqId override {
        return 0;
    }

    auto info() -> ReqId override {
        return 0;
    }

    auto getXpub([[maybe_unused]] const QString &path) -> ReqId override {
        return 0;
    }

    auto isDescriptorRegistered([[maybe_unused]] const QString &descriptor) -> ReqId override {
        return 0;
    }

    auto registerDescriptor([[maybe_unused]] const QString &descriptor) -> ReqId override {
        return 0;
    }

    auto signWithDescriptor([[maybe_unused]] const QString &psbt_base64,
                            [[maybe_unused]] const QString &descriptor) -> ReqId override {
        return 0;
    }

    auto displayAddress([[maybe_unused]] const QString &descriptor,
                        [[maybe_unused]] const QString &path,
                        [[maybe_unused]] const QString &address) -> ReqId override {
        return 0;
    }

    auto raw([[maybe_unused]] const QByteArray &request) -> ReqId override {
        return 0;
    }
};

class NullTheme final : public IThemeProvider {
    Q_OBJECT

public:
    using IThemeProvider::IThemeProvider;

    [[nodiscard]] auto implemented() const -> bool override {
        return false;
    }

    auto themes() -> ReqId override {
        return 0;
    }

    auto palette([[maybe_unused]] const QString &name) -> ReqId override {
        return 0;
    }

    auto raw([[maybe_unused]] const QByteArray &request) -> ReqId override {
        return 0;
    }
};

} // namespace hashcover
