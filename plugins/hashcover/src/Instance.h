#pragma once

#include <memory>

#include <QTimer>

#include <interfaces/account.h>
#include <interfaces/host.h>
#include <interfaces/instance.h>

#include "AccountBackend.h"
#include "Inert.h"

namespace hashcover {

class AccountPage;
class KeyStore;

// The account capability of an mr() account, answered from its backend, each answer
// queued so it comes after the request returns.
class AccountCapability final : public IAccount {
    Q_OBJECT

public:
    explicit AccountCapability(AccountBackend *backend);

    [[nodiscard]] auto implemented() const -> bool override;
    auto name() -> ReqId override;
    auto info() -> ReqId override;
    auto coins() -> ReqId override;
    auto balance() -> ReqId override;
    auto newReceiveAddress() -> ReqId override;
    auto newChangeAddress() -> ReqId override;
    auto descriptor() -> ReqId override;
    auto raw(const QByteArray &request) -> ReqId override;

private:
    template <typename F> auto answer(F &&emitter) -> ReqId;

    AccountBackend *m_backend = nullptr;
};

// A live mr() account: its backend, its tab and its account capability.
class Instance final : public IInstance {
public:
    Instance(AccountRecord record, PluginStorage *storage, KeyStore *keys);
    ~Instance() override;

    // Pushes the tab and opens the account. False when the host refused the tab.
    auto start() -> bool;
    [[nodiscard]] auto backend() -> AccountBackend *;

    [[nodiscard]] auto id() const -> QString override;
    void stop() override;
    auto account() -> IAccount * override;
    auto feed() -> IFeed * override;
    auto signer() -> ISigner * override;
    auto theme() -> IThemeProvider * override;

private:
    std::unique_ptr<AccountBackend> m_backend;
    KeyStore *m_keys = nullptr;
    AccountCapability m_account;
    NullFeed m_feed;
    NullSigner m_signer;
    NullTheme m_theme;
    Host::TabId m_tab_id = 0;
    bool m_stopped = false;
};

// The owner of the create wizard: no UI of its own, inert capabilities.
class CreatorInstance final : public IInstance {
public:
    [[nodiscard]] auto id() const -> QString override;
    void stop() override;
    auto account() -> IAccount * override;
    auto feed() -> IFeed * override;
    auto signer() -> ISigner * override;
    auto theme() -> IThemeProvider * override;

private:
    AccountCapability m_account{nullptr};
    NullFeed m_feed;
    NullSigner m_signer;
    NullTheme m_theme;
};

} // namespace hashcover
