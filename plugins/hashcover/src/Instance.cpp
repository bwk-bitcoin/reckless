#include "Instance.h"

#include "AccountPage.h"

namespace hashcover {

AccountCapability::AccountCapability(AccountBackend *backend) : m_backend(backend) {
}

template <typename F> auto AccountCapability::answer(F &&emitter) -> ReqId {
    auto reqId = nextReqId();
    QTimer::singleShot(0, this, [this, reqId, emitter = std::forward<F>(emitter)]() {
        if (m_backend == nullptr) {
            emit IAccount::error(reqId, TR("account-not-open"));
            return;
        }
        emitter(reqId);
    });
    return reqId;
}

auto AccountCapability::implemented() const -> bool {
    return m_backend != nullptr;
}

auto AccountCapability::name() -> ReqId {
    return answer([this](ReqId req_id) { emit IAccount::name(req_id, m_backend->record().name); });
}

auto AccountCapability::info() -> ReqId {
    return answer([this](ReqId req_id) {
        QMap<QString, QString> info{
            {QStringLiteral("kind"), QStringLiteral("mr")},
            {QStringLiteral("displayName"), m_backend->record().name},
            {QStringLiteral("network"), networkName(m_backend->record().network)}};
        emit IAccount::info(req_id, info);
    });
}

auto AccountCapability::coins() -> ReqId {
    return answer([this](ReqId req_id) {
        QList<plugin::Coin> coins;
        for (const auto &row : m_backend->coins()) {
            plugin::Coin coin{.outpoint = toQString(row.outpoint),
                              .value = row.value,
                              .height = row.height,
                              .spent = row.spent,
                              .accountType = QStringLiteral("mr"),
                              .network = m_backend->record().network};
            if (row.height > 0) {
                coin.status = plugin::SpendCoinStatus::Confirmed;
                coin.confirmationHeight = row.height;
            }
            coins.append(coin);
        }
        emit IAccount::coins(req_id, coins, std::nullopt);
    });
}

auto AccountCapability::balance() -> ReqId {
    return answer([this](ReqId req_id) {
        auto balance = m_backend->balance();
        emit IAccount::balance(req_id, plugin::Balance{.confirmed = balance.confirmed,
                                                       .unconfirmed = balance.unconfirmed});
    });
}

auto AccountCapability::newReceiveAddress() -> ReqId {
    return answer([this](ReqId req_id) {
        auto address = m_backend->newReceiveAddress();
        if (address.is_ok) {
            emit IAccount::receiveAddress(req_id, toQString(address.address));
        } else {
            emit IAccount::error(req_id, address.keys_missing ? TR("receive-keys-missing")
                                                              : toQString(address.error));
        }
    });
}

auto AccountCapability::newChangeAddress() -> ReqId {
    return answer([this](ReqId req_id) { emit IAccount::error(req_id, TR("change-unsupported")); });
}

auto AccountCapability::descriptor() -> ReqId {
    return answer([this](ReqId req_id) {
        emit IAccount::descriptor(req_id, m_backend->record().descriptor);
    });
}

auto AccountCapability::raw([[maybe_unused]] const QByteArray &request) -> ReqId {
    return answer([this](ReqId req_id) { emit IAccount::error(req_id, TR("raw-unsupported")); });
}

Instance::Instance(AccountRecord record, PluginStorage *storage, KeyStore *keys)
    : m_backend(std::make_unique<AccountBackend>(std::move(record), storage)),
      m_keys(keys),
      m_account(m_backend.get()) {
}

Instance::~Instance() = default;

auto Instance::start() -> bool {
    auto *host = Host::get();
    auto *page = new AccountPage(m_backend.get(), m_keys);
    m_tab_id = host->openTab(page, this);
    if (m_tab_id == 0) {
        delete page;
        return false;
    }
    host->setTabTitle(m_tab_id, m_backend->record().name);
    m_backend->open();
    return true;
}

auto Instance::backend() -> AccountBackend * {
    return m_backend.get();
}

auto Instance::id() const -> QString {
    return m_backend->record().id;
}

void Instance::stop() {
    if (m_stopped) {
        return;
    }
    m_stopped = true;
    if (m_tab_id != 0) {
        Host::get()->closeTab(m_tab_id);
        m_tab_id = 0;
    }
    m_backend->close();
}

auto Instance::account() -> IAccount * {
    return &m_account;
}

auto Instance::feed() -> IFeed * {
    return &m_feed;
}

auto Instance::signer() -> ISigner * {
    return &m_signer;
}

auto Instance::theme() -> IThemeProvider * {
    return &m_theme;
}

auto CreatorInstance::id() const -> QString {
    return QString::fromLatin1(CREATE_INSTANCE_ID);
}

void CreatorInstance::stop() {
}

auto CreatorInstance::account() -> IAccount * {
    return &m_account;
}

auto CreatorInstance::feed() -> IFeed * {
    return &m_feed;
}

auto CreatorInstance::signer() -> ISigner * {
    return &m_signer;
}

auto CreatorInstance::theme() -> IThemeProvider * {
    return &m_theme;
}

} // namespace hashcover
