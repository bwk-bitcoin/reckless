#pragma once

#include "interfaces/account.h"
#include "interfaces/instance.h"
#include "interfaces/keys.h"
#include "interfaces/transactions.h"

#include <QHash>
#include <QList>
#include <QPointer>
#include <QSet>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <utility>

class HostImpl;
class IModule;

namespace host {

// Labels and Psbts take the Accounts grant with their own.
enum class Grant : std::uint8_t { Account, Labels, Psbts, Keys };

// Stamps the caller on `target` for one call, and puts back the one it replaced when
// the call returns: a request that runs a modal flow can see another one nested in it.
template <typename Target> class CallerScope {
public:
    CallerScope(Target *target, const plugin::Caller &caller)
        : m_target(target),
          m_previous(target->caller()) {
        target->setCaller(caller);
    }

    ~CallerScope() {
        if (m_target != nullptr) {
            m_target->setCaller(m_previous);
        }
    }

    CallerScope(const CallerScope &) = delete;
    auto operator=(const CallerScope &) -> CallerScope & = delete;
    CallerScope(CallerScope &&) = delete;
    auto operator=(CallerScope &&) -> CallerScope & = delete;

private:
    QPointer<Target> m_target;
    plugin::Caller m_previous;
};

// The IKeys a module gets from Host::keys(): forwards each request to the keys module
// with the caller stamped, refuses it with error() when the caller may not use keys,
// and passes on only the answers to the requests it allocated.
class KeysHandle final : public IKeys {
    Q_OBJECT

public:
    [[nodiscard]] auto drained() const -> bool {
        return m_retirement_jobs.empty();
    }

    [[nodiscard]] auto retirementFailed() const -> bool {
        return drained() && m_releasing && !m_attempts.empty();
    }

    KeysHandle(HostImpl *host, IModule *module, IKeys *target);
    ~KeysHandle() override;

    [[nodiscard]] auto target() const -> IKeys * {
        return m_target;
    }

    auto newRequest() -> ReqId override;
    void cancelRequest(ReqId req_id) override;
    void coordinate(ReqId req_id, const plugin::SigningRequest &request) override;
    void retire();
    void release();
    void sign(ReqId req_id, plugin::Network network, const QString &psbt_v2_hex,
              const QStringList &descriptors, const QString &wallet_name,
              const QString &fingerprint) override;
    void signOnDevice(ReqId req_id, plugin::Network network, const QString &psbt_v2_hex,
                      const QString &descriptor, const QString &fingerprint) override;
    void prepareNonces(ReqId req_id, plugin::Network network, const QString &psbt_v2_hex,
                       const QString &descriptor, const QString &fingerprint) override;
    void verifyAddress(ReqId req_id, plugin::Network network, const QString &descriptor,
                       const QString &path, const QString &address,
                       const QString &fingerprint) override;
    void verifyOnDevice(ReqId req_id, plugin::Network network, const QString &descriptor,
                        const QString &path, const QString &address,
                        const QString &fingerprint) override;
    void spDescriptor(ReqId req_id, plugin::Network network, const QString &fingerprint) override;
    void xpub(ReqId req_id, plugin::Network network, const QString &fingerprint,
              const QString &path) override;
    void xpubOnDevice(ReqId req_id, plugin::Network network, const QString &fingerprint,
                      const QString &path) override;
    [[nodiscard]] auto cachedXpub(plugin::Network network, const QString &fingerprint,
                                  const QString &path) const -> QString override;
    [[nodiscard]] auto registrationHmac(plugin::Network network, const QString &fingerprint,
                                        const QString &descriptor) const -> QString override;
    auto storeRegistrationHmac(plugin::Network network, const QString &fingerprint,
                               const QString &descriptor, const QString &hmac) -> bool override;
    [[nodiscard]] auto registrations(plugin::Network network, const QString &descriptor) const
        -> QList<plugin::WalletRegistration> override;
    void recordRegistrations(plugin::Network network,
                             const QList<plugin::WalletRegistration> &registrations) override;
    void registerDescriptor(ReqId req_id, plugin::Network network, const QString &fingerprint,
                            const QString &descriptor) override;
    void checkDescriptorRegistered(ReqId req_id, plugin::Network network,
                                   const QString &fingerprint, const QString &descriptor) override;
    void unregisterDescriptor(ReqId req_id, plugin::Network network, const QString &fingerprint,
                              const QString &descriptor) override;

private slots:
    void onTargetDestroyed();
    void onCoordinated(ReqId req_id, const plugin::SigningResult &result);
    void onCoordinationStarted(ReqId req_id, const plugin::SigningResult &prepared);
    void onAttemptRetirement(const QString &session_id, plugin::RetirementStatus status,
                             const QString &error);
    void onRetirementFinished();
    void onCoordinationError(ReqId req_id, plugin::SpendError kind, const QString &message);
    void onSigned(ReqId req_id, const QString &psbt_v2_hex);
    void onNoncesPrepared(ReqId req_id, const QString &fingerprint);
    void onVerified(ReqId req_id, bool verified);
    void onSpDescriptorReady(ReqId req_id, const QString &descriptor, const QString &fingerprint);
    void onXpubReady(ReqId req_id, const QString &xpub, const QString &fingerprint,
                     const QString &path);
    void onDescriptorRegistered(ReqId req_id, const QString &fingerprint);
    void onRegistrationChecked(ReqId req_id, bool registered);
    void onDescriptorUnregistered(ReqId req_id, const QString &fingerprint);
    void onError(std::optional<ReqId> req_id, const QString &message, plugin::SignError kind,
                 quint8 device_code);
    void onCancelled(ReqId req_id);
    void onExchange(ReqId req_id, const plugin::KeyExchange &exchange);

protected:
    [[nodiscard]] auto readKeys(plugin::Network network) const -> KeyListResult override;
    // The keys module, with the caller stamped, or null after answering error() when
    // the caller may not use keys or the keys module is gone.
    [[nodiscard]] auto allowedTarget(std::optional<ReqId> req_id, plugin::Network network) const
        -> IKeys *;
    [[nodiscard]] auto mine(ReqId req_id) const -> bool;
    auto finish(ReqId req_id) -> bool;

private:
    HostImpl *m_host = nullptr;
    IModule *m_module = nullptr;
    QPointer<IKeys> m_target;
    QSet<ReqId> m_requests;
    QSet<ReqId> m_submitted;
    QHash<ReqId, plugin::SigningRequest> m_coordination_requests;
    QHash<QString, plugin::SigningRequest> m_attempts;
    QSet<QObject *> m_retirement_jobs;
    bool m_releasing = false;
};

class TransactionsHandle final : public ITransactions {
    Q_OBJECT
public:
    TransactionsHandle(HostImpl *host, IModule *module);
    auto newRequest() -> ReqId override;
    void cancelRequest(ReqId req_id) override;
    void finalize(ReqId req_id, const plugin::SigningRequest &request) override;
    void broadcast(ReqId req_id, plugin::Network network, const QString &endpoint,
                   const QString &tx_hex) override;
    void retire();

    [[nodiscard]] auto drained() const -> bool {
        return m_running == 0;
    }

public slots:
    void onFinished();

protected:
    auto begin(ReqId req_id) -> bool;

private:
    HostImpl *m_host;
    IModule *m_module;
    ReqId m_next_req_id = 0;
    QSet<ReqId> m_allocated;
    QSet<ReqId> m_pending;
    bool m_retired = false;
    int m_running = 0;
};

// The IAccount behind an InstanceHandle: forwards each request with the caller
// stamped, refuses it when the caller may not use accounts, and passes on the answers
// to the caller's own requests and the updates the account pushes (req_id 0).
class AccountHandle final : public IAccount {
    Q_OBJECT

public:
    AccountHandle(HostImpl *host, IModule *module, IModule *owner, IAccount *target);
    ~AccountHandle() override;
    void cancelRequest(ReqId req_id) override;

    [[nodiscard]] bool implemented() const override;
    ReqId name() override;
    ReqId info() override;
    ReqId coins() override;
    ReqId balance() override;
    ReqId newReceiveAddress() override;
    ReqId newChangeAddress() override;
    ReqId descriptors() override;
    ReqId registrations() override;
    ReqId transactionIds() override;
    ReqId transaction(const QString &txid) override;
    ReqId setLabel(plugin::LabelKind kind, const QString &id, const QString &text) override;
    ReqId savedPsbts() override;
    ReqId addPsbt(const QString &psbt_v2_hex) override;
    ReqId updatePsbt(const QString &id, const QString &psbt_v2_hex, bool overwrite) override;
    ReqId setPsbtTemplate(const QString &id,
                          const backend::TransactionTemplate &transaction) override;
    ReqId raw(const QByteArray &request) override;
    ReqId openSpend(const backend::TransactionTemplate &transaction) override;
    ReqId openSpendPsbt(const QString &psbt_v2_hex) override;
    ReqId savedPsbt(const QString &id) override;

private slots:
    void onName(ReqId req_id, const QString &name);
    void onAccountDestroyed();
    void onAccountCancelled(ReqId req_id);
    void onInfo(ReqId req_id, const QMap<QString, QString> &info);
    void onCoins(ReqId req_id, const QList<plugin::Coin> &coins,
                 const std::optional<plugin::ChainTip> &tip);
    void onBalance(ReqId req_id, plugin::Balance balance);
    void onReceiveAddress(ReqId req_id, const QString &address);
    void onChangeAddress(ReqId req_id, const QString &address);
    void onDescriptors(ReqId req_id, const QStringList &descriptors);
    void onRegistrations(ReqId req_id, const QList<plugin::WalletRegistration> &registrations);
    void onTransactionIds(ReqId req_id, const QStringList &txids);
    void onTransaction(ReqId req_id, const plugin::TransactionDetails &transaction);
    void onLabelSaved(ReqId req_id);
    void onSavedPsbts(ReqId req_id, const QList<plugin::SavedPsbt> &psbts);
    void onSavedPsbt(ReqId req_id, const plugin::SavedPsbt &psbt);
    void onPsbtSaved(ReqId req_id, const QString &id);
    void onPsbtChanged(const QString &id);
    void onRaw(ReqId req_id, const QByteArray &response);
    void onSpendOpened(ReqId req_id);
    void onSpendSaved(ReqId req_id, const QString &id);
    void onSpendClosed(ReqId req_id, const QString &id, bool own_signed);
    void onError(std::optional<ReqId> req_id, const QString &message);

protected:
    // Runs one request on the account: refused (0, error(std::nullopt, ...)) when the
    // caller lacks `grant`. An account answers from inside the call before its
    // id is known, so the answers given during the call wait for it.
    auto forward(const std::function<ReqId(IAccount *)> &request, Grant grant = Grant::Account)
        -> ReqId;
    // Passes an answer on now, or once the call underway has returned its id. An update the
    // account pushes, with no request, goes to a caller holding `pushed`. The request waits
    // for another answer unless this is the `last` one.
    void relay(std::optional<ReqId> req_id, std::function<void()> emit_answer,
               Grant pushed = Grant::Account, bool last = true);
    // Passes on what a request made with the Accounts grant alone tells of a saved PSBT, to a
    // caller holding the PSBTs one only.
    void relaySpend(ReqId req_id, std::function<void()> emit_answer, bool last);

private:
    struct Held {
        std::optional<ReqId> reqId;
        std::function<void()> emitAnswer;
        bool last = true;
    };

    HostImpl *m_host = nullptr;
    IModule *m_module = nullptr;
    IModule *m_owner = nullptr;
    QPointer<IAccount> m_target;
    // Each with the grant its answer needs.
    QHash<ReqId, Grant> m_requests;
    int m_in_call = 0;
    QList<Held> m_held;
};

// One live instance as a module sees it through Host::instances(): its account() is
// an AccountHandle, the other capabilities are the instance's own.
class InstanceHandle final : public IInstance {
public:
    InstanceHandle(HostImpl *host, IModule *module, IInstance *target);

    [[nodiscard]] auto target() const -> IInstance * {
        return m_target;
    }

    [[nodiscard]] QString id() const override;
    void stop() override;
    IAccount *account() override;
    IFeed *feed() override;
    ISigner *signer() override;
    IThemeProvider *theme() override;

protected:
    // The module that registered the instance.
    [[nodiscard]] auto owner() const -> IModule *;

private:
    HostImpl *m_host = nullptr;
    IModule *m_module = nullptr;
    IInstance *m_target = nullptr;
    std::unique_ptr<AccountHandle> m_account;
};

} // namespace host
