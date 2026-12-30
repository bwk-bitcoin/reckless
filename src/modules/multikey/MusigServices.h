#pragma once

#include "account/services/AccountServices.h"
#include "interfaces/backend/types.h"
#include "modules/multikey/MusigAccountController.h"

#include <QByteArray>
#include <QHash>
#include <QJsonObject>
#include <QPointer>
#include <QString>
#include <QtGlobal>
#include <functional>
#include <memory>
#include <reckless.h>

namespace backend {
class IBackendSettings;
class IBlockchain;
} // namespace backend

namespace musig {

// A Multikey account's service context. A broadcast marks the saved transaction it
// belongs to and ends the signing session it finalized, so the controller runs it
// (MusigAccountController::startBroadcast()), refusing it as its own broadcast was.
// Once attachChain() hands it a blockchain backend plugin's service, the account syncs
// from that service instead of its Electrum scanner: what the service reports reaches the
// Rust account on every coinsChanged() and stateChanged(), a receive address, and the change
// of a PSBT, past what it watches is revealed to it before it is handed out, and a broadcast
// it accepts is recorded.
class MusigServices final : public account::AccountServices<MusigAccountController, MusigAccount> {
    Q_OBJECT

public:
    MusigServices(const QString &account, MusigAccountController *controller);

    void broadcast(backend::RequestId token, QByteArray transaction) override;
    void newAddress(backend::RequestId token, QString kind) override;
    // Names the blockchain backend plugin the account syncs from, with the endpoints it
    // declares fit for a backup (backend::EndpointInfo::backup).
    void backup(backend::RequestId token) override;
    // As last read, the paths and their signers under the names they have now.
    [[nodiscard]] auto coinLocks() const -> QJsonObject override;
    // Takes the endpoints of a backup from `settings`, the blockchain backend plugin's, none
    // with null.
    void attachSettings(backend::IBackendSettings *settings);
    // Syncs the account from `chain`, a blockchain backend plugin's service watching it with
    // gap limit `gap_limit`, or from the Electrum scanner again with `chain` null. A receive
    // address or a change still waiting for the old service's reveal fails.
    void attachChain(backend::IBlockchain *chain, quint32 gap_limit);
    // Hands the account what the attached service reports, or takes it back to the
    // Electrum scanner with none attached: done on every change of the service, and again
    // once the account comes back from an endpoint change.
    void feedChain();
    // Reveals change index `index` of branch `keychain` of descriptor `descriptor` to the
    // attached service, then answers `done` with no error, or with the service's error. With
    // no service attached it answers the error at once.
    void revealChange(quint32 descriptor, quint32 keychain, quint32 index,
                      const std::function<void(const QString &error)> &done);

public slots:
    // Reads the coins' timelocks again, on a worker: a coin or the tip may have changed. One
    // read at a time: a change during a read is read again once it answers.
    void onLocksChanged();
    void onLocksWorkerFinished();
    void onChainChanged();
    // The reveal of a receive address answered: the address is handed out. The reveal of a
    // change answered: its PSBT is handed out.
    void onChainCompleted(backend::RequestId request_id);
    void onChainError(backend::RequestId request_id, const QString &message);
    // The service accepted a transaction: the account records it as broadcast.
    void onChainBroadcastFinished(backend::RequestId request_id,
                                  const backend::BroadcastResult &result);

protected:
    // The blockchain backend plugin the account syncs from, empty for Electrum.
    [[nodiscard]] auto backupBackend() const -> BackupBackend;
    // Hands out receive index `index` on a worker, answering `token`.
    void takeReceive(backend::RequestId token, quint32 index);

private:
    struct Reveal {
        backend::RequestId token = 0;
        quint32 index = 0;
    };

    MusigCoinLocks m_locks{};
    // The read in flight, null while none runs.
    std::shared_ptr<MusigCoinLocks> m_locks_result;
    bool m_locks_again = false;
    QPointer<backend::IBlockchain> m_chain;
    quint32 m_gap_limit = 0;
    QPointer<backend::IBackendSettings> m_settings;
    // Receive addresses waiting for their reveal, by the reveal's request id.
    QHash<backend::RequestId, Reveal> m_reveals;
    // What each change waiting for its reveal answers, by the reveal's request id.
    QHash<backend::RequestId, std::function<void(const QString &)>> m_change_reveals;
};

} // namespace musig
