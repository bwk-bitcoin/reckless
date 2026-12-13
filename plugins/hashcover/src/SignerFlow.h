#pragma once

#include <functional>
#include <map>
#include <optional>

#include <QList>
#include <QObject>
#include <QPointer>
#include <QSet>
#include <QString>
#include <QStringList>

#include "Common.h"
#include "KeyStore.h"

class QThread;
class QWidget;

namespace hashcover {

class AccountBackend;
class QrExchange;

// An mr() account's exchanges with its signers, the plugin's own: SHRINCS key
// issuance (a QR signer may answer a prefix of a range, the account then asks the
// rest), address verification on a QR signer, and signing round by round, a QR signer
// over BIP-377 first-class, a hot key in-process. A QR signer with a nonce cache issues
// a session after the issuance and after a musig() spend, its next musig() spend then
// taking one exchange. A QR signer asking for the wallet to be registered gets it
// registered, then the request again. One exchange at a time. GUI thread; a hot key's
// SHRINCS work runs on a worker.
class SignerFlow : public QObject {
    Q_OBJECT

public:
    SignerFlow(AccountBackend *backend, KeyStore *keys, QWidget *page);
    ~SignerFlow() override;

    [[nodiscard]] auto busy() const -> bool;
    // The account's QR signers, in the store, which can show an address.
    [[nodiscard]] auto qrSigners() const -> QList<SignerKey>;

    // Asks the signers for every SHRINCS key the account waits on: issuanceDone().
    void issueKeys();
    // Shows the address at `path` (`0/<index>`) on the QR signer `fingerprint`, with the
    // SHRINCS keys it commits to: verified() or failed().
    void verify(const QString &fingerprint, const QString &address, const QString &path,
                const QStringList &shrincs_keys);
    // Signs `psbt` with `fingerprints` in turn, twice through for a musig() leaf (its
    // nonces, then its partial signatures), then has the account finalize and send it.
    // A QR signer with a nonce cache session places its nonces in the first round and
    // signs in the second, in one exchange. A QR signer can be skipped where a threshold
    // does without it.
    void sign(const QString &psbt, const QStringList &fingerprints, bool musig);

signals:
    void issuanceDone();
    void verified(bool matched);
    void failed(QString error);
    // Worker results, queued back to the GUI thread.
    void hotIssued(QStringList keys, QString error);
    void hotSigned(QString psbt, QString error);

public slots:
    void onAnswered(const QByteArray &payload);
    void onSkipped();
    void onExchangeClosed();
    void onHotIssued(const QStringList &keys, const QString &error);
    void onHotSigned(const QString &psbt, const QString &error);

protected:
    enum class Task : std::uint8_t { None, Issue, Verify, Sign };

    void issueNext();
    void signNext();
    // Restarts the signing from the PSBT first given, in two rounds.
    void signAgain();
    void sendVerify(const SignerKey &key, const QString &address, const QString &path,
                    const QStringList &shrincs_keys);
    void sendSign(const SignerKey &key, const QString &nonce_session);
    // Has the QR signers among `fingerprints` with a nonce cache and no session issue
    // one, then calls `then`.
    void prepareNonces(const QStringList &fingerprints, std::function<void()> then);
    void prepareNext();
    void registerWallet(const SignerKey &key);
    [[nodiscard]] auto proof(const SignerKey &key) const -> QString;
    [[nodiscard]] auto network() const -> plugin::Network;
    auto exchange(const QString &title, const QString &instructions) -> QrExchange *;
    void closeExchange();
    void fail(const QString &error);
    void done();
    auto hotKey(const SignerKey &key) -> HotKey *;

private:
    AccountBackend *m_backend = nullptr;
    KeyStore *m_keys = nullptr;
    QWidget *m_page = nullptr;
    rust::Box<QrSession> m_session;
    QPointer<QrExchange> m_exchange;
    Task m_task = Task::None;
    // Issue: the range asked.
    std::optional<ShrincsRequest> m_request;
    // Sign: the signers still to go, round after round, and the PSBT so far.
    QStringList m_queue;
    QString m_psbt;
    bool m_musig = false;
    // Sign: what it started from, for signAgain().
    QString m_original;
    QStringList m_signers;
    // Sign: the QR signers whose nonces came from their session, and whether sessions
    // are left out after one was found used.
    QSet<QString> m_cached;
    bool m_no_cache = false;
    // The QR signer the request shown is for.
    QString m_fingerprint;
    // Sends the request shown again, once its signer registered the wallet.
    std::function<void()> m_retry;
    bool m_registering = false;
    QSet<QString> m_registered;
    // The QR signers still to issue a nonce cache session, and what comes after.
    QStringList m_prepare;
    std::function<void()> m_after_prepare;
    bool m_preparing = false;
    // A hot key keeps its first round's nonces for the second.
    std::map<QString, rust::Box<HotKey>> m_hot;
    bool m_hot_running = false;
    // The worker of the hot key's work underway, waited for on destruction.
    QPointer<QThread> m_thread;
};

} // namespace hashcover
