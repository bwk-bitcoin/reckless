#include "SignerFlow.h"

#include <QThread>
#include <QWidget>

#include <Qontrol>
#include <common.h>

#include "AccountBackend.h"
#include "QrExchange.h"

namespace hashcover {

namespace {

auto fromRust(const rust::Vec<rust::String> &values) -> QStringList {
    QStringList out;
    for (const auto &value : values) {
        out.append(toQString(value));
    }
    return out;
}

auto toBytes(const QByteArray &payload) -> rust::Slice<const std::uint8_t> {
    return {reinterpret_cast<const std::uint8_t *>(payload.constData()),
            static_cast<std::size_t>(payload.size())};
}

auto label(const SignerKey &key) -> QString {
    return key.label.isEmpty() ? key.fingerprint : key.label;
}

auto toQByteArray(const rust::Vec<std::uint8_t> &payload) -> QByteArray {
    return {reinterpret_cast<const char *>(payload.data()), static_cast<qsizetype>(payload.size())};
}

// BIP-377 errors.
constexpr std::uint8_t UNKNOWN_DESCRIPTOR_ALIAS = 0x04;
constexpr std::uint8_t INVALID_PROOF = 0x07;
constexpr std::uint8_t MUSIG_SESSION = 0x0c;

} // namespace

SignerFlow::SignerFlow(AccountBackend *backend, KeyStore *keys, QWidget *page)
    : QObject(page),
      m_backend(backend),
      m_keys(keys),
      m_page(page),
      m_session(new_qr_session(toRust(backend->record().network))) {
    connect(this, &SignerFlow::hotIssued, this, &SignerFlow::onHotIssued,
            static_cast<Qt::ConnectionType>(qontrol::UNIQUE | Qt::QueuedConnection));
    connect(this, &SignerFlow::hotSigned, this, &SignerFlow::onHotSigned,
            static_cast<Qt::ConnectionType>(qontrol::UNIQUE | Qt::QueuedConnection));
}

SignerFlow::~SignerFlow() {
    closeExchange();
    if (!m_thread.isNull()) {
        m_thread->wait();
    }
}

auto SignerFlow::busy() const -> bool {
    return m_task != Task::None;
}

auto SignerFlow::qrSigners() const -> QList<SignerKey> {
    QList<SignerKey> signers;
    QStringList seen;
    for (const auto &path : m_backend->spendPaths()) {
        for (const auto &fingerprint : path.fingerprints) {
            auto fp = toQString(fingerprint);
            auto key = m_keys->find(network(), fp);
            if (!seen.contains(fp) && key.has_value() && key->kind == SignerKey::Kind::Qr) {
                seen.append(fp);
                signers.append(*key);
            }
        }
    }
    return signers;
}

void SignerFlow::issueKeys() {
    if (busy()) {
        return;
    }
    m_task = Task::Issue;
    issueNext();
}

void SignerFlow::verify(const QString &fingerprint, const QString &address, const QString &path,
                        const QStringList &shrincs_keys) {
    if (busy()) {
        return;
    }
    auto key = m_keys->find(network(), fingerprint);
    if (!key.has_value() || key->kind != SignerKey::Kind::Qr) {
        emit failed(TR("verify-no-qr-signer"));
        return;
    }
    m_task = Task::Verify;
    sendVerify(*key, address, path, shrincs_keys);
}

void SignerFlow::sendVerify(const SignerKey &key, const QString &address, const QString &path,
                            const QStringList &shrincs_keys) {
    rust::Vec<rust::String> keys;
    for (const auto &entry : shrincs_keys) {
        keys.push_back(toRust(entry));
    }
    auto message = m_session->request_verify(
        toRust(m_backend->record().descriptor), toRust(proof(key)), toRust(path), toRust(address),
        rust::Slice<const rust::String>(keys.data(), keys.size()), key.capabilities);
    if (!message.is_ok) {
        fail(toQString(message.error));
        return;
    }
    m_fingerprint = key.fingerprint;
    m_retry = [this, fingerprint = key.fingerprint, address, path, shrincs_keys]() {
        auto known = m_keys->find(network(), fingerprint);
        if (known.has_value()) {
            sendVerify(*known, address, path, shrincs_keys);
        }
    };
    exchange(TR("verify-title"), TR("verify-instructions").arg(label(key)))
        ->showRequest(toQByteArray(message.payload));
}

void SignerFlow::sign(const QString &psbt, const QStringList &fingerprints, bool musig) {
    if (busy()) {
        return;
    }
    m_task = Task::Sign;
    m_original = psbt;
    m_signers = fingerprints;
    m_musig = musig;
    m_no_cache = false;
    signAgain();
}

void SignerFlow::signAgain() {
    m_psbt = m_original;
    m_hot.clear();
    m_cached.clear();
    m_queue.clear();
    for (int round = 0; round < (m_musig ? 2 : 1); ++round) {
        m_queue.append(m_signers);
    }
    signNext();
}

void SignerFlow::issueNext() {
    m_request.reset();
    auto pending = m_backend->pendingIssuances();
    if (pending.isEmpty()) {
        QStringList signers;
        for (const auto &key : qrSigners()) {
            signers.append(key.fingerprint);
        }
        prepareNonces(signers, [this]() {
            closeExchange();
            done();
            emit issuanceDone();
        });
        return;
    }
    auto request = pending.first();
    auto key = m_keys->find(network(), toQString(request.fingerprint));
    if (!key.has_value()) {
        fail(TR("issue-unknown-signer").arg(toQString(request.fingerprint)));
        return;
    }
    m_request = request;
    if (key->kind == SignerKey::Kind::Hot) {
        closeExchange();
        m_hot_running = true;
        auto *hot = hotKey(*key);
        auto *thread = QThread::create([this, hot, request]() {
            auto issued = hot->issue_shrincs_keys(request);
            emit hotIssued(fromRust(issued.keys), toQString(issued.error));
        });
        connect(thread, &QThread::finished, thread, &QThread::deleteLater, qontrol::UNIQUE);
        m_thread = thread;
        thread->start();
        return;
    }
    if (!key->signsMr()) {
        fail(TR("signer-no-shrincs").arg(label(*key)));
        return;
    }
    auto message = m_session->request_issuance(toRust(m_backend->record().descriptor),
                                               toRust(proof(*key)), request, key->capabilities);
    if (!message.is_ok) {
        fail(toQString(message.error));
        return;
    }
    m_fingerprint = key->fingerprint;
    m_retry = [this]() { issueNext(); };
    exchange(TR("issue-title"), TR("issue-instructions")
                                    .arg(label(*key))
                                    .arg(request.end - request.start + 1)
                                    .arg(request.start))
        ->showRequest(toQByteArray(message.payload));
}

void SignerFlow::signNext() {
    while (true) {
        // A signer the plugin does not hold signs elsewhere, if at all.
        std::optional<SignerKey> key;
        while (!key.has_value() && !m_queue.isEmpty()) {
            key = m_keys->find(network(), m_queue.takeFirst());
        }
        if (!key.has_value()) {
            // Every signer had its turn.
            QStringList signers = m_musig ? m_signers : QStringList();
            prepareNonces(signers, [this]() {
                closeExchange();
                auto psbt = m_psbt;
                done();
                m_backend->finalizeAndSend(psbt);
            });
            return;
        }
        if (key->kind == SignerKey::Kind::Hot) {
            m_hot_running = true;
            auto *hot = hotKey(*key);
            auto descriptor = toRust(m_backend->record().descriptor);
            auto psbt = toRust(m_psbt);
            auto *thread = QThread::create([this, hot, descriptor, psbt]() {
                auto signedPsbt = hot->sign(descriptor, psbt);
                emit hotSigned(toQString(signedPsbt.psbt), toQString(signedPsbt.error));
            });
            connect(thread, &QThread::finished, thread, &QThread::deleteLater, qontrol::UNIQUE);
            m_thread = thread;
            thread->start();
            return;
        }
        auto first = m_queue.contains(key->fingerprint);
        auto cache = m_musig && !m_no_cache && key->hasNonceCache() && !key->nonceSession.isEmpty();
        if (cache && first) {
            // Its first round needs no exchange: its nonces are in its session.
            auto placed = place_nonces(toRust(m_backend->record().descriptor), toRust(m_psbt),
                                       toRust(key->fingerprint), toRust(key->nonceSession));
            if (placed.is_ok) {
                m_psbt = toQString(placed.psbt);
                m_cached.insert(key->fingerprint);
                continue;
            }
            // A session that does not cover this spend is replaced after it.
            key->nonceSession.clear();
            m_keys->add(*key);
        }
        auto cached = !first && m_cached.contains(key->fingerprint);
        sendSign(*key, cached ? key->nonceSession : QString());
        return;
    }
}

void SignerFlow::sendSign(const SignerKey &key, const QString &nonce_session) {
    auto message =
        m_session->request_sign(toRust(m_backend->record().descriptor), toRust(proof(key)),
                                toRust(m_psbt), key.capabilities, m_musig, toRust(nonce_session));
    if (!message.is_ok) {
        fail(TR("sign-signer-refused").arg(label(key), toQString(message.error)));
        return;
    }
    m_fingerprint = key.fingerprint;
    m_retry = [this, fingerprint = key.fingerprint, nonce_session]() {
        auto known = m_keys->find(network(), fingerprint);
        if (known.has_value()) {
            sendSign(*known, nonce_session);
        }
    };
    auto *dialog = exchange(TR("sign-title"), TR("sign-instructions").arg(label(key)));
    dialog->setSkippable(true);
    dialog->showRequest(toQByteArray(message.payload));
}

void SignerFlow::prepareNonces(const QStringList &fingerprints, std::function<void()> then) {
    m_prepare.clear();
    for (const auto &fingerprint : fingerprints) {
        auto key = m_keys->find(network(), fingerprint);
        if (key.has_value() && key->hasNonceCache() && key->nonceSession.isEmpty() &&
            !m_prepare.contains(fingerprint)) {
            m_prepare.append(fingerprint);
        }
    }
    m_after_prepare = std::move(then);
    prepareNext();
}

void SignerFlow::prepareNext() {
    m_preparing = false;
    // A session covers a spend of every coin the account holds now.
    quint32 inputs = 0;
    for (const auto &coin : m_backend->coins()) {
        if (!coin.spent) {
            ++inputs;
        }
    }
    while (!m_prepare.isEmpty()) {
        auto key = m_keys->find(network(), m_prepare.takeFirst());
        if (!key.has_value()) {
            continue;
        }
        // A signer without a musig() key in the wallet has nothing to prepare.
        auto message = m_session->request_nonces(toRust(m_backend->record().descriptor),
                                                 toRust(key->fingerprint), key->capabilities,
                                                 std::max<quint32>(inputs, 1));
        if (!message.is_ok) {
            continue;
        }
        m_preparing = true;
        m_fingerprint = key->fingerprint;
        m_retry = nullptr;
        auto *dialog = exchange(TR("nonces-title"), TR("nonces-instructions").arg(label(*key)));
        dialog->setSkippable(true);
        dialog->showRequest(toQByteArray(message.payload));
        return;
    }
    auto then = std::move(m_after_prepare);
    m_after_prepare = nullptr;
    if (then) {
        then();
    }
}

void SignerFlow::registerWallet(const SignerKey &key) {
    auto message = m_session->request_register(toRust(m_backend->record().descriptor));
    if (!message.is_ok) {
        fail(toQString(message.error));
        return;
    }
    m_registering = true;
    m_registered.insert(key.fingerprint);
    auto *dialog = exchange(TR("register-title"), TR("register-instructions").arg(label(key)));
    dialog->showRequest(toQByteArray(message.payload));
}

auto SignerFlow::proof(const SignerKey &key) const -> QString {
    return key.registrations.value(m_backend->record().id);
}

auto SignerFlow::network() const -> plugin::Network {
    return m_backend->record().network;
}

auto SignerFlow::exchange(const QString &title, const QString &instructions) -> QrExchange * {
    if (m_exchange.isNull()) {
        m_exchange = new QrExchange(m_page, title, instructions);
        m_exchange->setAttribute(Qt::WA_DeleteOnClose);
        connect(m_exchange, &QrExchange::answered, this, &SignerFlow::onAnswered, qontrol::UNIQUE);
        connect(m_exchange, &QrExchange::skipped, this, &SignerFlow::onSkipped, qontrol::UNIQUE);
        connect(m_exchange, &QDialog::rejected, this, &SignerFlow::onExchangeClosed,
                qontrol::UNIQUE);
        m_exchange->open();
    } else {
        m_exchange->setWindowTitle(title);
    }
    m_exchange->setSkippable(false);
    m_exchange->setInstructions(instructions);
    return m_exchange;
}

void SignerFlow::closeExchange() {
    if (!m_exchange.isNull()) {
        disconnect(m_exchange, nullptr, this, nullptr);
        m_exchange->finish();
        m_exchange.clear();
    }
}

void SignerFlow::fail(const QString &error) {
    closeExchange();
    done();
    emit failed(error);
}

void SignerFlow::done() {
    m_task = Task::None;
    m_request.reset();
    m_queue.clear();
    m_hot.clear();
    m_cached.clear();
    m_retry = nullptr;
    m_registering = false;
    m_registered.clear();
    m_prepare.clear();
    m_after_prepare = nullptr;
    m_preparing = false;
}

auto SignerFlow::hotKey(const SignerKey &key) -> HotKey * {
    auto known = m_hot.find(key.fingerprint);
    if (known == m_hot.end()) {
        known = m_hot.emplace(key.fingerprint, hot_key(toRust(key.network), toRust(key.mnemonic)))
                    .first;
    }
    return &*known->second;
}

// ===== Slots =====

void SignerFlow::onAnswered(const QByteArray &payload) {
    auto answer = m_session->answer(toBytes(payload));
    auto key = m_keys->find(network(), m_fingerprint);
    if (!answer.is_ok) {
        if (!answer.refused) {
            m_exchange->showError(toQString(answer.error));
        } else if (m_preparing) {
            // The next spend takes the two rounds.
            prepareNext();
        } else if ((answer.device_code == UNKNOWN_DESCRIPTOR_ALIAS ||
                    answer.device_code == INVALID_PROOF) &&
                   !m_registering && m_retry && key.has_value() &&
                   !m_registered.contains(key->fingerprint)) {
            registerWallet(*key);
        } else if (answer.device_code == MUSIG_SESSION && m_task == Task::Sign && key.has_value() &&
                   m_cached.contains(key->fingerprint)) {
            key->nonceSession.clear();
            m_keys->add(*key);
            m_no_cache = true;
            m_exchange->showError(TR("sign-session-used").arg(label(*key)));
            signAgain();
        } else {
            fail(TR("signer-refused").arg(toQString(answer.error)));
        }
        return;
    }
    if (m_registering) {
        if (answer.kind != AnswerKind::Registered || !key.has_value()) {
            m_exchange->showError(TR("qr-wrong-answer"));
            return;
        }
        if (!answer.registered) {
            fail(TR("register-refused").arg(label(*key)));
            return;
        }
        m_registering = false;
        key->registrations.insert(m_backend->record().id, toQString(answer.proof));
        m_keys->add(*key);
        auto retry = m_retry;
        retry();
        return;
    }
    if (m_preparing) {
        if (answer.kind != AnswerKind::NoncesPrepared || !key.has_value()) {
            m_exchange->showError(TR("qr-wrong-answer"));
            return;
        }
        key->nonceSession = toQString(answer.nonce_session);
        m_keys->add(*key);
        prepareNext();
        return;
    }
    switch (m_task) {
    case Task::Issue: {
        if (answer.kind != AnswerKind::ShrincsKeys || !m_request.has_value() ||
            answer.shrincs_keys.empty()) {
            m_exchange->showError(TR("qr-wrong-answer"));
            return;
        }
        auto error = m_backend->acceptShrincsKeys(*m_request, fromRust(answer.shrincs_keys));
        if (!error.isEmpty()) {
            fail(error);
            return;
        }
        issueNext();
        break;
    }
    case Task::Verify:
        if (answer.kind != AnswerKind::AddressVerified) {
            m_exchange->showError(TR("qr-wrong-answer"));
            return;
        }
        closeExchange();
        done();
        emit verified(answer.verified);
        break;
    case Task::Sign:
        if (answer.kind != AnswerKind::Signed) {
            m_exchange->showError(TR("qr-wrong-answer"));
            return;
        }
        m_psbt = toQString(answer.psbt);
        if (key.has_value() && m_cached.contains(key->fingerprint) &&
            !m_queue.contains(key->fingerprint)) {
            // Its session signed: the signer deleted it.
            m_cached.remove(key->fingerprint);
            key->nonceSession.clear();
            m_keys->add(*key);
        }
        signNext();
        break;
    case Task::None:
        break;
    }
}

void SignerFlow::onSkipped() {
    if (m_preparing) {
        prepareNext();
    } else if (m_task == Task::Sign) {
        signNext();
    }
}

void SignerFlow::onExchangeClosed() {
    m_exchange.clear();
    if (m_task != Task::None && !m_hot_running) {
        done();
        emit failed(TR("cancelled"));
    }
}

void SignerFlow::onHotIssued(const QStringList &keys, const QString &error) {
    m_hot_running = false;
    if (m_task != Task::Issue || !m_request.has_value()) {
        return;
    }
    if (!error.isEmpty()) {
        fail(error);
        return;
    }
    auto accepted = m_backend->acceptShrincsKeys(*m_request, keys);
    if (!accepted.isEmpty()) {
        fail(accepted);
        return;
    }
    issueNext();
}

void SignerFlow::onHotSigned(const QString &psbt, const QString &error) {
    m_hot_running = false;
    if (m_task != Task::Sign) {
        return;
    }
    if (!error.isEmpty()) {
        fail(error);
        return;
    }
    m_psbt = psbt;
    signNext();
}

} // namespace hashcover
