#include "AccountPage.h"

#include <QEvent>
#include <QHeaderView>
#include <QVBoxLayout>

#include <interfaces/host.h>

#include "KeyStore.h"
#include "SignerFlow.h"

namespace hashcover {

namespace {

constexpr int CHEAPEST = -1;
constexpr double MSAT_PER_SAT = 1000.0;
constexpr double DEFAULT_FEERATE = 2.0;

} // namespace

AccountPage::AccountPage(AccountBackend *backend, KeyStore *keys)
    : m_backend(backend),
      m_keys(keys) {
    init();
    doConnect();
    view();
    updateText();
}

void AccountPage::init() {
    m_title = new QLabel(this);
    auto font = m_title->font();
    font.setBold(true);
    font.setPointSizeF(font.pointSizeF() * 1.3);
    m_title->setFont(font);
    m_balance = new QLabel(this);
    m_connection = new QLabel(this);
    m_keys_banner = new QLabel(this);
    m_keys_banner->setWordWrap(true);
    m_keys_banner->setVisible(false);
    m_issue_btn = new QPushButton(this);
    m_issue_btn->setVisible(false);
    m_receive_title = new QLabel(this);
    m_receive_btn = new QPushButton(this);
    m_verify_btn = new QPushButton(this);
    m_verify_btn->setEnabled(false);
    m_verify_on = new QComboBox(this);
    m_flow = new SignerFlow(m_backend, m_keys, this);
    m_address = new QLabel(this);
    m_address->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_address_keys = new QLabel(this);
    m_address_keys->setWordWrap(true);
    m_address_keys->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_coins_title = new QLabel(this);
    m_fee_label = new QLabel(this);
    m_coins = new QTableWidget(0, 3, this);
    m_coins->horizontalHeader()->setStretchLastSection(true);
    m_coins->verticalHeader()->setVisible(false);
    m_coins->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_send_title = new QLabel(this);
    m_send_address = new QLineEdit(this);
    m_send_amount = new QLineEdit(this);
    m_feerate = new QLineEdit(this);
    auto fees = Host::get()->selectedFees();
    auto rate = fees.rate(fees.preferences.mode, FeeTier::Medium);
    m_feerate->setText(QString::number(rate.value_or(DEFAULT_FEERATE)));
    m_path = new QComboBox(this);
    m_prepare_btn = new QPushButton(this);
    m_send_btn = new QPushButton(this);
    m_send_btn->setEnabled(false);
    m_status = new QLabel(this);
    for (auto *section : {m_receive_title, m_coins_title, m_send_title}) {
        auto bold = section->font();
        bold.setBold(true);
        section->setFont(bold);
    }
    m_status->setWordWrap(true);
    m_status->setTextInteractionFlags(Qt::TextSelectableByMouse);
}

void AccountPage::doConnect() {
    connect(m_backend, &AccountBackend::opened, this, &AccountPage::onOpened, qontrol::UNIQUE);
    connect(m_backend, &AccountBackend::failed, this, &AccountPage::onFailed, qontrol::UNIQUE);
    connect(m_backend, &AccountBackend::changed, this, &AccountPage::onChanged, qontrol::UNIQUE);
    connect(m_backend, &AccountBackend::connectionChanged, this, &AccountPage::onConnectionChanged,
            qontrol::UNIQUE);
    connect(m_backend, &AccountBackend::issuanceChanged, this, &AccountPage::onIssuanceChanged,
            qontrol::UNIQUE);
    connect(m_backend, &AccountBackend::sent, this, &AccountPage::onSent, qontrol::UNIQUE);
    connect(m_backend, &AccountBackend::spendFailed, this, &AccountPage::onSpendFailed,
            qontrol::UNIQUE);
    connect(m_issue_btn, &QPushButton::clicked, this, &AccountPage::onIssue, qontrol::UNIQUE);
    connect(m_receive_btn, &QPushButton::clicked, this, &AccountPage::onReceive, qontrol::UNIQUE);
    connect(m_verify_btn, &QPushButton::clicked, this, &AccountPage::onVerify, qontrol::UNIQUE);
    connect(m_prepare_btn, &QPushButton::clicked, this, &AccountPage::onPrepare, qontrol::UNIQUE);
    connect(m_send_btn, &QPushButton::clicked, this, &AccountPage::onSend, qontrol::UNIQUE);
    connect(m_flow, &SignerFlow::issuanceDone, this, &AccountPage::onIssuanceDone, qontrol::UNIQUE);
    connect(m_flow, &SignerFlow::verified, this, &AccountPage::onVerified, qontrol::UNIQUE);
    connect(m_flow, &SignerFlow::failed, this, &AccountPage::onFlowFailed, qontrol::UNIQUE);
    connect(m_keys, &KeyStore::changed, this, &AccountPage::onSignersChanged, qontrol::UNIQUE);
}

void AccountPage::view() {
    auto *root = new QVBoxLayout(this);
    auto *col =
        (new qontrol::Column)
            ->push(m_title)
            ->push((new qontrol::Row)->push(m_balance)->pushStretch(1)->push(m_connection))
            ->push((new qontrol::Row)->push(m_keys_banner, 1)->push(m_issue_btn))
            ->push(m_receive_title)
            ->push((new qontrol::Row)
                       ->push(m_receive_btn)
                       ->push(m_verify_btn)
                       ->push(m_verify_on)
                       ->pushStretch(1))
            ->push(m_address)
            ->push(m_address_keys)
            ->push(m_coins_title)
            ->push(m_coins)
            ->push(m_send_title)
            ->push(m_send_address)
            ->push((new qontrol::Row)
                       ->push(m_send_amount)
                       ->push(m_fee_label)
                       ->push(m_feerate)
                       ->push(m_path, 1))
            ->push((new qontrol::Row)->pushStretch(1)->push(m_prepare_btn)->push(m_send_btn))
            ->push(m_status)
            ->pushStretch(1);
    root->addWidget(col);
}

void AccountPage::changeEvent(QEvent *event) {
    if (event->type() == QEvent::LanguageChange) {
        updateText();
        updatePaths();
    }
    qontrol::Screen::changeEvent(event);
}

void AccountPage::updateText() {
    m_title->setText(m_backend->record().name);
    auto balance = m_backend->balance();
    m_balance->setText(
        TR("balance-line").arg(formatBtc(balance.confirmed)).arg(formatBtc(balance.unconfirmed)));
    m_connection->setText(m_connected ? TR("connected") : TR("disconnected"));
    m_connection->setToolTip(m_connection_detail);
    m_issue_btn->setText(TR("issue-keys"));
    m_receive_title->setText(TR("receive-title"));
    m_receive_btn->setText(TR("receive-new"));
    m_verify_btn->setText(TR("receive-verify"));
    m_coins_title->setText(TR("coins-title"));
    m_coins->setHorizontalHeaderLabels(
        {TR("coins-outpoint"), TR("coins-value"), TR("coins-height")});
    m_send_title->setText(TR("send-title"));
    m_send_address->setPlaceholderText(TR("send-address"));
    m_send_amount->setPlaceholderText(TR("send-amount"));
    m_feerate->setPlaceholderText(TR("send-feerate"));
    m_fee_label->setText(TR("send-feerate"));
    m_prepare_btn->setText(TR("send-prepare"));
    m_send_btn->setText(TR("send-sign"));
    onIssuanceChanged();
}

void AccountPage::updatePaths() {
    auto current = m_path->currentData();
    m_path->clear();
    m_path->addItem(TR("path-cheapest"), CHEAPEST);
    auto paths = m_backend->spendPaths();
    // A QR signer without MuSig2 cannot sign the musig() leaves: its wallet goes through
    // the backup without them unless the user picks otherwise.
    auto fallback = CHEAPEST;
    for (int i = 0; i < paths.size(); ++i) {
        const auto &path = paths[i];
        auto text = TR("path-label").arg(path.threshold).arg(path.fingerprints.size());
        if (path.relative_blocks > 0) {
            text += TR("review-after").arg(path.relative_blocks);
        }
        if (path.backup != Backup::None) {
            text += QStringLiteral(" - ") + backupLabel(path.backup);
        }
        m_path->addItem(text, i);
        if (path.backup == Backup::MusigFails && path.relative_blocks == 0 &&
            fallback == CHEAPEST && !paths.isEmpty() && !musigSigners(paths.first())) {
            fallback = i;
        }
    }
    if (auto index = m_path->findData(current.isValid() ? current : QVariant(fallback));
        index >= 0) {
        m_path->setCurrentIndex(index);
    }
}

auto AccountPage::musigSigners(const ReviewPath &path) const -> bool {
    for (const auto &fingerprint : path.fingerprints) {
        auto key = m_keys->find(m_backend->record().network, toQString(fingerprint));
        if (key.has_value() && !key->hasMusig()) {
            return false;
        }
    }
    return true;
}

void AccountPage::updateSigners() {
    auto current = m_verify_on->currentData();
    m_verify_on->clear();
    for (const auto &key : m_flow->qrSigners()) {
        m_verify_on->addItem(key.label.isEmpty() ? key.fingerprint : key.label, key.fingerprint);
    }
    if (auto index = m_verify_on->findData(current); index >= 0) {
        m_verify_on->setCurrentIndex(index);
    }
    m_verify_on->setVisible(m_verify_on->count() > 1);
}

void AccountPage::updateCoins() {
    auto coins = m_backend->coins();
    m_coins->setRowCount(0);
    for (const auto &coin : coins) {
        if (coin.spent) {
            continue;
        }
        auto row = m_coins->rowCount();
        m_coins->insertRow(row);
        m_coins->setItem(row, 0, new QTableWidgetItem(toQString(coin.outpoint)));
        m_coins->setItem(row, 1, new QTableWidgetItem(formatBtc(coin.value)));
        m_coins->setItem(row, 2,
                         new QTableWidgetItem(coin.height == 0 ? TR("coins-unconfirmed")
                                                               : QString::number(coin.height)));
    }
}

void AccountPage::showStatus(const QString &text) {
    m_status->setText(text);
}

// ===== Slots =====

void AccountPage::onOpened() {
    updatePaths();
    updateSigners();
    onChanged();
}

void AccountPage::onFailed(const QString &error) {
    showStatus(TR("open-failed").arg(error));
}

void AccountPage::onChanged() {
    updateText();
    updateCoins();
}

void AccountPage::onConnectionChanged(bool connected, const QString &detail) {
    m_connected = connected;
    m_connection_detail = detail;
    updateText();
}

void AccountPage::onIssuanceChanged() {
    auto pending = m_backend->pendingIssuances();
    QStringList fingerprints;
    for (const auto &request : pending) {
        auto fingerprint = toQString(request.fingerprint);
        if (!fingerprints.contains(fingerprint)) {
            fingerprints.append(fingerprint);
        }
    }
    auto waiting = !pending.isEmpty();
    auto issuing = m_flow->busy();
    m_keys_banner->setVisible(waiting);
    m_issue_btn->setVisible(waiting);
    m_issue_btn->setEnabled(waiting && !issuing);
    m_keys_banner->setText(issuing
                               ? TR("keys-issuing")
                               : TR("keys-needed").arg(fingerprints.join(QStringLiteral(", "))));
    m_receive_btn->setEnabled(m_backend->isOpen() && !waiting);
}

void AccountPage::onIssue() {
    showStatus(QString());
    m_flow->issueKeys();
    onIssuanceChanged();
}

void AccountPage::onIssuanceDone() {
    showStatus(TR("keys-issued"));
    onIssuanceChanged();
}

void AccountPage::onFlowFailed(const QString &error) {
    m_send_btn->setEnabled(!m_prepared_psbt.isEmpty());
    showStatus(error);
    onIssuanceChanged();
}

void AccountPage::onSignersChanged() {
    updateSigners();
    updatePaths();
}

void AccountPage::onReceive() {
    auto address = m_backend->newReceiveAddress();
    if (!address.is_ok) {
        m_verify_btn->setEnabled(false);
        showStatus(address.keys_missing ? TR("receive-keys-missing")
                                        : TR("receive-failed").arg(toQString(address.error)));
        onIssuanceChanged();
        return;
    }
    m_last_address = toQString(address.address);
    m_last_path = toQString(address.path);
    m_address->setText(m_last_address);
    QStringList keys;
    for (const auto &key : address.shrincs_keys) {
        keys.append(toQString(key));
    }
    m_address_keys->setText(TR("receive-keys").arg(keys.size()));
    m_address_keys->setToolTip(keys.join(QStringLiteral("\n")));
    m_last_keys = keys;
    m_verify_btn->setEnabled(m_verify_on->count() > 0);
    m_verify_btn->setToolTip(m_verify_on->count() > 0 ? QString() : TR("verify-no-qr-signer"));
    showStatus(QString());
}

void AccountPage::onVerify() {
    if (m_last_address.isEmpty() || m_verify_on->count() == 0) {
        return;
    }
    showStatus(QString());
    m_flow->verify(m_verify_on->currentData().toString(), m_last_address, m_last_path, m_last_keys);
}

void AccountPage::onVerified(bool verified) {
    showStatus(verified ? TR("receive-verified") : TR("receive-not-verified"));
}

void AccountPage::onPrepare() {
    m_send_btn->setEnabled(false);
    m_prepared_psbt.clear();
    bool amountOk = false;
    auto amount = m_send_amount->text().trimmed().toULongLong(&amountOk);
    bool rateOk = false;
    auto rate = m_feerate->text().trimmed().toDouble(&rateOk);
    if (!amountOk || amount == 0 || !rateOk || rate <= 0) {
        showStatus(TR("send-invalid"));
        return;
    }
    auto spend = m_backend->prepareSpend(m_send_address->text().trimmed(), amount,
                                         static_cast<quint64>(rate * MSAT_PER_SAT),
                                         m_path->currentData().toInt());
    if (!spend.is_ok) {
        showStatus(TR("send-failed").arg(toQString(spend.error)));
        return;
    }
    m_prepared_psbt = toQString(spend.psbt);
    m_send_btn->setEnabled(true);
    showStatus(TR("send-prepared").arg(formatBtc(spend.fee)));
}

void AccountPage::onSend() {
    if (m_prepared_psbt.isEmpty()) {
        return;
    }
    auto paths = m_backend->spendPaths();
    auto index = m_path->currentData().toInt();
    if (paths.isEmpty() || index >= paths.size()) {
        return;
    }
    // The cheapest leaf is the primary path's musig() one.
    const auto &path = paths[index == CHEAPEST ? 0 : index];
    auto musig = (path.backup == Backup::None || path.backup == Backup::Secp256k1Broken) &&
                 path.fingerprints.size() > 1;
    if (musig && !musigSigners(path)) {
        showStatus(TR("send-no-musig"));
        return;
    }
    QStringList fingerprints;
    for (const auto &fingerprint : path.fingerprints) {
        fingerprints.append(toQString(fingerprint));
    }
    m_send_btn->setEnabled(false);
    showStatus(TR("send-signing"));
    m_flow->sign(m_prepared_psbt, fingerprints, musig);
}

void AccountPage::onSent(const QString &txid) {
    m_prepared_psbt.clear();
    showStatus(TR("send-done").arg(txid));
}

void AccountPage::onSpendFailed(const QString &error) {
    m_send_btn->setEnabled(!m_prepared_psbt.isEmpty());
    showStatus(TR("send-failed").arg(error));
}

} // namespace hashcover
