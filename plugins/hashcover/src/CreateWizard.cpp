#include "CreateWizard.h"

#include <QDialog>
#include <QEvent>
#include <QInputDialog>
#include <QUuid>
#include <QVBoxLayout>

#include <interfaces/host.h>

#include "KeyStore.h"
#include "PluginStorage.h"
#include "QrExchange.h"

namespace hashcover {

namespace {

constexpr int MAX_BLOCKS = 65535;
constexpr int DEFAULT_RECOVERY_BLOCKS = 4320;

auto defaultElectrum(plugin::Network network) -> QString {
    switch (network) {
    case plugin::Network::Bitcoin:
        return QStringLiteral("ssl://electrum.blockstream.info:50002");
    case plugin::Network::Testnet:
        return QStringLiteral("ssl://electrum.blockstream.info:60002");
    case plugin::Network::Signet:
        return QStringLiteral("ssl://mempool.space:60602");
    case plugin::Network::Regtest:
        return QStringLiteral("tcp://127.0.0.1:60401");
    }
    return {};
}

auto keyText(const SignerKey &key) -> QString {
    auto kind = key.kind == SignerKey::Kind::Hot ? TR("key-kind-hot") : TR("key-kind-qr");
    auto name = key.label.isEmpty() ? key.fingerprint
                                    : QStringLiteral("%1 (%2)").arg(key.label, key.fingerprint);
    return QStringLiteral("%1 - %2").arg(name, kind);
}

auto bytes(const rust::Vec<std::uint8_t> &payload) -> QByteArray {
    return {reinterpret_cast<const char *>(payload.data()), static_cast<qsizetype>(payload.size())};
}

} // namespace

CreateWizard::CreateWizard(PluginStorage *storage, KeyStore *keys)
    : m_storage(storage),
      m_keys(keys),
      m_session(new_qr_session(Network::Bitcoin)) {
    init();
    doConnect();
    view();
    updateText();
    loadKeys();
}

void CreateWizard::init() {
    m_title = new QLabel(this);
    auto font = m_title->font();
    font.setBold(true);
    font.setPointSizeF(font.pointSizeF() * 1.3);
    m_title->setFont(font);
    m_intro = new QLabel(this);
    m_intro->setWordWrap(true);
    m_name = new QLineEdit(this);
    m_network = new QComboBox(this);
    for (auto network : {plugin::Network::Bitcoin, plugin::Network::Testnet,
                         plugin::Network::Signet, plugin::Network::Regtest}) {
        m_network->addItem(networkName(network), static_cast<int>(network));
    }
    m_electrum = new QLineEdit(defaultElectrum(plugin::Network::Bitcoin), this);
    m_keys_label = new QLabel(this);
    m_keys_column = new qontrol::Column;
    m_add_qr_btn = new QPushButton(this);
    m_new_hot_btn = new QPushButton(this);
    m_import_hot_btn = new QPushButton(this);
    m_threshold_label = new QLabel(this);
    m_threshold = new QSpinBox(this);
    m_threshold->setRange(1, 1);
    m_recovery = new QCheckBox(this);
    m_recovery_key = new QComboBox(this);
    m_recovery_blocks_label = new QLabel(this);
    m_recovery_blocks = new QSpinBox(this);
    m_recovery_blocks->setRange(1, MAX_BLOCKS);
    m_recovery_blocks->setValue(DEFAULT_RECOVERY_BLOCKS);
    m_review = new QLabel(this);
    m_review->setWordWrap(true);
    m_review->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_error = new QLabel(this);
    m_error->setWordWrap(true);
    m_error->setVisible(false);
    m_review_btn = new QPushButton(this);
    m_create_btn = new QPushButton(this);
    m_create_btn->setEnabled(false);
    m_cancel_btn = new QPushButton(this);
}

void CreateWizard::doConnect() {
    connect(m_network, &QComboBox::currentIndexChanged, this, &CreateWizard::onNetworkChanged,
            qontrol::UNIQUE);
    connect(m_review_btn, &QPushButton::clicked, this, &CreateWizard::onReview, qontrol::UNIQUE);
    connect(m_create_btn, &QPushButton::clicked, this, &CreateWizard::onCreate, qontrol::UNIQUE);
    connect(m_cancel_btn, &QPushButton::clicked, this, &CreateWizard::onCancel, qontrol::UNIQUE);
    connect(m_storage, &PluginStorage::done, this, &CreateWizard::onStorageDone, qontrol::UNIQUE);
    connect(m_add_qr_btn, &QPushButton::clicked, this, &CreateWizard::onAddQr, qontrol::UNIQUE);
    connect(m_new_hot_btn, &QPushButton::clicked, this, &CreateWizard::onNewHot, qontrol::UNIQUE);
    connect(m_import_hot_btn, &QPushButton::clicked, this, &CreateWizard::onImportHot,
            qontrol::UNIQUE);
    connect(m_keys, &KeyStore::changed, this, &CreateWizard::loadKeys, qontrol::UNIQUE);
    connect(m_keys, &KeyStore::loaded, this, &CreateWizard::loadKeys, qontrol::UNIQUE);
}

void CreateWizard::view() {
    auto *root = new QVBoxLayout(this);
    auto *recovery = (new qontrol::Row)
                         ->push(m_recovery)
                         ->push(m_recovery_key)
                         ->push(m_recovery_blocks_label)
                         ->push(m_recovery_blocks)
                         ->pushStretch(1);
    auto *buttons = (new qontrol::Row)
                        ->pushStretch(1)
                        ->push(m_cancel_btn)
                        ->push(m_review_btn)
                        ->push(m_create_btn);
    auto *col =
        (new qontrol::Column)
            ->push(m_title)
            ->push(m_intro)
            ->push(m_name)
            ->push((new qontrol::Row)->push(m_network)->push(m_electrum, 1))
            ->push(m_keys_label)
            ->push(m_keys_column)
            ->push((new qontrol::Row)
                       ->push(m_add_qr_btn)
                       ->push(m_new_hot_btn)
                       ->push(m_import_hot_btn)
                       ->pushStretch(1))
            ->push((new qontrol::Row)->push(m_threshold_label)->push(m_threshold)->pushStretch(1))
            ->push(recovery)
            ->push(m_review)
            ->push(m_error)
            ->pushStretch(1)
            ->push(buttons);
    root->addWidget(col);
    setMinimumWidth(640);
}

void CreateWizard::changeEvent(QEvent *event) {
    if (event->type() == QEvent::LanguageChange) {
        updateText();
    }
    qontrol::Screen::changeEvent(event);
}

void CreateWizard::updateText() {
    m_title->setText(TR("wizard-title"));
    m_intro->setText(TR("wizard-intro"));
    m_name->setPlaceholderText(TR("wizard-name-placeholder"));
    m_electrum->setPlaceholderText(TR("wizard-electrum-placeholder"));
    m_keys_label->setText(TR("wizard-keys"));
    m_add_qr_btn->setText(TR("wizard-add-qr"));
    m_new_hot_btn->setText(TR("wizard-new-hot"));
    m_import_hot_btn->setText(TR("wizard-import-hot"));
    m_threshold_label->setText(TR("wizard-threshold"));
    m_recovery->setText(TR("wizard-recovery"));
    m_recovery_blocks_label->setText(TR("wizard-recovery-blocks"));
    m_review_btn->setText(TR("wizard-review"));
    m_create_btn->setText(TR("wizard-create"));
    m_cancel_btn->setText(TR("wizard-cancel"));
}

void CreateWizard::loadKeys() {
    auto chosen = chosenKeys();
    // Deleted now: a deferred delete would wait for the wizard's event loop to return.
    qDeleteAll(m_key_boxes);
    m_key_boxes.clear();
    m_aliases.clear();
    m_recovery_key->clear();
    m_error->setVisible(false);
    for (const auto &key : m_keys->keys(network())) {
        m_aliases.insert(key.fingerprint, key.label.isEmpty() ? key.fingerprint : key.label);
        auto *box = new QCheckBox(keyText(key), this);
        box->setProperty("fingerprint", key.fingerprint);
        if (!key.signsMr()) {
            box->setEnabled(false);
            box->setText(TR("wizard-key-no-shrincs").arg(keyText(key)));
        } else {
            if (!key.hasMusig()) {
                box->setToolTip(TR("wizard-key-no-musig"));
            }
            box->setChecked(chosen.contains(key.fingerprint));
            m_recovery_key->addItem(keyText(key), key.fingerprint);
        }
        connect(box, &QCheckBox::toggled, this, &CreateWizard::onKeyToggled, qontrol::UNIQUE);
        m_key_boxes.append(box);
        m_keys_column->push(box);
    }
    if (m_key_boxes.isEmpty() && m_keys->isLoaded()) {
        fail(TR("wizard-no-keys"));
    }
}

auto CreateWizard::network() const -> plugin::Network {
    return static_cast<plugin::Network>(m_network->currentData().toInt());
}

auto CreateWizard::chosenKeys() const -> QStringList {
    QStringList out;
    for (auto *box : m_key_boxes) {
        if (box->isEnabled() && box->isChecked()) {
            out.append(box->property("fingerprint").toString());
        }
    }
    return out;
}

auto CreateWizard::recoveryKey() const -> QString {
    return m_recovery->isChecked() ? m_recovery_key->currentData().toString() : QString();
}

void CreateWizard::compile() {
    PolicySpec spec{.network = toRust(network())};
    for (auto it = m_xpubs.constBegin(); it != m_xpubs.constEnd(); ++it) {
        spec.keys.push_back({.fingerprint = toRust(it.key()), .xpub = toRust(it.value())});
    }
    PolicyPath primary{.threshold = static_cast<quint32>(m_threshold->value())};
    for (const auto &fingerprint : chosenKeys()) {
        primary.fingerprints.push_back(toRust(fingerprint));
    }
    spec.paths.push_back(std::move(primary));
    if (auto recovery = recoveryKey(); !recovery.isEmpty()) {
        PolicyPath path{.threshold = 1,
                        .relative_blocks = static_cast<quint32>(m_recovery_blocks->value())};
        path.fingerprints.push_back(toRust(recovery));
        spec.paths.push_back(std::move(path));
    }
    auto result = compile_policy(spec);
    if (!result.is_ok) {
        fail(toQString(result.error));
        return;
    }
    m_descriptor = toQString(result.descriptor);
    showReview(result);
}

void CreateWizard::showReview(const PolicyResult &result) {
    QStringList lines{TR("review-title")};
    for (const auto &path : result.paths) {
        QStringList signers;
        for (const auto &fingerprint : path.fingerprints) {
            auto key = toQString(fingerprint);
            signers.append(m_aliases.value(key, key));
        }
        auto line = TR("review-path").arg(path.threshold).arg(signers.join(QStringLiteral(", ")));
        if (path.leaf_count > 1) {
            line += TR("review-leaves").arg(path.leaf_count);
        }
        if (path.relative_blocks > 0) {
            line += TR("review-after").arg(path.relative_blocks);
        }
        if (path.backup != Backup::None) {
            line += QStringLiteral(" - ") + backupLabel(path.backup);
        }
        lines.append(line);
    }
    m_review->setText(lines.join(QStringLiteral("\n")));
    m_error->setVisible(false);
    m_create_btn->setEnabled(true);
    m_review_btn->setEnabled(true);
}

void CreateWizard::fail(const QString &message) {
    m_error->setText(message);
    m_error->setVisible(true);
    m_review_btn->setEnabled(true);
    m_create_btn->setEnabled(false);
}

void CreateWizard::finish(bool accepted) {
    auto *dialog = qobject_cast<QDialog *>(window());
    if (dialog == nullptr) {
        return;
    }
    if (accepted) {
        dialog->accept();
    } else {
        dialog->reject();
    }
}

// ===== Slots =====

void CreateWizard::onNetworkChanged() {
    m_electrum->setText(defaultElectrum(network()));
    m_review->clear();
    m_create_btn->setEnabled(false);
    loadKeys();
}

void CreateWizard::onKeyToggled() {
    auto count = static_cast<int>(chosenKeys().size());
    m_threshold->setRange(count == 0 ? 0 : 1, count);
    m_threshold->setValue(count);
    m_create_btn->setEnabled(false);
}

void CreateWizard::onReview() {
    m_review->clear();
    m_create_btn->setEnabled(false);
    auto chosen = chosenKeys();
    if (chosen.isEmpty()) {
        fail(TR("wizard-pick-keys"));
        return;
    }
    m_xpubs.clear();
    if (auto recovery = recoveryKey(); !recovery.isEmpty() && !chosen.contains(recovery)) {
        chosen.append(recovery);
    }
    for (const auto &fingerprint : chosen) {
        auto key = m_keys->find(network(), fingerprint);
        if (!key.has_value()) {
            fail(TR("wizard-pick-keys"));
            return;
        }
        m_xpubs.insert(fingerprint, key->xpub);
    }
    compile();
}

void CreateWizard::onCreate() {
    if (m_descriptor.isEmpty()) {
        return;
    }
    m_create_btn->setEnabled(false);
    m_review_btn->setEnabled(false);
    m_id = QStringLiteral("hashcover-") + QUuid::createUuid().toString(QUuid::Id128).left(12);
    auto name = m_name->text().trimmed();
    AccountRecord record{.id = m_id,
                         .name = name.isEmpty() ? TR("default-account-name") : name,
                         .network = network(),
                         .descriptor = m_descriptor,
                         .electrum = m_electrum->text().trimmed()};
    m_config = recordToJson(record);
    auto dir = QStringLiteral("%1/%2").arg(QString::fromLatin1(ACCOUNTS_DIR), m_id);
    m_writes = {
        m_storage->mkdir(QString::fromLatin1(ACCOUNTS_DIR)), m_storage->mkdir(dir),
        m_storage->write(dir + QStringLiteral("/") + QString::fromLatin1(CONFIG_FILE), m_config)};
}

void CreateWizard::onCancel() {
    m_writes.clear();
    finish(false);
}

void CreateWizard::onAddQr() {
    m_session = new_qr_session(toRust(network()));
    auto message = m_session->request_xpub();
    if (!message.is_ok) {
        fail(toQString(message.error));
        return;
    }
    m_exchange = new QrExchange(this, TR("add-qr-title"), TR("add-qr-instructions"));
    m_exchange->setAttribute(Qt::WA_DeleteOnClose);
    connect(m_exchange, &QrExchange::answered, this, &CreateWizard::onQrAnswered, qontrol::UNIQUE);
    m_exchange->showRequest(bytes(message.payload));
    m_exchange->open();
}

void CreateWizard::onQrAnswered(const QByteArray &payload) {
    if (m_exchange.isNull()) {
        return;
    }
    auto answer = m_session->answer(
        rust::Slice<const std::uint8_t>(reinterpret_cast<const std::uint8_t *>(payload.constData()),
                                        static_cast<std::size_t>(payload.size())));
    if (!answer.is_ok || answer.kind != AnswerKind::Xpub) {
        m_exchange->showError(answer.is_ok ? TR("qr-wrong-answer") : toQString(answer.error));
        return;
    }
    SignerKey key{.kind = SignerKey::Kind::Qr,
                  .fingerprint = toQString(answer.fingerprint),
                  .network = network(),
                  .xpub = toQString(answer.xpub),
                  .capabilities = answer.capabilities,
                  .vendor = toQString(answer.vendor),
                  .model = toQString(answer.model)};
    if (!key.signsMr()) {
        m_exchange->showError(TR("add-qr-no-shrincs"));
        return;
    }
    m_exchange->finish();
    auto suggested = QStringLiteral("%1 %2").arg(key.vendor, key.model).trimmed();
    key.label = QInputDialog::getText(this, TR("add-qr-title"), TR("key-label"), QLineEdit::Normal,
                                      suggested)
                    .trimmed();
    m_keys->add(key);
}

void CreateWizard::onNewHot() {
    auto mnemonic = toQString(generate_mnemonic());
    auto *modal =
        Host::get()->createConfirmModal(this, {.title = TR("new-hot-title"),
                                               .message = TR("new-hot-message").arg(mnemonic),
                                               .confirmLabel = TR("new-hot-confirm")});
    if (modal->exec() != QDialog::Accepted) {
        return;
    }
    addHot(mnemonic);
}

void CreateWizard::onImportHot() {
    bool ok = false;
    auto mnemonic = QInputDialog::getMultiLineText(this, TR("import-hot-title"),
                                                   TR("import-hot-prompt"), QString(), &ok);
    if (ok && !mnemonic.trimmed().isEmpty()) {
        addHot(mnemonic.simplified());
    }
}

void CreateWizard::addHot(const QString &mnemonic) {
    auto hot = hot_key(toRust(network()), toRust(mnemonic));
    auto info = hot->key_info();
    if (!info.is_ok) {
        fail(toQString(info.error));
        return;
    }
    auto label = QInputDialog::getText(this, TR("new-hot-title"), TR("key-label"),
                                       QLineEdit::Normal, TR("key-kind-hot"))
                     .trimmed();
    m_keys->add({.kind = SignerKey::Kind::Hot,
                 .fingerprint = toQString(info.fingerprint),
                 .label = label,
                 .network = network(),
                 .xpub = toQString(info.xpub),
                 .mnemonic = mnemonic});
}

void CreateWizard::onStorageDone(quint64 id, const QString &error,
                                 [[maybe_unused]] const QJsonObject &answer) {
    auto index = m_writes.indexOf(id);
    if (index < 0) {
        return;
    }
    // A directory created by an earlier account answers already_exists.
    if (!error.isEmpty() && error != QStringLiteral("already_exists")) {
        m_writes.clear();
        fail(TR("storage-error").arg(error));
        return;
    }
    m_writes[index] = 0;
    if (std::ranges::all_of(m_writes, [](quint64 write) { return write == 0; })) {
        m_writes.clear();
        emit accountCreated(m_config);
        finish(true);
    }
}

} // namespace hashcover
