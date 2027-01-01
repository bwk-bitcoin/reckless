#include "SigningSection.h"
#include "account/InterfaceEnums.h"
#include "account/PsbtTransfer.h"
#include "account/services/Conversions.h"

#include "AppController.h"
#include "account/views/Send.h"
#include "catalog/Button.h"
#include "catalog/Variants.h"
#include "catalog/containers/ScrollArea.h"
#include "catalog/display/Label.h"
#include "catalog/display/TxIndicators.h"
#include "catalog/feedback/MessageModal.h"
#include "catalog/inputs/ComboBox.h"
#include "host/PluginGuard.h"
#include "i18n/Tr.h"
#include "interfaces/backend/blockchain.h"
#include "interfaces/backend/transaction.h"
#include "interfaces/host.h"
#include "interfaces/keys.h"
#include "modules/multikey/MusigAccountController.h"
#include "modules/multikey/MusigModule.h"
#include "modules/multikey/SignModal.h"
#include "theme/Palette.h"
#include "views/BackendErrors.h"
#include "views/utils.h"

#include <QComboBox>
#include <QEvent>
#include <QPushButton>
#include <QSignalBlocker>
#include <Qontrol>
#include <algorithm>
#include <common.h>
#include <cstddef>
#include <cstdint>
#include <utility>

namespace musig {

using catalog::Label;
using catalog::LabelRole;

namespace {

auto toQString(const rust::String &value) -> QString {
    return QString::fromUtf8(value.data(), static_cast<qsizetype>(value.size()));
}

// A coin of another account is spent through a path still timelocked.
auto spendsLockedCoin(const backend::TransactionTemplate &tx) -> bool {
    return std::ranges::any_of(tx.externalInputs, [](const backend::ExternalInput &input) {
        return input.variant.availability == plugin::SpendAvailability::Immature;
    });
}

const char *const K_OUTPOINT = "outpoint";

auto samePaths(const rust::Vec<MusigSpendLeaf> &a, const rust::Vec<MusigSpendLeaf> &b) -> bool {
    return std::ranges::equal(a, b, {}, &MusigSpendLeaf::spendable, &MusigSpendLeaf::spendable);
}

// The path of each coin of the saved PSBT `entry` alone, none when they all take the same.
auto pathsOfCoins(const SavedPsbtEntry &entry) -> rust::Vec<MusigCoinLeaves> {
    rust::Vec<MusigCoinLeaves> coins;
    const auto &paths = entry.record.coin_paths;
    if (paths.empty()) {
        return coins;
    }
    for (const auto &outpoint : entry.frozen_template.input_outpoints) {
        auto own = std::ranges::find(paths, outpoint, &MusigCoinPath::outpoint);
        MusigCoinLeaves coin{.outpoint = outpoint};
        coin.leaves.push_back(own == paths.end() ? entry.record.spend : own->spend);
        coins.push_back(std::move(coin));
    }
    return coins;
}

auto sameCoin(const MusigCoinLeaves &a, const MusigCoinLeaves &b) -> bool {
    return a.outpoint == b.outpoint && samePaths(a.leaves, b.leaves);
}

} // namespace

SigningSection::SigningSection(MusigAccountController *controller,
                               const account::Services &services)
    : m_controller(controller),
      m_services(services) {
    init();
    doConnect();
    view();
    onCoinsSelected({});
}

auto SigningSection::actions() -> QWidget * {
    return m_actions;
}

auto SigningSection::coinsWidget() -> QWidget * {
    return m_leaf_widget;
}

void SigningSection::setTransaction(const std::optional<backend::TransactionTemplate> &tx,
                                    const QStringList &outpoints) {
    m_tx = tx;
    // The spend paths follow the coins spent; a running session keeps its own.
    if (outpoints != m_outpoints && !m_session) {
        onCoinsSelected(outpoints);
        return;
    }
    updateSignState();
}

auto SigningSection::addressRefusal(const QString &address) const -> QString {
    return ::is_silent_payment_address(address.toStdString()) ? TR("musig-send-no-silent-payment")
                                                              : QString();
}

auto SigningSection::allowsLockedPaths() const -> bool {
    return m_controller->lockedPathsAllowed();
}

auto SigningSection::estimatesFee() const -> bool {
    return chosenLeaf() != nullptr;
}

void SigningSection::init() {
    m_leaf_title = new Label(TR("musig-send-spend-path"), LabelRole::Eyebrow);
    m_leaf_combo = new catalog::ComboBox;
    // As wide as the coin rows above it and the recipient cards below: both sit inside
    // a scroll area, inset by its gutters, so the combobox takes the same inset. The
    // eyebrow stays on the column edge, with the other section titles.
    m_leaf_combo->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    auto *comboRow = (new qontrol::Row)->push(m_leaf_combo, 1);
    comboRow->layout()->setContentsMargins(catalog::ScrollArea::insetH(), 0,
                                           catalog::ScrollArea::insetH(), 0);
    m_coin_column = new qontrol::Column;
    m_coin_column->layout()->setContentsMargins(catalog::ScrollArea::insetH(), 0,
                                                catalog::ScrollArea::insetH(), 0);
    m_coin_column->setVisible(false);
    m_leaf_widget = (new qontrol::Column)
                        ->spacing(resolve(Spacing::S))
                        ->push(m_leaf_title)
                        ->push(comboRow)
                        ->push(m_coin_column);

    m_reason_label = new Label(LabelRole::Caption);
    m_reason_label->setWordWrap(true);
    m_reason_label->setVisible(false);
    m_save_warning_label = new Label(LabelRole::Caption);
    m_save_warning_label->setWordWrap(true);
    onSaveWarningChanged(m_controller->saveWarning());

    m_cancel_btn = catalog::btnCancelSigned();
    m_cancel_btn->setVisible(false);
    m_export_btn = catalog::btnExportPsbt();
    m_export_btn->setVisible(false);
    m_sign_btn = catalog::btnSign();
    m_sign_btn->setEnabled(false);
    m_broadcast_btn = catalog::btnBroadcast();
    m_broadcast_btn->setVisible(false);
    m_actions = (new qontrol::Row)
                    ->spacing(resolve(Spacing::S))
                    ->push(m_cancel_btn)
                    ->push(m_export_btn)
                    ->push(m_sign_btn)
                    ->push(m_broadcast_btn);
}

void SigningSection::doConnect() {
    connect(m_controller, &MusigAccountController::savedPsbtRestored, this,
            &SigningSection::onSavedPsbtRestored, qontrol::UNIQUE);
    connect(m_controller, &MusigAccountController::sessionCleared, this,
            &SigningSection::onSessionCleared, qontrol::UNIQUE);
    connect(m_controller, &MusigAccountController::saveWarningChanged, this,
            &SigningSection::onSaveWarningChanged, qontrol::UNIQUE);
    connect(m_controller, &MusigAccountController::lockedPathsSaved, this,
            &SigningSection::onLockedPathsSaved, qontrol::UNIQUE);
    connect(m_controller, &MusigAccountController::coinPathsSaved, this,
            &SigningSection::onCoinPathsSaved, qontrol::UNIQUE);
    connect(m_leaf_combo, &QComboBox::currentIndexChanged, this, &SigningSection::onSpendLeafPicked,
            qontrol::UNIQUE);
    connect(m_sign_btn, &QPushButton::clicked, this, &SigningSection::onSignClicked,
            qontrol::UNIQUE);
    connect(m_broadcast_btn, &QPushButton::clicked, this, &SigningSection::onSignClicked,
            qontrol::UNIQUE);
    connect(m_cancel_btn, &QPushButton::clicked, this, &SigningSection::onCancelClicked,
            qontrol::UNIQUE);
    connect(m_export_btn, &QPushButton::clicked, this, &SigningSection::onExportClicked,
            qontrol::UNIQUE);

    connect(m_controller, &MusigAccountController::prepared, this, &SigningSection::onPrepared,
            qontrol::UNIQUE);
    connect(m_controller, &MusigAccountController::transactionReady, this,
            &SigningSection::onTransactionReady, qontrol::UNIQUE);
    connect(m_controller, &MusigAccountController::sessionLoading, this,
            &SigningSection::onSessionLoading, qontrol::UNIQUE);
    connect(m_controller, &MusigAccountController::prepareFailed, this,
            &SigningSection::onPrepareFailed, qontrol::UNIQUE);
    connect(m_controller, &MusigAccountController::transactionExported, this,
            &SigningSection::onTransactionExported, qontrol::UNIQUE);
    connect(m_controller, &MusigAccountController::exportFailed, this,
            &SigningSection::onExportFailed, qontrol::UNIQUE);
    connect(m_services.blockchain, &backend::IBlockchain::coinsChanged, this,
            &SigningSection::onCoinsChanged, qontrol::UNIQUE);
    // coinsChanged() is silent on a block that changes no coin: the controller polls the
    // coins on each one of Electrum's, a blockchain plugin's new tip is a stateChanged().
    connect(m_controller, &MusigAccountController::updateCoins, this,
            &SigningSection::onChainChanged, qontrol::UNIQUE);
    connect(m_controller, &MusigAccountController::spendLeavesListed, this,
            &SigningSection::onSpendLeavesListed, qontrol::UNIQUE);
    connect(m_services.blockchain, &backend::IBlockchain::stateChanged, this,
            &SigningSection::onChainChanged, qontrol::UNIQUE);
    connect(m_services.transaction, &backend::IService::error, this,
            &SigningSection::onTransactionError, qontrol::UNIQUE);
    connect(m_controller, &AccountLifecycle::endpointStateChanged, this,
            &SigningSection::onEndpointStateChanged, qontrol::UNIQUE);
}

void SigningSection::view() {
    // The step's own widget, under the fee row: why Sign cannot start yet.
    auto *col = (new qontrol::Column)->push(m_reason_label)->push(m_save_warning_label);
    col->layout()->setContentsMargins(0, 0, 0, 0);
    setLayout(col->layout());
}

void SigningSection::changeEvent(QEvent *event) {
    if (event->type() == QEvent::LanguageChange) {
        retranslateUi();
    }
    account::SendSigning::changeEvent(event);
}

void SigningSection::retranslateUi() {
    m_leaf_title->setText(TR("musig-send-spend-path"));
    auto keys = keyEntries();
    for (std::size_t i = 0; i < m_leaves.leaves.size(); ++i) {
        auto row = static_cast<int>(i);
        m_leaf_combo->setItemText(row, leafText(m_leaves.leaves[i], m_leaf_names.value(row), keys));
    }
    updateCoinRows();
    m_sign_btn->setText(TR("btn-sign"));
    m_broadcast_btn->setText(TR("common-broadcast"));
    m_cancel_btn->setText(TR("common-cancel"));
    m_export_btn->setText(TR("btn-export-psbt"));
    updateSignState();
}

auto SigningSection::keyEntries() -> QHash<QString, KeyEntry> {
    QHash<QString, KeyEntry> entries;
    auto *keys = Host::get()->keys(MusigModule::get());
    if (keys == nullptr) {
        return entries;
    }
    auto result = keys->keys(account::toPublic<plugin::Network>(m_controller->network()));
    m_keys_error = result.error;
    if (!result.is_ok) {
        m_reason_label->setText(result.error);
        m_sign_btn->setEnabled(false);
        return entries;
    }
    for (const auto &entry : result.entries) {
        entries.insert(entry.fingerprint.toLower(), entry);
    }
    m_controller->nameAbsentKeys(entries);
    return entries;
}

auto SigningSection::leafText(const MusigSpendLeaf &leaf, const QString &name,
                              const QHash<QString, KeyEntry> &keys) -> QString {
    QStringList names;
    for (const auto &fingerprint : leaf.fingerprints) {
        auto fp = toQString(fingerprint);
        auto entry = keys.value(fp.toLower());
        names.append(entry.alias.isEmpty() ? fp : entry.alias);
    }
    QStringList parts;
    if (leaf.key_path) {
        parts.append(TR("musig-send-key-path"));
    }
    if (std::cmp_less(leaf.threshold, names.size())) {
        auto signers = TR("musig-send-threshold")
                           .arg(leaf.threshold)
                           .arg(names.size())
                           .arg(names.join(QStringLiteral(", ")));
        bool timelocked = leaf.relative != 0 || leaf.absolute != 0;
        parts.append(timelocked ? signers + QStringLiteral(",") : signers);
    } else {
        parts.append(names.join(QStringLiteral(" + ")));
    }
    if (leaf.relative != 0) {
        parts.append(TR("musig-send-after-blocks").arg(leaf.relative));
    }
    if (leaf.absolute != 0) {
        parts.append(TR("musig-send-from-height").arg(leaf.absolute));
    }
    if (!leaf.spendable) {
        parts.append(TR("musig-send-locked"));
    }
    auto text = parts.join(QStringLiteral(" "));
    return name.isEmpty() ? text : TR("musig-review-path").arg(name, text);
}

// The first spendable leaf enough keys of which sign here, else the first spendable one.
auto SigningSection::defaultLeafIndex(const QHash<QString, KeyEntry> &keys) const -> int {
    int firstSpendable = -1;
    for (std::size_t i = 0; i < m_leaves.leaves.size(); ++i) {
        const auto &leaf = m_leaves.leaves[i];
        if (!leaf.spendable) {
            continue;
        }
        if (firstSpendable < 0) {
            firstSpendable = static_cast<int>(i);
        }
        std::uint32_t signing = 0;
        for (const auto &fingerprint : leaf.fingerprints) {
            if (keys.value(toQString(fingerprint).toLower()).can_sign) {
                ++signing;
            }
        }
        if (signing >= leaf.threshold) {
            return static_cast<int>(i);
        }
    }
    return firstSpendable < 0 ? 0 : firstSpendable;
}

auto SigningSection::keptLeafIndex(std::size_t previous_count,
                                   const QHash<QString, KeyEntry> &keys) const -> int {
    const auto &leaves = m_leaves.leaves;
    if (leaves.empty()) {
        return -1;
    }
    if (m_picked_index >= 0 && std::cmp_less(m_picked_index, leaves.size()) &&
        canPick(leaves[m_picked_index])) {
        return m_picked_index;
    }
    // A restored PSBT lists its own path alone.
    if (m_leaf_index >= 0 && previous_count == leaves.size() && leaves[m_leaf_index].spendable) {
        return m_leaf_index;
    }
    return defaultLeafIndex(keys);
}

auto SigningSection::canPick(const MusigSpendLeaf &leaf) const -> bool {
    return leaf.spendable || m_controller->lockedPathsAllowed();
}

auto SigningSection::leavesListed() const -> bool {
    return m_listed_outpoints == m_outpoints;
}

void SigningSection::listLeaves() {
    if (m_leaves_req != 0) {
        m_list_again = true;
        return;
    }
    m_requested_outpoints = m_outpoints;
    // A coin alone takes the path of the picker.
    bool byCoin = m_controller->coinPathsAllowed() && m_outpoints.size() > 1;
    m_leaves_req = m_controller->requestSpendLeaves(
        m_outpoints.isEmpty() ? unspentOutpoints() : m_outpoints, byCoin);
    if (m_leaves_req == 0) {
        MusigSpendLeaves none{};
        none.error = rust::String(TR("account-not-initialized").toStdString());
        showLeaves(none);
    }
}

void SigningSection::showLeaves(const MusigSpendLeaves &leaves) {
    // Filled again only on a change: the picker may be open.
    bool unchanged = !leaves.is_ok || (samePaths(leaves.leaves, m_leaves.leaves) &&
                                       std::ranges::equal(leaves.coins, m_leaves.coins, sameCoin));
    if (!m_refill && unchanged) {
        return;
    }
    m_refill = false;
    m_listed_outpoints = m_requested_outpoints;
    const auto previousCount = m_leaves.leaves.size();
    m_leaves = leaves;
    m_leaf_names = m_controller->pathNames(m_leaves.leaves);
    auto keys = keyEntries();
    int index = keptLeafIndex(previousCount, keys);
    {
        // The picked index is applied once, below.
        QSignalBlocker blocker(m_leaf_combo);
        m_leaf_combo->clear();
        for (std::size_t i = 0; i < m_leaves.leaves.size(); ++i) {
            const auto &leaf = m_leaves.leaves[i];
            m_leaf_combo->addItem(leafText(leaf, m_leaf_names.value(static_cast<int>(i)), keys));
            // A path its timelock still holds is shown, greyed out, and cannot be picked
            // unless Settings allows it.
            m_leaf_combo->setItemEnabled(static_cast<int>(i), canPick(leaf));
        }
        m_leaf_combo->setCurrentIndex(index);
    }
    selectLeaf(index);
}

auto SigningSection::chosenLeaf() const -> const MusigSpendLeaf * {
    if (m_leaf_index < 0 || std::cmp_greater_equal(m_leaf_index, m_leaves.leaves.size())) {
        return nullptr;
    }
    return &m_leaves.leaves[m_leaf_index];
}

auto SigningSection::namesOf(const MusigCoinLeaves &coin) const -> QStringList {
    // A running session lists the path of each coin alone.
    return m_session ? m_controller->pathNames(coin.leaves) : m_leaf_names;
}

auto SigningSection::coinLeafIndex(const MusigCoinLeaves &coin) const -> int {
    int picked = m_coin_picks.value(toQString(coin.outpoint), -1);
    bool kept =
        picked >= 0 && std::cmp_less(picked, coin.leaves.size()) && canPick(coin.leaves[picked]);
    return kept ? picked : m_leaf_index;
}

auto SigningSection::coinPaths() const -> rust::Vec<MusigCoinPath> {
    rust::Vec<MusigCoinPath> paths;
    for (const auto &coin : m_leaves.coins) {
        int index = coinLeafIndex(coin);
        if (index >= 0 && index != m_leaf_index) {
            paths.push_back({.outpoint = coin.outpoint, .spend = coin.leaves[index]});
        }
    }
    return paths;
}

auto SigningSection::anyLeaf(const std::function<bool(const MusigSpendLeaf &)> &test) const
    -> bool {
    if (m_leaves.coins.empty()) {
        const auto *leaf = chosenLeaf();
        return leaf != nullptr && test(*leaf);
    }
    return std::ranges::any_of(m_leaves.coins, [this, &test](const MusigCoinLeaves &coin) {
        int index = coinLeafIndex(coin);
        return index >= 0 && std::cmp_less(index, coin.leaves.size()) && test(coin.leaves[index]);
    });
}

auto SigningSection::pathTitle() const -> QString {
    if (m_leaves.coins.empty()) {
        return m_leaf_names.value(m_leaf_index);
    }
    QStringList names;
    for (const auto &coin : m_leaves.coins) {
        auto name = namesOf(coin).value(coinLeafIndex(coin));
        if (!name.isEmpty() && !names.contains(name)) {
            names.append(name);
        }
    }
    return names.join(QStringLiteral(", "));
}

auto SigningSection::coinPicker(const MusigCoinLeaves &coin, const QHash<QString, KeyEntry> &keys)
    -> catalog::ComboBox * {
    auto *picker = new catalog::ComboBox;
    picker->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    picker->setProperty(K_OUTPOINT, toQString(coin.outpoint));
    auto names = namesOf(coin);
    for (std::size_t i = 0; i < coin.leaves.size(); ++i) {
        const auto row = static_cast<int>(i);
        picker->addItem(leafText(coin.leaves[i], names.value(row), keys));
        picker->setItemEnabled(row, canPick(coin.leaves[i]));
    }
    picker->setCurrentIndex(coinLeafIndex(coin));
    connect(picker, &QComboBox::activated, this, &SigningSection::onCoinPathActivated,
            qontrol::UNIQUE);
    return picker;
}

void SigningSection::updateCoinRows() {
    if (m_coin_rows != nullptr) {
        m_coin_rows->hide();
        m_coin_rows->deleteLater();
        m_coin_rows = nullptr;
    }
    m_coin_column->setVisible(!m_leaves.coins.empty());
    if (m_leaves.coins.empty()) {
        return;
    }
    QHash<QString, uint64_t> amounts;
    for (const auto &coin : host::ask(m_services.blockchain, &backend::IBlockchain::coins)) {
        amounts.insert(coin.outpoint, coin.amount);
    }
    auto keys = keyEntries();
    auto *rows = (new qontrol::Column)
                     ->spacing(resolve(Spacing::S))
                     ->push(new Label(TR("musig-send-coin-paths"), LabelRole::Caption));
    for (const auto &coin : m_leaves.coins) {
        auto outpoint = toQString(coin.outpoint);
        auto *line =
            (new qontrol::Row)
                ->spacing(resolve(Spacing::S))
                ->push(new Label(shortenOutpoint(outpoint), LabelRole::Mono))
                ->pushSpacer()
                ->push(catalog::amountLabel(amounts.value(outpoint), amounts.contains(outpoint)));
        rows->push((new qontrol::Column)
                       ->spacing(resolve(Spacing::XS))
                       ->push(line)
                       ->push(coinPicker(coin, keys)));
    }
    m_coin_rows = rows;
    m_coin_column->push(m_coin_rows);
    m_coin_rows->show();
}

void SigningSection::updateSignState() {
    // Export hands the PSBT out as soon as a transaction is built, whether or not this
    // wallet can sign it: the session's PSBT while one runs, else the built one,
    // restricted to the chosen spend path.
    m_export_btn->setVisible(m_session || m_tx.has_value());
    m_export_btn->setEnabled(m_session ? !m_loading && !m_controller->psbtInFlight().isEmpty()
                                       : m_tx.has_value() && chosenLeaf() != nullptr &&
                                             leavesListed() && !m_exporting);
    if (!m_keys_error.isEmpty()) {
        m_reason_label->setText(m_keys_error);
        m_sign_btn->setEnabled(false);
        return;
    }
    // While a session runs, Sign opens its modal again and Cancel drops it; a finalized
    // transaction is not signed again: Broadcast opens the modal at its Broadcast.
    m_cancel_btn->setVisible(m_session);
    bool finalized = m_session && !m_controller->finalizedTx().isEmpty();
    m_sign_btn->setVisible(!finalized);
    m_broadcast_btn->setVisible(finalized);
    if (m_session) {
        m_sign_btn->setEnabled(!m_loading);
        m_broadcast_btn->setEnabled(!m_loading);
        m_reason_label->setVisible(false);
        return;
    }
    const auto *leaf = chosenLeaf();
    QString reason;
    if (unspentOutpoints().isEmpty()) {
        reason = TR("musig-send-no-coins");
    } else if (!m_tx.has_value()) {
        reason = TR("musig-send-no-payment");
    } else if (!leavesListed()) {
        // Listed in a moment: nothing to say.
        m_sign_btn->setEnabled(false);
        m_reason_label->setVisible(false);
        return;
    } else if (!m_leaves.is_ok) {
        reason = toQString(m_leaves.error);
    } else if (leaf == nullptr) {
        reason = TR("musig-send-no-path");
    } else if (anyLeaf([this](const MusigSpendLeaf &path) { return !canPick(path); })) {
        reason = TR("musig-send-path-locked");
    }
    m_sign_btn->setEnabled(reason.isEmpty());
    if (reason.isEmpty() && (anyLeaf([](const MusigSpendLeaf &path) { return !path.spendable; }) ||
                             spendsLockedCoin(*m_tx))) {
        reason = TR("musig-send-sign-early");
    }
    m_reason_label->setText(reason);
    m_reason_label->setVisible(!reason.isEmpty());
}

void SigningSection::openSignModal() {
    m_sent = false;
    // Returns once the modal has closed; onSent() sets m_sent meanwhile.
    auto *modal = new SignModal(m_controller, m_services.blockchain, pathTitle());
    connect(modal, &SignModal::sent, this, &SigningSection::onSent, qontrol::UNIQUE);
    AppController::execModal(modal);
    if (!m_sent) {
        return;
    }
    closeSession();
    // The next payment starts on the default path.
    m_picked_index = -1;
    m_leaf_index = -1;
    m_coin_picks.clear();
    onCoinsSelected({});
    // Before the modal: Send must not show the payment again behind it.
    emit sent();
    AppController::execModal(new catalog::MessageModal(
        TR("send-sent-title"), TR("send-sent-message"), catalog::MessageModal::Tone::Success));
}

auto SigningSection::unspentOutpoints() const -> QStringList {
    QStringList outpoints;
    for (const auto &coin : host::ask(m_services.blockchain, &backend::IBlockchain::coins)) {
        if (!coin.spent) {
            outpoints.append(coin.outpoint);
        }
    }
    return outpoints;
}

void SigningSection::closeSession() {
    m_session = false;
    m_loading = false;
    m_leaf_combo->setEnabled(true);
    m_coin_column->setEnabled(true);
    emit lockedChanged(false);
    updateSignState();
    // The blocks found while the session ran.
    onChainChanged();
}

// ===== Slots =====

void SigningSection::onCoinsSelected(const QStringList &outpoints) {
    m_outpoints = outpoints;
    m_refill = true;
    listLeaves();
    updateSignState();
}

void SigningSection::onCoinsChanged() {
    // The spend path of a running session never changes.
    if (!m_session) {
        onCoinsSelected(m_outpoints);
    }
}

void SigningSection::onChainChanged() {
    // The spend path of a running session never changes.
    if (m_session) {
        return;
    }
    listLeaves();
}

void SigningSection::onSpendLeavesListed(uint64_t req_id, const MusigSpendLeaves &leaves) {
    if (req_id != m_leaves_req) {
        return;
    }
    m_leaves_req = 0;
    // Other coins were selected meanwhile: theirs are asked for below.
    if (!m_session && m_requested_outpoints == m_outpoints) {
        showLeaves(leaves);
    }
    if (std::exchange(m_list_again, false) && !m_session) {
        listLeaves();
    }
}

void SigningSection::onTransactionError(backend::RequestId request_id, const QString &message) {
    if (request_id == 0) {
        m_finalize_error = message;
    }
}

void SigningSection::onEndpointStateChanged() {
    if (!m_session && !m_leaves.is_ok) {
        onCoinsSelected(m_outpoints);
    }
}

void SigningSection::onSpendLeafPicked(int index) {
    m_picked_index = index;
    selectLeaf(index);
}

void SigningSection::selectLeaf(int index) {
    m_leaf_index = index;
    updateCoinRows();
    updateSignState();
    bool estimates = estimatesFee();
    if (estimates != m_estimates) {
        m_estimates = estimates;
        emit estimateChanged();
    }
}

void SigningSection::onSignClicked() {
    static_cast<void>(keyEntries());
    if (!m_keys_error.isEmpty()) {
        return;
    }
    if (m_session) {
        openSignModal();
        return;
    }
    const auto *leaf = chosenLeaf();
    if (!m_tx.has_value() || leaf == nullptr) {
        return;
    }
    // Its reason, on failure, comes as error() during the call.
    m_finalize_error.clear();
    auto psbt = m_services.transaction->finalize(m_tx.value());
    if (!psbt.has_value()) {
        auto summary = operationFailedSummary();
        onPrepareFailed(m_finalize_error.isEmpty()
                            ? summary
                            : summary + QStringLiteral("\n\n") +
                                  formatBackendErrorDetails(m_finalize_error));
        return;
    }
    // Starts the session: onPrepared() opens the Sign modal.
    m_controller->adoptTransaction(m_tx.value(), *leaf, coinPaths(), *psbt);
}

void SigningSection::onTransactionReady() {
    updateSignState();
}

void SigningSection::onPrepared([[maybe_unused]] const QString &psbt_v2_hex, const QString &txid) {
    m_loading = false;
    m_session = true;
    m_leaf_combo->setEnabled(false);
    m_coin_column->setEnabled(false);
    updateSignState();
    emit lockedChanged(true);
    if (m_controller->saveWarning().isEmpty()) {
        emit saved(txid);
    }
    openSignModal();
}

void SigningSection::onPrepareFailed(const QString &message) {
    closeSession();
    AppController::execModal(new catalog::MessageModal(TR("send-prepare-failed"), message));
}

void SigningSection::onSessionLoading() {
    m_loading = true;
    m_session = true;
    m_leaf_combo->setEnabled(false);
    m_coin_column->setEnabled(false);
    emit lockedChanged(true);
    updateSignState();
}

// The Sign modal shows a failure itself.
void SigningSection::onSent() {
    m_sent = true;
}

void SigningSection::onCancelClicked() {
    m_controller->cancelSigning();
}

void SigningSection::onExportClicked() {
    if (m_session) {
        onTransactionExported(QByteArray::fromHex(m_controller->psbtInFlight().toLatin1()));
        return;
    }
    const auto *leaf = chosenLeaf();
    if (!m_tx.has_value() || leaf == nullptr) {
        return;
    }
    // The built transaction, finalized locally: no signing session starts.
    m_finalize_error.clear();
    auto finalized = m_services.transaction->finalize(m_tx.value());
    if (!finalized.has_value()) {
        onExportFailed(m_finalize_error.isEmpty() ? operationFailedSummary() : m_finalize_error);
        return;
    }
    // onTransactionExported() shows it once restricted to the path, its change registered.
    m_exporting = true;
    updateSignState();
    m_controller->exportTransaction(m_tx.value(), *leaf, coinPaths(), *finalized);
}

void SigningSection::onTransactionExported(const QByteArray &psbt) {
    m_exporting = false;
    updateSignState();
    auto exported = ::export_psbt(account::services::toSlice(psbt));
    if (!exported.is_ok) {
        onExportFailed(toQString(exported.error));
        return;
    }
    AppController::execModal(
        new account::ExportPsbt(toQString(exported.base64), toQString(exported.txid)));
}

void SigningSection::onExportFailed(const QString &message) {
    m_exporting = false;
    updateSignState();
    AppController::execModal(new catalog::MessageModal(TR("common-error"), message));
}

void SigningSection::onSessionCleared() {
    if (m_session) {
        closeSession();
    }
}

void SigningSection::onSavedPsbtRestored(const SavedPsbtEntry &entry) {
    m_session = true;
    m_loading = false;
    m_tx = account::services::fromTemplate(entry.frozen_template);
    m_leaves.is_ok = true;
    m_leaves.leaves.clear();
    m_leaves.leaves.push_back(entry.record.spend);
    m_leaves.coins = pathsOfCoins(entry);
    m_leaf_names = m_controller->pathNames(m_leaves.leaves);
    m_leaf_index = 0;
    {
        // The saved path is authoritative; do not trigger fee estimation on restore.
        QSignalBlocker blocker(m_leaf_combo);
        m_leaf_combo->clear();
        m_leaf_combo->addItem(leafText(entry.record.spend, m_leaf_names.value(0), keyEntries()));
        m_leaf_combo->setCurrentIndex(0);
    }
    m_leaf_combo->setEnabled(false);
    m_coin_column->setEnabled(false);
    updateCoinRows();
    auto *send =
        qobject_cast<account::view::Send *>(m_controller->screen("send").value_or(nullptr));
    if (send != nullptr) {
        QList<backend::Coin> inputs;
        for (const auto &input : entry.inputs) {
            inputs.append({.outpoint = toQString(input.outpoint), .amount = input.value});
        }
        send->restoreTransaction(*m_tx, inputs, toQString(entry.warning));
    }
    emit lockedChanged(true);
    updateSignState();
}

void SigningSection::onLockedPathsSaved([[maybe_unused]] const QString &error) {
    m_refill = true;
    onChainChanged();
}

void SigningSection::onCoinPathsSaved([[maybe_unused]] const QString &error) {
    m_refill = true;
    onChainChanged();
}

void SigningSection::onCoinPathActivated(int index) {
    m_coin_picks.insert(sender()->property(K_OUTPOINT).toString(), index);
    updateSignState();
}

void SigningSection::onSaveWarningChanged(const QString &message) {
    m_save_warning_label->setText(TR("psbt-save-warning").arg(message));
    m_save_warning_label->setVisible(!message.isEmpty());
}

} // namespace musig
