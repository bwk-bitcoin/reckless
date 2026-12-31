#include "account/views/ExternalCoins.h"

#include "account/SendSigning.h"
#include "catalog/Button.h"
#include "catalog/SelectRow.h"
#include "catalog/Variants.h"
#include "catalog/containers/ModalActions.h"
#include "catalog/containers/ScrollArea.h"
#include "catalog/display/Label.h"
#include "catalog/display/TxIndicators.h"
#include "catalog/feedback/Notice.h"
#include "catalog/format.h"
#include "catalog/inputs/Checkbox.h"
#include "catalog/inputs/ComboBox.h"
#include "host/PluginGuard.h"
#include "i18n/Tr.h"
#include "interfaces/account.h"
#include "interfaces/backend/account.h"
#include "interfaces/backend/blockchain.h"
#include "interfaces/host.h"
#include "interfaces/instance.h"
#include "theme/Palette.h"
#include "views/utils.h"

#include <QCheckBox>
#include <QComboBox>
#include <QPushButton>
#include <QShowEvent>
#include <QSizePolicy>
#include <Qontrol>
#include <algorithm>
#include <common.h>

namespace account::view {

using catalog::Label;
using catalog::LabelRole;

namespace {

const char *const K_INDEX = "index";
const char *const K_OUTPOINT = "outpoint";

auto isLocked(const plugin::SpendVariant &path) -> bool {
    return path.availability == plugin::SpendAvailability::Immature;
}

// What `path` still waits for, empty for nothing.
auto pathNote(const plugin::SpendVariant &path) -> QString {
    if (isLocked(path)) {
        return TR("external-coin-locked");
    }
    return path.requiredPreimages.isEmpty() ? QString() : TR("external-coin-preimage");
}

// An unknown chain blocks nothing: the network has the last word.
auto usable(const plugin::SpendVariant &path, bool allow_locked) -> bool {
    return (allow_locked || !isLocked(path)) &&
           path.availability != plugin::SpendAvailability::Spent;
}

auto samePath(const plugin::SpendVariant &a, const plugin::SpendVariant &b) -> bool {
    return a.pathId == b.pathId && a.availability == b.availability;
}

} // namespace

// ===== ExternalCoinPicker =====

ExternalCoinPicker::ExternalCoinPicker(const Services &services, IModule *caller,
                                       const QSet<QString> &taken, bool allow_locked)
    : m_services(services),
      m_taken(taken),
      m_allow_locked(allow_locked) {
    setWindowTitle(TR("btn-add-external-coin"));
    setWidth(ModalWidth::M);
    m_actions = new catalog::ModalActions;
    connect(m_actions, &catalog::ModalActions::backClicked, this,
            &ExternalCoinPicker::onBackClicked, qontrol::UNIQUE);
    setFooter(m_actions);
    view();
    requestAccounts(caller);
}

void ExternalCoinPicker::requestAccounts(IModule *caller) {
    for (auto *instance : Host::get()->instances(caller)) {
        auto *account = instance->account();
        if (account == nullptr || !account->implemented()) {
            continue;
        }
        m_sources.append({.account = account});
        connect(account, qOverload<ReqId, QString>(&IAccount::name), this,
                &ExternalCoinPicker::onName, qontrol::UNIQUE);
        connect(account,
                qOverload<ReqId, QList<plugin::Coin>, std::optional<plugin::ChainTip>>(
                    &IAccount::coins),
                this, &ExternalCoinPicker::onCoins, qontrol::UNIQUE);
        connect(account,
                qOverload<ReqId, QList<plugin::WalletRegistration>>(&IAccount::registrations), this,
                &ExternalCoinPicker::onRegistrations, qontrol::UNIQUE);
        connect(account, &QObject::destroyed, this, &ExternalCoinPicker::onAccountDestroyed,
                qontrol::UNIQUE);
    }
    // Once all are listed: an answer may come during the call, and close an account.
    auto sources = m_sources;
    for (const auto &source : sources) {
        if (source.account != nullptr) {
            source.account->name();
        }
        if (source.account != nullptr) {
            source.account->registrations();
        }
        if (source.account != nullptr) {
            source.account->coins();
        }
    }
}

void ExternalCoinPicker::view() {
    if (m_account != nullptr && !m_outpoint.isEmpty() && !coin().has_value()) {
        m_outpoint.clear();
    }
    QString hint;
    QList<QWidget *> rows;
    if (m_account == nullptr) {
        m_outpoint.clear();
        rows = accountRows();
        hint = rows.isEmpty() ? TR("external-coin-none") : TR("external-coin-pick-account");
    } else if (m_outpoint.isEmpty()) {
        rows = coinRows();
        hint = rows.isEmpty() ? TR("external-coin-none") : TR("external-coin-pick-coin");
    } else {
        rows = pathRows();
        hint = TR("external-coin-pick-path");
    }

    auto *text = new Label(hint, LabelRole::Body);
    text->setWordWrap(true);
    auto *list = (new qontrol::Column)->spacing(resolve(Spacing::S));
    for (auto *row : rows) {
        list->push(row);
    }
    auto *scroll = new catalog::ScrollArea;
    scroll->setFitContent(true);
    scroll->setWidget(list);
    auto *page = (new qontrol::Column)->spacing(resolve(Spacing::M))->push(text)->push(scroll);
    m_actions->setBack(m_account == nullptr ? catalog::ModalActions::Back::None
                                            : catalog::ModalActions::Back::Back);
    setWideBody(page);
    // Later: the row clicked is still in its event.
    if (m_page != nullptr) {
        m_page->deleteLater();
    }
    m_page = page;
}

auto ExternalCoinPicker::accountRows() -> QList<QWidget *> {
    QList<QWidget *> rows;
    for (qsizetype i = 0; i < m_sources.size(); ++i) {
        const auto &source = m_sources[i];
        auto coins = coinsOf(source);
        if (source.account == nullptr || coins.isEmpty()) {
            continue;
        }
        quint64 total = 0;
        for (const auto &coin : coins) {
            total += coin.value;
        }
        auto *row = new catalog::SelectRow;
        row->setTitle(source.name);
        row->setSub(coinsCount(static_cast<uint64_t>(coins.size())));
        row->setMeta(toBitcoin(total));
        row->setProperty(K_INDEX, i);
        row->setClickable(true);
        connect(row, &catalog::SelectRow::clicked, this, &ExternalCoinPicker::onAccountClicked,
                qontrol::UNIQUE);
        rows.append(row);
    }
    return rows;
}

auto ExternalCoinPicker::coinRows() -> QList<QWidget *> {
    QList<QWidget *> rows;
    for (const auto &source : m_sources) {
        if (source.account != m_account) {
            continue;
        }
        for (const auto &coin : coinsOf(source)) {
            auto *row = new catalog::SelectRow;
            row->setTitle(toBitcoin(coin.value));
            row->setSub(coin.label.isEmpty() ? shortenOutpoint(coin.outpoint) : coin.label);
            row->setProperty(K_OUTPOINT, coin.outpoint);
            // The path closest to a spend tells what the coin waits for.
            const plugin::SpendVariant *best = nullptr;
            for (const auto &path : coin.variants) {
                if (usable(path, m_allow_locked) && (best == nullptr || pathNote(path).isEmpty())) {
                    best = &path;
                }
            }
            row->setClickable(best != nullptr);
            row->setEnabled(best != nullptr);
            if (coin.variants.isEmpty()) {
                row->setNote(TR("external-coin-no-path"));
            } else {
                row->setNote(best == nullptr ? TR("external-coin-locked") : pathNote(*best));
            }
            connect(row, &catalog::SelectRow::clicked, this, &ExternalCoinPicker::onCoinClicked,
                    qontrol::UNIQUE);
            rows.append(row);
        }
    }
    return rows;
}

auto ExternalCoinPicker::pathRows() -> QList<QWidget *> {
    QList<QWidget *> rows;
    auto chosen = coin();
    if (!chosen.has_value()) {
        return rows;
    }
    for (qsizetype i = 0; i < chosen->variants.size(); ++i) {
        const auto &path = chosen->variants[i];
        auto *row = new catalog::SelectRow;
        row->setTitle(path.display);
        row->setProperty(K_INDEX, i);
        row->setClickable(usable(path, m_allow_locked));
        row->setEnabled(usable(path, m_allow_locked));
        row->setNote(pathNote(path));
        connect(row, &catalog::SelectRow::clicked, this, &ExternalCoinPicker::onPathClicked,
                qontrol::UNIQUE);
        rows.append(row);
    }
    return rows;
}

auto ExternalCoinPicker::coinsOf(const Source &source) const -> QList<plugin::Coin> {
    QSet<QString> own;
    for (const auto &coin : host::ask(m_services.blockchain, &backend::IBlockchain::coins)) {
        own.insert(coin.outpoint);
    }
    auto network = publicNetwork(host::ask(m_services.account, &backend::IAccountBackend::network));
    QList<plugin::Coin> coins;
    for (const auto &coin : source.coins) {
        if (own.contains(coin.outpoint)) {
            return {};
        }
        if (!coin.spent && network == coin.network && !m_taken.contains(coin.outpoint)) {
            coins.append(coin);
        }
    }
    return coins;
}

auto ExternalCoinPicker::coin() const -> std::optional<plugin::Coin> {
    for (const auto &source : m_sources) {
        if (source.account != m_account) {
            continue;
        }
        for (const auto &coin : coinsOf(source)) {
            if (coin.outpoint == m_outpoint) {
                return coin;
            }
        }
    }
    return std::nullopt;
}

auto ExternalCoinPicker::source() -> Source * {
    for (auto &source : m_sources) {
        if (source.account != nullptr && source.account == sender()) {
            return &source;
        }
    }
    return nullptr;
}

void ExternalCoinPicker::pick(const plugin::Coin &coin, const plugin::SpendVariant &path) {
    for (const auto &source : m_sources) {
        if (source.account == nullptr || source.account != m_account) {
            continue;
        }
        emit picked(m_account,
                    {.outpoint = coin.outpoint,
                     .amount = coin.value,
                     .account = source.name,
                     .variant = path,
                     .registrations = source.registrations},
                    coin.variants);
        accept();
        return;
    }
}

// ===== Slots =====

void ExternalCoinPicker::onName([[maybe_unused]] ReqId req_id, const QString &name) {
    if (auto *answering = source(); answering != nullptr) {
        answering->name = name;
        view();
    }
}

void ExternalCoinPicker::onCoins([[maybe_unused]] ReqId req_id, const QList<plugin::Coin> &coins) {
    if (auto *answering = source(); answering != nullptr) {
        answering->coins = coins;
        view();
    }
}

void ExternalCoinPicker::onRegistrations([[maybe_unused]] ReqId req_id,
                                         const QList<plugin::WalletRegistration> &registrations) {
    if (auto *answering = source(); answering != nullptr) {
        answering->registrations = registrations;
    }
}

void ExternalCoinPicker::onAccountDestroyed() {
    view();
}

void ExternalCoinPicker::onAccountClicked() {
    auto index = sender()->property(K_INDEX).toLongLong();
    m_account = m_sources[index].account;
    view();
}

void ExternalCoinPicker::onCoinClicked() {
    m_outpoint = sender()->property(K_OUTPOINT).toString();
    auto chosen = coin();
    if (chosen.has_value() && chosen->variants.size() == 1) {
        pick(*chosen, chosen->variants.first());
        return;
    }
    view();
}

void ExternalCoinPicker::onPathClicked() {
    auto index = sender()->property(K_INDEX).toLongLong();
    auto chosen = coin();
    if (!chosen.has_value() || index >= chosen->variants.size()) {
        view();
        return;
    }
    pick(*chosen, chosen->variants[index]);
}

void ExternalCoinPicker::onBackClicked() {
    if (m_outpoint.isEmpty()) {
        m_account = nullptr;
    }
    m_outpoint.clear();
    view();
}

// ===== ExternalCoins =====

ExternalCoins::ExternalCoins(const Services &services, IModule *caller, const SendSigning *signing)
    : m_services(services),
      m_caller(caller),
      m_signing(signing) {
    m_add_btn = catalog::btnAddExternalCoin();
    m_add_btn->setVisible(m_caller != nullptr);
    connect(m_add_btn, &QPushButton::clicked, this, &ExternalCoins::onAddClicked, qontrol::UNIQUE);
    m_notice = new catalog::Notice(catalog::Notice::Tone::Warning);
    m_notice->setVisible(false);
    m_column = (new qontrol::Column)
                   ->spacing(resolve(Spacing::S))
                   ->push(m_notice)
                   ->push((new qontrol::Row)->push(m_add_btn)->pushSpacer());
    // Keeps its own layout: updateRows() goes on adding to it.
    m_column->into(this);
}

auto ExternalCoins::inputs() const -> QList<backend::ExternalInput> {
    QList<backend::ExternalInput> inputs;
    for (const auto &entry : m_entries) {
        inputs.append(entry.input);
    }
    return inputs;
}

void ExternalCoins::clear() {
    m_entries.clear();
    m_notice->setVisible(false);
    updateRows();
}

void ExternalCoins::restore(const QList<backend::ExternalInput> &inputs) {
    m_entries.clear();
    for (const auto &input : inputs) {
        m_entries.append({.input = input, .paths = {input.variant}});
    }
    m_notice->setVisible(false);
    updateRows();
}

void ExternalCoins::follow(IAccount *account) {
    connect(
        account,
        qOverload<ReqId, QList<plugin::Coin>, std::optional<plugin::ChainTip>>(&IAccount::coins),
        this, &ExternalCoins::onCoins, qontrol::UNIQUE);
}

void ExternalCoins::setLocked(bool locked) {
    bool released = m_locked && !locked;
    m_locked = locked;
    setEnabled(!locked);
    if (!released) {
        return;
    }
    // What changed while locked was left aside.
    QList<QPointer<IAccount>> accounts;
    for (const auto &entry : m_entries) {
        if (entry.account != nullptr && !accounts.contains(entry.account)) {
            accounts.append(entry.account);
        }
    }
    // Any open account may hold a restored coin.
    if (m_caller != nullptr && std::ranges::any_of(m_entries, [](const Entry &entry) {
            return entry.account == nullptr;
        })) {
        for (auto *instance : Host::get()->instances(m_caller)) {
            auto *account = instance->account();
            if (account != nullptr && account->implemented() && !accounts.contains(account)) {
                follow(account);
                accounts.append(account);
            }
        }
    }
    // Once all are listed: an answer may come during the call, and close an account.
    for (const auto &account : accounts) {
        if (account != nullptr) {
            account->coins();
        }
    }
}

void ExternalCoins::updateRows() {
    // Later: the box unticked is still in its event.
    if (m_rows != nullptr) {
        m_rows->hide();
        m_rows->deleteLater();
        m_rows = nullptr;
    }
    if (m_entries.isEmpty()) {
        return;
    }
    auto *rows = (new qontrol::Column)
                     ->spacing(resolve(Spacing::XS))
                     ->push(new Label(TR("external-coins"), LabelRole::Eyebrow));
    for (const auto &entry : m_entries) {
        rows->push(row(entry));
    }
    m_rows = rows;
    m_column->push(m_rows);
    m_rows->show();
}

auto ExternalCoins::row(const Entry &entry) -> QWidget * {
    auto *box = new catalog::Checkbox;
    box->setChecked(true);
    box->setProperty(K_OUTPOINT, entry.input.outpoint);
    connect(box, &QCheckBox::toggled, this, &ExternalCoins::onRowToggled, qontrol::UNIQUE);
    auto *name = new Label(entry.input.account, LabelRole::Body);
    name->setTextFormat(Qt::PlainText);
    auto *line = (new qontrol::Row)
                     ->spacing(resolve(Spacing::S))
                     ->push(box)
                     ->push(name)
                     ->push(new Label(shortenOutpoint(entry.input.outpoint), LabelRole::Mono))
                     ->pushSpacer()
                     ->push(catalog::amountLabel(entry.input.amount));
    if (entry.paths.size() < 2) {
        return line;
    }
    return (new qontrol::Column)
        ->spacing(resolve(Spacing::XS))
        ->push(line)
        ->push(pathPicker(entry));
}

auto ExternalCoins::pathPicker(const Entry &entry) -> catalog::ComboBox * {
    auto *picker = new catalog::ComboBox;
    picker->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    picker->setProperty(K_OUTPOINT, entry.input.outpoint);
    int current = -1;
    for (int i = 0; i < entry.paths.size(); ++i) {
        const auto &path = entry.paths[i];
        auto note = pathNote(path);
        picker->addItem(note.isEmpty() ? path.display
                                       : path.display + QStringLiteral(" · ") + note);
        picker->setItemEnabled(i, usable(path, allowsLocked()));
        if (path.pathId == entry.input.variant.pathId) {
            current = i;
        }
    }
    picker->setCurrentIndex(current);
    connect(picker, &QComboBox::activated, this, &ExternalCoins::onPathActivated, qontrol::UNIQUE);
    return picker;
}

auto ExternalCoins::allowsLocked() const -> bool {
    return m_signing != nullptr && m_signing->allowsLockedPaths();
}

auto ExternalCoins::refreshPaths(const QList<plugin::Coin> &coins) -> bool {
    bool changed = false;
    for (auto &entry : m_entries) {
        if (entry.account == nullptr || entry.account != sender()) {
            continue;
        }
        for (const auto &coin : coins) {
            if (coin.outpoint != entry.input.outpoint ||
                std::ranges::equal(entry.paths, coin.variants, samePath)) {
                continue;
            }
            changed = true;
            entry.paths = coin.variants;
            for (const auto &path : entry.paths) {
                if (path.pathId == entry.input.variant.pathId) {
                    entry.input.variant = path;
                }
            }
        }
    }
    return changed;
}

void ExternalCoins::showEvent(QShowEvent *event) {
    updateRows();
    QWidget::showEvent(event);
}

// ===== Slots =====

void ExternalCoins::onAddClicked() {
    if (m_locked || m_caller == nullptr) {
        return;
    }
    m_notice->setVisible(false);
    QSet<QString> taken;
    for (const auto &entry : m_entries) {
        taken.insert(entry.input.outpoint);
    }
    auto *picker = new ExternalCoinPicker(m_services, m_caller, taken, allowsLocked());
    connect(picker, &ExternalCoinPicker::picked, this, &ExternalCoins::onPicked, qontrol::UNIQUE);
    qontrol::Controller::execModal(picker);
}

void ExternalCoins::onPicked(IAccount *account, const backend::ExternalInput &input,
                             const QList<plugin::SpendVariant> &paths) {
    if (m_locked) {
        return;
    }
    m_entries.append({.account = account, .input = input, .paths = paths});
    follow(account);
    updateRows();
    emit changed();
}

void ExternalCoins::onRowToggled(bool checked) {
    if (checked || m_locked) {
        return;
    }
    auto outpoint = sender()->property(K_OUTPOINT).toString();
    m_entries.removeIf(
        [&outpoint](const Entry &entry) { return entry.input.outpoint == outpoint; });
    updateRows();
    emit changed();
}

void ExternalCoins::onPathActivated(int index) {
    if (m_locked) {
        return;
    }
    auto outpoint = sender()->property(K_OUTPOINT).toString();
    for (auto &entry : m_entries) {
        if (entry.input.outpoint != outpoint) {
            continue;
        }
        if (index < 0 || index >= entry.paths.size() ||
            entry.paths[index].pathId == entry.input.variant.pathId) {
            return;
        }
        entry.input.variant = entry.paths[index];
        emit changed();
        return;
    }
}

void ExternalCoins::onCoins([[maybe_unused]] ReqId req_id, const QList<plugin::Coin> &coins) {
    if (m_locked) {
        return;
    }
    for (auto &entry : m_entries) {
        if (entry.account == nullptr && std::ranges::find(coins, entry.input.outpoint,
                                                          &plugin::Coin::outpoint) != coins.end()) {
            entry.account = qobject_cast<IAccount *>(sender());
        }
    }
    QString account;
    auto gone = m_entries.removeIf([&](const Entry &entry) {
        if (entry.account == nullptr || entry.account != sender()) {
            return false;
        }
        bool unspent = std::ranges::any_of(coins, [&entry](const plugin::Coin &coin) {
            return coin.outpoint == entry.input.outpoint && !coin.spent;
        });
        if (!unspent) {
            account = entry.input.account;
        }
        return !unspent;
    });
    bool moved = refreshPaths(coins);
    if (gone == 0) {
        if (moved) {
            updateRows();
            emit changed();
        }
        return;
    }
    m_notice->setText(TR("external-coin-gone").arg(account));
    m_notice->setVisible(true);
    updateRows();
    emit changed();
}

} // namespace account::view
