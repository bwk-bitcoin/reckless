// The shared account views over the built-in service adapters of a scripted account: what
// the account answers, and when, is the test's. Covers reads by polling and by notification
// around a funds read that answers later, coin selection answered inline, later and stale,
// independent templates of two Send views, a label kept in RAM when its save fails, a label
// being edited kept through a funds change, the broadcast outcomes the SP signing step
// shows, Send's fee row at the narrowest column and the Multikey step of a finalized
// transaction. The dashboard fit mode hosts the account pages in the real window at its
// narrowest and checks that nothing clips on the right.

#include <QApplication>
#include <QByteArray>
#include <QClipboard>
#include <QCoreApplication>
#include <QDebug>
#include <QDialog>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QImage>
#include <QJsonArray>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QList>
#include <QLocale>
#include <QPointer>
#include <QRect>
#include <QScrollArea>
#include <QScrollBar>
#include <QString>
#include <QStringList>
#include <QThread>
#include <QTimer>
#include <Qontrol>
#include <algorithm>
#include <common.h>
#include <initializer_list>
#include <memory>
#include <optional>
#include <utility>

#define private public
#define protected public
#include "MainWindow.h"
#include "account/AccountShell.h"
#include "account/CoinLocks.h"
#include "account/Labels.h"
#include "account/SendSigning.h"
#include "account/Services.h"
#include "account/services/ServiceAdapters.h"
#include "account/services/ServiceContext.h"
#include "account/views/CoinDetails.h"
#include "account/views/Coins.h"
#include "account/views/History.h"
#include "account/views/Receive.h"
#include "account/views/Send.h"
#include "account/views/Settings.h"
#include "account/views/TransactionDetails.h"
#include "catalog/Button.h"
#include "catalog/CopyButton.h"
#include "catalog/Variants.h"
#include "catalog/containers/FoldSection.h"
#include "catalog/display/Label.h"
#include "catalog/display/LockMark.h"
#include "catalog/display/TxIndicators.h"
#include "catalog/feedback/Notice.h"
#include "catalog/form/EndpointRow.h"
#include "catalog/form/LabelCell.h"
#include "catalog/form/ValidatedInput.h"
#include "catalog/format.h"
#include "catalog/inputs/Checkbox.h"
#include "catalog/inputs/ComboBox.h"
#include "catalog/inputs/Input.h"
#include "catalog/inputs/Toggle.h"
#include "catalog/panels/home/CoinsTable.h"
#include "catalog/panels/home/HistoryTable.h"
#include "catalog/panels/receive/AddressRow.h"
#include "catalog/panels/send/TxFlow.h"
#include "host/Host.h"
#include "host/PluginRegistry.h"
#include "i18n/I18nManager.h"
#include "i18n/Tr.h"
#include "interfaces/backend/account.h"
#include "interfaces/backend/blockchain.h"
#include "interfaces/backend/labels.h"
#include "interfaces/backend/settings.h"
#include "interfaces/backend/transaction.h"
#include "interfaces/host.h"
#include "modules/multikey/MusigAccountController.h"
#include "modules/multikey/SigningSection.h"
#include "modules/shared/SavedPsbts.h"
#include "modules/sp/AccountController.h"
#include "modules/sp/SpSigning.h"
#include "theme/Icon.h"
#include "views/DashboardLayout.h"
#undef private
#undef protected

#include "PriceProbe.h"

namespace smoke {
namespace {

constexpr int TIMEOUT_MS = 10000;
constexpr quint64 FEE = 200;
constexpr quint64 COIN_A = 100000;
constexpr quint64 COIN_B = 50000;

const QString TX_A = QString(64, QLatin1Char('a'));
const QString TX_B = QString(64, QLatin1Char('b'));
const QString TX_C = QString(64, QLatin1Char('c'));
const QString OUTPOINT_A = TX_A + QStringLiteral(":0");
const QString OUTPOINT_B = TX_B + QStringLiteral(":1");
const QString RECIPIENT = QStringLiteral("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080");
const QString LABEL_FAILURE = QStringLiteral("Label is not saved: disk full");

void require(bool condition, const char *message) {
    if (!condition) {
        qFatal("account views: %s", message);
    }
}

template <typename Predicate> void waitFor(Predicate done, const char *message) {
    QElapsedTimer timer;
    timer.start();
    while (!done() && timer.elapsed() < TIMEOUT_MS) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
        QThread::msleep(1);
    }
    require(done(), message);
}

// One account, scripted. Funds answer at once unless delayed; a coin selection answers
// at once or once the test answers it; labels save, or stay in RAM with error().
class ViewContext final : public account::ServiceContext {
    Q_OBJECT

public:
    enum class Answer { Inline, Later };

    Funds funds{.coins = {{.outpoint = OUTPOINT_A,
                           .amount = COIN_A,
                           .height = 120,
                           .origin = QStringLiteral("SP"),
                           .spendable = true},
                          {.outpoint = OUTPOINT_B,
                           .amount = COIN_B,
                           .origin = QStringLiteral("SP"),
                           .spendable = true}},
                .balance = {.confirmed = COIN_A,
                            .unconfirmed = COIN_B,
                            .confirmedCount = 1,
                            .unconfirmedCount = 1},
                .history = {{.txid = TX_A,
                             .direction = QStringLiteral("incoming"),
                             .status = QStringLiteral("verified"),
                             .amount = COIN_A,
                             .height = 120,
                             .timestamp = 1700000000},
                            {.txid = TX_B,
                             .direction = QStringLiteral("incoming"),
                             .status = QStringLiteral("unconfirmed"),
                             .amount = COIN_B}}};
    QList<backend::Label> savedLabels;
    bool delayFunds = false;
    int fundsReads = 0;
    Answer selection = Answer::Inline;
    QList<std::pair<backend::RequestId, backend::TransactionTemplate>> selections;
    bool labelPersists = true;
    // finalize() builds nothing, for this reason.
    QString finalizeFailure;
    int tipRequests = 0;
    int capabilityRequests = 0;
    Receiving receiving;
    // What newAddress() hands out, in order: it fails once empty.
    QStringList freshAddresses;
    backend::BroadcastResult broadcastResult;
    QList<QByteArray> broadcasts;
    QString accountDescriptor;
    // What extension::COIN_LOCKS answers.
    QJsonObject locks;

    ViewContext() : ServiceContext(QStringLiteral("views"), nullptr) {
        publishNetwork(backend::Network::Regtest);
    }

    [[nodiscard]] auto descriptor() const -> QString override {
        return accountDescriptor;
    }

    [[nodiscard]] auto coinLocks() const -> QJsonObject override {
        return locks;
    }

    void setLocks(const QJsonObject &answer) {
        locks = answer;
        emit coinLocksChanged();
    }

    // Complete over the given inputs: a MAX output takes what the fixed ones and the fee
    // leave.
    auto craft(const backend::TransactionTemplate &transaction) -> backend::CraftResult override {
        if (transaction.inputs.isEmpty()) {
            return {.transaction = transaction,
                    .completion = {.error = QStringLiteral("No inputs are selected")}};
        }
        quint64 total = 0;
        for (const auto &coin : funds.coins) {
            total += transaction.inputs.contains(coin.outpoint) ? coin.amount : 0;
        }
        auto crafted = transaction;
        quint64 fixed = FEE;
        for (const auto &output : crafted.outputs) {
            fixed += output.maximum ? 0 : output.amount;
        }
        for (auto &output : crafted.outputs) {
            if (output.maximum) {
                output.amount = total > fixed ? total - fixed : 0;
            }
        }
        crafted.fee = FEE;
        return {.transaction = crafted, .completion = {.complete = total >= fixed}};
    }

    auto finalize(const backend::TransactionTemplate &transaction)
        -> std::optional<QByteArray> override {
        if (!finalizeFailure.isEmpty()) {
            emit finalizeFailed(finalizeFailure);
            return std::nullopt;
        }
        return QByteArrayLiteral("psbt:") + transaction.inputs.join(',').toLatin1();
    }

    void setState(const backend::BlockchainState &state) {
        publishState(state);
    }

    void setSettings(const backend::Settings &settings) {
        publishSettings(settings);
    }

    void selectCoins(backend::RequestId token, backend::TransactionTemplate transaction) override {
        selections.append({token, transaction});
        if (selection == Answer::Inline) {
            answerSelection(selections.size() - 1);
        }
    }

    // Selection takes every coin.
    void answerSelection(qsizetype index) {
        auto [token, transaction] = selections.at(index);
        transaction.inputs = {OUTPOINT_A, OUTPOINT_B};
        emit coinsSelected(token, craft(transaction));
    }

    void answerFunds() {
        fundsRead(funds);
    }

    void newAddress(backend::RequestId token, QString kind) override {
        if (freshAddresses.isEmpty()) {
            emit failed(token, unsupported());
            return;
        }
        emit addressCreated(token, {.kind = kind, .address = freshAddresses.takeFirst()});
    }

    // The RAM edit shows first, as a store keeps it when its save fails.
    void setLabel(backend::RequestId token, backend::LabelKey key, QString text) override {
        savedLabels.removeIf([&key](const backend::Label &label) {
            return label.key.kind == key.kind && label.key.id == key.id;
        });
        if (!text.isEmpty()) {
            savedLabels.append({.key = key, .text = text});
        }
        for (auto &coin : funds.coins) {
            if (key.kind == backend::LabelKind::Outpoint && coin.outpoint == key.id) {
                coin.label = text;
            }
        }
        for (auto &tx : funds.history) {
            if (key.kind == backend::LabelKind::Transaction && tx.txid == key.id) {
                tx.label = text;
            }
        }
        onLabelsChanged();
        onFundsChanged();
        if (labelPersists) {
            emit labelSaved(token);
        } else {
            emit failed(token, LABEL_FAILURE);
        }
    }

    void fetchTransactionDetails(backend::RequestId token, [[maybe_unused]] QString txid) override {
        emit failed(token, unsupported());
    }

    void connectAll(backend::RequestId token, [[maybe_unused]] bool start) override {
        emit failed(token, unsupported());
    }

    void setConnected(backend::RequestId token, [[maybe_unused]] QString connection,
                      [[maybe_unused]] bool connected) override {
        emit failed(token, unsupported());
    }

    void refreshTip(backend::RequestId token, [[maybe_unused]] QString connection) override {
        ++tipRequests;
        emit failed(token, unsupported());
    }

    void testEndpoint(backend::RequestId token,
                      [[maybe_unused]] backend::Endpoint endpoint) override {
        emit failed(token, unsupported());
    }

    void saveSettings(backend::RequestId token,
                      [[maybe_unused]] backend::Settings settings) override {
        emit failed(token, unsupported());
    }

    void endpointCapabilities(backend::RequestId token,
                              [[maybe_unused]] QString endpoint) override {
        ++capabilityRequests;
        emit failed(token, unsupported());
    }

    void broadcast(backend::RequestId token, QByteArray transaction) override {
        broadcasts.append(transaction);
        emit broadcastFinished(token, broadcastResult);
    }

protected:
    auto startFundsRead() -> bool override {
        ++fundsReads;
        if (!delayFunds) {
            fundsRead(funds);
        }
        return true;
    }

    auto readLabels() -> std::optional<QList<backend::Label>> override {
        return savedLabels;
    }

    auto startReceivingRead() -> bool override {
        receivingRead(receiving);
        return true;
    }

    static auto unsupported() -> QString {
        return QStringLiteral("Not scripted");
    }
};

// Every service of `context`, as the built-in providers supply them.
class ViewServices {
public:
    explicit ViewServices(ViewContext *context) {
        auto *parent = &m_owner;
        services = {.account = qobject_cast<backend::IAccountBackend *>(
                        account::serviceAdapter(backend::ServiceKind::Account, context, parent)),
                    .blockchain = qobject_cast<backend::IBlockchain *>(
                        account::serviceAdapter(backend::ServiceKind::Blockchain, context, parent)),
                    .transaction = qobject_cast<backend::ITransaction *>(account::serviceAdapter(
                        backend::ServiceKind::Transaction, context, parent)),
                    .labels = qobject_cast<backend::ILabels *>(
                        account::serviceAdapter(backend::ServiceKind::Labels, context, parent)),
                    .settings = qobject_cast<backend::IBackendSettings *>(
                        account::serviceAdapter(backend::ServiceKind::Settings, context, parent))};
    }

    account::Services services;

private:
    QObject m_owner;
};

// The signing step, recording what Send hands it.
class RecordingSigning final : public account::SendSigning {
    Q_OBJECT

public:
    QList<std::optional<backend::TransactionTemplate>> transactions;
    QList<QStringList> outpoints;

    // Send lays it out and owns it from there.
    auto actions() -> QWidget * override {
        return m_actions;
    }

    auto coinsWidget() -> QWidget * override {
        return nullptr;
    }

    void setTransaction(const std::optional<backend::TransactionTemplate> &tx,
                        const QStringList &spent) override {
        transactions.append(tx);
        outpoints.append(spent);
    }

    [[nodiscard]] auto estimatesFee() const -> bool override {
        return true;
    }

private:
    // A Multikey step's buttons, as wide as they are there.
    QWidget *m_actions = (new qontrol::Row)
                             ->spacing(resolve(Spacing::S))
                             ->push(catalog::btnExportPsbt())
                             ->push(catalog::btnSign());
};

class Answers final : public QObject {
    Q_OBJECT

public:
    int coinsChanged = 0;

public slots:

    void onCoinsChanged() {
        ++coinsChanged;
    }
};

// Closes the message modal the signing step shows, keeping its title and texts.
class MessageCatcher final : public QObject {
    Q_OBJECT

public:
    QStringList titles;
    QStringList texts;

public slots:

    void onTimeout() {
        auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
        if (dialog == nullptr) {
            return;
        }
        titles.append(dialog->windowTitle());
        QStringList shown;
        for (auto *label : dialog->findChildren<QLabel *>()) {
            shown.append(label->text());
        }
        texts.append(shown.join(QLatin1Char('\n')));
        dialog->done(QDialog::Accepted);
    }
};

// Closes the transaction details a row opens, keeping its transaction and notes.
class DetailsCatcher final : public QObject {
    Q_OBJECT

public:
    QStringList txids;
    QList<QStringList> notes;

public slots:

    void onTimeout() {
        auto *details =
            qobject_cast<account::TransactionDetails *>(QApplication::activeModalWidget());
        if (details == nullptr) {
            return;
        }
        txids.append(details->m_txid);
        notes.append(details->m_notes);
        details->done(QDialog::Accepted);
    }
};

class SentSpy final : public QObject {
    Q_OBJECT

public:
    int sent = 0;

public slots:

    void onSent() {
        ++sent;
    }
};

// An SP controller with no account: what the signing step needs of it around a broadcast.
class IdleController final : public AccountController {
public:
    IdleController() : AccountController(static_cast<AccountWidget *>(nullptr)) {
    }
};

auto amountInput(account::view::Send &send) -> QLineEdit * {
    for (auto *input : send.findChildren<catalog::Input *>()) {
        if (input->placeholderText() == TR("send-placeholder-amount")) {
            return input;
        }
    }
    qFatal("account views: no amount input");
}

auto addressInput(account::view::Send &send) -> QLineEdit * {
    for (auto *input : send.findChildren<catalog::Input *>()) {
        if (input->placeholderText() == TR("send-placeholder-address")) {
            return input;
        }
    }
    qFatal("account views: no address input");
}

// The recipient's amount Send last handed the signing step, nullopt for no transaction.
auto signedAmount(const RecordingSigning &signing) -> std::optional<quint64> {
    if (signing.transactions.isEmpty() || !signing.transactions.last().has_value()) {
        return std::nullopt;
    }
    return signing.transactions.last()->outputs.first().amount;
}

void pay(account::view::Send &send, const QString &btc) {
    addressInput(send)->setText(RECIPIENT);
    amountInput(send)->setText(btc);
}

// The coins and history reach a polling consumer, a notified one and the views from the
// same read, once it answers; changes during a read are read again after it.
void readsAroundALaterFundsRead() {
    ViewContext context;
    context.delayFunds = true;
    ViewServices view(&context);
    Answers answers;
    QObject::connect(view.services.blockchain, &backend::IBlockchain::coinsChanged, &answers,
                     &Answers::onCoinsChanged, qontrol::UNIQUE);
    account::view::Coins coins(view.services);
    account::view::History history(view.services);

    context.onFundsChanged();
    context.onFundsChanged();
    require(context.fundsReads == 1, "one funds read runs at a time");
    require(view.services.blockchain->coins().isEmpty() && coins.m_coins.isEmpty() &&
                history.m_history.isEmpty() && answers.coinsChanged == 0,
            "nothing is published before the read answers");

    context.answerFunds();
    require(context.fundsReads == 2, "a change during the read is read again after it");
    require(view.services.blockchain->coins().size() == 2,
            "a polling consumer reads the answered coins");
    require(answers.coinsChanged == 1, "a notified consumer is told once");
    require(coins.m_coins.size() == 2 && coins.m_coins.first().outpoint == OUTPOINT_B,
            "Coins shows both coins, the unconfirmed one first");
    require(coins.m_dates.value(TX_A) == 1700000000 && !coins.m_dates.contains(TX_B),
            "a coin is dated by its funding transaction");
    require(coins.m_balance.confirmed == COIN_A && coins.m_balance.unconfirmed == COIN_B,
            "Coins shows the balance");
    require(history.m_history.size() == 2 && history.m_history.first().txid == TX_B,
            "History shows both transactions, the unconfirmed one first");
    context.answerFunds();
    require(answers.coinsChanged == 1, "an unchanged read notifies nothing");
}

// Coin selection answered during the request, later, and stale: only the answer to the
// latest template is shown, and the signing step holds nothing while it waits.
void sendSelection() {
    ViewContext context;
    ViewServices view(&context);
    context.onFundsChanged();
    auto *signing = new RecordingSigning;
    account::view::Send send(view.services, signing);

    pay(send, QStringLiteral("0.0001"));
    require(!context.selections.isEmpty() && context.selections.last().second.inputs.isEmpty(),
            "auto selection asks the account to select, with no input");
    require(send.m_preview.has_value() && signedAmount(*signing) == 10000,
            "an inline answer is shown during the request");
    require(send.m_preview->transaction.inputs == QStringList({OUTPOINT_A, OUTPOINT_B}) &&
                send.m_preview->transaction.fee == FEE &&
                send.m_preview->amounts.change == COIN_A + COIN_B - 10000 - FEE,
            "the preview is the crafted transaction, with its fee and change");
    require(send.m_auto_selected_outpoints == QStringList({OUTPOINT_A, OUTPOINT_B}),
            "the selected coins are marked");

    context.selection = ViewContext::Answer::Later;
    amountInput(send)->setText(QStringLiteral("0.0002"));
    require(!send.m_preview.has_value() && !signedAmount(*signing).has_value(),
            "nothing is signed while the selection is pending");
    require(signing->outpoints.last() == QStringList({OUTPOINT_A, OUTPOINT_B}),
            "the step keeps the coins it had while the selection is pending, and what it "
            "chose for them");
    context.answerSelection(context.selections.size() - 1);
    require(send.m_preview.has_value() && signedAmount(*signing) == 20000,
            "a later answer is shown when it comes");

    amountInput(send)->setText(QStringLiteral("0.0003"));
    amountInput(send)->setText(QStringLiteral("0.0004"));
    auto stale = context.selections.size() - 2;
    context.answerSelection(stale);
    require(!send.m_preview.has_value() && !signedAmount(*signing).has_value(),
            "the answer to an older template is dropped");
    context.answerSelection(stale + 1);
    require(signedAmount(*signing) == 40000, "the answer to the latest template is shown");

    send.m_auto_coin_selection->setChecked(false);
    send.onAutoSelectionToggled();
    auto asked = context.selections.size();
    require(send.m_selected_coins.size() == 2 && signedAmount(*signing) == 40000 &&
                context.selections.size() == asked,
            "coins picked by hand are crafted at once, with no selection");
}

// A template is shown in the order of its payments, with its coins and fee, and stays the
// user's to change.
void sendFilled() {
    ViewContext context;
    ViewServices view(&context);
    context.onFundsChanged();
    auto *signing = new RecordingSigning;
    account::view::Send send(view.services, signing);
    require(!send.hasDraft(), "a new Send holds nothing");

    backend::TransactionTemplate transaction{
        .outputs = {{.address = RECIPIENT, .amount = 10000, .label = QStringLiteral("one")},
                    {.address = RECIPIENT, .amount = 20000, .label = QStringLiteral("two")},
                    {.address = RECIPIENT, .label = QStringLiteral("rest"), .maximum = true}},
        .inputs = {OUTPOINT_A},
        .feeRate = 2.5};
    require(send.refusal(transaction).isEmpty(), "the template can be shown");
    send.fill(transaction);
    require(send.hasDraft() && !send.isLocked(), "it can be changed");
    auto shown = send.txTemplate();
    require(shown.has_value() && shown->outputs.size() == 3 &&
                shown->outputs.at(0).label == QStringLiteral("one") &&
                shown->outputs.at(0).amount == 10000 &&
                shown->outputs.at(1).label == QStringLiteral("two") &&
                shown->outputs.at(1).amount == 20000 && shown->outputs.at(2).maximum,
            "the payments keep their order, label and amount");
    require(shown->inputs == QStringList{OUTPOINT_A} && shown->feeRate == 2.5 && shown->fee == 0,
            "with the coins picked and the fee rate");

    send.fill({.outputs = {{.address = RECIPIENT}}, .fee = 1234});
    require(send.m_outputs.size() == 1 && send.m_auto_coin_selection->isChecked() &&
                !send.m_outputs.first()->amount().has_value() && send.m_parsed_fee.has_value() &&
                send.m_parsed_fee->absolute == 1234,
            "no coin leaves them to the selection, no amount leaves it to enter");
    send.fill({});
    require(send.m_outputs.size() == 1 && !send.hasDraft(), "an empty template is an empty Send");

    transaction.inputs = {OUTPOINT_A, OUTPOINT_A};
    require(!send.refusal(transaction).isEmpty(), "a coin given twice is refused");
    transaction.inputs = {QStringLiteral("unknown:0")};
    require(!send.refusal(transaction).isEmpty(), "a coin the account has not is refused");
    transaction.inputs.clear();
    transaction.outputs.first().maximum = true;
    require(!send.refusal(transaction).isEmpty(), "two outputs taking the maximum are refused");
    transaction.outputs.first().maximum = false;
    transaction.feeRate = -1;
    require(!send.refusal(transaction).isEmpty(), "a negative fee rate is refused");
}

// Two Send views over the same services hold their own templates: answers go to the
// view that asked, in whatever order they come.
void independentTemplates() {
    ViewContext context;
    ViewServices view(&context);
    context.onFundsChanged();
    context.selection = ViewContext::Answer::Later;
    auto *firstSigning = new RecordingSigning;
    auto *secondSigning = new RecordingSigning;
    account::view::Send first(view.services, firstSigning);
    account::view::Send second(view.services, secondSigning);

    pay(first, QStringLiteral("0.0001"));
    pay(second, QStringLiteral("0.0002"));
    auto firstAsk = context.selections.size() - 2;
    require(context.selections.at(firstAsk).first != context.selections.at(firstAsk + 1).first,
            "each view asks with its own request");
    context.answerSelection(firstAsk + 1);
    require(signedAmount(*secondSigning) == 20000 && !signedAmount(*firstSigning).has_value(),
            "the second view's answer reaches only the second view");
    context.answerSelection(firstAsk);
    require(signedAmount(*firstSigning) == 10000 && signedAmount(*secondSigning) == 20000,
            "the first view's later answer reaches only the first view");
}

// A label kept in RAM when its save fails shows in the row, with the failure above it.
void labelFailureShown() {
    ViewContext context;
    ViewServices view(&context);
    context.onFundsChanged();
    account::view::Coins coins(view.services);

    context.labelPersists = false;
    coins.onCoinLabelEdited(OUTPOINT_A, QStringLiteral("rent"));
    require(view.services.labels->label({.kind = backend::LabelKind::Outpoint, .id = OUTPOINT_A}) ==
                QStringLiteral("rent"),
            "the RAM edit is published");
    auto shown = std::ranges::find_if(
        coins.m_coins, [](const backend::Coin &coin) { return coin.outpoint == OUTPOINT_A; });
    require(shown != coins.m_coins.end() && shown->label == QStringLiteral("rent"),
            "the row shows the label kept in RAM");
    require(coins.m_notice->isVisibleTo(&coins) && coins.m_label_error == LABEL_FAILURE,
            "the failed save is shown, not reported saved");

    context.labelPersists = true;
    coins.onCoinLabelEdited(OUTPOINT_A, QStringLiteral("rent"));
    require(!coins.m_notice->isVisibleTo(&coins) && coins.m_label_error.isEmpty(),
            "a save that goes through clears the failure");
}

// A primary path, then one timelocked path of 10 blocks per entry of `blocks`: what each
// still waits for on COIN_A, nullopt when not known. COIN_B, unconfirmed, knows none.
auto locksAnswer(const QList<std::optional<int>> &blocks) -> QJsonObject {
    QJsonArray paths{QJsonObject{{"name", "Primary"},
                                 {"signers", QJsonArray{"Alice", "Bob"}},
                                 {"threshold", 2},
                                 {"relative", 0},
                                 {"absolute", 0}}};
    QJsonArray confirmed{QJsonObject{{"timelocked", false}, {"blocks", 0}}};
    QJsonArray unconfirmed = confirmed;
    for (const auto &left : blocks) {
        paths.append(QJsonObject{{"name", "Recovery"},
                                 {"signers", QJsonArray{"Alice", "Bob", "Carol"}},
                                 {"threshold", 2},
                                 {"relative", 10},
                                 {"absolute", 0}});
        QJsonObject lock{{"timelocked", true}};
        unconfirmed.append(lock);
        if (left.has_value()) {
            lock.insert("blocks", *left);
        }
        confirmed.append(lock);
    }
    return {{"paths", paths},
            {"coins", QJsonObject{{OUTPOINT_A, confirmed}, {OUTPOINT_B, unconfirmed}}}};
}

auto shownTexts(const QWidget &widget) -> QStringList {
    QStringList texts;
    for (const auto *label : widget.findChildren<QLabel *>()) {
        texts.append(label->text());
    }
    return texts;
}

// The lock a coin's row shows: its count then "open" or "closed", empty for none.
auto shownLock(const account::view::Coins &coins, const QString &outpoint) -> QString {
    waitFor(
        [&coins] {
            return !coins.m_table->m_rebuild_scheduled &&
                   coins.m_table->m_built.size() == coins.m_table->m_rows.size();
        },
        "the rows are laid out");
    for (auto [index, row] : coins.m_table->m_built.asKeyValueRange()) {
        if (coins.m_table->m_rows[index].id == outpoint) {
            auto *mark = row->findChild<catalog::LockMark *>();
            if (mark == nullptr) {
                return {};
            }
            auto labels = mark->findChildren<QLabel *>();
            auto image = labels.last()->pixmap().toImage();
            auto size = labels.last()->pixmap().deviceIndependentSize().toSize();
            bool open = image == icon::lockOpen(IconColor::Secondary).pixmap(size).toImage();
            bool closed = image == icon::lock(IconColor::Secondary).pixmap(size).toImage();
            require(open != closed, "the mark is one lock");
            return (labels.size() > 1 ? labels.first()->text() : QString()) +
                   (open ? QStringLiteral("open") : QStringLiteral("closed"));
        }
    }
    return {};
}

// A coin's row tells how many of its timelocked paths are unlocked, as the account says it.
void coinLocksShown() {
    ViewContext context;
    ViewServices view(&context);
    context.onFundsChanged();
    account::view::Coins coins(view.services);
    coins.show();
    auto columns = coins.m_table->m_columns.size();
    require(shownLock(coins, OUTPOINT_A).isEmpty(), "an account without spend paths has no lock");
    context.setLocks(locksAnswer({}));
    require(shownLock(coins, OUTPOINT_A).isEmpty() && coins.m_table->m_columns.size() == columns,
            "nor has one without a timelocked path, nor the column of the locks");

    struct Case {
        QList<std::optional<int>> blocks;
        const char *lock;
    };

    for (const auto &[blocks, lock] : QList<Case>{{{4}, "closed"},
                                                  {{0}, "open"},
                                                  {{std::nullopt}, "closed"},
                                                  {{4, 14}, "0/2open"},
                                                  {{0, 14}, "1/2open"},
                                                  {{0, 0}, "2/2open"},
                                                  {{0, 14, std::nullopt}, "1/3open"}}) {
        context.setLocks(locksAnswer(blocks));
        require(shownLock(coins, OUTPOINT_A) == QLatin1String(lock), lock);
    }
    require(coins.m_table->m_columns.size() == columns + 1, "the locks have their column");
    context.setLocks(locksAnswer({14, 4}));
    require(account::nextUnlockText(coins.m_locks.value(OUTPOINT_A)) ==
                QStringLiteral("Unlocks in 4 blocks, less than 1 hour"),
            "the tooltip tells the next unlock");
}

// The wording of a path's lock.
void lockWords() {
    using account::PathLock;
    for (const auto &[path, text] : QList<std::pair<PathLock, QString>>{
             {{.blocks = 0}, "Available now"},
             {{.timelocked = true, .relative = 10, .blocks = 1},
              "Unlocks in 1 block, less than 1 hour"},
             {{.timelocked = true, .relative = 52596, .blocks = 1234},
              QStringLiteral("Unlocks in %1 blocks, about 8 days").arg(QLocale().toString(1234))},
             {{.timelocked = true, .relative = 52596},
              QStringLiteral("Unlocks %1 blocks after the coin confirms")
                  .arg(QLocale().toString(52596))},
             {{.timelocked = true, .absolute = 900000}, "Unlocks from block 900000"},
             {{.timelocked = true, .relative = 10, .absolute = 900000},
              "Unlocks 10 blocks after the coin confirms, not before block 900000"},
             {{.timelocked = true}, "Timelock unknown"}}) {
        require(account::lockText(path) == text, qPrintable(text));
    }
}

// A coin's details list its spend paths, follow the account, and open its transaction.
void coinDetailsShown() {
    ViewContext context;
    ViewServices view(&context);
    context.locks = locksAnswer({4});
    context.onFundsChanged();
    account::CoinDetails details(view.services, OUTPOINT_A);
    auto texts = shownTexts(details);
    require(texts.contains(QStringLiteral("Primary")) &&
                texts.contains(QStringLiteral("Alice + Bob")) &&
                texts.contains(QStringLiteral("Available now")),
            "the primary path is available");
    require(texts.contains(QStringLiteral("2 of 3: Alice, Bob, Carol")) &&
                texts.contains(QStringLiteral("Unlocks in 4 blocks, less than 1 hour")),
            "the recovery path tells the blocks left");

    context.setLocks(locksAnswer({3}));
    require(shownTexts(details).contains(QStringLiteral("Unlocks in 3 blocks, less than 1 hour")),
            "a new block counts down");
    details.m_label_cell->onEditClicked();
    QPointer<catalog::LabelCell> cell = details.m_label_cell;
    context.setLocks(locksAnswer({0}));
    require(cell != nullptr && cell->isEditing(), "a new block keeps the label being edited");
    cell->m_input->setText(QStringLiteral("rent"));
    cell->onEditFinished();
    waitFor([&details] { return shownTexts(details).count(QStringLiteral("Available now")) == 2; },
            "the unlocked path shows once the edit is done");
    require(details.m_label_cell->label() == QStringLiteral("rent"), "with the label saved");

    account::CoinDetails unconfirmed(view.services, OUTPOINT_B);
    require(shownTexts(unconfirmed)
                .contains(QStringLiteral("Unlocks 10 blocks after the coin confirms")),
            "the timelock of an unconfirmed coin has not started");

    DetailsCatcher catcher;
    QTimer timer;
    QObject::connect(&timer, &QTimer::timeout, &catcher, &DetailsCatcher::onTimeout,
                     qontrol::UNIQUE);
    timer.start(20);
    details.onViewTransactionClicked();
    timer.stop();
    require(catcher.txids == QStringList{TX_A}, "the coin's transaction opens");
    require(shownTexts(details).contains(QStringLiteral("Primary")),
            "closing it returns to the coin");

    context.setLocks({});
    require(!shownTexts(details).contains(QStringLiteral("Primary")),
            "an account without spend paths shows the coin alone");
}

// Labels the blockchain service does not report, as one from another provider than the
// labels: Coins and History show them from ILabels, a transaction without one takes its
// coin's.
void labelsFromAnotherProvider() {
    ViewContext context;
    ViewServices view(&context);
    context.onFundsChanged();
    account::view::Coins coins(view.services);
    account::view::History history(view.services);
    auto labelOf = [&history](const QString &txid) {
        auto found = std::ranges::find_if(
            history.m_history, [&txid](const backend::Transaction &tx) { return tx.txid == txid; });
        require(found != history.m_history.end(), "History lists the transaction");
        return found->label;
    };
    context.savedLabels = {
        {.key = {.kind = backend::LabelKind::Outpoint, .id = OUTPOINT_A}, .text = "coin"},
        {.key = {.kind = backend::LabelKind::Transaction, .id = TX_B}, .text = "rent"}};
    context.onLabelsChanged();
    require(view.services.blockchain->history().first().label.isEmpty() &&
                view.services.blockchain->coins().first().label.isEmpty(),
            "the blockchain service reports no label");
    auto coin = std::ranges::find_if(
        coins.m_coins, [](const backend::Coin &entry) { return entry.outpoint == OUTPOINT_A; });
    require(coin != coins.m_coins.end() && coin->label == QStringLiteral("coin"),
            "Coins shows the coin's label");
    require(labelOf(TX_B) == QStringLiteral("rent"), "History shows the transaction's label");
    require(labelOf(TX_A) == QStringLiteral("coin"), "History shows a coin's label without one");
    context.savedLabels.clear();
    context.onLabelsChanged();
    require(labelOf(TX_B).isEmpty(), "a removed label goes from History");
}

// An address's label shows on the output paying it and, through it, on the transaction, in
// the details as well; a label of their own wins.
void addressLabelInherited() {
    ViewContext context;
    ViewServices view(&context);
    context.savedLabels = {
        {.key = {.kind = backend::LabelKind::Address, .id = RECIPIENT}, .text = "invoice"}};
    context.onLabelsChanged();
    auto &labels = *view.services.labels;
    backend::TransactionDetails details;
    details.transaction.txid = TX_A;
    details.outputs = {{.outpoint = OUTPOINT_A, .address = RECIPIENT, .owned = true}};
    auto shown = details;
    account::applyLabels(labels, shown);
    require(shown.outputs.first().label == QStringLiteral("invoice") &&
                shown.transaction.label == QStringLiteral("invoice"),
            "the address's label shows on the output and its transaction");

    context.savedLabels.append(
        {.key = {.kind = backend::LabelKind::Outpoint, .id = OUTPOINT_A}, .text = "coin"});
    context.savedLabels.append(
        {.key = {.kind = backend::LabelKind::Transaction, .id = TX_A}, .text = "rent"});
    context.onLabelsChanged();
    shown = details;
    account::applyLabels(labels, shown);
    require(shown.outputs.first().label == QStringLiteral("coin") &&
                shown.transaction.label == QStringLiteral("rent"),
            "the output's and the transaction's own labels win");
}

// A label being edited in `View` (Coins or History) keeps its row and its text through a
// funds change; the table shows the change and the label once the edit is done.
template <typename View> void labelEditKept(const QString &row_id) {
    const QString typed = QStringLiteral("typed");
    ViewContext context;
    ViewServices view(&context);
    context.onFundsChanged();
    View panel(view.services);
    panel.show();
    waitFor([&panel, &row_id] { return panel.m_table->m_label_cells.value(row_id) != nullptr; },
            "the row has a label cell");
    QPointer table = panel.m_table;
    QPointer<catalog::LabelCell> cell = table->m_label_cells.value(row_id);
    cell->onEditClicked();
    cell->m_input->setText(typed);

    context.funds.coins.append({.outpoint = TX_C + QStringLiteral(":0"),
                                .amount = COIN_B,
                                .origin = QStringLiteral("SP"),
                                .spendable = true});
    context.funds.history.append({.txid = TX_C,
                                  .direction = QStringLiteral("incoming"),
                                  .status = QStringLiteral("unconfirmed"),
                                  .amount = COIN_B});
    context.onFundsChanged();
    require(panel.m_table == table && cell != nullptr && cell->isEditing() &&
                cell->m_input->text() == typed,
            "a funds change keeps the label being edited");

    cell->onEditFinished();
    waitFor([&panel] { return panel.m_table->m_built.size() == 3; },
            "the funds change shows once the edit is done");
    require(panel.m_table == table, "in the same table");
    auto edited = panel.m_table->m_label_cells.value(row_id);
    require(edited != nullptr && edited->label() == typed, "the row shows the label");
}

// The label cell of row `id` of `table`, nullptr without widgets.
auto rowLabel(const catalog::HistoryTable &table, const QString &id) -> catalog::LabelCell * {
    return table.m_label_cells.value(id).data();
}

// A long history has widgets for the rows in view only. A new tip, a label and a new
// transaction change these, in the same table and at the same place.
void longHistory() {
    static constexpr int COUNT = 2000;
    constexpr int MOST_ROWS = 60;
    constexpr quint64 TIP = 5000;
    auto txid = [](int index) { return QStringLiteral("%1").arg(index, 64, 10, QLatin1Char('0')); };
    ViewContext context;
    ViewServices view(&context);
    context.funds.history.clear();
    for (int i = 0; i < COUNT; ++i) {
        context.funds.history.append({.txid = txid(i),
                                      .direction = QStringLiteral("incoming"),
                                      .status = QStringLiteral("verified"),
                                      .amount = COIN_A,
                                      .height = TIP - i,
                                      .timestamp = 1700000000 - i});
    }
    context.onFundsChanged();
    account::view::History history(view.services);
    QCoreApplication::processEvents();
    auto *table = history.m_table.data();
    require(table->m_built.isEmpty(), "a history not shown has no row made");

    history.resize(1100, 800);
    history.show();
    waitFor([table] { return !table->m_built.isEmpty(); }, "the rows in view are made");
    require(table->m_rows.size() == COUNT && table->m_built.size() < MOST_ROWS &&
                table->m_built.contains(0),
            "the first ones, not the whole history");
    require(table->m_body->height() >= COUNT * metric::TABLE_ROW_HEIGHT,
            "the page scrolls over every row");

    auto *page = qobject_cast<QScrollArea *>(table->parentWidget());
    for (auto *widget = table->parentWidget(); page == nullptr && widget != nullptr;
         widget = widget->parentWidget()) {
        page = qobject_cast<QScrollArea *>(widget);
    }
    require(page != nullptr, "the page scrolls");
    auto *bar = page->verticalScrollBar();
    auto *first = rowLabel(*table, txid(0));
    first->onEditClicked();
    first->m_input->setText(QStringLiteral("typed"));
    bar->setValue(bar->maximum());
    require(table->m_built.contains(COUNT - 1) && table->m_built.size() < MOST_ROWS,
            "the last rows are made once scrolled to");
    require(table->m_built.contains(0) && !table->m_built.contains(COUNT / 2) &&
                first->isEditing() && first->m_input->text() == QStringLiteral("typed"),
            "the label being edited stays out of view, no other row does");

    auto place = bar->value();
    auto *last = table->m_built.value(COUNT - 1);
    auto *dots = table->m_dots.value(txid(COUNT - 1)).data();
    auto before = dots->m_confirmations;
    history.updateTip(TIP + 1);
    history.updateTip(TIP + 2);
    require(history.m_table == table && table->m_built.value(COUNT - 1) == last &&
                table->m_dots.value(txid(COUNT - 1)) == dots && bar->value() == place &&
                first->isEditing(),
            "a new tip keeps the table, its rows, its place and the label being edited");
    require(dots->m_confirmations != before, "its confirmations are counted again");

    first->onEditFinished();
    context.funds.history[COUNT - 1].label = QStringLiteral("rent");
    context.onFundsChanged();
    waitFor(
        [table, &txid] {
            auto *cell = rowLabel(*table, txid(COUNT - 1));
            return cell != nullptr && cell->label() == QStringLiteral("rent");
        },
        "a label changes its row");
    context.funds.history.prepend({.txid = TX_C,
                                   .direction = QStringLiteral("incoming"),
                                   .status = QStringLiteral("unconfirmed"),
                                   .amount = COIN_B});
    context.onFundsChanged();
    waitFor([table] { return table->m_built.contains(COUNT); }, "a transaction adds its row");
    require(history.m_table == table && bar->value() == place && table->m_built.size() < MOST_ROWS,
            "in the same table, at the same place");
}

// The SP signing step broadcasts through IBlockchain: only an accepted transaction is shown
// sent, rejected and unknown fates are failures with their error.
void broadcastOutcomes() {
    struct Case {
        backend::BroadcastOutcome outcome;
        bool sent;
    };

    for (auto [outcome, sent] : {Case{backend::BroadcastOutcome::Accepted, true},
                                 Case{backend::BroadcastOutcome::Rejected, false},
                                 Case{backend::BroadcastOutcome::Unknown, false}}) {
        ViewContext context;
        context.broadcastResult = {.txid = TX_A,
                                   .outcome = outcome,
                                   .error = sent ? QString() : QStringLiteral("server said no"),
                                   .warnings = {QStringLiteral("not recorded locally")}};
        ViewServices view(&context);
        IdleController controller;
        SpSigning signing(&controller, view.services);
        SentSpy spy;
        QObject::connect(&signing, &account::SendSigning::sent, &spy, &SentSpy::onSent,
                         qontrol::UNIQUE);
        signing.m_tx_template = backend::TransactionTemplate{.inputs = {OUTPOINT_A}};
        signing.m_signed_tx_hex = QStringLiteral("0200");
        MessageCatcher catcher;
        QTimer timer;
        QObject::connect(&timer, &QTimer::timeout, &catcher, &MessageCatcher::onTimeout,
                         qontrol::UNIQUE);
        timer.start(20);
        signing.onBroadcastClicked();
        waitFor([&catcher] { return !catcher.titles.isEmpty(); }, "the outcome is shown");
        require(context.broadcasts == QList<QByteArray>{QByteArray::fromHex("0200")},
                "the signed transaction is broadcast as its bytes");
        if (sent) {
            require(catcher.titles.first() == TR("send-sent-title") && spy.sent == 1,
                    "an accepted broadcast shows the transaction sent, its warnings aside");
        } else {
            require(catcher.titles.first() == TR("common-error") &&
                        catcher.texts.first().contains(QStringLiteral("server said no")) &&
                        spy.sent == 0,
                    "a rejected or unknown fate is a failure with its error, never sent");
        }
        require(signing.m_signed_tx_hex.isEmpty() && !signing.m_tx_template.has_value(),
                "the step lets go of the transaction either way");
    }
}

// Settings asks the heights and capabilities again when a connection or a saved server
// changes, never on a scan or tip update.
void settingsIgnoresScanUpdates() {
    ViewContext context;
    context.setSettings(
        {.network = backend::Network::Regtest,
         .endpoints = {{.id = QStringLiteral("blindbit"),
                        .name = QStringLiteral("BlindBit"),
                        .url = QStringLiteral("http://127.0.0.1:1")},
                       {.id = QStringLiteral("electrum"), .name = QStringLiteral("Electrum")}}});
    backend::BlockchainState state{
        .scanning = true,
        .progress = {{.id = QStringLiteral("blindbit"), .height = 1, .target = 10}},
        .connections = {{.id = QStringLiteral("blindbit"), .connected = true},
                        {.id = QStringLiteral("electrum")}}};
    context.setState(state);
    ViewServices view(&context);
    account::view::Settings settings(view.services, nullptr);
    settings.show();
    require(settings.row(QStringLiteral("blindbit"))->capabilities &&
                settings.row(QStringLiteral("electrum"))->ssl != nullptr &&
                settings.row(QStringLiteral("blindbit"))->label->text() ==
                    TR("settings-blindbit-address"),
            "the rows take the provider's presentation");
    auto tips = context.tipRequests;
    auto capabilities = context.capabilityRequests;
    require(tips >= 1 && capabilities >= 1, "a shown Settings asks the height and capabilities");

    state.progress.first().height = 2;
    state.tip = 10;
    context.setState(state);
    require(context.tipRequests == tips && context.capabilityRequests == capabilities,
            "a scan or tip update asks nothing again");

    state.connections.first().error = QStringLiteral("lost");
    context.setState(state);
    require(context.tipRequests == tips + 1 && context.capabilityRequests == capabilities + 1,
            "a connection change asks the height and capabilities again");
    settings.hide();
}

// Copy Descriptor puts the account's descriptor on the clipboard, and is hidden for an
// account with none to give.
void settingsCopiesDescriptor() {
    auto descriptor = QStringLiteral("tr(musig(A,B)/<0;1>/*)#checksum");
    ViewContext context;
    context.accountDescriptor = descriptor;
    ViewServices view(&context);
    account::view::Settings settings(view.services, nullptr);
    settings.show();
    require(settings.m_copy_descriptor->isVisible(),
            "an account with a descriptor offers its copy");
    QApplication::clipboard()->clear();
    settings.m_copy_descriptor->click();
    require(QApplication::clipboard()->text() == descriptor,
            "Copy Descriptor puts the account's descriptor on the clipboard");
    settings.hide();

    ViewContext none;
    ViewServices noneView(&none);
    account::view::Settings noDescriptor(noneView.services, nullptr);
    noDescriptor.show();
    require(!noDescriptor.m_copy_descriptor->isVisible(),
            "an account with no descriptor offers no copy");
    noDescriptor.hide();
}

// The kinds' names follow the provider, a language change included; their awaiting
// titles come from its extension.
void receiveFollowsKindNames() {
    ViewContext context;
    context.receiving = {.kinds = {{.id = QStringLiteral("segwit"), .name = QStringLiteral("A")},
                                   {.id = QStringLiteral("taproot"), .name = QStringLiteral("B")}}};
    context.onReceivingChanged();
    ViewServices view(&context);
    account::view::Receive receive(view.services, nullptr);
    require(receive.m_sections.size() == 2 && receive.m_sections.first().fold->m_title == "A",
            "a section is titled by its kind's name");
    require(receive.awaitingTitle(receive.m_sections.first().kind) == TR("receive-awaiting-segwit"),
            "the awaiting title comes from the provider");

    context.receiving.kinds.first().name = QStringLiteral("A2");
    context.onReceivingChanged();
    require(receive.m_sections.first().fold->m_title == "A2", "a renamed kind is shown renamed");
    context.receiving.kinds.first().name = QStringLiteral("A3");
    // The provider names its kinds again in the new language.
    emit i18n::I18nManager::get() -> languageChanged(QStringLiteral("en"), true);
    require(receive.m_sections.first().fold->m_title == "A3",
            "a language change shows the names in the new language");
}

// Receive opened before the account's kinds of address are read shows them once they are.
void receiveShowsKindsReadLate() {
    ViewContext context;
    ViewServices view(&context);
    account::view::Receive receive(view.services, nullptr);
    receive.show();
    require(receive.m_sections.isEmpty(), "no kind of address is known yet");
    context.receiving = {
        .kinds = {{.id = QStringLiteral("taproot"), .name = QStringLiteral("Taproot")}}};
    context.freshAddresses = {RECIPIENT};
    context.onReceivingChanged();
    require(receive.m_sections.size() == 1 && receive.m_sections.first().row->isVisible(),
            "the kind read after the view opened shows in it");
    emit receive.m_sections.first().row->generateRequested();
    require(receive.m_sections.first().row->address() == RECIPIENT, "Generate gives an address");
    receive.hide();
}

// Receive opens without an address, whatever was generated when it was last shown: that
// address is in the list awaiting payment. A reusable address shows at once.
void receiveOpensTheSame() {
    ViewContext context;
    context.receiving = {
        .kinds = {{.id = QStringLiteral("sp"), .name = QStringLiteral("SP"), .reusable = true},
                  {.id = QStringLiteral("taproot"), .name = QStringLiteral("Taproot")}},
        .addresses = {{.kind = QStringLiteral("sp"), .address = QStringLiteral("tsp1q")}}};
    context.freshAddresses = {RECIPIENT};
    context.onReceivingChanged();
    ViewServices view(&context);
    account::view::Receive receive(view.services, nullptr);
    receive.show();
    auto *reusable = receive.m_sections.first().row;
    auto &generated = receive.m_sections.last();
    require(reusable->address() == QStringLiteral("tsp1q") && generated.row->address().isEmpty(),
            "Receive opens on the reusable address and without a generated one");
    emit generated.row->generateRequested();
    require(generated.row->address() == RECIPIENT && generated.history.isEmpty(),
            "Generate shows the address handed out");

    auto saved = [&view] {
        return view.services.labels->label({.kind = backend::LabelKind::Address, .id = RECIPIENT});
    };
    emit generated.row->labelEdited(QStringLiteral("rent"));
    require(saved() == QStringLiteral("rent") && !receive.m_notice->isVisibleTo(&receive),
            "the label of the address shown is saved on the address");
    context.labelPersists = false;
    receive.m_history_section = &generated;
    receive.onHistoryLabelEdited(RECIPIENT, QStringLiteral("invoice"));
    receive.m_history_section = nullptr;
    require(saved() == QStringLiteral("invoice") && receive.m_label_error == LABEL_FAILURE &&
                receive.m_notice->isVisibleTo(&receive),
            "a label edited in the list goes to the address too, its failed save shown");

    receive.hide();
    receive.show();
    require(reusable->address() == QStringLiteral("tsp1q") && generated.row->address().isEmpty(),
            "opened again, Receive shows the same");
    require(generated.history.size() == 1 && generated.history.first().first == RECIPIENT &&
                generated.history.first().second == QStringLiteral("invoice") &&
                generated.row->m_history->isVisibleTo(generated.row),
            "the address generated before is in the list, still reachable");
    receive.hide();
}

// A finalize() failure shows its reason, as a prepare failure did.
void finalizeReasonShown() {
    ViewContext context;
    context.finalizeFailure = QStringLiteral("no change address");
    ViewServices view(&context);
    IdleController controller;
    SpSigning signing(&controller, view.services);
    signing.m_tx = backend::TransactionTemplate{.inputs = {OUTPOINT_A}};
    MessageCatcher catcher;
    QTimer timer;
    QObject::connect(&timer, &QTimer::timeout, &catcher, &MessageCatcher::onTimeout,
                     qontrol::UNIQUE);
    timer.start(20);
    signing.onSignClicked();
    waitFor([&catcher] { return !catcher.titles.isEmpty(); }, "the failure is shown");
    require(catcher.titles.first() == TR("send-prepare-failed") &&
                catcher.texts.first().contains(QStringLiteral("no change address")),
            "the prepare failure says why");
    require(!signing.m_tx_template.has_value(), "nothing is held after a failed prepare");
}

// The fee inputs and the step's buttons of `send` shown now.
auto feeRowItems(account::view::Send &send, account::SendSigning &signing) -> QList<QWidget *> {
    QList<QWidget *> items;
    for (QWidget *item : std::initializer_list<QWidget *>{
             send.m_fee_mode_picker, send.m_fee_tier_picker, send.m_fee_rate_label,
             send.m_fee_toggle, send.m_fee_field, send.m_fee_label, send.m_clear_outputs_btn}) {
        items.append(item);
    }
    for (auto *button : signing.actions()->findChildren<catalog::Button *>()) {
        items.append(button);
    }
    items.removeIf([&send](QWidget *item) { return !item->isVisibleTo(&send); });
    return items;
}

// Send's fee row holds the design's fee inputs (mode, tier, the fee rate under its label)
// and the step's buttons, each at its full width, none over another and all within the
// transaction column: side by side at the narrowest two-column width and stacked at a
// narrow one, with the Smart tier or without. Held by the signing step, the fee inputs are
// gone and no amount shows outside the summary and the flow, the summary has the fee.
void feeRow() {
    ViewContext context;
    ViewServices view(&context);
    context.onFundsChanged();
    auto *signing = new RecordingSigning;
    account::view::Send send(view.services, signing);
    pay(send, QStringLiteral("0.0001"));
    require(send.m_preview.has_value(), "the transaction is built");
    for (int width : {account::view::Send::SPLIT_WIDTH, 800}) {
        for (auto mode : {FeeMode::Manual, FeeMode::Smart}) {
            send.m_fee_mode = mode;
            send.m_fee_tier_picker->setVisible(mode == FeeMode::Smart);
            send.resize(width, 1200);
            send.show();
            waitFor([&send, width] { return send.width() == width; }, "Send takes its width");
            QApplication::processEvents();
            auto *column = send.m_transaction_frame;
            auto items = feeRowItems(send, *signing);
            require(items.size() == (mode == FeeMode::Smart ? 9 : 8),
                    "the fee row shows the fee inputs and the step's buttons");
            QList<QRect> placed;
            for (auto *item : items) {
                QRect at(item->mapTo(column, QPoint(0, 0)), item->size());
                bool overlaps = std::ranges::any_of(
                    placed, [&at](const QRect &other) { return other.intersects(at); });
                if (item->width() < item->sizeHint().width() || overlaps ||
                    !column->rect().contains(at)) {
                    qWarning() << "fee row at" << width << item->metaObject()->className() << at
                               << "hint" << item->sizeHint() << "column" << column->rect();
                }
                require(item->width() >= item->sizeHint().width() && !overlaps &&
                            column->rect().contains(at),
                        "each fee input and button has its full width, over no other, within "
                        "the column");
                placed.append(at);
            }
        }
    }

    emit signing->lockedChanged(true);
    QApplication::processEvents();
    require(feeRowItems(send, *signing).size() == 2,
            "held, the fee inputs and Clear are gone, the step's buttons stay");
    QList<QLabel *> summary{send.m_sending_btc, send.m_fee_btc, send.m_change_btc,
                            send.m_total_btc};
    for (auto *label : send.m_transaction_frame->findChildren<QLabel *>()) {
        bool amount = label->isVisibleTo(&send) && label->text().contains(QStringLiteral("BTC"));
        require(!amount || summary.contains(label) || send.m_flow_card->isAncestorOf(label),
                "held, no amount shows outside the summary and the flow");
    }
    require(send.m_fee_btc->text() == toBitcoin(FEE), "the summary has the fee");
    send.hide();
}

// A Multikey session whose transaction is finalized offers Broadcast where Sign was: the
// transaction is not signed again.
void finalizedBroadcast() {
    ViewContext context;
    ViewServices view(&context);
    // An unloaded controller: no account fixture or device is needed for the step's buttons.
    MusigAccountController controller(QStringLiteral("missing-finalized-smoke-account"), nullptr);
    waitFor([&controller] { return !controller.accountLoading(); },
            "the missing account opening finishes");
    musig::SigningSection signing(&controller, view.services);
    auto *actions = signing.actions();
    actions->show();
    auto shown = [actions](const QString &text) {
        return std::ranges::any_of(
            actions->findChildren<catalog::Button *>(), [actions, &text](catalog::Button *button) {
                return button->isVisibleTo(actions) && button->text() == text;
            });
    };

    signing.m_session = true;
    signing.updateSignState();
    require(shown(TR("btn-sign")) && !shown(TR("common-broadcast")),
            "a session still signing offers Sign");
    controller.m_tx_hex = QStringLiteral("0200");
    emit controller.transactionReady(controller.m_tx_hex);
    require(!shown(TR("btn-sign")) && shown(TR("common-broadcast")) && shown(TR("common-cancel")),
            "a finalized session offers Cancel and Broadcast, no Sign");
    controller.m_tx_hex.clear();
    signing.closeSession();
    require(shown(TR("btn-sign")) && !shown(TR("common-broadcast")),
            "the session gone, Sign is back");
    actions->hide();
}

// A saved PSBT row of the Multikey PSBT list: a draft in two attempts that another
// transaction replaced, so it folds and its status has an info tip.
auto replacedDraft() -> SavedPsbtEntry {
    SavedPsbtEntry entry;
    entry.record.id = "draft";
    entry.record.label = "Old draft";
    entry.record.updated_at = 1700000000;
    entry.txid = rust::String(TX_A.toStdString());
    entry.frozen_template.outputs.push_back(
        Output{.address = rust::String(RECIPIENT.toStdString()), .amount = COIN_A});
    entry.conflicting_txids.push_back(rust::String(TX_C.toStdString()));
    entry.signatures_required = 2;
    entry.signatures_known = true;
    entry.attempts.push_back(SavedPsbtAttemptState{.attempt_id = 1, .active = true});
    entry.attempts.push_back(SavedPsbtAttemptState{.attempt_id = 0});
    return entry;
}

// Whatever `screen` shows ends within its dashboard's viewport, and each widget within its
// parent: nothing is cut on the right, nor squeezed out of a narrower parent.
void requireWithinDashboard(QWidget *screen, const QString &page) {
    auto *dashboard = screen->findChild<DashboardLayout *>();
    require(dashboard != nullptr && dashboard->isVisible(), "the page shows in a dashboard");
    auto *viewport = dashboard->viewport();
    for (auto *child : dashboard->widget()->findChildren<QWidget *>()) {
        if (!child->isVisibleTo(viewport)) {
            continue;
        }
        int right = child->mapTo(viewport, QPoint(child->width(), 0)).x();
        auto *parent = child->parentWidget();
        bool inParent = child->x() >= 0 && child->x() + child->width() <= parent->width();
        if (right > viewport->width() || !inParent) {
            qWarning() << page << child->metaObject()->className() << child->geometry() << "ends at"
                       << right << "in a viewport" << viewport->width() << "wide, its parent"
                       << parent->metaObject()->className() << parent->width() << "wide";
        }
        require(right <= viewport->width(), "nothing in a dashboard is cut on the right");
        require(inParent, "each widget in a dashboard is within its parent");
    }
}

// Each of `widgets` shown has its full width: its text is not cut.
void requireWhole(const QList<QWidget *> &widgets, const QString &page) {
    for (auto *widget : widgets) {
        if (!widget->isVisible()) {
            continue;
        }
        if (widget->width() < widget->sizeHint().width()) {
            qWarning() << page << widget->metaObject()->className() << widget->width() << "wide for"
                       << widget->sizeHint().width();
        }
        require(widget->width() >= widget->sizeHint().width(), "the text reads whole");
    }
}

// The table headers' titles in `screen`.
auto headerTitles(QWidget *screen) -> QList<QWidget *> {
    QList<QWidget *> titles;
    for (auto *header : screen->findChildren<QWidget *>()) {
        if (header->property("class") != QStringLiteral("table-header")) {
            continue;
        }
        for (auto *title : header->findChildren<catalog::Label *>()) {
            if (!title->text().isEmpty()) {
                titles.append(title);
            }
        }
    }
    return titles;
}

// An account's pages in the real window, in `locale`, at the window's minimum width and at
// 980px, a price selected: the Multikey Send with its summary in BTC and fiat, the coin
// selection row and Sign, the SP Send, the saved PSBTs with their rows and Import, History
// and Coins. On each nothing is cut on the right nor squeezed out of its parent; in English
// the amounts, the coin selection, the buttons and the table headers read whole.
void dashboardFit(const char *locale) {
    require(i18n::I18nManager::get()->applyLocale(QString::fromLatin1(locale), false),
            "the locale loads");
    ViewContext context;
    ViewServices view(&context);
    context.onFundsChanged();
    MusigAccountController controller(QStringLiteral("missing-dashboard-fit-account"), nullptr);
    waitFor([&controller] { return !controller.accountLoading(); },
            "the missing account opening finishes");
    IdleController spController;

    MainWindow window;
    auto entries = account::accountMenuEntries();
    entries.insert(entries.size() - 1,
                   {.name = QStringLiteral("psbt"), .label = TR("musig-menu-psbt")});
    account::AccountShell multikey(entries, new QWidget, nullptr);
    account::AccountShell sp(account::accountMenuEntries(), new QWidget, nullptr);
    window.addTab(multikey.widget(), QStringLiteral("Multikey"));
    window.addTab(sp.widget(), QStringLiteral("SP"));
    auto *multikeySend = new account::view::Send(
        view.services, new musig::SigningSection(&controller, view.services));
    multikey.insertPanel(new qontrol::Panel(multikeySend, "send"));
    auto *psbts = new SavedPsbts(&controller, view.services);
    multikey.insertPanel(new qontrol::Panel(psbts, "psbt"));
    multikey.insertPanel(new qontrol::Panel(new account::view::History(view.services), "history"));
    multikey.insertPanel(new qontrol::Panel(new account::view::Coins(view.services), "coins"));
    auto *spSend =
        new account::view::Send(view.services, new SpSigning(&spController, view.services));
    sp.insertPanel(new qontrol::Panel(spSend, "send"));
    pay(*multikeySend, QStringLiteral("0.0001"));
    pay(*spSend, QStringLiteral("0.0001"));
    require(multikeySend->m_preview.has_value() && spSend->m_preview.has_value(),
            "both transactions are built");
    SavedPsbtList list{.is_ok = true};
    list.entries.push_back(replacedDraft());
    psbts->m_unfolded.insert(QStringLiteral("draft"));
    window.show();

    struct Page {
        account::AccountShell *shell;
        const char *panel;
    };

    QList<Page> pages{{.shell = &multikey, .panel = "send"},
                      {.shell = &multikey, .panel = "psbt"},
                      {.shell = &multikey, .panel = "history"},
                      {.shell = &multikey, .panel = "coins"},
                      {.shell = &sp, .panel = "send"}};
    bool english = QString::fromLatin1(locale) == QStringLiteral("en");
    for (int width : {window.minimumWidth(), 980}) {
        for (auto [shell, panel] : pages) {
            window.showTab(shell->widget());
            shell->showPanel(QString::fromLatin1(panel));
            window.resize(width, 900);
            auto *screen = shell->screen(QString::fromLatin1(panel)).value();
            if (screen == psbts) {
                // The rows the missing account's listing would not give.
                psbts->onListed(list);
            }
            // No narrower than its minimum: 980 is below it.
            waitFor([&window,
                     width] { return window.width() == std::max(width, window.minimumWidth()); },
                    "the window takes its width");
            QApplication::processEvents();
            auto page = QStringLiteral("%1 %2 %3 at %4")
                            .arg(QString::fromLatin1(locale), shell == &sp ? "SP" : "Multikey",
                                 QString::fromLatin1(panel))
                            .arg(window.width());
            requireWithinDashboard(screen, page);
            if (!english) {
                continue;
            }
            requireWhole(headerTitles(screen), page);
            if (screen == psbts) {
                require(psbts->m_table->m_rows.size() == 3, "the draft shows with its attempts");
                requireWhole({psbts->m_import_btn, psbts->m_confirmed}, page);
            }
            if (auto *send = qobject_cast<account::view::Send *>(screen); send != nullptr) {
                require(!send->m_sending_btc->text().startsWith(QStringLiteral("--")) &&
                            send->m_sending_fiat->isVisible(),
                        "the summary shows the amount in BTC and fiat");
                QList<QWidget *> whole{
                    send->m_sending_btc,         send->m_sending_fiat,     send->m_fee_btc,
                    send->m_change_btc,          send->m_change_fiat,      send->m_total_btc,
                    send->m_auto_coin_selection, send->m_clear_outputs_btn};
                for (auto *button : send->m_signing->actions()->findChildren<catalog::Button *>()) {
                    whole.append(button);
                }
                requireWhole(whole, page);
            }
        }
    }
}

// A deprecated draft opens the transaction that replaced it, without the draft's warning
// and conflicts; a broadcast entry opens its own transaction with its notes.
void replacingOpensWithoutDraftNotes() {
    ViewContext context;
    ViewServices view(&context);
    MusigAccountController controller(QStringLiteral("missing-replacing-account"), nullptr);
    waitFor([&controller] { return !controller.accountLoading(); },
            "the missing account opening finishes");
    SavedPsbts psbts(&controller, view.services);
    auto draft = replacedDraft();
    draft.warning = "Inputs are spent by another transaction.";
    SavedPsbtEntry sent;
    sent.record.id = "sent";
    sent.record.label = "Sent";
    sent.record.broadcast = true;
    sent.txid = rust::String(TX_B.toStdString());
    sent.warning = "Not seen by the server yet.";
    SavedPsbtList list{.is_ok = true};
    list.entries.push_back(draft);
    list.entries.push_back(sent);
    psbts.onListed(list);

    DetailsCatcher catcher;
    QTimer timer;
    QObject::connect(&timer, &QTimer::timeout, &catcher, &DetailsCatcher::onTimeout,
                     qontrol::UNIQUE);
    timer.start(20);
    psbts.onRowClicked(QStringLiteral("draft"));
    psbts.onRowClicked(QStringLiteral("sent"));
    timer.stop();
    require(catcher.txids == QStringList{TX_C, TX_B}, "each row opens its transaction");
    require(catcher.notes.first().isEmpty(),
            "the replacing transaction opens without the draft's notes");
    require(catcher.notes.last() == QStringList{QStringLiteral("Not seen by the server yet.")},
            "a broadcast entry keeps its notes");
}

} // namespace

void accountViewsSmoke() {
    readsAroundALaterFundsRead();
    sendSelection();
    sendFilled();
    independentTemplates();
    labelFailureShown();
    coinLocksShown();
    lockWords();
    coinDetailsShown();
    labelsFromAnotherProvider();
    addressLabelInherited();
    labelEditKept<account::view::Coins>(OUTPOINT_A);
    labelEditKept<account::view::History>(TX_A);
    longHistory();
    broadcastOutcomes();
    settingsIgnoresScanUpdates();
    settingsCopiesDescriptor();
    receiveFollowsKindNames();
    receiveShowsKindsReadLate();
    receiveOpensTheSame();
    finalizeReasonShown();
    feeRow();
    finalizedBroadcast();
    replacingOpensWithoutDraftNotes();
}

void dashboardFitSmoke() {
    auto *host = Host::get();
    PricePlugin plugin;
    PluginRegistry registry;
    registry.registerBuiltin(&plugin);
    PriceFeed feed;
    PriceInstance instance;
    instance.instanceId = QStringLiteral("dashboard-fit-price");
    instance.provider = &feed;
    host->registerInstance(instance.id(), &instance, &plugin.module);
    host->selectPrice(host->priceSources().first().id, QStringLiteral("USD"));
    for (const char *locale : {"en", "de", "es", "fr", "it", "pt"}) {
        dashboardFit(locale);
    }
    // Once the windows are gone: their launcher follows the instances.
    host->removeInstance(instance.id(), &plugin.module);
    require(i18n::I18nManager::get()->applyLocale(QStringLiteral("en"), false), "English is back");
}

} // namespace smoke

#include "account_views_smoke.moc"
