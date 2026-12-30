#include "account/views/CoinDetails.h"

#include "account/Extensions.h"
#include "account/Labels.h"
#include "account/RequestId.h"
#include "account/Same.h"
#include "account/views/DetailLines.h"
#include "account/views/TransactionDetails.h"
#include "catalog/Button.h"
#include "catalog/Variants.h"
#include "catalog/containers/ModalActions.h"
#include "catalog/containers/ScrollArea.h"
#include "catalog/containers/Section.h"
#include "catalog/containers/SectionHeader.h"
#include "catalog/display/LockMark.h"
#include "catalog/display/ShortValue.h"
#include "catalog/display/TxIndicators.h"
#include "catalog/feedback/Notice.h"
#include "catalog/form/LabelCell.h"
#include "host/PluginGuard.h"
#include "i18n/Tr.h"
#include "interfaces/backend/account.h"
#include "interfaces/backend/blockchain.h"
#include "interfaces/backend/labels.h"
#include "theme/Palette.h"

#include <Qontrol>
#include <common.h>
#include <utility>

namespace account {

using catalog::Label;
using catalog::LabelRole;
using catalog::LabelTone;

void showCoinDetails(const Services &services, const QString &outpoint) {
    qontrol::Controller::execModal(new CoinDetails(services, outpoint));
}

CoinDetails::CoinDetails(const Services &services, const QString &outpoint)
    : m_services(services),
      m_account(services.account),
      m_blockchain(services.blockchain),
      m_labels(services.labels),
      m_outpoint(outpoint) {
    init();
    doConnect();
    view();
    requestLocks();
    requestTip();
}

void CoinDetails::init() {
    m_coin.outpoint = m_outpoint;
    read();
}

void CoinDetails::doConnect() {
    auto *blockchain = m_blockchain.data();
    connect(blockchain, &backend::IBlockchain::coinsChanged, this, &CoinDetails::onAccountChanged,
            qontrol::UNIQUE);
    connect(blockchain, &backend::IBlockchain::historyChanged, this, &CoinDetails::onAccountChanged,
            qontrol::UNIQUE);
    connect(blockchain, &backend::IBlockchain::stateChanged, this, &CoinDetails::onAccountChanged,
            qontrol::UNIQUE);
    connect(m_labels.data(), &backend::ILabels::labelsChanged, this, &CoinDetails::onAccountChanged,
            qontrol::UNIQUE);
    connect(m_labels.data(), &backend::ILabels::saved, this, &CoinDetails::onLabelSaved,
            qontrol::UNIQUE);
    connect(m_labels.data(), &backend::IService::error, this, &CoinDetails::onLabelError,
            qontrol::UNIQUE);
    // A provider without the extension answers error(): the coin shows without spend paths.
    connect(m_account.data(), &backend::IService::valueResult, this, &CoinDetails::onValueResult,
            qontrol::UNIQUE);
    connect(m_account.data(), &backend::IService::valueEvent, this, &CoinDetails::onValueEvent,
            qontrol::UNIQUE);
    // The label's input must return from its event before it can be replaced.
    connect(this, &CoinDetails::interactionFinished, this, &CoinDetails::onInteractionFinished,
            Qt::ConnectionType(Qt::QueuedConnection | Qt::UniqueConnection));
    // The account closing takes its coins with it.
    connect(blockchain, &QObject::destroyed, this, &CoinDetails::reject, qontrol::UNIQUE);
    connect(m_labels.data(), &QObject::destroyed, this, &CoinDetails::reject, qontrol::UNIQUE);
    connect(m_account.data(), &QObject::destroyed, this, &CoinDetails::reject, qontrol::UNIQUE);
}

void CoinDetails::view() {
    setWindowTitle(TR("coin-details-title"));
    setWidth(ModalWidth::L);
    auto *viewTransaction = catalog::btnViewTransaction();
    connect(viewTransaction, &QPushButton::clicked, this, &CoinDetails::onViewTransactionClicked,
            qontrol::UNIQUE);
    auto *actions = new catalog::ModalActions;
    actions->addAction(viewTransaction);
    setFooter(actions);
    showDetails();
}

void CoinDetails::showDetails() {
    m_notice = new catalog::Notice(catalog::Notice::Tone::Error);
    m_notice->setTitle(TR("coins-label-failed"));
    m_notice->setText(m_label_error);
    m_notice->setVisible(!m_label_error.isEmpty());

    auto *column =
        (new qontrol::Column)->spacing(resolve(Spacing::S))->push(m_notice)->push(summary());
    if (!m_paths.isEmpty()) {
        column->push(pathsSection());
    }
    auto *scroll = new catalog::ScrollArea;
    scroll->setFitContent(true);
    scroll->setWidget(column);

    auto *old = m_details;
    m_details = scroll;
    setWideBody(m_details);
    delete old;
}

auto CoinDetails::summary() -> QWidget * {
    auto *dots = new catalog::ConfirmDots(-1);
    auto *statusText = new Label(LabelRole::Body);
    showStatus(m_transaction, m_tip, dots, statusText);
    auto *status = (new qontrol::Row)->spacing(resolve(Spacing::S))->push(dots)->push(statusText);

    m_label_cell = new catalog::LabelCell(m_coin.label);
    m_label_cell->setRetryUnchanged(true);
    connect(m_label_cell.data(), &catalog::LabelCell::edited, this, &CoinDetails::onLabelEdited,
            qontrol::UNIQUE);
    connect(m_label_cell.data(), &catalog::LabelCell::interactionFinished, this,
            &CoinDetails::interactionFinished, qontrol::UNIQUE);

    auto *column = (new qontrol::Column)
                       ->spacing(resolve(Spacing::S))
                       ->push(keyValue(TR("coins-value"), catalog::amountLabel(m_coin.amount)))
                       ->push(keyValue(TR("coins-type"), new Label(m_coin.origin, LabelRole::Body)))
                       ->push(keyValue(TR("tx-details-status"), status));
    if (m_coin.spent) {
        column->push(secondary(TR("coins-spent")));
    }
    return column
        ->push(keyValue(TR("coins-date"),
                        catalog::dateStamp(m_transaction.timestamp.value_or(0), false, false)))
        ->push(keyValue(TR("coins-outpoint"), new catalog::ShortValue(m_outpoint)))
        ->push((new qontrol::Row)
                   ->spacing(resolve(Spacing::M))
                   ->push(secondary(TR("coins-label")))
                   ->push(m_label_cell.data(), 1));
}

auto CoinDetails::pathsSection() const -> QWidget * {
    auto *rows = (new qontrol::Column)->spacing(resolve(Spacing::M));
    for (const auto &path : m_paths) {
        rows->push(pathRow(path));
    }
    auto *section = new catalog::Section(TR("musig-step-paths"));
    section->header()->setCount(QString::number(m_paths.size()));
    section->header()->setDense(true);
    section->setContent(rows);
    return section;
}

auto CoinDetails::pathRow(const PathLock &path) -> QWidget * {
    auto *column = (new qontrol::Column)->spacing(resolve(Spacing::XXS));
    if (!path.name.isEmpty()) {
        auto *name = new Label(path.name, LabelRole::Body);
        name->setWeight(QFont::DemiBold);
        column->push(name);
    }
    auto *signers = secondary(signersText(path));
    signers->setWordWrap(true);

    bool open = path.blocks == 0;
    auto *lock = new Label(lockText(path), LabelRole::Body);
    lock->setTone(open ? LabelTone::Success : LabelTone::Default);
    lock->setWordWrap(true);
    auto *line = (new qontrol::Row)->spacing(resolve(Spacing::XS));
    if (path.timelocked) {
        line->push(new catalog::LockMark(open ? 1 : 0, 1));
    }
    return column->push(signers)->push(line->push(lock, 1));
}

void CoinDetails::read() {
    for (const auto &coin : host::ask(m_blockchain.data(), &backend::IBlockchain::coins)) {
        if (coin.outpoint == m_outpoint) {
            QList<backend::Coin> labelled{coin};
            applyLabels(m_services, labelled);
            m_coin = labelled.first();
        }
    }
    m_transaction = {.txid = txid(), .status = QStringLiteral("unknown"), .height = m_coin.height};
    for (const auto &tx : host::ask(m_blockchain.data(), &backend::IBlockchain::history)) {
        if (tx.txid == txid()) {
            m_transaction = tx;
        }
    }
    m_tip = stateTip(host::ask(m_blockchain.data(), &backend::IBlockchain::state));
}

void CoinDetails::requestLocks() {
    m_locks_request = nextRequestId();
    // The built-in providers answer during the call.
    host::request(m_account.data(), &backend::IAccountBackend::value, m_locks_request,
                  extension::COIN_LOCKS, QJsonValue());
}

void CoinDetails::requestTip() {
    if (m_tip != 0) {
        return;
    }
    for (const auto &connection :
         host::ask(m_blockchain.data(), &backend::IBlockchain::state).connections) {
        if (connection.connected) {
            // Its answer changes the state, which onAccountChanged() reads.
            host::request(m_blockchain.data(), &backend::IBlockchain::refreshTip, nextRequestId(),
                          connection.id);
            return;
        }
    }
}

void CoinDetails::applyLocks(const QJsonValue &answer) {
    auto paths = toCoinLocks(answer).value(m_outpoint);
    if (paths != m_paths) {
        m_paths = std::move(paths);
        refresh();
    }
}

void CoinDetails::refresh() {
    m_stale = m_label_cell != nullptr && m_label_cell->isEditing();
    if (!m_stale) {
        showDetails();
    }
}

void CoinDetails::showLabelResult(const QString &error) {
    m_label_error = error;
    m_notice->setText(m_label_error);
    m_notice->setVisible(!m_label_error.isEmpty());
}

auto CoinDetails::txid() const -> QString {
    return m_outpoint.section(':', 0, 0);
}

// ===== Slots =====

void CoinDetails::onAccountChanged() {
    if (m_blockchain == nullptr || m_labels == nullptr) {
        return;
    }
    auto coin = m_coin;
    auto transaction = m_transaction;
    auto tip = m_tip;
    read();
    if (!same(coin, m_coin) || !same(transaction, m_transaction) || tip != m_tip) {
        refresh();
    }
}

void CoinDetails::onInteractionFinished() {
    if (m_stale) {
        refresh();
    }
}

void CoinDetails::onValueResult(backend::RequestId request_id, const QJsonValue &payload) {
    if (request_id == m_locks_request) {
        applyLocks(payload);
    }
}

void CoinDetails::onValueEvent(const QString &operation, const QJsonValue &payload) {
    if (operation == extension::COIN_LOCKS) {
        applyLocks(payload);
    }
}

void CoinDetails::onLabelEdited(const QString &label) {
    if (m_labels == nullptr) {
        return;
    }
    auto requestId = nextRequestId();
    // Before the request: the answer may come during the call.
    m_label_requests.insert(requestId);
    m_labels->setLabel(requestId, {.kind = backend::LabelKind::Outpoint, .id = m_outpoint}, label);
}

void CoinDetails::onLabelSaved(backend::RequestId request_id) {
    if (m_label_requests.remove(request_id)) {
        showLabelResult({});
    }
}

void CoinDetails::onLabelError(backend::RequestId request_id, const QString &message) {
    if (m_label_requests.remove(request_id)) {
        showLabelResult(message);
    }
}

void CoinDetails::onViewTransactionClicked() {
    if (m_blockchain != nullptr && m_labels != nullptr) {
        showTransactionDetails(m_services, txid());
    }
}

} // namespace account
