#include "modules/shared/AccountTransactions.h"

#include "account/services/Conversions.h"
#include "i18n/Tr.h"

#include <QHash>
#include <QThread>
#include <common.h>

namespace {

// Transactions read by one worker: closing the account waits for it.
constexpr qsizetype BATCH = 25;

using Texts = QHash<std::pair<backend::LabelKind, QString>, QString>;

auto publicIos(const QList<backend::TransactionIo> &ios, const Texts &texts)
    -> QList<plugin::TransactionIo> {
    QList<plugin::TransactionIo> out;
    out.reserve(ios.size());
    for (const auto &io : ios) {
        out.append({.outpoint = io.outpoint,
                    .amount = io.amount,
                    .address = io.address,
                    .label = io.label.isEmpty()
                                 ? texts.value({backend::LabelKind::Outpoint, io.outpoint})
                                 : io.label,
                    .addressLabel = texts.value({backend::LabelKind::Address, io.address})});
    }
    return out;
}

} // namespace

auto publicDetails(const backend::TransactionDetails &details, const QList<backend::Label> &labels)
    -> plugin::TransactionDetails {
    Texts texts;
    for (const auto &label : labels) {
        texts.insert({label.key.kind, label.key.id}, label.text);
    }
    const auto &transaction = details.transaction;
    return {.txid = transaction.txid,
            .height = transaction.height,
            .timestamp = transaction.timestamp,
            .fee = transaction.fee,
            .label = transaction.label.isEmpty()
                         ? texts.value({backend::LabelKind::Transaction, transaction.txid})
                         : transaction.label,
            .inputs = publicIos(details.inputs, texts),
            .outputs = publicIos(details.outputs, texts)};
}

void AccountTransactions::fetch(ReqId req_id, const QString &txid) {
    m_wanted.append({.req_id = req_id, .txid = txid});
    readNext();
}

void AccountTransactions::list(ReqId req_id) {
    m_listing.append(req_id);
    readNext();
}

void AccountTransactions::cancel(ReqId req_id) {
    m_listing.removeAll(req_id);
    m_wanted.removeIf([req_id](const Wanted &wanted) { return wanted.req_id == req_id; });
}

void AccountTransactions::readNext() {
    if (m_answer != nullptr || (m_wanted.isEmpty() && m_listing.isEmpty())) {
        return;
    }
    auto source = m_controller == nullptr ? std::nullopt : m_source();
    if (!source.has_value()) {
        refuse();
        return;
    }
    m_listed = std::exchange(m_listing, {});
    m_reading = m_wanted.first(qMin(BATCH, m_wanted.size()));
    m_wanted.remove(0, m_reading.size());
    rust::Vec<rust::String> txids;
    for (const auto &wanted : m_reading) {
        txids.push_back(rust::String(wanted.txid.toStdString()));
    }
    m_answer = std::make_shared<Answer>();
    auto *worker = QThread::create([answer = m_answer, source = *source, txids = std::move(txids),
                                    listed = !m_listed.isEmpty()]() mutable {
        if (listed) {
            answer->txids = source.txids();
        }
        if (!txids.empty()) {
            answer->details = source.details(std::move(txids));
        }
    });
    connect(worker, &QThread::finished, this, &AccountTransactions::onWorkerFinished,
            qontrol::UNIQUE);
    m_controller->startWorker(worker);
}

void AccountTransactions::refuse() {
    // Taken first: an answer may bring another request.
    auto refused = std::exchange(m_listing, {});
    for (const auto &wanted : std::exchange(m_wanted, {})) {
        refused.append(wanted.req_id);
    }
    QPointer<AccountTransactions> guard(this);
    for (auto reqId : refused) {
        emit m_account->error(reqId, TR("account-busy"));
        if (guard == nullptr) {
            return;
        }
    }
}

void AccountTransactions::onWorkerFinished() {
    // Taken first: an answer may bring another request, or close the account.
    auto answer = std::exchange(m_answer, nullptr);
    auto listed = std::exchange(m_listed, {});
    auto reading = std::exchange(m_reading, {});
    auto labels = m_services == nullptr ? QList<backend::Label>() : m_services->labels();
    QPointer<AccountTransactions> guard(this);
    for (auto reqId : listed) {
        if (answer->txids->is_ok) {
            emit m_account->transactionIds(reqId,
                                           account::services::toQStrings(answer->txids->txids));
        } else {
            emit m_account->error(reqId, account::services::toQString(answer->txids->error));
        }
        if (guard == nullptr) {
            return;
        }
    }
    for (qsizetype i = 0; i < reading.size(); ++i) {
        const auto &details = answer->details[static_cast<std::size_t>(i)];
        if (details.is_ok) {
            emit m_account->transaction(
                reading[i].req_id, publicDetails(account::services::toDetails(details), labels));
        } else {
            emit m_account->error(reading[i].req_id, account::services::toQString(details.error));
        }
        if (guard == nullptr) {
            return;
        }
    }
    readNext();
}
