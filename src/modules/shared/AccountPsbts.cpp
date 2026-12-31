#include "modules/shared/AccountPsbts.h"

#include "account/Spending.h"
#include "account/services/Conversions.h"
#include "modules/shared/SavedPsbtAccount.h"

#include <QByteArray>
#include <QList>
#include <Qontrol>
#include <common.h>

using account::services::toQString;

AccountPsbts::AccountPsbts(SavedPsbtAccount *controller, IAccount *account)
    : QObject(account),
      m_controller(controller),
      m_account(account) {
    connect(controller, &SavedPsbtAccount::psbtsRead, this, &AccountPsbts::onRead, qontrol::UNIQUE);
    connect(controller, &SavedPsbtAccount::psbtSaved, this, &AccountPsbts::onSaved,
            qontrol::UNIQUE);
    connect(controller, &SavedPsbtAccount::psbtChanged, account, &IAccount::psbtChanged,
            qontrol::UNIQUE);
}

void AccountPsbts::list(ReqId req_id) {
    m_requests.insert(req_id);
    m_controller->readPsbts(req_id);
}

void AccountPsbts::add(ReqId req_id, const QString &psbt_v2_hex) {
    m_requests.insert(req_id);
    m_controller->addPsbt(req_id, QByteArray::fromHex(psbt_v2_hex.toLatin1()));
}

void AccountPsbts::merge(ReqId req_id, const QString &psbt_v2_hex) {
    m_requests.insert(req_id);
    m_controller->mergePsbt(req_id, QByteArray::fromHex(psbt_v2_hex.toLatin1()));
}

void AccountPsbts::setTemplate(ReqId req_id, const QString &txid,
                               const backend::TransactionTemplate &tx) {
    if (!account::validTemplate(tx)) {
        emit m_account->error(req_id, QStringLiteral("invalid public enum value"));
        return;
    }
    m_requests.insert(req_id);
    m_controller->setPsbtTemplate(req_id, txid.toLower(), tx);
}

void AccountPsbts::cancel(ReqId req_id) {
    m_requests.remove(req_id);
}

void AccountPsbts::onRead(ReqId req_id, const SavedPsbtList &result) {
    if (!m_requests.remove(req_id)) {
        return;
    }
    if (!result.is_ok) {
        emit m_account->error(req_id, toQString(result.error));
        return;
    }
    QList<plugin::SavedPsbt> psbts;
    psbts.reserve(static_cast<qsizetype>(result.entries.size()));
    for (const auto &entry : result.entries) {
        psbts.append({.txid = toQString(entry.txid),
                      .label = toQString(entry.record.label),
                      .psbtV2Hex = toQString(entry.record.current_psbt_v2_hex),
                      .transaction = account::services::fromTemplate(entry.frozen_template),
                      .finalized = !entry.record.finalized_tx_hex.empty(),
                      .broadcast = entry.record.broadcast});
    }
    emit m_account->savedPsbts(req_id, psbts);
}

void AccountPsbts::onSaved(ReqId req_id, const SavedPsbtImport &result) {
    if (!m_requests.remove(req_id)) {
        return;
    }
    // Taken but not written, it is held until the account saves it again.
    if (!result.is_ok || !result.save_error.empty()) {
        emit m_account->error(req_id, toQString(result.is_ok ? result.save_error : result.error));
        return;
    }
    emit m_account->psbtSaved(req_id, toQString(result.txid));
}
