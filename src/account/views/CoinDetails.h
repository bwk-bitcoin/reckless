#pragma once

#include "account/CoinLocks.h"
#include "account/Services.h"
#include "catalog/containers/Modal.h"
#include "interfaces/backend/types.h"

#include <QJsonValue>
#include <QList>
#include <QPointer>
#include <QSet>
#include <QString>
#include <QWidget>

namespace backend {
class IAccountBackend;
class IBlockchain;
class ILabels;
} // namespace backend

namespace catalog {
class LabelCell;
class Notice;
} // namespace catalog

namespace account {

// Opens the details of the coin at `outpoint` over the window, until closed. The caller keeps
// the widget that opened it while it runs.
void showCoinDetails(const Services &services, const QString &outpoint);

// One coin of the account: its amount, status, date and label, each spend path with how long
// it still has to wait, and its transaction one click away. Follows the account while open.
class CoinDetails : public catalog::Modal {
    Q_OBJECT

public:
    CoinDetails(const Services &services, const QString &outpoint);

signals:
    void interactionFinished();

public slots:
    void onAccountChanged();
    void onInteractionFinished();
    void onValueResult(backend::RequestId request_id, const QJsonValue &payload);
    void onValueEvent(const QString &operation, const QJsonValue &payload);
    void onLabelEdited(const QString &label);
    void onLabelSaved(backend::RequestId request_id);
    void onLabelError(backend::RequestId request_id, const QString &message);
    void onViewTransactionClicked();

protected:
    void init();
    void doConnect();
    void view();
    void showDetails();
    [[nodiscard]] auto summary() -> QWidget *;
    [[nodiscard]] auto pathsSection() const -> QWidget *;
    [[nodiscard]] static auto pathRow(const PathLock &path) -> QWidget *;
    // Reads the coin, its transaction and the tip as the account knows them now.
    void read();
    void requestLocks();
    // Asks a connected server for the tip the confirmations count from, when none is known.
    void requestTip();
    void applyLocks(const QJsonValue &answer);
    // Lays the details out again, or once the label being edited is done.
    void refresh();
    void showLabelResult(const QString &error);
    [[nodiscard]] auto txid() const -> QString;

private:
    Services m_services;
    QPointer<backend::IAccountBackend> m_account;
    QPointer<backend::IBlockchain> m_blockchain;
    QPointer<backend::ILabels> m_labels;
    QString m_outpoint;
    backend::Coin m_coin;
    // "unknown" status while the history does not hold it.
    backend::Transaction m_transaction;
    quint32 m_tip = 0;
    QList<PathLock> m_paths;
    backend::RequestId m_locks_request = 0;
    bool m_stale = false;
    QSet<backend::RequestId> m_label_requests;
    QString m_label_error;

    QWidget *m_details = nullptr;
    QPointer<catalog::LabelCell> m_label_cell;
    catalog::Notice *m_notice = nullptr;
};

} // namespace account
