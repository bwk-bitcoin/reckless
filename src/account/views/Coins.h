#pragma once

#include "account/CoinLocks.h"
#include "account/Services.h"
#include "interfaces/backend/types.h"

#include <QEvent>
#include <QHash>
#include <QJsonValue>
#include <QList>
#include <QPointer>
#include <QSet>
#include <QString>
#include <QWidget>
#include <Qontrol>

class QResizeEvent;

namespace catalog {
class BalanceHeader;
class CoinsTable;
class Notice;
} // namespace catalog

namespace account::view {

// The unspent coins, with their timelocks, and the balance, read from the account whenever
// it reports a change.
class Coins : public qontrol::Screen {
    Q_OBJECT

public:
    explicit Coins(const Services &services);

signals:
    void interactionFinished();

public slots:
    void onInteractionFinished();
    void onFundsChanged();
    void onLabelSaved(backend::RequestId request_id);
    void onLabelError(backend::RequestId request_id, const QString &message);
    void onRowClicked(const QString &outpoint);
    void onValueResult(backend::RequestId request_id, const QJsonValue &payload);
    void onValueEvent(const QString &operation, const QJsonValue &payload);
    void onCoinLabelEdited(const QString &outpoint, const QString &label);

protected:
    void init() override;
    void doConnect() override;
    void view() override;
    void changeEvent(QEvent *event) override;
    void resizeEvent(QResizeEvent *event) override;
    // The unspent coins, unconfirmed ones first.
    [[nodiscard]] auto readCoins() const -> QList<backend::Coin>;
    // The date of each funding transaction the history knows, by txid.
    [[nodiscard]] auto readDates() const -> QHash<QString, quint64>;
    // Shows what changed, or once the open details or the label being edited are done:
    // either still holds a widget of the rows.
    void refresh();
    // The balance and the coins, in the widgets of view().
    void showFunds();
    // Whether a coin has a timelock to show.
    [[nodiscard]] auto hasLocks() const -> bool;
    [[nodiscard]] auto isBusy() const -> bool;
    void showLabelResult(const QString &error);
    // Asks the account how long the coins' spend paths still have to wait.
    void requestLocks();
    void applyLocks(const QJsonValue &answer);

private:
    Services m_services;
    backend::Balance m_balance;
    QList<backend::Coin> m_coins;
    QHash<QString, quint64> m_dates;
    CoinLocks m_locks;
    backend::RequestId m_locks_request = 0;
    bool m_compact = false;
    bool m_stale = false;
    // The widgets of view() are to be made again: another language, or dates compact or not.
    bool m_outdated = false;
    bool m_details_open = false;
    QSet<backend::RequestId> m_label_requests;
    QString m_label_error;
    QWidget *m_main_widget = nullptr;
    QPointer<catalog::BalanceHeader> m_balance_header;
    QPointer<catalog::CoinsTable> m_table;
    QPointer<catalog::Notice> m_notice;
};

} // namespace account::view
