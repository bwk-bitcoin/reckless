#pragma once

#include <optional>

#include <QComboBox>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QStringList>
#include <QTableWidget>

#include <Qontrol>
#include <common.h>

#include "AccountBackend.h"

namespace hashcover {

class KeyStore;
class SignerFlow;

// The tab of an mr() account: its balance and coins, the SHRINCS keys it waits on, a
// receive address with the keys it commits to, and a spend through the cheapest leaf
// or a chosen backup.
class AccountPage : public qontrol::Screen {
    Q_OBJECT

public:
    AccountPage(AccountBackend *backend, KeyStore *keys);

public slots:
    void onOpened();
    void onFailed(const QString &error);
    void onChanged();
    void onConnectionChanged(bool connected, const QString &detail);
    void onIssuanceChanged();
    void onIssue();
    void onIssuanceDone();
    void onFlowFailed(const QString &error);
    void onSignersChanged();
    void onReceive();
    void onVerify();
    void onVerified(bool verified);
    void onPrepare();
    void onSend();
    void onSent(const QString &txid);
    void onSpendFailed(const QString &error);

protected:
    void init() override;
    void doConnect() override;
    void view() override;
    void changeEvent(QEvent *event) override;

    void updateText();
    void updatePaths();
    void updateSigners();
    // Every signer of `path` the store knows does MuSig2.
    [[nodiscard]] auto musigSigners(const ReviewPath &path) const -> bool;
    void updateCoins();
    void showStatus(const QString &text);

private:
    AccountBackend *m_backend = nullptr;
    KeyStore *m_keys = nullptr;
    SignerFlow *m_flow = nullptr;
    QLabel *m_title = nullptr;
    QLabel *m_balance = nullptr;
    QLabel *m_connection = nullptr;
    QLabel *m_keys_banner = nullptr;
    QPushButton *m_issue_btn = nullptr;
    QLabel *m_receive_title = nullptr;
    QPushButton *m_receive_btn = nullptr;
    QPushButton *m_verify_btn = nullptr;
    // The QR signer that shows the address.
    QComboBox *m_verify_on = nullptr;
    QLabel *m_address = nullptr;
    QLabel *m_address_keys = nullptr;
    QLabel *m_coins_title = nullptr;
    QTableWidget *m_coins = nullptr;
    QLabel *m_send_title = nullptr;
    QLineEdit *m_send_address = nullptr;
    QLineEdit *m_send_amount = nullptr;
    QLabel *m_fee_label = nullptr;
    QLineEdit *m_feerate = nullptr;
    QComboBox *m_path = nullptr;
    QPushButton *m_prepare_btn = nullptr;
    QPushButton *m_send_btn = nullptr;
    QLabel *m_status = nullptr;

    QString m_last_address;
    QString m_last_path;
    // The SHRINCS keys of the last address, which its verification carries.
    QStringList m_last_keys;
    QString m_prepared_psbt;
    QString m_connection_detail;
    bool m_connected = false;
};

} // namespace hashcover
