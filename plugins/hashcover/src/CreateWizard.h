#pragma once

#include <optional>

#include <QCheckBox>
#include <QComboBox>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QList>
#include <QMap>
#include <QPushButton>
#include <QSpinBox>

#include <Qontrol>
#include <common.h>

#include <QPointer>

#include "AccountBackend.h"

namespace hashcover {

class KeyStore;
class PluginStorage;
class QrExchange;

// The mr() account creator: the network and its Electrum server, the plugin's signers
// (a QR signer added by scanning its key, a hot key generated or imported), the keys of
// the primary path and its threshold, an optional recovery key behind a relative
// timelock, then the review of the policy and its backup leaves, then the account
// saved. Nothing is registered on a device: each request carries the descriptor.
class CreateWizard : public qontrol::Screen {
    Q_OBJECT

public:
    CreateWizard(PluginStorage *storage, KeyStore *keys);

signals:
    void accountCreated(QByteArray config);

public slots:
    void onNetworkChanged();
    void onKeyToggled();
    void onReview();
    void onCreate();
    void onCancel();
    void onAddQr();
    void onQrAnswered(const QByteArray &payload);
    void onNewHot();
    void onImportHot();
    void loadKeys();
    void onStorageDone(quint64 id, const QString &error, const QJsonObject &answer);

protected:
    void init() override;
    void doConnect() override;
    void view() override;
    void changeEvent(QEvent *event) override;

    void updateText();
    void addHot(const QString &mnemonic);
    [[nodiscard]] auto network() const -> plugin::Network;
    [[nodiscard]] auto chosenKeys() const -> QStringList;
    [[nodiscard]] auto recoveryKey() const -> QString;
    void compile();
    void showReview(const PolicyResult &result);
    void fail(const QString &message);
    void finish(bool accepted);

private:
    PluginStorage *m_storage = nullptr;
    KeyStore *m_keys = nullptr;
    rust::Box<QrSession> m_session;
    QPointer<QrExchange> m_exchange;
    QLabel *m_title = nullptr;
    QLabel *m_intro = nullptr;
    QLineEdit *m_name = nullptr;
    QComboBox *m_network = nullptr;
    QLineEdit *m_electrum = nullptr;
    QLabel *m_keys_label = nullptr;
    qontrol::Column *m_keys_column = nullptr;
    QPushButton *m_add_qr_btn = nullptr;
    QPushButton *m_new_hot_btn = nullptr;
    QPushButton *m_import_hot_btn = nullptr;
    QList<QCheckBox *> m_key_boxes;
    QLabel *m_threshold_label = nullptr;
    QSpinBox *m_threshold = nullptr;
    QCheckBox *m_recovery = nullptr;
    QComboBox *m_recovery_key = nullptr;
    QLabel *m_recovery_blocks_label = nullptr;
    QSpinBox *m_recovery_blocks = nullptr;
    QLabel *m_review = nullptr;
    QLabel *m_error = nullptr;
    QPushButton *m_review_btn = nullptr;
    QPushButton *m_create_btn = nullptr;
    QPushButton *m_cancel_btn = nullptr;

    QMap<QString, QString> m_xpubs;
    QMap<QString, QString> m_aliases;
    QString m_descriptor;
    QString m_id;
    QByteArray m_config;
    QList<quint64> m_writes;
};

} // namespace hashcover
