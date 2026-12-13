#pragma once

#include <optional>

#include <QJsonObject>
#include <QList>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QTimer>

#include "Common.h"

class QThread;

namespace hashcover {

class PluginStorage;

// What config.json of an account holds.
struct AccountRecord {
    QString id;
    QString name;
    plugin::Network network = plugin::Network::Bitcoin;
    QString descriptor;
    QString electrum;
};

auto recordToJson(const AccountRecord &record) -> QByteArray;
auto recordFromJson(const QByteArray &data) -> std::optional<AccountRecord>;

// An open mr() account: its Rust account and its stores in the plugin storage. Its
// signers are the plugin's own (SignerFlow). GUI thread; the Rust calls that reach the
// network run on a worker.
class AccountBackend : public QObject {
    Q_OBJECT

public:
    AccountBackend(AccountRecord record, PluginStorage *storage);
    ~AccountBackend() override;

    [[nodiscard]] auto record() const -> const AccountRecord &;
    [[nodiscard]] auto isOpen() const -> bool;
    [[nodiscard]] auto balance() const -> Balance;
    [[nodiscard]] auto coins() const -> QList<CoinRow>;
    [[nodiscard]] auto spendPaths() const -> QList<ReviewPath>;
    [[nodiscard]] auto pendingIssuances() const -> QList<ShrincsRequest>;

    // Reads the account's store files, then opens it: opened() or failed().
    void open();
    // Merges the SHRINCS keys, hex, a signer issued for `request`, possibly a prefix of
    // its range. Empty on success.
    auto acceptShrincsKeys(const ShrincsRequest &request, const QStringList &keys) -> QString;
    auto newReceiveAddress() -> ReceiveAddress;
    auto prepareSpend(const QString &address, quint64 amount, quint64 feerate_msat, int path)
        -> Spend;
    // Finalizes and broadcasts the signed `psbt`: sent() or spendFailed().
    void finalizeAndSend(const QString &psbt);
    // Stops the account and writes its last changes: closed().
    void close();

signals:
    void opened();
    void failed(QString error);
    void changed();
    void connectionChanged(bool connected, QString detail);
    void issuanceChanged();
    void sent(QString txid);
    void spendFailed(QString error);
    void closed(QString error);
    // Worker results, queued back to the GUI thread.
    void accountReady();
    void broadcastDone(bool ok, bool incomplete, QString txid, QString error);
    void closeDone(QString error);

public slots:
    void onStorageDone(quint64 id, const QString &error, const QJsonObject &answer);
    void onAccountReady();
    void onPoll();
    void onBroadcastDone(bool ok, bool incomplete, const QString &txid, const QString &error);
    void onCloseDone(const QString &error);

protected:
    [[nodiscard]] auto accountDir() const -> QString;
    void openAccount();
    void writeChangedFiles();

private:
    AccountRecord m_record;
    PluginStorage *m_storage = nullptr;
    std::optional<rust::Box<MrAccount>> m_account;
    std::optional<rust::Box<MrAccount>> m_opening;
    QString m_open_error;
    QTimer m_poll;
    QThread *m_worker = nullptr;
    quint64 m_list_id = 0;
    QList<quint64> m_read_ids;
    QList<StoreFile> m_files;
    bool m_closing = false;
};

} // namespace hashcover
