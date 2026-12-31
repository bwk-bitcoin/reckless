#pragma once

#include "account/Services.h"
#include "catalog/containers/Modal.h"
#include "interfaces/backend/types.h"
#include "interfaces/types.h"

#include <QList>
#include <QPointer>
#include <QSet>
#include <QString>
#include <QWidget>
#include <optional>

class IAccount;
class IModule;

namespace account {
class SendSigning;
} // namespace account

namespace catalog {
class Button;
class ComboBox;
class ModalActions;
class Notice;
class SelectRow;
} // namespace catalog

namespace qontrol {
class Column;
} // namespace qontrol

namespace account::view {

// Picks a coin of another open account: the account, the coin, then its spend path when it
// has several. `taken` are the coins that transaction already spends. A path still timelocked
// is picked only with `allow_locked`.
class ExternalCoinPicker : public catalog::Modal {
    Q_OBJECT

public:
    ExternalCoinPicker(const Services &services, IModule *caller, const QSet<QString> &taken,
                       bool allow_locked = false);

signals:
    // `paths` are all those of the coin.
    void picked(IAccount *account, backend::ExternalInput input, QList<plugin::SpendVariant> paths);

public slots:
    void onName(ReqId req_id, const QString &name);
    void onCoins(ReqId req_id, const QList<plugin::Coin> &coins);
    void onRegistrations(ReqId req_id, const QList<plugin::WalletRegistration> &registrations);
    void onAccountDestroyed();
    void onAccountClicked();
    void onCoinClicked();
    void onPathClicked();
    void onBackClicked();

protected:
    // What an account answered of itself so far.
    struct Source {
        QPointer<IAccount> account;
        QString name;
        QList<plugin::Coin> coins;
        QList<plugin::WalletRegistration> registrations;
    };

    void requestAccounts(IModule *caller);
    void view();
    [[nodiscard]] auto accountRows() -> QList<QWidget *>;
    [[nodiscard]] auto coinRows() -> QList<QWidget *>;
    [[nodiscard]] auto pathRows() -> QList<QWidget *>;
    // The coins of `source` the transaction can still take, none for the account that sends.
    [[nodiscard]] auto coinsOf(const Source &source) const -> QList<plugin::Coin>;
    // The coin `m_outpoint` of the account chosen, nullopt once it cannot be taken.
    [[nodiscard]] auto coin() const -> std::optional<plugin::Coin>;
    // The answering account's entry, null for one that is gone.
    [[nodiscard]] auto source() -> Source *;
    void pick(const plugin::Coin &coin, const plugin::SpendVariant &path);

private:
    Services m_services;
    QSet<QString> m_taken;
    bool m_allow_locked = false;
    QList<Source> m_sources;
    // The account chosen, null while none is.
    QPointer<IAccount> m_account;
    // The coin chosen, empty while none is.
    QString m_outpoint;
    QWidget *m_page = nullptr;
    catalog::ModalActions *m_actions = nullptr;
};

// The coins of other accounts a transaction spends next to the account's own, under Send's
// coins, with the button adding one. Unticking one takes it out, and a coin with several spend
// paths can take another one. A coin spent meanwhile leaves by itself, with a message.
class ExternalCoins : public QWidget {
    Q_OBJECT

public:
    // `caller` is the module the accounts are read for, null when none can be. `signing`
    // tells whether locked paths can be picked, null for no.
    ExternalCoins(const Services &services, IModule *caller, const SendSigning *signing = nullptr);

    [[nodiscard]] auto inputs() const -> QList<backend::ExternalInput>;
    // Says nothing: the caller goes on with its own update.
    void clear();
    // The same with `inputs`, those of a saved transaction: each finds its account back, when
    // it is open, once unlocked.
    void restore(const QList<backend::ExternalInput> &inputs);
    // The signing step holds the transaction: nothing changes until it lets go of it.
    void setLocked(bool locked);

signals:
    void changed();

public slots:
    void onAddClicked();
    void onPicked(IAccount *account, const backend::ExternalInput &input,
                  const QList<plugin::SpendVariant> &paths);
    void onRowToggled(bool checked);
    void onPathActivated(int index);
    void onCoins(ReqId req_id, const QList<plugin::Coin> &coins);

protected:
    struct Entry {
        // Null for a coin restored, until its account reports it.
        QPointer<IAccount> account;
        backend::ExternalInput input;
        // Every path of the coin, as its account last reported them.
        QList<plugin::SpendVariant> paths;
    };

    // Settings may offer the paths still timelocked, or no longer, since Send was left.
    void showEvent(QShowEvent *event) override;
    void updateRows();
    [[nodiscard]] auto row(const Entry &entry) -> QWidget *;
    // Picks the spend path of `entry`, which has several.
    [[nodiscard]] auto pathPicker(const Entry &entry) -> catalog::ComboBox *;
    [[nodiscard]] auto allowsLocked() const -> bool;
    // Listens to the coins of `account`.
    void follow(IAccount *account);
    // Takes the paths of `coins`, reported by the sender: a new block may lock or unlock
    // one. False when none changed.
    auto refreshPaths(const QList<plugin::Coin> &coins) -> bool;

private:
    Services m_services;
    IModule *m_caller = nullptr;
    const SendSigning *m_signing = nullptr;
    QList<Entry> m_entries;
    bool m_locked = false;
    catalog::Button *m_add_btn = nullptr;
    catalog::Notice *m_notice = nullptr;
    qontrol::Column *m_column = nullptr;
    QWidget *m_rows = nullptr;
};

} // namespace account::view
