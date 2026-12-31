#pragma once

#include "account/SendSigning.h"
#include "account/Services.h"
#include "interfaces/backend/types.h"
#include "interfaces/types.h"

#include <QHash>
#include <QSet>
#include <QString>
#include <QStringList>
#include <Qontrol>
#include <functional>
#include <optional>
#include <reckless.h>

class MusigAccountController;
class QEvent;
struct KeyEntry;

namespace catalog {
class Button;
class ComboBox;
class Label;
} // namespace catalog

namespace musig {

// The signing step of a Multikey account's Send: the spend path under the coins, then
// Sign, which finalizes the crafted transaction into a PSBT (ITransaction::finalize()),
// has the controller adopt it and runs its MuSig2 rounds in the Sign modal, ending on
// Broadcast. While a session runs, Cancel drops it, Export hands its PSBT out as base64
// and Sign opens the modal again at its round; once the transaction is finalized,
// Broadcast takes Sign's place and opens the modal at its Broadcast.
class SigningSection final : public account::SendSigning {
    Q_OBJECT

public:
    SigningSection(MusigAccountController *controller, const account::Services &services);

    [[nodiscard]] auto actions() -> QWidget * override;
    [[nodiscard]] auto coinsWidget() -> QWidget * override;
    void setTransaction(const std::optional<backend::TransactionTemplate> &tx,
                        const QStringList &outpoints) override;
    // A silent payment address: its output needs the private keys of the inputs, which the
    // cosigners never bring together.
    [[nodiscard]] auto addressRefusal(const QString &address) const -> QString override;
    // Once a spend path is chosen: the fee depends on it.
    [[nodiscard]] auto estimatesFee() const -> bool override;
    [[nodiscard]] auto allowsLockedPaths() const -> bool override;
    // The spend paths shown are those of the coins selected now.
    [[nodiscard]] auto leavesListed() const -> bool;

public slots:
    // Lists the spend paths of `outpoints` in the picker, every coin's when none.
    void onCoinsSelected(const QStringList &outpoints);
    void onCoinsChanged();
    // The account's chain moved, its coins maybe unchanged: lists the spend paths again
    // when a new block locked or unlocked one.
    void onChainChanged();
    void onSpendLeavesListed(uint64_t req_id, const MusigSpendLeaves &leaves);
    // The account is back from an endpoint change: spend paths it could not list are
    // listed again.
    void onEndpointStateChanged();
    // A finalize() failure gives its reason as error() of request 0.
    void onTransactionError(backend::RequestId request_id, const QString &message);
    // The user picked a path, kept for the payment whatever coins it ends up spending.
    void onSpendLeafPicked(int index);
    // Sign, and Broadcast once the transaction is finalized: the Sign modal broadcasts.
    void onSignClicked();
    // The session's transaction is finalized: Broadcast takes Sign's place.
    void onTransactionReady();
    void onPrepared(const QString &psbt_v2_hex, const QString &txid);
    void onSessionLoading();
    void onPrepareFailed(const QString &message);
    void onSent();
    void onCancelClicked();
    void onExportClicked();
    // Shows the export of `psbt`, a PSBTv2: the session's, or the built transaction's
    // that exportTransaction() restricted to its spend path.
    void onTransactionExported(const QByteArray &psbt);
    void onExportFailed(const QString &message);
    void onSavedPsbtRestored(const SavedPsbtEntry &entry);
    void onSessionCleared();
    void onSaveWarningChanged(const QString &message);
    // Settings may offer the paths still timelocked, or no longer.
    void onLockedPathsSaved(const QString &error);
    // The same for a path of its own for each coin.
    void onCoinPathsSaved(const QString &error);
    // The user picked the path of the coin of the sending picker.
    void onCoinPathActivated(int index);

protected:
    void init();
    void doConnect();
    void view();
    void changeEvent(QEvent *event) override;
    void retranslateUi();
    // `leaf` in words, after `name`, its spend path's, when that has one.
    [[nodiscard]] static auto leafText(const MusigSpendLeaf &leaf, const QString &name,
                                       const QHash<QString, KeyEntry> &keys) -> QString;
    // The path to select in m_leaves, listed again after `previous_count` ones: the one the
    // user picked while it can be, else the selected one, else the default. A path is
    // its position: its leaf hash changes with the first coin spent.
    [[nodiscard]] auto keptLeafIndex(std::size_t previous_count,
                                     const QHash<QString, KeyEntry> &keys) const -> int;
    // Shows the path of each coin under the picker, when Settings lets them differ.
    void updateCoinRows();
    [[nodiscard]] auto coinPicker(const MusigCoinLeaves &coin, const QHash<QString, KeyEntry> &keys)
        -> catalog::ComboBox *;
    // The names of the paths of `coin`.
    [[nodiscard]] auto namesOf(const MusigCoinLeaves &coin) const -> QStringList;
    // The position of the path of `coin`: the one picked for it while it can be, else the one
    // of every coin.
    [[nodiscard]] auto coinLeafIndex(const MusigCoinLeaves &coin) const -> int;
    // The paths of the coins that do not take chosenLeaf().
    [[nodiscard]] auto coinPaths() const -> rust::Vec<MusigCoinPath>;
    // Whether `test` holds for the path of a coin.
    [[nodiscard]] auto anyLeaf(const std::function<bool(const MusigSpendLeaf &)> &test) const
        -> bool;
    // The names of the paths the transaction takes, for the Sign modal.
    [[nodiscard]] auto pathTitle() const -> QString;
    // Spendable now, or offered while still timelocked.
    [[nodiscard]] auto canPick(const MusigSpendLeaf &leaf) const -> bool;
    void selectLeaf(int index);
    // Asks the controller for the spend paths of m_outpoints, or once more after the request
    // in flight. An account that cannot be read now has none.
    void listLeaves();
    void showLeaves(const MusigSpendLeaves &leaves);
    // The spend path picked in the picker, nullptr when none is.
    [[nodiscard]] auto chosenLeaf() const -> const MusigSpendLeaf *;
    [[nodiscard]] auto defaultLeafIndex(const QHash<QString, KeyEntry> &keys) const -> int;
    [[nodiscard]] auto keyEntries() -> QHash<QString, KeyEntry>;
    // Enables Sign, or says why it cannot start.
    void updateSignState();
    // Runs the Sign modal; once it broadcast, shows Transaction Sent and starts over.
    void openSignModal();
    // The prepared transaction left the step, broadcast or cancelled.
    void closeSession();
    // The unspent coins' outpoints.
    [[nodiscard]] auto unspentOutpoints() const -> QStringList;

private:
    MusigAccountController *m_controller = nullptr;
    account::Services m_services;
    std::optional<backend::TransactionTemplate> m_tx = std::nullopt;
    QStringList m_outpoints;
    bool m_estimates = false;
    // A prepared transaction is held: its MuSig2 session runs.
    bool m_session = false;
    bool m_loading = false;
    // The Sign modal broadcast the transaction.
    bool m_sent = false;
    // exportTransaction() runs: another export would take the same change index.
    bool m_exporting = false;
    // The spend path's keys whose signature is in, lowercased: a finalized PSBT no longer
    // carries its rounds, so the Sign modal shows these.

    QWidget *m_leaf_widget = nullptr;
    catalog::Label *m_leaf_title = nullptr;
    catalog::ComboBox *m_leaf_combo = nullptr;
    MusigSpendLeaves m_leaves;
    // The coins m_leaves are for, unset until they are first listed.
    std::optional<QStringList> m_listed_outpoints;
    // The request in flight, 0 for none, and the coins it is for.
    uint64_t m_leaves_req = 0;
    QStringList m_requested_outpoints;
    bool m_list_again = false;
    // The picker is filled again even when the paths are the same.
    bool m_refill = false;
    // The names of the spend paths of m_leaves, as pathNames() gives them.
    QStringList m_leaf_names;
    int m_leaf_index = -1;
    // The path the user picked, -1 while the selected one is the default.
    int m_picked_index = -1;
    qontrol::Column *m_coin_column = nullptr;
    QWidget *m_coin_rows = nullptr;
    // The position of the path the user picked for a coin, by outpoint.
    QHash<QString, int> m_coin_picks;

    catalog::Label *m_reason_label = nullptr;
    catalog::Label *m_save_warning_label = nullptr;
    QWidget *m_actions = nullptr;
    catalog::Button *m_cancel_btn = nullptr;
    catalog::Button *m_export_btn = nullptr;
    catalog::Button *m_sign_btn = nullptr;
    catalog::Button *m_broadcast_btn = nullptr;
    QString m_keys_error;
    QString m_finalize_error;
};

} // namespace musig
