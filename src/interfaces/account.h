#pragma once

#include <optional>

#include <QByteArray>
#include <QList>
#include <QMap>
#include <QObject>
#include <QString>
#include <QStringList>

#include <interfaces/types.h>

class IAccount : public QObject {
    Q_OBJECT

public:
    using QObject::QObject;
    ~IAccount() override = default;

    [[nodiscard]] virtual bool implemented() const = 0;
    virtual ReqId name() = 0;
    virtual ReqId info() = 0;
    // The coins, their spend paths included, and the balance. Read off the GUI thread: a
    // built-in account answers after the call, later while it syncs, or error() when it closes
    // meanwhile.
    virtual ReqId coins() = 0;
    virtual ReqId balance() = 0;
    // Answered after the call too. error() when the account hands out no such address.
    virtual ReqId newReceiveAddress() = 0;
    virtual ReqId newChangeAddress() = 0;
    // Every descriptor of the account, answered on descriptors(ReqId, QStringList): the one
    // of a Multikey account, or the sp() one of an sp account, then its segwit and taproot
    // ones when it has them. Whoever holds them can scan the account.
    virtual ReqId descriptors() = 0;
    // How signing devices know the wallets of the account's coins, by their descriptors: what
    // another account spending one of these coins needs to have it signed. Empty when no
    // device registers them, as for an sp account.
    virtual ReqId registrations() = 0;
    // The txid of every transaction of the account: those creating or spending one of its
    // coins. In no particular order.
    virtual ReqId transactionIds() = 0;
    // The transaction of hex txid `txid`: one of transactionIds(), or one funding it, whose
    // output it spends. What the account does not hold is fetched once, from the account's
    // own server, with the transactions funding one of transactionIds(): its input amounts and
    // its fee are unset while they cannot be. error() while `txid` itself cannot be fetched,
    // or for any other transaction. Many can be asked for at once: they queue.
    virtual ReqId transaction(const QString &txid) = 0;
    // Sets the label of an address, a txid:vout outpoint or a hex txid of the account, an
    // empty text removing it: labelSaved() once saved. Needs the Labels grant with the
    // Accounts one. A coin's new label comes with the next coins() pushed.
    virtual ReqId setLabel(plugin::LabelKind kind, const QString &id, const QString &text) = 0;
    // The PSBTs the account saves, those of its transactions being signed or signed, newest
    // first. This, the three requests below and savedPsbt() need the PSBTs grant with the
    // Accounts one. Each names a saved PSBT by its plugin::SavedPsbt::id.
    virtual ReqId savedPsbts() = 0;
    // Saves a PSBT for the user to sign. It must spend at least one coin of the account, and
    // tell the spend path of each of its inputs of the account. Merged when its transaction is
    // already saved, as updatePsbt(): into the newest not finalized when several are of it.
    virtual ReqId addPsbt(const QString &psbt_v2_hex) = 0;
    // Merges the signatures, the MuSig2 data and the silent payment shares and proofs
    // `psbt_v2_hex` holds into the saved PSBT `id`, of the same transaction, nothing else of it.
    // With `overwrite`, `psbt_v2_hex` takes its place instead, whole, its transaction included:
    // no field of the former one is kept. Its `id`, its label and its creation date stay, and so
    // do the description of each recipient still paid and the `externalInputs` still spent on the
    // same path. It must then be a PSBTv2 that addPsbt() would take. MuSig2 signing starts over:
    // the nonces and partial signatures of `psbt_v2_hex` are left out. error() for an `id` not
    // saved, once finalized, and for `overwrite` while the user has it open to sign: the saved PSBT
    // is then as it was.
    virtual ReqId updatePsbt(const QString &id, const QString &psbt_v2_hex,
                             bool overwrite = false) = 0;
    // Builds the transaction of `transaction` from the account's coins, picking them when it
    // names none, and saves its PSBT, unsigned: a new one when `id` is empty, else in place of
    // the saved PSBT `id`. That one keeps its label and its spend path, loses its signatures and
    // takes a new txid; error() once it is finalized or while the user has it open to sign. Without
    // outputs, everything but the fee goes to the account's change: its inputs must then be named.
    virtual ReqId setPsbtTemplate(const QString &id,
                                  const backend::TransactionTemplate &transaction) = 0;
    virtual ReqId raw(const QByteArray &request) = 0;
    // Opens the account's spend panel filled with `transaction`, for the user to change, sign
    // and send: spendOpened(), then spendSaved() once it is saved to sign, and
    // spendClosed() once the user is done with it. Saves and signs nothing itself. All of it is
    // optional: without inputs the coins are picked, without a fee the user's own is taken, an
    // empty address or amount is left to enter. error() while the account is signing, or when an
    // input is not an unspent coin of it. The user is asked before a payment being entered is
    // replaced. cancelled() when they refuse, or start over before it is saved.
    virtual ReqId openSpend(const backend::TransactionTemplate &transaction) = 0;
    // The same with a PSBT, which other accounts or wallets may have signed already: saved as
    // addPsbt() does, error() included, then opened to sign, its signatures kept and its
    // payments not to be changed. spendOpened(), spendSaved() at once, then spendClosed().
    // Needs the PSBTs grant with the Accounts one.
    virtual ReqId openSpendPsbt(const QString &psbt_v2_hex) = 0;

    // Retires this request's reply. Already-running backend work may finish.
    virtual void cancelRequest(ReqId req_id) {
        emit cancelled(req_id);
    }

    // The saved PSBT `id` alone. error() when there is none.
    virtual ReqId savedPsbt(const QString &id) = 0;

    // Who makes the request underway: the host's handle stamps it around each call, so
    // read it at the start of a request. An account can enforce its own finer
    // whitelist with it.
    [[nodiscard]] const plugin::Caller &caller() const {
        return m_caller;
    }

    // Set by the host's handle only.
    void setCaller(const plugin::Caller &caller) {
        m_caller = caller;
    }

signals:
    void cancelled(ReqId req_id);
    void name(ReqId req_id, QString name);
    void info(ReqId req_id, QMap<QString, QString> info);
    // `tip` is the chain the variants' maturity and availability were read against,
    // absent while the account has no validated chain (maturity is then Unknown
    // wherever it depends on the chain). Emitted again with req_id 0 when the coins,
    // their labels, what spends them or the chain change, reorgs included.
    void coins(ReqId req_id, QList<plugin::Coin> coins, std::optional<plugin::ChainTip> tip);
    void balance(ReqId req_id, plugin::Balance balance);
    void receiveAddress(ReqId req_id, QString address);
    void changeAddress(ReqId req_id, QString address);
    void descriptors(ReqId req_id, QStringList descriptors);
    void registrations(ReqId req_id, QList<plugin::WalletRegistration> registrations);
    void transactionIds(ReqId req_id, QStringList txids);
    void transaction(ReqId req_id, plugin::TransactionDetails transaction);
    void labelSaved(ReqId req_id);
    void savedPsbts(ReqId req_id, QList<plugin::SavedPsbt> psbts);
    void savedPsbt(ReqId req_id, plugin::SavedPsbt psbt);
    // addPsbt(), updatePsbt() or setPsbtTemplate() is saved, as plugin::SavedPsbt::id `id`.
    void psbtSaved(ReqId req_id, QString id);
    // The saved PSBT `id` was created, signed, changed, labelled, finalized, broadcast or
    // deleted, by the user or through this interface: savedPsbt() tells what it is now. Once
    // for each change, its txid changing or not.
    // Needs the PSBTs grant with the Accounts one.
    void psbtChanged(QString id);
    void raw(ReqId req_id, QByteArray response);
    void error(std::optional<ReqId> req_id, QString message);
    // openSpend() or openSpendPsbt() shows its transaction. The request goes on until
    // spendClosed(), cancelled() or cancelRequest().
    void spendOpened(ReqId req_id);
    // The transaction made from what openSpend() showed, maybe changed by the user, is saved
    // for the first time, as plugin::SavedPsbt::id `id`: psbtChanged() tells what follows.
    // Only with the PSBTs grant.
    void spendSaved(ReqId req_id, QString id);
    // After spendSaved(), the last answer: the user is done with the transaction in the spend
    // panel, sent, closed, deleted or left for another one, and may open it again later.
    // `id` is that of spendSaved(). `own_signed` tells whether every signature
    // the account's own coins need is in, whatever the coins of other accounts wait for: false
    // for a PSBT deleted. Every psbtChanged() of what was done to it comes before. None when
    // the account closes meanwhile. Only with the PSBTs grant.
    void spendClosed(ReqId req_id, QString id, bool own_signed);

private:
    plugin::Caller m_caller;
};

Q_DECLARE_INTERFACE(IAccount, "dev.reckless.IAccount/1.0")
