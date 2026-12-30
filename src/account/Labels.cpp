#include "account/Labels.h"

#include "account/Services.h"
#include "host/PluginGuard.h"
#include "interfaces/backend/account.h"
#include "interfaces/backend/blockchain.h"
#include "interfaces/backend/labels.h"

#include <QHash>
#include <QString>
#include <utility>

namespace account {

namespace {

// The text of each label of `kind`, by its id.
auto textsOf(const backend::ILabels &labels, backend::LabelKind kind) -> QHash<QString, QString> {
    QHash<QString, QString> texts;
    for (const auto &label : labels.labels()) {
        if (label.key.kind == kind) {
            texts.insert(label.key.id, label.text);
        }
    }
    return texts;
}

void applyText(QString &label, const QString &text) {
    if (label.isEmpty()) {
        label = text;
    }
}

// The label of the address each output pays, by outpoint, of the outputs a blockchain
// backend plugin reports: the account labels the coins it scans itself.
auto addressTextsOf(const Services &services) -> QHash<QString, QString> {
    QHash<QString, QString> texts;
    auto outputs = host::ask(services.blockchain, &backend::IBlockchain::ownedOutputs);
    if (outputs.isEmpty()) {
        return texts;
    }
    // By derivation path, "<keychain>/<index>".
    QHash<QString, QString> paths;
    auto addresses = textsOf(*services.labels, backend::LabelKind::Address);
    for (auto it = addresses.cbegin(); it != addresses.cend(); ++it) {
        auto address = services.account->addressVerification(it.key());
        if (address.has_value()) {
            paths.insert(address->path, it.value());
        }
    }
    for (const auto &output : outputs) {
        auto path = QStringLiteral("%1/%2").arg(output.keychain).arg(output.index);
        if (paths.contains(path)) {
            texts.insert(output.outpoint, paths.value(path));
        }
    }
    return texts;
}

} // namespace

void applyLabels(const Services &services, QList<backend::Coin> &coins) {
    auto texts = textsOf(*services.labels, backend::LabelKind::Outpoint);
    auto addresses = addressTextsOf(services);
    for (auto &coin : coins) {
        applyText(coin.label, texts.value(coin.outpoint));
        applyText(coin.label, addresses.value(coin.outpoint));
    }
}

void applyLabels(const Services &services, const QList<backend::Coin> &coins,
                 QList<backend::Transaction> &history) {
    auto labelled = coins;
    applyLabels(services, labelled);
    // The output index and label of each transaction's first labelled coin.
    QHash<QString, std::pair<uint, QString>> outputs;
    for (const auto &coin : labelled) {
        auto txid = coin.outpoint.section(':', 0, 0);
        auto index = coin.outpoint.section(':', 1).toUInt();
        auto known = outputs.constFind(txid);
        if (!coin.label.isEmpty() && (known == outputs.constEnd() || index < known->first)) {
            outputs.insert(txid, {index, coin.label});
        }
    }
    auto texts = textsOf(*services.labels, backend::LabelKind::Transaction);
    for (auto &tx : history) {
        applyText(tx.label, texts.value(tx.txid));
        applyText(tx.label, outputs.value(tx.txid).second);
    }
}

void applyLabels(const backend::ILabels &labels, backend::TransactionDetails &details) {
    auto outpoints = textsOf(labels, backend::LabelKind::Outpoint);
    auto addresses = textsOf(labels, backend::LabelKind::Address);
    for (auto *ios : {&details.inputs, &details.outputs}) {
        for (auto &io : *ios) {
            applyText(io.label, outpoints.value(io.outpoint));
            applyText(io.label, addresses.value(io.address));
        }
    }
    auto &tx = details.transaction;
    applyText(tx.label, textsOf(labels, backend::LabelKind::Transaction).value(tx.txid));
    for (const auto &output : details.outputs) {
        if (output.owned.value_or(false)) {
            applyText(tx.label, output.label);
        }
    }
}

} // namespace account
