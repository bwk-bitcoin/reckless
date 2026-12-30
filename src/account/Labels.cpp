#include "account/Labels.h"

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

} // namespace

void applyLabels(const backend::ILabels &labels, QList<backend::Coin> &coins) {
    auto texts = textsOf(labels, backend::LabelKind::Outpoint);
    for (auto &coin : coins) {
        applyText(coin.label, texts.value(coin.outpoint));
    }
}

void applyLabels(const backend::ILabels &labels, const QList<backend::Coin> &coins,
                 QList<backend::Transaction> &history) {
    auto labelled = coins;
    applyLabels(labels, labelled);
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
    auto texts = textsOf(labels, backend::LabelKind::Transaction);
    for (auto &tx : history) {
        applyText(tx.label, texts.value(tx.txid));
        applyText(tx.label, outputs.value(tx.txid).second);
    }
}

void applyLabels(const backend::ILabels &labels, backend::TransactionDetails &details) {
    auto outpoints = textsOf(labels, backend::LabelKind::Outpoint);
    for (auto *ios : {&details.inputs, &details.outputs}) {
        for (auto &io : *ios) {
            applyText(io.label, outpoints.value(io.outpoint));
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
