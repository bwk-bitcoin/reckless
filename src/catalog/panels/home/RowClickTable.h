#pragma once

#include "catalog/Table.h"

#include <QHash>
#include <QList>
#include <QPointer>
#include <QString>

class QEvent;

namespace catalog {

class LabelCell;

// A table of widget rows that open on click, with editable label cells: History
// opens the row's transaction, Coins the row's coin.
class RowClickTable : public Table {
    Q_OBJECT

public:
    explicit RowClickTable(QWidget *parent = nullptr);
    // A click on any cell opens the row; its buttons and inputs keep their clicks.
    void addClickableRow(const QString &id, const QList<QWidget *> &cells);
    // Whether a label is being edited: the owner keeps the rows until it is done.
    [[nodiscard]] auto isEditing() const -> bool;

signals:
    void rowClicked(const QString &row_id);
    void labelEdited(const QString &row_id, const QString &label);
    void interactionFinished();

public slots:
    void onLabelCellEdited(const QString &label);

protected:
    auto eventFilter(QObject *watched, QEvent *event) -> bool override;
    // `cells` of row `id`, each opening it on click.
    auto clickable(const QString &id, const QList<QWidget *> &cells) -> QList<QWidget *>;
    // The label cell of row `id`, reporting its edits through labelEdited.
    auto labelCell(const QString &id, const QString &label) -> LabelCell *;

private:
    QHash<QString, QPointer<LabelCell>> m_label_cells;
};

} // namespace catalog
