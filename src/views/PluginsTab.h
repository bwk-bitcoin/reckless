#pragma once

#include <QEvent>
#include <QString>
#include <QWidget>

namespace qontrol {
class Column;
} // namespace qontrol

// The Plugins tab: opens what the enabled plugins offer besides accounts, which the
// launcher lists. Shown only while there is one.
class PluginsTab : public QWidget {
    Q_OBJECT

public:
    explicit PluginsTab(QWidget *parent = nullptr);

    [[nodiscard]] auto listsEntries() const -> bool;

signals:
    // listsEntries() changed.
    void listedChanged();

public slots:
    void onItemClicked();
    void onHostInstanceChanged(const QString &id);
    void onPluginRegistryChanged();

protected:
    void init();
    void doConnect();
    void view();
    void rebuildRows();
    void changeEvent(QEvent *event) override;

private:
    qontrol::Column *m_entries_column = nullptr;
    bool m_lists_entries = false;
};
