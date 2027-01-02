#pragma once

#include <QCloseEvent>
#include <QEvent>
#include <QList>
#include <QPair>
#include <QSet>
#include <QTabBar>
#include <QWidget>
#include <Qontrol>
#include <interfaces/host.h>

namespace catalog {
class Tabs;
} // namespace catalog
class PluginsTab;

class MainWindow : public qontrol::Window {
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override;

    auto addTab(QWidget *content, const QString &title,
                Host::PagePlacement placement = Host::PagePlacement::Normal) -> int;
    auto removeTab(QWidget *content, bool delete_content = true) -> void;
    auto setTabTitle(QWidget *content, const QString &title) -> void;
    // `content` belongs to a plugin nobody trusted reviewed: its tab says so while open.
    void markUnreviewed(QWidget *content);
    auto tabExists(QWidget *content) const -> bool;
    auto updateTabs() -> void;
    void showTab(QWidget *content);

signals:
    void hostedTabCloseRequested(QWidget *content);

public slots:
    auto onTabCloseRequested(int index) -> void;
    void onCurrentTabChanged();
    void onModuleTabClicked(int index);
    void onPluginsListedChanged();

protected:
    auto closeEvent(QCloseEvent *event) -> void override;
    auto changeEvent(QEvent *event) -> void override;

protected:
    auto initWindow() -> void;
    auto retranslateUi() -> void;
    void updateModuleTabs();
    // Published module pages in insertion order, followed by Plugins, while it lists
    // something, and Settings.
    [[nodiscard]] auto modulePages() const -> QList<QPair<QWidget *, QString>>;

private:
    bool m_init = false;
    catalog::Tabs *m_tab = nullptr;
    // Published module tabs, Plugins and Settings, right aligned, apart from the accounts.
    QTabBar *m_module_bar = nullptr;
    QList<QPair<QString, QWidget *>> m_tabs;
    QList<QPair<QString, QWidget *>> m_module_tabs;
    QSet<QWidget *> m_unreviewed;
    QWidget *m_menu_tab = nullptr;
    PluginsTab *m_plugins_tab = nullptr;
    QWidget *m_settings_tab = nullptr;
};
