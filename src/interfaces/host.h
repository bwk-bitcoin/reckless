#pragma once

#include <QList>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QtGlobal>
#include <optional>

#include <interfaces/types.h>

class QCheckBox;
class QComboBox;
class QDialog;
class QLabel;
class QIcon;
class QLineEdit;
class QPlainTextEdit;
class QProgressBar;
class QPushButton;
class QScrollArea;
class QTabWidget;
class QWidget;
class IBadgeWidget;
class ICopyFieldWidget;
class IInstance;
class IQrDisplayWidget;
class IScanProgressWidget;
class IStepTrailWidget;
class IKeys;
class IModule;
class INoticeWidget;
class ISelectRowWidget;
class IStorage;
class ITableWidget;
class ITransactions;

struct PriceSource {
    QString id;
    QString name;
    QStringList currencies;
};

struct SelectedPrice {
    QString source;
    QString currency;
    std::optional<double> rate;
};

enum class FeeMode { Manual, Default, Smart };
enum class FeeTier { Low, Medium, Fast };

struct FeePreferences {
    FeeMode mode = FeeMode::Manual;
    QString source;
    auto operator==(const FeePreferences &) const -> bool = default;
};

struct FeeSource {
    QString id;
    QString name;
    bool has_default = false;
    bool has_smart = false;
};

struct SelectedFees {
    FeePreferences preferences;
    std::optional<double> default_rate;
    std::optional<double> low;
    std::optional<double> medium;
    std::optional<double> fast;
    auto operator==(const SelectedFees &) const -> bool = default;

    [[nodiscard]] auto rate(FeeMode mode, FeeTier tier) const -> std::optional<double> {
        switch (mode) {
        case FeeMode::Manual:
            return std::nullopt;
        case FeeMode::Default:
            return default_rate;
        case FeeMode::Smart:
            switch (tier) {
            case FeeTier::Low:
                return low;
            case FeeTier::Medium:
                return medium;
            case FeeTier::Fast:
                return fast;
            }
        }
        return std::nullopt;
    }
};

class HostI18n {
public:
    virtual ~HostI18n() = default;
    virtual bool registerPluginTranslations(const QString &plugin_id, const QString &dir) = 0;
    virtual void unregisterPluginTranslations(const QString &plugin_id) = 0;
};

class HostEvents : public QObject {
    Q_OBJECT

public:
    using QObject::QObject;

signals:
    void instanceRegistered(QString id);
    void instanceRemoved(QString id);
    void settingSectionsChanged();
    // The global "signers must poll" flag, emitted only when it flips.
    void signerPollingChanged(bool enabled);
    void launcherRefreshRequested();
    void priceSourcesChanged();
    void selectedPriceChanged();
    void feeSourcesChanged();
    void selectedFeesChanged();
    // Host::accountIds() may answer something else: an account was created, restored or
    // deleted, the list became known or unknown, or a plugin's Accounts grant changed. After a
    // deletion, sent once the data is removed, after instanceRemoved() if the account was open.
    void accountIdsChanged();
};

class Host {
public:
    using TabId = quint64;
    using SectionId = quint64;
    using WizardId = quint64;

    // Wire values: 0 is the closable account strip, 1 the module strip before Settings.
    enum class PagePlacement : quint8 { Normal = 0, Module = 1 };

    struct SettingSectionView {
        SectionId id = 0;
        QWidget *content = nullptr;
        QString title;
    };

    virtual ~Host() = default;

    static Host *get();

    virtual void registerInstance(const QString &id, IInstance *instance, IModule *owner) = 0;
    // Drops one of the calling module's own instances; ignored for an id it did not register.
    virtual void removeInstance(const QString &id, IModule *owner) = 0;
    // An instance retires itself: it holds the device handle, so it sees the disconnect.
    virtual void retireInstance(IInstance *self) = 0;
    // The live instances, as the calling module sees them: each one's account() is a
    // handle that stamps `caller` on every IAccount call, refuses it when the caller may
    // not use accounts (see requestAccess()), and passes on only the answers to the
    // caller's own requests. A refused request returns 0 and answers
    // error(std::nullopt, ...).
    [[nodiscard]] virtual QList<IInstance *> instances(IModule *caller) = 0;
    [[nodiscard]] virtual QList<plugin::SignerEntry> signers() const = 0;

    // The keys module registers itself once. A second registration from a different
    // module is refused, the way a duplicate instance id is. keys() answers null until
    // the module has registered, so every caller checks.
    virtual void setKeys(IKeys *keys, IModule *owner) = 0;
    // The keys, as the calling module sees them: a handle that stamps `caller` on every
    // request, refuses it with error() when the caller may not use keys, and passes on
    // only the answers to the requests it allocated with newRequest(). The same handle
    // for every call of one module.
    [[nodiscard]] virtual IKeys *keys(IModule *caller) = 0;
    // Account grant, no account ownership restriction. Finalization and network
    // submission do not mutate account transaction history or saved PSBTs.
    [[nodiscard]] virtual auto transactions(IModule *caller) -> ITransactions * = 0;
    // What the calling module may use. For an external plugin, asks the user for each
    // grant in `wanted` its library has no answer for yet, and saves the answer; a grant
    // already refused is not asked again (the user changes it in Settings), one its
    // manifest does not declare is refused without asking. The host asks for the declared
    // ones when the plugin is enabled, and again on a call needing one left unanswered, so
    // asking here is only needed to ask at a moment the plugin picks. GUI thread only.
    virtual auto requestAccess(IModule *caller, plugin::Access wanted) -> plugin::Access = 0;

    // The calling module's storage (see interfaces/storage.h): the private storage of its
    // plugin, shared by the plugin's modules, each through its own IStorage. The same one
    // for every call of one module, bound to the caller the host knows, so no request
    // names who sends it. For an external plugin, asks the user for the Saved Data grant
    // when its library has no answer yet; every request checks the grant. Null when the
    // caller is no active module, its manifest does not declare `saved_data` or the storage
    // is unavailable. GUI thread only.
    [[nodiscard]] virtual auto storage(IModule *caller) -> IStorage * = 0;

    // A module states whether it currently needs signing devices polled. The host keeps
    // one flag per module and polls while any of them is true, so asking twice is the
    // same as asking once and there is nothing to balance.
    virtual void requestSignerPolling(IModule *requester, bool enabled) = 0;
    // Asks every enabled module to list its instances again, so the launcher and
    // account discovery see an account a module just wrote to disk.
    // Callable from any thread; the work runs on the GUI thread. It never starts an instance.
    virtual void refreshLauncher() = 0;

    // GUI thread only. One page per instance. Invalid placement returns 0.
    // Module pages do not steal focus on publication and have no user close button.
    virtual TabId openTab(QWidget *content, IInstance *owner,
                          PagePlacement placement = PagePlacement::Normal) = 0;
    virtual void showInstanceTab(const QString &instance_id) = 0;
    virtual void setTabTitle(TabId tab, const QString &title) = 0;
    // delete_content=false detaches the tab from view but keeps the content
    // widget alive, leaving its deletion to the caller.
    virtual void closeTab(TabId tab, bool delete_content = true) = 0;

    virtual SectionId addSettingSection(QWidget *content, IInstance *owner,
                                        const QString &title = QString()) = 0;
    virtual void delSettingSection(SectionId section) = 0;
    [[nodiscard]] virtual QList<SettingSectionView> settingSections() const = 0;

    virtual WizardId openWizard(QWidget *content, IInstance *owner) = 0;
    virtual void closeWizard(WizardId wizard) = 0;

    virtual HostI18n *i18n() = 0;
    virtual HostEvents *events() = 0;

    // GUI-thread cached reads, never plugin requests. Missing selections are retained.
    [[nodiscard]] virtual auto priceSources() const -> QList<PriceSource> = 0;
    [[nodiscard]] virtual auto selectedPrice() const -> SelectedPrice = 0;
    virtual void selectPrice(const QString &source, const QString &currency) = 0;
    [[nodiscard]] virtual auto feeSources() const -> QList<FeeSource> = 0;
    [[nodiscard]] virtual auto selectedFees() const -> SelectedFees = 0;
    // Updates runtime fees immediately; asynchronous save errors do not roll back the selection.
    virtual void selectFees(const FeePreferences &preferences) = 0;

    // Reckless's own widgets for a plugin's views (interfaces/widgets.h,
    // ws-plaude/silent#121), drawn in the live theme. GUI thread only. Each is a child of
    // `parent` when one is given; the caller owns it like any widget it creates.
    [[nodiscard]] virtual auto createQrDisplay(QWidget *parent = nullptr) -> IQrDisplayWidget * = 0;
    [[nodiscard]] virtual auto createScanProgress(QWidget *parent = nullptr)
        -> IScanProgressWidget * = 0;
    [[nodiscard]] virtual auto createStepTrail(QWidget *parent = nullptr) -> IStepTrailWidget * = 0;
    // Reckless's confirmation modal (ws-plaude/silent#127): `request`'s title, message and
    // confirm button, with Cancel, window-modal over the window holding `over` (the
    // plugin's tab). Open it with open() and connect QDialog::accepted (confirmed) and
    // rejected (Cancel, Escape or the titlebar's close), or take exec()'s result
    // (QDialog::Accepted when confirmed). It deletes itself once closed, and closes
    // without answering when `over` is destroyed. GUI thread only.
    [[nodiscard]] virtual auto createConfirmModal(QWidget *over,
                                                  const plugin::Confirmation &request)
        -> QDialog * = 0;

    // A module that talks to a signing device by itself (a firmware update) has the devices
    // left alone while `paused`: nothing polls them, whatever requestSignerPolling() asks
    // for, until every pause ends. One flag per module, dropped with it. Every module has
    // been told through IModule::setSignerPolling() once a call on the GUI thread returns;
    // an exchange started before may still take a few seconds to end.
    virtual void pauseSignerPolling(IModule *requester, bool paused) = 0;

    // The accounts that exist, open or not, by the IInstance::id() each has once open: those
    // of every module whose keepsAccounts() is true, one that cannot be opened or whose
    // deletion failed included. Never a partial list: nullopt while an account may be missing,
    // as a module keeping some has not answered list() or failed to, or a plugin is disabled,
    // failed to load or is being removed, unless it kept none when it last ran. nullopt as
    // well without the Accounts grant, which this never asks for. GUI thread only, a cached
    // read.
    [[nodiscard]] virtual auto accountIds(IModule *caller) -> std::optional<QStringList> = 0;

    // Reckless's own components, for a plugin's page to look like Reckless's: as
    // createQrDisplay(), drawn in the live theme, GUI thread only, owned by the caller.
    // A label shows plain text only.
    [[nodiscard]] virtual auto createLabel(plugin::TextRole role, QWidget *parent = nullptr)
        -> QLabel * = 0;
    [[nodiscard]] virtual auto createButton(plugin::ButtonRole role, QWidget *parent = nullptr)
        -> QPushButton * = 0;
    [[nodiscard]] virtual auto createInput(QWidget *parent = nullptr) -> QLineEdit * = 0;
    [[nodiscard]] virtual auto createComboBox(QWidget *parent = nullptr) -> QComboBox * = 0;
    // A framed block around `content`, which it takes.
    [[nodiscard]] virtual auto createCard(QWidget *content, QWidget *parent = nullptr)
        -> QWidget * = 0;
    // Give it its content with setWidget().
    [[nodiscard]] virtual auto createScrollArea(QWidget *parent = nullptr) -> QScrollArea * = 0;
    [[nodiscard]] virtual auto createNotice(QWidget *parent = nullptr) -> INoticeWidget * = 0;
    [[nodiscard]] virtual auto createCopyField(QWidget *parent = nullptr) -> ICopyFieldWidget * = 0;
    [[nodiscard]] virtual auto createCheckBox(QWidget *parent = nullptr) -> QCheckBox * = 0;
    // Several lines of plain text, in the font of keys.
    [[nodiscard]] virtual auto createTextArea(QWidget *parent = nullptr) -> QPlainTextEdit * = 0;
    // Without a range (0 to 0, as it comes) it slides along: something is being done.
    [[nodiscard]] virtual auto createProgressBar(QWidget *parent = nullptr) -> QProgressBar * = 0;
    [[nodiscard]] virtual auto createTabs(QWidget *parent = nullptr) -> QTabWidget * = 0;
    [[nodiscard]] virtual auto createBadge(QWidget *parent = nullptr) -> IBadgeWidget * = 0;
    [[nodiscard]] virtual auto createSelectRow(QWidget *parent = nullptr) -> ISelectRowWidget * = 0;
    [[nodiscard]] virtual auto createTable(QWidget *parent = nullptr) -> ITableWidget * = 0;
    // Of a label made by createLabel(), over the colour of its role. Any time.
    virtual void setLabelTone(QLabel *label, plugin::Tone tone) = 0;
    // Drawn in the live theme wherever it is painted. A pixmap of it keeps its colours.
    [[nodiscard]] virtual auto icon(plugin::IconName name,
                                    plugin::Tone tone = plugin::Tone::Default) -> QIcon = 0;
};
