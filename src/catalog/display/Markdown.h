#pragma once

#include <QString>
#include <QTextBrowser>
#include <QUrl>
#include <QVariant>

struct Palette;
class QResizeEvent;

namespace catalog {

// Markdown written by someone else, as tall as its text: no HTML, nothing loaded, and only
// its https links open, in the user's browser.
class Markdown : public QTextBrowser {
    Q_OBJECT

public:
    explicit Markdown(QWidget *parent = nullptr);
    void setText(const QString &text);
    static auto qss(const Palette &p) -> QString;

public slots:
    void onAnchorClicked(const QUrl &url);

protected:
    auto loadResource(int type, const QUrl &name) -> QVariant override;
    void resizeEvent(QResizeEvent *event) override;
    void fitHeight();
};

} // namespace catalog
