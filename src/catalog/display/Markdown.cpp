#include "Markdown.h"

#include "theme/Palette.h"

#include <QDesktopServices>
#include <QResizeEvent>
#include <QTextDocument>
#include <Qontrol>
#include <cmath>
#include <common.h>

namespace catalog {

Markdown::Markdown(QWidget *parent) : QTextBrowser(parent) {
    setProperty("class", "markdown");
    setFrameShape(QFrame::NoFrame);
    setOpenLinks(false);
    setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    document()->setDocumentMargin(0);
    connect(this, &QTextBrowser::anchorClicked, this, &Markdown::onAnchorClicked, qontrol::UNIQUE);
}

void Markdown::setText(const QString &text) {
    document()->setMarkdown(text,
                            QTextDocument::MarkdownFeatures(QTextDocument::MarkdownDialectGitHub |
                                                            QTextDocument::MarkdownNoHTML));
    fitHeight();
}

auto Markdown::loadResource([[maybe_unused]] int type, [[maybe_unused]] const QUrl &name)
    -> QVariant {
    return {};
}

void Markdown::resizeEvent(QResizeEvent *event) {
    QTextBrowser::resizeEvent(event);
    fitHeight();
}

void Markdown::fitHeight() {
    document()->setTextWidth(viewport()->width());
    setFixedHeight(static_cast<int>(std::ceil(document()->size().height())));
}

void Markdown::onAnchorClicked(const QUrl &url) {
    if (url.scheme() == QStringLiteral("https")) {
        QDesktopServices::openUrl(url);
    }
}

auto Markdown::qss(const Palette &p) -> QString {
    return QStringLiteral(
               "QTextBrowser[class=\"markdown\"] { background: transparent; border: none; "
               "color: %1; }")
        .arg(p.text.name());
}

} // namespace catalog
