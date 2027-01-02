#include "catalog/feedback/ProgressBar.h"

#include "theme/Palette.h"
#include "theme/Theme.h"

#include <QPainter>
#include <QPainterPath>
#include <QTimerEvent>
#include <chrono>

namespace catalog {

namespace {

// Between two frames, across the bar, and the sliding piece's part of the bar.
constexpr std::chrono::milliseconds SLIDE_FRAME{40};
constexpr std::chrono::milliseconds SLIDE_PERIOD{1600};
constexpr qreal SLIDE_SHARE = 0.3;

} // namespace

ProgressBar::ProgressBar(QWidget *parent) : QProgressBar(parent) {
    setRange(0, 0);
    setTextVisible(false);
    setFixedHeight(metric::SCAN_PROGRESS_HEIGHT);
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
}

auto ProgressBar::isSliding() const -> bool {
    return maximum() == minimum();
}

void ProgressBar::timerEvent(QTimerEvent *event) {
    if (event->timerId() != m_slide.timerId()) {
        QProgressBar::timerEvent(event);
        return;
    }
    if (isSliding()) {
        update();
    }
}

void ProgressBar::showEvent(QShowEvent *event) {
    QProgressBar::showEvent(event);
    m_slide.start(SLIDE_FRAME, this);
}

void ProgressBar::hideEvent(QHideEvent *event) {
    m_slide.stop();
    QProgressBar::hideEvent(event);
}

void ProgressBar::paintEvent([[maybe_unused]] QPaintEvent *event) {
    const auto &p = Theme::get()->palette();
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.setPen(Qt::NoPen);
    qreal radius = height() / 2.0;
    QPainterPath track;
    track.addRoundedRect(rect(), radius, radius);
    painter.fillPath(track, p.borderLight);
    painter.setClipPath(track);

    QRectF piece = rect();
    if (isSliding()) {
        auto elapsed = std::chrono::steady_clock::now().time_since_epoch() % SLIDE_PERIOD;
        qreal share = std::chrono::duration<qreal>(elapsed) / SLIDE_PERIOD;
        piece.setWidth(width() * SLIDE_SHARE);
        // From before the bar to after it.
        piece.moveLeft((share * (width() + piece.width())) - piece.width());
    } else {
        piece.setWidth(width() * static_cast<qreal>(value() - minimum()) / (maximum() - minimum()));
    }
    painter.setBrush(p.accent);
    painter.drawRoundedRect(piece, radius, radius);
}

} // namespace catalog
