#pragma once

#include <QBasicTimer>
#include <QProgressBar>

namespace catalog {

// A bar in the look of the scan progress, in one piece. Without a range (0 to 0, as it
// starts) a piece of it slides along while it is shown.
class ProgressBar : public QProgressBar {
    Q_OBJECT

public:
    explicit ProgressBar(QWidget *parent = nullptr);

protected:
    void paintEvent(QPaintEvent *event) override;
    void timerEvent(QTimerEvent *event) override;
    void showEvent(QShowEvent *event) override;
    void hideEvent(QHideEvent *event) override;
    [[nodiscard]] auto isSliding() const -> bool;

private:
    QBasicTimer m_slide;
};

} // namespace catalog
