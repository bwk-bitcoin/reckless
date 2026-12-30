#pragma once

#include <QWidget>

namespace catalog {

// Whether timelocked spend paths are unlocked: an open or a closed lock for one path, how
// many of them are ("1/3") and an open lock for several.
class LockMark : public QWidget {
    Q_OBJECT

public:
    LockMark(int unlocked, int total, QWidget *parent = nullptr);
};

} // namespace catalog
