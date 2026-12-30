#include "catalog/display/LockMark.h"

#include "catalog/display/Label.h"
#include "theme/Icon.h"
#include "theme/Palette.h"

#include <QLabel>
#include <Qontrol>

namespace catalog {

namespace {

const int LOCK_SIZE = 14;

} // namespace

LockMark::LockMark(int unlocked, int total, QWidget *parent) : QWidget(parent) {
    auto *row = (new qontrol::Row)->spacing(resolve(Spacing::XXS))->margins(0);
    if (total > 1) {
        row->push(new Label(QStringLiteral("%1/%2").arg(unlocked).arg(total), LabelRole::Caption));
    }
    bool open = total > 1 || unlocked > 0;
    auto *lock = new QLabel;
    lock->setPixmap((open ? icon::lockOpen(IconColor::Secondary) : icon::lock(IconColor::Secondary))
                        .pixmap(LOCK_SIZE, LOCK_SIZE));
    row->push(lock)->into(this);
}

} // namespace catalog
