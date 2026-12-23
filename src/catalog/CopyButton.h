#pragma once

#include "catalog/Button.h"
#include <QString>

namespace catalog {

// A button that copies a string to the clipboard and flashes a check mark before
// reverting to the copy icon. An icon button in two sizes (Small -> inline icon,
// Large -> icon), or a labelled one. Reuse this everywhere a copy button is needed.
class CopyButton : public Button {
    Q_OBJECT

public:
    enum class Size { Small, Large };

    explicit CopyButton(Size size = Size::Large, QWidget *parent = nullptr);
    // A Default button labelled `label`, the copy icon before it.
    explicit CopyButton(const QString &label, QWidget *parent = nullptr);
    // The text placed on the clipboard when the button is clicked.
    void setTextToCopy(const QString &text);

signals:
    void copied(const QString &text);

protected:
    // The copy icon, its check mark feedback and the copy on click.
    void initCopy();

private slots:
    void onCopyClicked();

private:
    QString m_text;
};

} // namespace catalog
