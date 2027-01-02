#include "catalog/inputs/TextEdit.h"
#include "catalog/display/Label.h"
#include "theme/Palette.h"
#include "theme/Theme.h"
#include <Qontrol>

namespace catalog {

namespace {

void styleEditor(QWidget *editor, TextEditRole role) {
    const auto &ip = Theme::get()->inputPalette();

    const auto *style = &ip.defaultInput;
    switch (role) {
    case TextEditRole::Default:
        editor->setProperty("role", "default");
        break;
    case TextEditRole::Mono:
        style = &ip.mono;
        editor->setProperty("role", "mono");
        break;
    }

    auto f = editor->font();
    f.setPointSize(style->font.size);
    f.setFamily(style->font.family);
    f.setWeight(style->font.weight);
    editor->setFont(f);
}

} // namespace

TextEdit::TextEdit(const QString &label, TextEditRole role, QWidget *parent)
    : QWidget(parent),
      m_role(role) {
    m_label = new Label(label, LabelRole::InputLabel, this);

    m_text_edit = new QTextEdit(this);
    m_text_edit->setProperty("class", "textedit");

    (new qontrol::Row)->push(m_label)->push(m_text_edit)->into(this);

    connect(m_text_edit, &QTextEdit::textChanged, this, &TextEdit::textChanged);
    applyRole();
}

TextEdit::TextEdit(TextEditRole role, QWidget *parent) : QWidget(parent), m_role(role) {
    m_text_edit = new QTextEdit(this);
    m_text_edit->setProperty("class", "textedit");

    (new qontrol::Row)->push(m_text_edit)->into(this);

    connect(m_text_edit, &QTextEdit::textChanged, this, &TextEdit::textChanged);
    applyRole();
}

void TextEdit::setRole(TextEditRole role) {
    if (m_role == role) {
        return;
    }
    m_role = role;
    applyRole();
}

auto TextEdit::role() const -> TextEditRole {
    return m_role;
}

auto TextEdit::textEdit() -> QTextEdit * {
    return m_text_edit;
}

auto TextEdit::label() -> Label * {
    return m_label;
}

void TextEdit::setText(const QString &text) {
    m_text_edit->setPlainText(text);
}

auto TextEdit::toPlainText() const -> QString {
    return m_text_edit->toPlainText();
}

void TextEdit::setPlaceholderText(const QString &text) {
    m_text_edit->setPlaceholderText(text);
}

void TextEdit::setMaximumHeight(int h) {
    m_text_edit->setMaximumHeight(h);
}

void TextEdit::setWidth(Size s) {
    m_text_edit->setMinimumWidth(resolve(s));
}

void TextEdit::setMinimumWidth(int w) {
    m_text_edit->setMinimumWidth(w);
}

void TextEdit::applyRole() {
    styleEditor(m_text_edit, m_role);
}

auto plainTextEdit(TextEditRole role, QWidget *parent) -> QPlainTextEdit * {
    auto *editor = new QPlainTextEdit(parent);
    editor->setProperty("class", "textedit");
    styleEditor(editor, role);
    return editor;
}

auto TextEdit::qss(const Palette &p) -> QString {
    return QString("QTextEdit[class=\"textedit\"], "
                   "QPlainTextEdit[class=\"textedit\"] {"
                   "  border: 1px solid %1;"
                   "  background: %2;"
                   "  border-radius: %3px;"
                   "  padding: %4px %5px;"
                   "  color: %6;"
                   "}"
                   "QTextEdit[class=\"textedit\"]:focus, "
                   "QPlainTextEdit[class=\"textedit\"]:focus {"
                   "  border: 1px solid %7;"
                   "}"
                   "QTextEdit[class=\"textedit\"]:disabled, "
                   "QPlainTextEdit[class=\"textedit\"]:disabled {"
                   "  background: %8;"
                   "  color: %9;"
                   "  border-color: %10;"
                   "}")
        .arg(p.inputBorder.name())   // %1
        .arg(p.inputBg.name())       // %2
        .arg(radius::INPUT)          // %3
        .arg(resolve(Padding::XS))   // %4
        .arg(resolve(Padding::S))    // %5
        .arg(p.text.name())          // %6
        .arg(p.inputFocus.name())    // %7
        .arg(p.bgSecondary.name())   // %8
        .arg(p.textSecondary.name()) // %9
        .arg(p.borderLight.name());  // %10
}

} // namespace catalog
