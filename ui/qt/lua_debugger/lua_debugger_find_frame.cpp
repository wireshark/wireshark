/* lua_debugger_find_frame.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/**
 * @file
 * Inline find / replace bar for the Lua debugger code editor.
 */

#include "lua_debugger_find_frame.h"
#include <ui_lua_debugger_find_frame.h>

#include <QAbstractButton>
#include <QApplication>
#include <QEvent>
#include <QKeyEvent>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTextCursor>
#include <QTextDocument>
#include <QTimer>
#include <QToolButton>

#include <ui/qt/utils/font_manager.h>
#include <ui/qt/utils/themes/themed_icon.h>
#include <ui/qt/utils/zoom_scaling.h>
#include <ui/qt/widgets/text_finder.h>

#include "lua_debugger_code_editor.h"

LuaDebuggerFindFrame::LuaDebuggerFindFrame(QWidget *parent)
    : AccordionFrame(parent), ui_(new Ui::LuaDebuggerFindFrame), text_finder_(nullptr)
{
    ui_->setupUi(this);
    /* Enter and Shift+Enter in the find field go to the next and previous match. */
    text_finder_ = new TextFinder(nullptr, ui_->findLineEdit, ui_->findPreviousButton, ui_->findNextButton);
    /* No button of the bar becomes the default button of the dialog;
     * keyPressEvent() handles Enter. */
    for (QPushButton *button : findChildren<QPushButton *>())
    {
        button->setAutoDefault(false);
    }
    ui_->replaceToggleButton->setStyleSheet(QStringLiteral(
        "QToolButton { border: 1px solid transparent; background: transparent; }"
        "QToolButton:focus { border-color: palette(highlight); }"));
    connect(ui_->replaceToggleButton, &QToolButton::toggled, this, &LuaDebuggerFindFrame::setReplaceVisible);
    text_finder_->setSelectionsFunction(
        [](QAbstractScrollArea *editor, const QList<QTextEdit::ExtraSelection> &selections)
        {
            if (auto *code_view = qobject_cast<LuaDebuggerCodeView *>(editor))
            {
                code_view->setFindSelections(selections);
            }
        });
    connect(text_finder_, &TextFinder::matchSelected, this,
            [this]()
            {
                if (editor_)
                {
                    editor_->centerCursor();
                }
            });
    connect(this, &AccordionFrame::visibilityChanged, this, &LuaDebuggerFindFrame::updateFinderTarget);
    /* The line edits stretch, so with the same width in the other columns
     * both rows align their left and right edges. */
    ui_->findGrid->setColumnStretch(1, 1);
    ui_->replaceGrid->setColumnStretch(0, 1);
#ifdef Q_OS_MACOS
    ZoomScaling::keepMacRegularSize(ui_->findLineEdit);
    ZoomScaling::keepMacRegularSize(ui_->replaceLineEdit);
    ZoomScaling::scaleMacControlSizes(this);
#endif
    /* Pinned to the application font so the dialog's monospace font does not
     * leak into the bar; re-set on every application font change (zoom). */
    setFont(FontManager::zoomedFont());
    connect(FontManager::instance(), &FontManager::applicationFontChanged, this,
            &QWidget::setFont);
    /* After the controls have taken the control size of a new zoom. */
    connect(FontManager::instance(), &FontManager::applicationFontChanged, this,
            [this]() { QTimer::singleShot(0, this, &LuaDebuggerFindFrame::alignColumns); });
    updateStyleSheet();
    alignColumns();
    setReplaceVisible(false);
}

LuaDebuggerFindFrame::~LuaDebuggerFindFrame() { delete ui_; }

void LuaDebuggerFindFrame::setTargetEditor(QPlainTextEdit *editor)
{
    editor_ = editor;
    updateFinderTarget();
}

void LuaDebuggerFindFrame::updateFinderTarget()
{
    text_finder_->setTextEdit(isVisible() ? editor_.data() : nullptr);
}

void LuaDebuggerFindFrame::focusFindField()
{
    if (QWidget *win = window())
    {
        win->activateWindow();
    }
    ui_->findLineEdit->setFocus(Qt::TabFocusReason);
    if (editor_ && QApplication::focusWidget() == editor_.data())
    {
        editor_->clearFocus();
        ui_->findLineEdit->setFocus(Qt::TabFocusReason);
    }
    ui_->findLineEdit->selectAll();
}

void LuaDebuggerFindFrame::scheduleFindFieldFocus()
{
    /*
     * AccordionFrame animates maximumHeight over 150ms; line edits cannot take
     * focus reliably until layout has a non-zero height — schedule retries
     * (matches duration in ui/qt/accordion_frame.cpp).
     */
    const auto apply = [this]() { focusFindField(); };
    QTimer::singleShot(0, this, apply);
    QTimer::singleShot(50, this, apply);
    QTimer::singleShot(210, this, apply);
}

void LuaDebuggerFindFrame::keyPressEvent(QKeyEvent *event)
{
    if (event->key() == Qt::Key_Escape)
    {
        animatedHide();
        event->accept();
        return;
    }
    if ((event->modifiers() & ~Qt::KeypadModifier) == Qt::NoModifier
        && (event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter))
    {
        /* Enter on a focused button clicks it. */
        QAbstractButton *button = qobject_cast<QAbstractButton *>(QApplication::focusWidget());
        if (button && isAncestorOf(button))
        {
            button->click();
        }
        else
        {
            findNext(false);
        }
        event->accept();
        return;
    }
    AccordionFrame::keyPressEvent(event);
}

void LuaDebuggerFindFrame::changeEvent(QEvent *event)
{
    if (event->type() == QEvent::LanguageChange)
    {
        ui_->retranslateUi(this);
        retranslate();
        QTimer::singleShot(0, this, &LuaDebuggerFindFrame::alignColumns);
    }
    AccordionFrame::changeEvent(event);
}

void LuaDebuggerFindFrame::retranslate()
{
    ui_->replaceLineEdit->setPlaceholderText(tr("Replace with"));
    ui_->replaceLineEdit->setAccessibleName(tr("Replace"));
    const bool visible = ui_->replaceToggleButton->isChecked();
    ui_->replaceToggleButton->setToolTip(visible ? tr("Hide replace") : tr("Show replace"));
    ui_->replaceToggleButton->setAccessibleName(ui_->replaceToggleButton->toolTip());
}

bool LuaDebuggerFindFrame::selectionMatchesFind() const
{
    if (!editor_ || !editor_->textCursor().hasSelection())
    {
        return false;
    }
    const QTextCursor selection = editor_->textCursor();
    QTextCursor from(editor_->document());
    from.setPosition(selection.selectionStart());
    const QTextCursor match = text_finder_->findMatch(from);
    return !match.isNull() && match.selectionStart() == selection.selectionStart() &&
           match.selectionEnd() == selection.selectionEnd();
}

void LuaDebuggerFindFrame::findNext(bool backward)
{
    if (backward)
    {
        text_finder_->findPrevious();
    }
    else
    {
        text_finder_->findNext();
    }
}

void LuaDebuggerFindFrame::on_replaceButton_clicked()
{
    if (!editor_)
    {
        return;
    }
    const QString findText = ui_->findLineEdit->text();
    if (findText.isEmpty())
    {
        return;
    }

    if (selectionMatchesFind())
    {
        QTextCursor c = editor_->textCursor();
        c.insertText(ui_->replaceLineEdit->text());
        editor_->setTextCursor(c);
        findNext(false);
        return;
    }
    findNext(false);
    if (selectionMatchesFind())
    {
        QTextCursor c = editor_->textCursor();
        c.insertText(ui_->replaceLineEdit->text());
        editor_->setTextCursor(c);
    }
}

void LuaDebuggerFindFrame::replaceAll()
{
    if (!editor_)
    {
        return;
    }
    const QString findText = ui_->findLineEdit->text();
    if (findText.isEmpty())
    {
        return;
    }
    const QString replaceText = ui_->replaceLineEdit->text();
    QTextDocument *const doc = editor_->document();

    QTextCursor edit(doc);
    edit.beginEditBlock();
    QTextCursor cursor(doc);
    while (!(cursor = text_finder_->findMatch(cursor)).isNull())
    {
        if (cursor.hasSelection())
        {
            cursor.insertText(replaceText);
        }
        else if (!cursor.movePosition(QTextCursor::NextCharacter))
        {
            /* An empty match at the end of the document. */
            break;
        }
    }
    edit.endEditBlock();
    text_finder_->refresh();
}

void LuaDebuggerFindFrame::on_replaceAllButton_clicked()
{
    replaceAll();
}

void LuaDebuggerFindFrame::setReplaceVisible(bool visible)
{
    ui_->replaceToggleButton->setIcon(ThemedIcon(visible ? "section-expanded" : "section-collapsed"));
    retranslate();
    if (visible)
    {
        alignColumns();
        ui_->replaceFrame->animatedShow();
    }
    else
    {
        ui_->replaceFrame->animatedHide();
    }
}

void LuaDebuggerFindFrame::alignColumns()
{
    /* The replace row has no toggle, so it starts after the toggle and its spacing. */
    const int leading = ui_->replaceToggleButton->sizeHint().width();
    /* A hidden row can hold the button widths from before a font change. */
    ui_->findButtonsLayout->invalidate();
    ui_->replaceButtonsLayout->invalidate();
    const int trailing = qMax(ui_->findButtonsLayout->sizeHint().width(), ui_->replaceButtonsLayout->sizeHint().width());
    ui_->findGrid->setColumnMinimumWidth(0, leading);
    ui_->findGrid->setColumnMinimumWidth(2, trailing);
    QMargins margins = ui_->replaceGrid->contentsMargins();
    margins.setLeft(leading + ui_->findGrid->horizontalSpacing());
    ui_->replaceGrid->setContentsMargins(margins);
    ui_->replaceGrid->setColumnMinimumWidth(1, trailing);
}

void LuaDebuggerFindFrame::on_closeButton_clicked()
{
    animatedHide();
}
