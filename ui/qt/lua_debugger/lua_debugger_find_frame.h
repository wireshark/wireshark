/* lua_debugger_find_frame.h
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

#ifndef LUA_DEBUGGER_FIND_FRAME_H
#define LUA_DEBUGGER_FIND_FRAME_H

#include <QPointer>

#include "accordion_frame.h"

class QEvent;
class QKeyEvent;
class QPlainTextEdit;
class TextFinder;

namespace Ui
{
class LuaDebuggerFindFrame;
}

/**
 * @brief Inline find/replace bar for the Lua debugger code editor (AccordionFrame).
 */
class LuaDebuggerFindFrame : public AccordionFrame
{
    Q_OBJECT

public:
    /**
     * @brief Constructs the find/replace bar.
     * @param parent The parent widget.
     */
    explicit LuaDebuggerFindFrame(QWidget *parent = nullptr);

    /**
     * @brief Destroys the find/replace bar.
     */
    ~LuaDebuggerFindFrame() override;

    /**
     * @brief Sets the code editor that find/replace operations act upon.
     * @param editor The target QPlainTextEdit, or nullptr to detach.
     */
    void setTargetEditor(QPlainTextEdit *editor);

    /**
     * @brief After animatedShow(), move focus to the find field (call from dialog).
     */
    void scheduleFindFieldFocus();

protected:
    /**
     * @brief Handles key presses within the bar (e.g. Enter to find next, Escape to close).
     * @param event The key press event.
     */
    void keyPressEvent(QKeyEvent *event) override;
    void changeEvent(QEvent *event) override;

private:
    /** @brief Sets the texts that the code sets, for a language change. */
    void retranslate();

    /** @brief Qt Designer-generated UI members. */
    Ui::LuaDebuggerFindFrame *ui_;

    /** @brief Weak reference to the target editor; cleared automatically if the editor is destroyed. */
    QPointer<QPlainTextEdit> editor_;

    /** @brief Finds text in the editor while the bar is shown. */
    TextFinder *text_finder_;

    /**
     * @brief Searches the editor while the bar is shown, and removes the
     *        match highlights while it is hidden.
     */
    void updateFinderTarget();

    /**
     * @brief Moves keyboard focus to the find input field.
     */
    void focusFindField();

    /**
     * @brief Searches the target editor for the current find text.
     * @param backward If true, searches backward from the current cursor position.
     */
    void findNext(bool backward);

    /**
     * @brief Checks whether the editor's current selection matches the find text.
     * @return True if the selection is a whole match of the find text, with the current match options.
     */
    bool selectionMatchesFind() const;

    /**
     * @brief Replaces all occurrences of the find text with the replacement text in the editor.
     */
    void replaceAll();

    /**
     * @brief Shows or hides the replace row.
     * @param visible true to show the replace field and buttons.
     */
    void setReplaceVisible(bool visible);

    /**
     * @brief Gives the columns around the find and replace fields the same
     *        widths, so the fields line up.
     */
    void alignColumns();

private slots:
    /**
     * @brief Handles the Replace button click, replacing the current match and advancing.
     */
    void on_replaceButton_clicked();

    /**
     * @brief Handles the Replace All button click, replacing every match in the editor.
     */
    void on_replaceAllButton_clicked();

    /**
     * @brief Handles the Close button click, hiding the find/replace bar.
     */
    void on_closeButton_clicked();
};

#endif // LUA_DEBUGGER_FIND_FRAME_H
