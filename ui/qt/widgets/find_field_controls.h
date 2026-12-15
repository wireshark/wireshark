/** @file
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef FIND_FIELD_CONTROLS_H
#define FIND_FIELD_CONTROLS_H

#include <QObject>

class QAction;
class QHBoxLayout;
class QIcon;
class QLabel;
class QLineEdit;
class QMenu;
class QToolButton;
class QWidget;

/**
 * @brief Buttons and a match count inside a find field.
 *
 * Menu buttons sit before the text, and the match count and the option
 * toggles after it, each group set apart from the text by a divider.
 * The text margins of the field leave room for both groups.
 */
class FindFieldControls : public QObject
{
    Q_OBJECT

public:
    /**
     * @brief Creates the controls inside @a line_edit, which is also their parent.
     * @param line_edit The find field.
     */
    explicit FindFieldControls(QLineEdit *line_edit);

    /**
     * @brief Adds a button before the text that opens @a menu.
     * @param menu The menu to open.
     * @return The button, for its icon, tool tip and enabled state.
     */
    QToolButton *addMenuButton(QMenu *menu);

    /**
     * @brief Sets the icon of a menu button, shown with a menu arrow.
     * @param button A button from addMenuButton().
     * @param icon The icon.
     */
    void setMenuButtonIcon(QToolButton *button, const QIcon &icon);

    /**
     * @brief Adds a toggle after the text for the checkable @a action.
     * @param action The action, which gives the toggle its icon, tool tip,
     *        checked and enabled state.
     */
    void addToggle(QAction *action);

    /**
     * @brief Shows @a text as the match count, or no count for an empty text.
     * @param text The count text.
     */
    void setCountText(const QString &text);

protected:
    bool eventFilter(QObject *obj, QEvent *event) override;

private:
    void updateStyleSheet();
    void updateCountColor();
    void updateIconSizes();
    void align();

    QLineEdit *line_edit_;
    QWidget *leading_;
    QHBoxLayout *leading_layout_;
    QWidget *trailing_;
    QHBoxLayout *trailing_layout_;
    QLabel *count_label_;
    QWidget *last_in_tab_order_;
};

#endif // FIND_FIELD_CONTROLS_H
