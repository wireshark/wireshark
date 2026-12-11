/** @file
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef UI_QT_SEARCH_LINE_EDIT_H_
#define UI_QT_SEARCH_LINE_EDIT_H_

#include <QLineEdit>

class QTimer;

/**
 * @brief A QLineEdit for searching and filtering lists.
 *
 * It has the standard clear button and reports changes of the text with
 * searchTextChanged() after the pause set by the debounce preference.
 */
class SearchLineEdit : public QLineEdit
{
    Q_OBJECT

public:
    explicit SearchLineEdit(QWidget *parent = nullptr);

    /** @brief Whether the text changed and searchTextChanged() has not been emitted yet. */
    bool isSearchPending() const;

    /** @brief Sets the text without emitting searchTextChanged(). */
    void setTextQuietly(const QString &text);

    /** @brief Emits searchTextChanged() now if it is pending. */
    void flushSearch();

signals:
    /**
     * @brief The text changed and the user paused typing. Emitted at once
     * when the field is cleared or flushSearch() is called.
     * @param text The text.
     */
    void searchTextChanged(const QString &text);

private:
    QTimer *debounce_timer_;
    bool quiet_ = false;
};

#endif // UI_QT_SEARCH_LINE_EDIT_H_
