/** @file
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef TEXT_FINDER_H
#define TEXT_FINDER_H

#include <ui/qt/utils/text_match_count.h>

#include <QList>
#include <QObject>
#include <QPointer>
#include <QTextCursor>
#include <QTextEdit>

#include <functional>

class FindFieldControls;
class QAbstractScrollArea;
class QAction;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QTimer;

/**
 * @brief Finds text in a QPlainTextEdit or QTextEdit from a find field.
 *
 * Searches as the find text is typed, moves between matches with Enter
 * and Shift+Enter, clears the find text with Esc, highlights every match,
 * and shows the match count and the match option toggles in the find field.
 */
class TextFinder : public QObject
{
    Q_OBJECT

public:
    /** @brief Applies the match highlights to a text edit. */
    using SelectionsFunction = std::function<void(QAbstractScrollArea *, const QList<QTextEdit::ExtraSelection> &)>;

    /**
     * @brief Creates a finder for the text in @a text_edit.
     * The Find previous and Find next buttons get their icons, tool tips
     * and names, and are enabled while there is something to find.
     * @param text_edit A QPlainTextEdit or QTextEdit, or nullptr.
     * @param find_edit The find field; also the parent of the finder.
     * @param previous The Find previous button.
     * @param next The Find next button.
     */
    TextFinder(QAbstractScrollArea *text_edit, QLineEdit *find_edit, QPushButton *previous, QPushButton *next);

    /**
     * @brief Sets the text edit to search, a QPlainTextEdit or QTextEdit,
     *        and counts the matches in it without moving its cursor.
     * @param text_edit The text edit, or nullptr.
     */
    void setTextEdit(QAbstractScrollArea *text_edit);

    /**
     * @brief Finds the next match at or after a position.
     * @param from The position to search from.
     * @return The match, or a null cursor if there is no match or the
     *         find text is not a valid regular expression.
     */
    QTextCursor findMatch(const QTextCursor &from) const;

    /**
     * @brief Sets how the match highlights are applied to the text edit,
     *        for a text edit that has extra selections of its own.
     * @param function Applies the highlights; the default sets them as the
     *        text edit's extra selections.
     */
    void setSelectionsFunction(SelectionsFunction function);

public slots:
    /** @brief Selects the next match, wrapping at the end. */
    void findNext();

    /** @brief Selects the previous match, wrapping at the start. */
    void findPrevious();

    /** @brief Counts and highlights the matches again without moving. */
    void refresh();

signals:
    /** @brief Emitted when a find has selected a match. */
    void matchSelected();

protected:
    bool eventFilter(QObject *obj, QEvent *event) override;

private slots:
    void findTextChanged();
    void documentChanged();
    void updateLabel();
    void highlightMatches();

private:
    QPointer<QPlainTextEdit> plain_edit_;
    QPointer<QTextEdit> rich_edit_;
    QPointer<QLineEdit> find_edit_;
    QPushButton *previous_button_;
    QPushButton *next_button_;
    FindFieldControls *controls_;
    QAction *case_action_;
    QAction *whole_word_action_;
    QAction *regex_action_;
    TextMatchCount match_count_;
    SelectionsFunction selections_function_;
    QTimer *live_timer_;    /**< Starts a search after typing stops. */
    QTimer *refresh_timer_; /**< Recounts after the text changes. */
    bool find_text_valid_;  /**< False for an invalid regular expression. */

    QTextDocument *document() const;
    QTextCursor textCursor() const;
    void setTextCursor(const QTextCursor &cursor);
    QTextDocument::FindFlags findFlags() const;
    bool useRegex() const;
    bool validateRegex();
    bool liveSearchAllowed() const;
    QTextCursor findFrom(const QTextCursor &from, QTextDocument::FindFlags flags) const;
    void find(bool backward, bool live);
    void count();
    void clearMatches();
    void setSelections(const QList<QTextEdit::ExtraSelection> &selections);
    void updateButtons();
    void retranslate();
};

#endif // TEXT_FINDER_H
