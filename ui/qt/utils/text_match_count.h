/** @file
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef TEXT_MATCH_COUNT_H
#define TEXT_MATCH_COUNT_H

#include <QCoreApplication>
#include <QString>
#include <QTextDocument>
#include <QVector>

class QTextCursor;

/**
 * @brief Counts the matches of a find in a text document and describes the
 *        count for a MatchCountLabel.
 */
class TextMatchCount
{
    Q_DECLARE_TR_FUNCTIONS(TextMatchCount)

public:
    /**
     * @brief Counts the matches of @a text in @a doc, unless the same
     *        search is already counted.
     * @param doc The document to search.
     * @param text The text or regular expression to find.
     * @param use_regex @c true if @a text is a regular expression.
     * @param flags The find flags; QTextDocument::FindBackward is ignored.
     * @return @c true if the matches were counted, @c false if the same
     *         search was already counted or there is nothing to count.
     */
    bool count(QTextDocument *doc, const QString &text, bool use_regex,
               QTextDocument::FindFlags flags);

    /**
     * @brief Sets the start positions of matches found by the caller.
     * @param positions The match start positions, in increasing order.
     */
    void setPositions(const QVector<int> &positions);

    /**
     * @brief Forgets the count.
     */
    void clear();

    /**
     * @brief The match start positions, in increasing order.
     */
    const QVector<int> &starts() const { return positions_; }

    /**
     * @brief The match end positions, in the order of starts(). Empty when
     *        the positions were set with setPositions().
     */
    const QVector<int> &ends() const { return ends_; }

    /**
     * @brief The count text: the position of the match selected by
     *        @a current and the total, the total, or empty when nothing
     *        is counted.
     * @param current The cursor with the selected match, if any.
     * @return The text to show.
     */
    QString text(const QTextCursor &current) const;

private:
    QString key_;            /**< Search counted. */
    QVector<int> positions_; /**< Match start positions, in order. */
    QVector<int> ends_;      /**< Match end positions. */
    bool counted_ = false;   /**< @c true when positions_ holds a count. */
};

#endif // TEXT_MATCH_COUNT_H
