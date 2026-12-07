/** @file
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef MATCH_COUNT_LABEL_H
#define MATCH_COUNT_LABEL_H

#include <QLabel>

class QLineEdit;

/**
 * @brief Label showing a match count at the right end of a line edit,
 *        separated from the text by a divider line.
 */
class MatchCountLabel : public QLabel
{
    Q_OBJECT

public:
    /**
     * @brief Creates a hidden label inside @a line_edit.
     * @param line_edit The line edit to show the count in.
     */
    explicit MatchCountLabel(QLineEdit *line_edit);

    /**
     * @brief Shows @a text, or hides the label for an empty text.
     * @param text The count text.
     */
    void setCountText(const QString &text);

protected:
    bool eventFilter(QObject *obj, QEvent *event) override;
    void changeEvent(QEvent *event) override;
    void paintEvent(QPaintEvent *event) override;

private:
    void align();

    QLineEdit *line_edit_;
};

#endif // MATCH_COUNT_LABEL_H
