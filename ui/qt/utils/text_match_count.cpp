/* text_match_count.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <ui/qt/utils/text_match_count.h>

#include <QRegularExpression>
#include <QTextCursor>

#include <algorithm>

bool TextMatchCount::count(QTextDocument *doc, const QString &text, bool use_regex,
                           QTextDocument::FindFlags flags)
{
    flags &= ~QTextDocument::FindBackward;
    const QString key = QStringLiteral("%1\n%2\n%3")
            .arg(use_regex)
            .arg(static_cast<int>(flags))
            .arg(text);
    if (counted_ && key == key_) {
        return false;
    }
    clear();
    if (!doc || text.isEmpty()) {
        return false;
    }

    QRegularExpression regex;
    if (use_regex) {
        regex = QRegularExpression(text, QRegularExpression::UseUnicodePropertiesOption);
        if (!regex.isValid()) {
            return false;
        }
    }

    QTextCursor cursor(doc);
    while (true) {
        QTextCursor match = use_regex ? doc->find(regex, cursor, flags) : doc->find(text, cursor, flags);
        if (match.isNull()) {
            break;
        }
        if (match.hasSelection()) {
            positions_.append(match.selectionStart());
            ends_.append(match.selectionEnd());
        } else if (match.atEnd()) {
            break;
        } else {
            // Step past an empty match.
            match.movePosition(QTextCursor::NextCharacter);
        }
        cursor = match;
    }
    key_ = key;
    counted_ = true;
    return true;
}

void TextMatchCount::setPositions(const QVector<int> &positions)
{
    key_.clear();
    positions_ = positions;
    ends_.clear();
    counted_ = true;
}

void TextMatchCount::clear()
{
    key_.clear();
    positions_.clear();
    ends_.clear();
    counted_ = false;
}

QString TextMatchCount::text(const QTextCursor &current) const
{
    if (!counted_) {
        return QString();
    }
    if (positions_.isEmpty()) {
        return tr("Not found");
    }

    const qsizetype total = positions_.size();
    if (current.hasSelection()) {
        auto it = std::lower_bound(positions_.cbegin(), positions_.cend(), current.selectionStart());
        if (it != positions_.cend() && *it == current.selectionStart()) {
            return tr("%1 of %2").arg(it - positions_.cbegin() + 1).arg(total);
        }
    }
    return tr("%n match(es)", "", static_cast<int>(total));
}
