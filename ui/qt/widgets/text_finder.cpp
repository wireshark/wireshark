/* text_finder.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <ui/qt/widgets/text_finder.h>

#include <ui/qt/utils/theme_manager.h>
#include <ui/qt/utils/themes/color_math.h>
#include <ui/qt/widgets/match_count_label.h>

#include <QAbstractButton>
#include <QKeyEvent>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QRegularExpression>
#include <QTimer>

// Larger documents are searched only on Enter.
static const int live_search_limit_ = 1000 * 1000;
// More matches than this are counted but not highlighted.
static const qsizetype highlight_limit_ = 10000;

TextFinder::TextFinder(QAbstractScrollArea *text_edit, QLineEdit *find_edit,
                       QAbstractButton *case_button) :
    QObject(find_edit),
    find_edit_(find_edit),
    case_button_(case_button),
    match_count_label_(new MatchCountLabel(find_edit)),
    live_timer_(new QTimer(this)),
    refresh_timer_(new QTimer(this)),
    tool_tip_(find_edit->toolTip()),
    use_regex_(false)
{
    live_timer_->setSingleShot(true);
    live_timer_->setInterval(50);
    connect(live_timer_, &QTimer::timeout, this, [this]() { find(false, true); });
    refresh_timer_->setSingleShot(true);
    refresh_timer_->setInterval(50);
    connect(refresh_timer_, &QTimer::timeout, this, &TextFinder::refresh);

    connect(find_edit, &QLineEdit::textChanged, this, &TextFinder::findTextChanged);
    if (case_button) {
        connect(case_button, &QAbstractButton::toggled, this, &TextFinder::findTextChanged);
    }
    connect(ThemeManager::instance(), &ThemeManager::themeChanged, this, &TextFinder::highlightMatches);
    find_edit->installEventFilter(this);

    setTextEdit(text_edit);
}

void TextFinder::setTextEdit(QAbstractScrollArea *text_edit)
{
    QObject *old_edit = plain_edit_ ? static_cast<QObject *>(plain_edit_) : rich_edit_;
    if (text_edit && text_edit == old_edit) {
        return;
    }
    if (old_edit) {
        clearMatches();
        disconnect(old_edit, nullptr, this, nullptr);
        disconnect(document(), nullptr, this, nullptr);
    }

    plain_edit_ = qobject_cast<QPlainTextEdit *>(text_edit);
    rich_edit_ = qobject_cast<QTextEdit *>(text_edit);
    if (plain_edit_) {
        connect(plain_edit_, &QPlainTextEdit::cursorPositionChanged, this, &TextFinder::updateLabel);
    } else if (rich_edit_) {
        connect(rich_edit_, &QTextEdit::cursorPositionChanged, this, &TextFinder::updateLabel);
    }
    if (document()) {
        connect(document(), &QTextDocument::contentsChanged, this, &TextFinder::documentChanged);
    }
    live_timer_->stop();
    if (liveSearchAllowed()) {
        refresh();
    }
}

void TextFinder::setUseRegex(bool use_regex)
{
    use_regex_ = use_regex;
    findTextChanged();
}

void TextFinder::setSelectionsFunction(SelectionsFunction function)
{
    selections_function_ = std::move(function);
}

void TextFinder::findNext()
{
    find(false, false);
}

void TextFinder::findPrevious()
{
    find(true, false);
}

void TextFinder::refresh()
{
    refresh_timer_->stop();
    if (!find_edit_ || find_edit_->text().isEmpty() || !validateRegex()) {
        return;
    }
    count();
    updateLabel();
}

bool TextFinder::eventFilter(QObject *obj, QEvent *event)
{
    if (obj == find_edit_ && event->type() == QEvent::KeyPress) {
        QKeyEvent *key_event = static_cast<QKeyEvent *>(event);
        if (key_event->key() == Qt::Key_Return || key_event->key() == Qt::Key_Enter) {
            find(key_event->modifiers() & Qt::ShiftModifier, false);
            return true;
        }
    }
    return QObject::eventFilter(obj, event);
}

void TextFinder::findTextChanged()
{
    live_timer_->stop();
    refresh_timer_->stop();
    clearMatches();
    if (!find_edit_) {
        return;
    }
    validateRegex();
    if (!find_edit_->text().isEmpty() && liveSearchAllowed()) {
        live_timer_->start();
    }
}

void TextFinder::documentChanged()
{
    clearMatches();
    if (find_edit_ && !find_edit_->text().isEmpty() && liveSearchAllowed()) {
        refresh_timer_->start();
    }
}

void TextFinder::updateLabel()
{
    match_count_label_->setCountText(match_count_.text(textCursor()));
}

void TextFinder::highlightMatches()
{
    QList<QTextEdit::ExtraSelection> selections;
    QTextDocument *doc = document();
    const QVector<int> &starts = match_count_.starts();
    const QVector<int> &ends = match_count_.ends();
    if (doc && ends.size() == starts.size() && starts.size() <= highlight_limit_) {
        const QColor background = ThemeManager::instance()->color(ThemeManager::HighlightColorOrange);
        const QColor foreground = ColorMath::contrastingText(background);
        for (qsizetype i = 0; i < starts.size(); i++) {
            QTextEdit::ExtraSelection selection;
            selection.cursor = QTextCursor(doc);
            selection.cursor.setPosition(starts.at(i));
            selection.cursor.setPosition(ends.at(i), QTextCursor::KeepAnchor);
            selection.format.setBackground(background);
            selection.format.setForeground(foreground);
            selections.append(selection);
        }
    }
    setSelections(selections);
}

QTextDocument *TextFinder::document() const
{
    if (plain_edit_) {
        return plain_edit_->document();
    }
    if (rich_edit_) {
        return rich_edit_->document();
    }
    return nullptr;
}

QTextCursor TextFinder::textCursor() const
{
    if (plain_edit_) {
        return plain_edit_->textCursor();
    }
    if (rich_edit_) {
        return rich_edit_->textCursor();
    }
    return QTextCursor();
}

void TextFinder::setTextCursor(const QTextCursor &cursor)
{
    if (plain_edit_) {
        plain_edit_->setTextCursor(cursor);
    } else if (rich_edit_) {
        rich_edit_->setTextCursor(cursor);
    }
}

QTextDocument::FindFlags TextFinder::findFlags() const
{
    QTextDocument::FindFlags flags;
    if (!case_button_ || case_button_->isChecked()) {
        flags |= QTextDocument::FindCaseSensitively;
    }
    return flags;
}

bool TextFinder::validateRegex()
{
    QString error;
    if (use_regex_ && !find_edit_->text().isEmpty()) {
        const QRegularExpression regex(find_edit_->text(), QRegularExpression::UseUnicodePropertiesOption);
        if (!regex.isValid()) {
            error = regex.errorString();
        }
    }
    find_edit_->setToolTip(error.isEmpty() ? tool_tip_ : tr("Invalid regular expression: %1").arg(error));
    return error.isEmpty();
}

bool TextFinder::liveSearchAllowed() const
{
    const QTextDocument *doc = document();
    return doc && doc->characterCount() <= live_search_limit_;
}

QTextCursor TextFinder::findFrom(const QTextCursor &from, QTextDocument::FindFlags flags) const
{
    QTextDocument *doc = document();
    if (use_regex_) {
        // QTextDocument::find() makes the regular expression case insensitive
        // unless QTextDocument::FindCaseSensitively is given.
        const QRegularExpression regex(find_edit_->text(), QRegularExpression::UseUnicodePropertiesOption);
        return doc->find(regex, from, flags);
    }
    return doc->find(find_edit_->text(), from, flags);
}

void TextFinder::find(bool backward, bool live)
{
    live_timer_->stop();
    QTextDocument *doc = document();
    if (!doc || !find_edit_ || find_edit_->text().isEmpty() || !validateRegex()) {
        return;
    }
    count();

    QTextDocument::FindFlags flags = findFlags();
    if (backward) {
        flags |= QTextDocument::FindBackward;
    }
    QTextCursor from = textCursor();
    if (live) {
        // Keep the current match while it still matches the longer text.
        from.setPosition(from.selectionStart());
    }
    QTextCursor match = findFrom(from, flags);
    if (match.isNull()) {
        from = QTextCursor(doc);
        from.movePosition(backward ? QTextCursor::End : QTextCursor::Start);
        match = findFrom(from, flags);
    }

    if (!match.isNull()) {
        setTextCursor(match);
        emit matchSelected();
    }
    updateLabel();
}

void TextFinder::count()
{
    if (match_count_.count(document(), find_edit_->text(), use_regex_, findFlags())) {
        highlightMatches();
    }
}

void TextFinder::clearMatches()
{
    if (!match_count_.starts().isEmpty()) {
        setSelections(QList<QTextEdit::ExtraSelection>());
    }
    match_count_.clear();
    match_count_label_->setCountText(QString());
}

void TextFinder::setSelections(const QList<QTextEdit::ExtraSelection> &selections)
{
    if (selections_function_) {
        selections_function_(plain_edit_ ? static_cast<QAbstractScrollArea *>(plain_edit_) : rich_edit_, selections);
    } else if (plain_edit_) {
        plain_edit_->setExtraSelections(selections);
    } else if (rich_edit_) {
        rich_edit_->setExtraSelections(selections);
    }
}
