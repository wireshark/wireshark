/* filter_edit.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <ui/qt/widgets/filter_edit.h>

#include <ui/qt/models/filter_validator.h>
#include <ui/qt/models/filter_completer.h>

#include <QAbstractItemView>
#include <QKeyEvent>
#include <QPainter>
#include <QScrollBar>
#include <QStyle>
#include <QStyleOptionFrame>
#include <QTimer>
#include <ui/qt/utils/themes/themed_icon.h>
#include <cmath>
#include <limits>
#include <utility>

// Debounce before running the (synchronous) validator after a text change.
static constexpr int validation_debounce_ms_ = 75;

FilterEdit::FilterEdit(QWidget *parent) :
    QLineEdit(parent),
    validator_(nullptr),
    completer_(nullptr),
    state_(SyntaxState::Empty),
    debounce_(new QTimer(this))
{
    setMaxLength(std::numeric_limits<quint32>::max());

    debounce_->setSingleShot(true);
    debounce_->setInterval(validation_debounce_ms_);
    connect(debounce_, &QTimer::timeout, this, &FilterEdit::validateNow);
    connect(this, &QLineEdit::textChanged, this, &FilterEdit::onTextChanged);
}

QString FilterEdit::syntaxStateName() const
{
    switch (state_) {
    case SyntaxState::Empty:        return QStringLiteral("empty");
    case SyntaxState::Busy:         return QStringLiteral("busy");
    case SyntaxState::Intermediate: return QStringLiteral("intermediate");
    case SyntaxState::Invalid:      return QStringLiteral("invalid");
    case SyntaxState::Deprecated:   return QStringLiteral("deprecated");
    case SyntaxState::Valid:        return QStringLiteral("valid");
    }
    return QStringLiteral("empty");
}

void FilterEdit::setValidator(FilterValidator *validator)
{
    if (validator_ == validator)
        return;
    delete validator_;
    validator_ = validator;
    if (validator_)
        validator_->setParent(this);
    validateNow();
}

void FilterEdit::setCompleter(FilterCompleter *completer)
{
    if (completer_ == completer)
        return;
    // Detach the old completer from QLineEdit before deleting it so the line
    // edit never holds a dangling pointer.
    QLineEdit::setCompleter(nullptr);
    delete completer_;
    completer_ = completer;
    if (completer_) {
        completer_->setParent(this);
        QLineEdit::setCompleter(completer_);
    }
}

QString FilterEdit::lastError() const
{
    return validator_ ? validator_->lastError() : QString();
}

QString FilterEdit::lastErrorFull() const
{
    return validator_ ? validator_->lastErrorFull(text()) : QString();
}

QString FilterEdit::deprecatedToken() const
{
    return validator_ ? validator_->deprecatedToken() : QString();
}

void FilterEdit::insertFilter(const QString &filter)
{
    if (hasSelectedText()) {
        backspace();
    }

    if (filter.isEmpty()) {
        return;
    }

    QStringList newText = { text() };
    if ( cursorPosition() > 0) {
        newText.prepend(filter);
    } else {
        newText.append(filter);
    }

    setText(newText.join(' '));
}

void FilterEdit::onTextChanged()
{
    // An emptied field has nothing to validate. Resolve it right away so a stale
    // Invalid/Valid state doesn't linger (tint behind removed buttons) for the
    // debounce interval.
    if (text().isEmpty()) {
        validateNow();
        return;
    }
    debounce_->start();
}

bool FilterEdit::isValidationPending() const
{
    return debounce_->isActive();
}

void FilterEdit::setState(SyntaxState state)
{
    if (std::exchange(state_, state) == state) {
        // "All happy [filters] are alike; each unhappy [filter] is unhappy
        // in its own way." If the state is unchanged but unhappy, still
        // emit the status because the precise error message may have changed.
        switch (state_) {
        case SyntaxState::Invalid:
        case SyntaxState::Deprecated:
            emit syntaxStateChanged(state_);
            break;
        default:
            break;
        }
        return;
    }

    // The syntaxState QSS property changed; re-evaluate the stylesheet so the
    // new tint and its contrasting text color apply. addAction-based chrome
    // reflows itself, so there is no geometry to recompute here.
    style()->unpolish(this);
    style()->polish(this);
    update();
    emit syntaxStateChanged(state_);
}

void FilterEdit::validateNow()
{
    debounce_->stop();
    const QString current = text();

    // No validator, or nothing typed: never tinted.
    if (!validator_ || current.isEmpty()) {
        setState(SyntaxState::Empty);
        emit validated();
        return;
    }

    QString input = current;
    int pos = cursorPosition();
    const QValidator::State result = validator_->validate(input, pos);
    const FilterValidator::Detail detail = validator_->lastDetail();

    // State mapping — the semantic core of the tinting. QValidator only
    // distinguishes Invalid / Intermediate / Acceptable; the deprecation split
    // comes from the validator's Detail, read immediately after validate().
    SyntaxState mapped;
    switch (result) {
    case QValidator::Invalid:
        mapped = SyntaxState::Invalid;
        break;
    case QValidator::Intermediate:
        // "Still typing, not wrong yet" — neutral, must never read as an error.
        mapped = SyntaxState::Intermediate;
        break;
    case QValidator::Acceptable:
    default:
        mapped = detail.deprecatedToken.isEmpty() ? SyntaxState::Valid
                                                  : SyntaxState::Deprecated;
        break;
    }
    setState(mapped);
    emit validated();
}

void FilterEdit::keyPressEvent(QKeyEvent *event)
{
    if (completer_ && completer_->popup()->isVisible()
            && completer_->popup()->currentIndex().isValid()
            && (event->key() == Qt::Key_Enter || event->key() == Qt::Key_Return)) {
        // The completer inserts the selected entry.
        event->ignore();
        return;
    }
    QLineEdit::keyPressEvent(event);
    if (completer_ && completer_->popup()->isVisible()) {
        QRect cr = cursorRect();
        cr.setWidth(completer_->popup()->sizeHintForColumn(0)
                    + completer_->popup()->verticalScrollBar()->sizeHint().width());
        completer_->complete(cr);
    }
}

// invalid indicator
void FilterEdit::paintEvent(QPaintEvent *event)
{
    QLineEdit::paintEvent(event);

    const char *si_name;
    switch (state_) {
    case SyntaxState::Invalid:
        si_name = "filter-invalid";
        break;
    case SyntaxState::Deprecated:
        si_name = "filter-deprecated";
        break;
    default:
        return;
    }

    QStyleOptionFrame opt;
    initStyleOption(&opt);

    // Contents rect minus the reserved text margins: subclasses such as
    // FilterExpressionEdit reserve those for inline buttons and paint an opaque
    // neutral strip over them after this runs, which would hide the icon.
    const QRect cr = style()->subElementRect(QStyle::SE_LineEditContents, &opt, this)
                         .marginsRemoved(textMargins());
    QRect sir(0, 0, 14, 14); 
    const int textWidth = fontMetrics().boundingRect(text()).width();
    const int margin = 2 * 6 + 1;

    if (cr.width() - margin - textWidth < sir.width() || cr.height() < sir.height()) {
        return;
    }

    const QIcon state_icon = ThemedIcon(si_name);
    if (state_icon.isNull()) {
        return;
    }

    const int si_off = (cr.height() - sir.height()) / 2;
    sir.moveTop(cr.top() + si_off);
    sir.moveRight(cr.right() - si_off);

    // paint icon
    QPainter painter(this);
    painter.save();
    painter.setOpacity(0.25);
    state_icon.paint(&painter, sir);
    painter.restore();
}
