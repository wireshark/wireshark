/* search_line_edit.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <ui/qt/widgets/search_line_edit.h>

#include <epan/prefs.h>

#include <QTimer>

SearchLineEdit::SearchLineEdit(QWidget *parent) :
    QLineEdit(parent)
{
    setClearButtonEnabled(true);

    debounce_timer_ = new QTimer(this);
    debounce_timer_->setSingleShot(true);
    connect(debounce_timer_, &QTimer::timeout, this, [this]() {
        emit searchTextChanged(text());
    });

    connect(this, &QLineEdit::textChanged, this, [this](const QString &text) {
        if (quiet_) {
            return;
        }
        if (text.isEmpty()) {
            debounce_timer_->stop();
            emit searchTextChanged(text);
        } else {
            debounce_timer_->start(prefs.gui_debounce_timer);
        }
    });
}

bool SearchLineEdit::isSearchPending() const
{
    return debounce_timer_->isActive();
}

void SearchLineEdit::setTextQuietly(const QString &text)
{
    debounce_timer_->stop();
    quiet_ = true;
    setText(text);
    quiet_ = false;
}

void SearchLineEdit::flushSearch()
{
    if (debounce_timer_->isActive()) {
        debounce_timer_->stop();
        emit searchTextChanged(text());
    }
}
