/* filter_completer.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <ui/qt/models/filter_completer.h>

#include <QAbstractItemModel>
#include <QAbstractItemView>
#include <QEvent>
#include <QScreen>
#include <QScrollBar>
#include <QTimer>

#include <algorithm>

FilterCompleter::FilterCompleter(QObject *parent) :
    QCompleter(parent)
{
    setCaseSensitivity(Qt::CaseInsensitive);
    setCompletionMode(QCompleter::PopupCompletion);
    // History + field completions arrive in their own (recency / registration)
    // order, so do not assume the model is sorted.
    setModelSorting(QCompleter::UnsortedModel);

    // popup() lazily builds the default view; watch it so we can size it to its
    // content rather than the (full-width) host field.
    popup()->installEventFilter(this);

    // Typing narrows the list while the popup stays open. QCompleter then
    // re-runs its geometry call, but with an unchanged height no Show or
    // Resize reaches the popup, so refit whenever the matches change.
    connect(completionModel(), &QAbstractItemModel::modelReset, this, [this]() {
        if (popup()->isVisible())
            refitLater();
    });
}

void FilterCompleter::refitLater()
{
    // One keystroke resets the completion model several times; coalesce the
    // refits until control returns to the event loop.
    if (refit_pending_)
        return;
    refit_pending_ = true;
    QTimer::singleShot(0, this, [this]() {
        refit_pending_ = false;
        if (popup()->isVisible())
            fitPopupWidth(popup(), false);
    });
}

bool FilterCompleter::eventFilter(QObject *watched, QEvent *event)
{
    // Do NOT call popup() here. During the popup's own lazy construction Qt
    // dispatches events through this filter before QCompleter has stored the
    // view, so popup() would build a fresh view and re-enter unbounded
    // (stack overflow). The filter is installed only on the popup, so the
    // watched object is the view we want to size.
    if (event->type() == QEvent::Show) {
        if (auto *view = qobject_cast<QAbstractItemView *>(watched))
            fitPopupWidth(view, true);
    } else if (event->type() == QEvent::Resize) {
        refitLater();
    }
    return QCompleter::eventFilter(watched, event);
}

void FilterCompleter::fitPopupWidth(QAbstractItemView *view, bool fresh)
{
    // Some protocols have thousands of fields, so measure only the first rows,
    // as QHeaderView does with resizeContentsPrecision. History and bookmarks
    // come first, so long recent filters are always measured.
    const int max_measured_rows = 1000;
    const QAbstractItemModel *model = view->model();
    const int rows = model->rowCount();
    int content = 0;
    for (int row = 0; row < std::min(rows, max_measured_rows); ++row)
        content = std::max(content, view->sizeHintForIndex(model->index(row, 0)).width());

    const int frame = 2 * view->frameWidth();
    int width = content + frame;
    // The scroll bar's visibility lags a model reset, so go by the row count.
    if (view->verticalScrollBar() && rows > maxVisibleItems())
        width += view->verticalScrollBar()->sizeHint().width();

    // Keep short lists from collapsing to a sliver, and keep long recent
    // filters within the field and the screen; the view elides the rest.
    width = std::max(width, view->fontMetrics().averageCharWidth() * 20 + frame);
    if (QWidget *host = widget()) {
        int cap = host->width();
        if (host->screen())
            cap = std::min(cap, host->screen()->availableGeometry().width());
        width = std::min(width, cap);
    }

    // Fit afresh each time the popup opens. While it stays open, grow at once
    // but shrink only when the list needs much less room, so the popup does
    // not jitter as each keystroke changes the longest match a little.
    const int current = view->maximumWidth();
    if (!fresh && width < current && width * 4 > current * 3)
        return;
    // setFixedWidth pins min == max, so QCompleter's geometry call is clamped
    // to this width.
    if (width > 0 && width != current)
        view->setFixedWidth(width);
}

QStringList FilterCompleter::splitPath(const QString &path) const
{
    // Match against the final token. With an explicit token-character set we
    // walk back from the end while characters remain valid; otherwise we fall
    // back to the last whitespace-delimited word.
    qsizetype start = path.length();
    while (start > 0) {
        const QChar c = path.at(start - 1);
        const bool in_token = token_chars_.isEmpty() ? !c.isSpace()
                                                      : token_chars_.contains(c);
        if (!in_token)
            break;
        --start;
    }
    return QStringList(path.mid(start));
}

QString FilterCompleter::pathFromIndex(const QModelIndex &index) const
{
    if (!index.isValid())
        return QString();
    return index.data(Qt::DisplayRole).toString();
}
