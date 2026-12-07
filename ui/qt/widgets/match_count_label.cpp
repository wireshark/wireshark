/* match_count_label.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <ui/qt/widgets/match_count_label.h>

#include <ui/qt/utils/theme_manager.h>
#include <ui/qt/utils/zoom_scaling.h>

#include <QEvent>
#include <QLineEdit>
#include <QPainter>
#include <QPainterPath>

MatchCountLabel::MatchCountLabel(QLineEdit *line_edit) :
    QLabel(line_edit),
    line_edit_(line_edit)
{
    setAlignment(Qt::AlignCenter);
    setCursor(Qt::ArrowCursor);
#ifdef Q_OS_MACOS
    ZoomScaling::scaleMacControlSize(this);
#endif
    hide();
    line_edit_->installEventFilter(this);
}

void MatchCountLabel::setCountText(const QString &text)
{
    if (text == this->text() && isHidden() == text.isEmpty()) {
        return;
    }
    setText(text);
    setVisible(!text.isEmpty());
    align();
}

bool MatchCountLabel::eventFilter(QObject *obj, QEvent *event)
{
    if (obj == line_edit_ && (event->type() == QEvent::Resize || event->type() == QEvent::FontChange)) {
        align();
    }
    return QLabel::eventFilter(obj, event);
}

void MatchCountLabel::changeEvent(QEvent *event)
{
    if (event->type() == QEvent::FontChange) {
        align();
    }
    QLabel::changeEvent(event);
}

void MatchCountLabel::paintEvent(QPaintEvent *)
{
    // The neutral field background, divider and text, rounded on the right to
    // stay inside the line edit's frame.
    ThemeManager *tm = ThemeManager::instance();
    QPainter painter(this);
    QPainterPath clip;
    clip.addRoundedRect(QRect(-3, 0, width() + 3, height()), 2, 2);
    painter.setClipPath(clip);
    painter.fillRect(rect(), tm->color(ThemeManager::PaletteBase));
    painter.setPen(QPen(tm->color(ThemeManager::BorderField), 1));
    painter.drawLine(QLineF(0.5, 0, 0.5, height()));
    painter.setPen(tm->color(ThemeManager::MutedText));
    painter.drawText(rect(), static_cast<int>(alignment()), text());
}

void MatchCountLabel::align()
{
    if (isHidden()) {
        line_edit_->setTextMargins(0, 0, 0, 0);
        return;
    }

    const QRect inner = line_edit_->rect().adjusted(1, 1, -1, -1);
    const int width = fontMetrics().horizontalAdvance(text()) + ZoomScaling::scaledPixels(12);
    setGeometry(inner.right() + 1 - width, inner.top(), width, inner.height());
    line_edit_->setTextMargins(0, 0, width, 0);
}
