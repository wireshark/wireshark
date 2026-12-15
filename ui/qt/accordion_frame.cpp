/* accordion_frame.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include "accordion_frame.h"

#include "ui/util.h"
#include <ui/qt/utils/font_manager.h>
#include <ui/qt/utils/zoom_scaling.h>
#include <ui/qt/utils/theme_manager.h>

#include <QEvent>
#include <QLayout>
#include <QPropertyAnimation>
#include <QTimer>

const int duration_ = 150;

AccordionFrame::AccordionFrame(QWidget *parent) :
    QFrame(parent),
    frame_height_(0),
    design_max_height_(-1),
    contents_(nullptr)
{
    updateStyleSheet();
    connect(ThemeManager::instance(), &ThemeManager::themeChanged,
            this, &AccordionFrame::updateStyleSheet);

    animation_ = new QPropertyAnimation(this, "maximumHeight", this);
    animation_->setDuration(duration_);
    animation_->setEasingCurve(QEasingCurve::InOutQuad);
    connect(animation_, &QPropertyAnimation::finished, this, &AccordionFrame::animationFinished);
    connect(FontManager::instance(), &FontManager::zoomChanged,
            this, &AccordionFrame::applyZoomedMaxHeight);
#ifdef Q_OS_MACOS
    // After a zoom or a font change, once the controls have their new size.
    connect(FontManager::instance(), &FontManager::applicationFontChanged, this, [this]() {
        QTimer::singleShot(0, this, [this]() { ZoomScaling::alignMacRowHeights(contentsWidget()); });
    });
#endif
}

QSize AccordionFrame::sizeHint() const
{
    if (!contents_) {
        return QFrame::sizeHint();
    }
    return contents_->sizeHint().grownBy(contentsMargins());
}

QSize AccordionFrame::minimumSizeHint() const
{
    if (!contents_) {
        return QFrame::minimumSizeHint();
    }
    return contents_->minimumSizeHint().grownBy(contentsMargins());
}

QWidget *AccordionFrame::contentsWidget()
{
    moveLayoutToContents();
    return contents_ ? contents_ : this;
}

bool AccordionFrame::event(QEvent *event)
{
    if (event->type() == QEvent::Polish) {
        moveLayoutToContents();
    }
    return QFrame::event(event);
}

bool AccordionFrame::eventFilter(QObject *watched, QEvent *event)
{
    if (watched == contents_ && event->type() == QEvent::LayoutRequest) {
        updateGeometry();
        placeContents();
    }
    return QFrame::eventFilter(watched, event);
}

void AccordionFrame::resizeEvent(QResizeEvent *event)
{
    QFrame::resizeEvent(event);
    placeContents();
}

void AccordionFrame::moveLayoutToContents()
{
    if (contents_ || !layout()) {
        return;
    }
    contents_ = new QWidget(this);
    // Takes the layout, and the widgets in it, from the frame.
    contents_->setLayout(layout());
    contents_->installEventFilter(this);
    updateGeometry();
    placeContents();
}

void AccordionFrame::placeContents()
{
    if (!contents_) {
        return;
    }
    const QRect rect = contentsRect();
    contents_->setGeometry(rect.x(), rect.y(), rect.width(), contents_->sizeHint().height());
}

int AccordionFrame::zoomedMaxHeight()
{
    // Subclasses set their .ui size limits after this class's constructor,
    // and the animations below overwrite maximumHeight, so the design cap is
    // read once, before the first animation or zoom step writes it.
    if (design_max_height_ < 0) {
        design_max_height_ = maximumHeight();
    }
    return ZoomScaling::scaledSizeLimit(design_max_height_);
}

void AccordionFrame::applyZoomedMaxHeight()
{
    // animationFinished() applies the cap when a running animation ends.
    if (animation_->state() == QAbstractAnimation::Running) {
        return;
    }
    setMaximumHeight(zoomedMaxHeight());
}

void AccordionFrame::animatedShow()
{
#ifdef Q_OS_MACOS
    // An open frame can show controls that were hidden.
    ZoomScaling::alignMacRowHeights(contentsWidget());
#endif
    if (isVisible()) {
        show();
        return;
    }

    // A previous animation can leave maximumHeight at an old measured
    // height, which is too small after a zoom in. Measure under the cap.
    setMaximumHeight(zoomedMaxHeight());

    if (!display_is_remote()) {
        // The size hint is the natural height of the controls. The layout of
        // a hidden frame can hold the size from before a zoom or font change.
        if (QLayout *contents_layout = contentsWidget()->layout()) {
            contents_layout->invalidate();
            contents_layout->activate();
        }
        frame_height_ = qMin(sizeHint().height(), zoomedMaxHeight());
        if (frame_height_ > 0) {
            animation_->setStartValue(0);
            animation_->setEndValue(frame_height_);
            animation_->start();
        }
    }
    show();
}

void AccordionFrame::animatedHide()
{
    if (!isVisible()) {
        hide();
        return;
    }

    if (!display_is_remote()) {
        animation_->setStartValue(height());
        animation_->setEndValue(0);
        animation_->start();
    } else {
        hide();
    }
}

void AccordionFrame::animationFinished()
{
    if (animation_->currentValue().toInt() < 1) {
        hide();
    }
    // After a show the measured height must not stay the cap, or the frame
    // cannot grow with later font or zoom changes.
    setMaximumHeight(zoomedMaxHeight());
}

void AccordionFrame::updateStyleSheet()
{
    setStyleSheet(ThemeManager::styleSheet(QStringLiteral("widgets/accordion-frame")));
}
