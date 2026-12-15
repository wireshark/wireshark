/** @file
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef ACCORDION_FRAME_H
#define ACCORDION_FRAME_H

#include <QFrame>

class QPropertyAnimation;

/**
 * @brief A QFrame that shows and hides itself with a slide animation.
 *
 * The layout set on the frame moves to an inner widget when the frame is
 * polished, or when contentsWidget() is called. The inner widget has the
 * height of its size hint, so its controls are revealed instead of
 * squashed while the frame opens or closes, and keep their place while the
 * frame catches up with a change of that height.
 */
class AccordionFrame : public QFrame
{
    Q_OBJECT
public:
    /**
     * @brief Create an AccordionFrame with the given parent.
     * @param parent The parent widget of the frame, or nullptr if it has no parent.
     */
    explicit AccordionFrame(QWidget *parent = 0);

    QSize sizeHint() const override;
    QSize minimumSizeHint() const override;

    /**
     * @brief Show the frame with a slide-down animation.
     */
    void animatedShow();

    /**
     * @brief Hide the frame with a slide-up animation.
     */
    void animatedHide();

    /** @brief Reapply the stylesheet after a palette or style change. */
    void updateStyleSheet();

signals:
    /**
     * @brief Emitted when the frame's visibility changes.
     * @param visible true when the frame becomes visible; false when hidden.
     */
    void visibilityChanged(bool visible);

protected:
    bool event(QEvent *event) override;
    bool eventFilter(QObject *watched, QEvent *event) override;
    void resizeEvent(QResizeEvent *event) override;

    /** @brief Emit visibilityChanged(false) when the frame is hidden. */
    virtual void hideEvent(QHideEvent *) override { emit visibilityChanged(false); }

    /** @brief Emit visibilityChanged(true) when the frame is shown. */
    virtual void showEvent(QShowEvent *) override { emit visibilityChanged(true); }

private:
    int frame_height_;           /**< Height measured by animatedShow(); only the end value of the show animation. */
    int design_max_height_;      /**< maximumHeight before the first animation or zoom step (the .ui value); -1 until read. */
    QPropertyAnimation *animation_; /**< Animation that drives the maximumHeight property. */
    QWidget *contents_;          /**< Inner widget that holds the layout; nullptr until it is moved. */

    /**
     * @brief The widget that holds the layout of the controls.
     * @return The inner widget, or the frame if it has no layout.
     */
    QWidget *contentsWidget();
    void moveLayoutToContents();
    void placeContents();

    /** @brief The height cap at the current zoom level. */
    int zoomedMaxHeight();

private slots:
    /**
     * @brief Finalise the state of the frame after an animation completes.
     */
    void animationFinished();

    /**
     * @brief Re-apply the height cap after a zoom step unless an animation is running.
     */
    void applyZoomedMaxHeight();
};

#endif // ACCORDION_FRAME_H
