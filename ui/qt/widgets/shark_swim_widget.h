/** @file
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef SHARK_SWIM_WIDGET_H
#define SHARK_SWIM_WIDGET_H

#include <QList>
#include <QWidget>

class QVariantAnimation;

/**
 * @brief A thin row in which a small pixel-art shark swims across the screen.
 *
 * Shown at the bottom of the welcome page on shark day. The shark swims once per call
 * to swim() and when the row is clicked, unless it is already swimming. A click while
 * it is swimming makes it swim faster for a moment.
 */
class SharkSwimWidget : public QWidget
{
    Q_OBJECT
public:
    /**
     * @brief Constructs a new SharkSwimWidget.
     * @param parent The parent widget.
     */
    explicit SharkSwimWidget(QWidget *parent = nullptr);

    /**
     * @brief Lets the shark swim across the row if it isn't already swimming.
     */
    void swim();

    /**
     * @brief Returns whether the shark is currently swimming.
     * @return True while the swim animation is running.
     */
    bool isSwimming() const;

    /**
     * @brief Sets whether the row is not shown on shark day, as checked in its context menu.
     * @param hidden True if the row is not shown on shark day.
     */
    void setHiddenOnSharkDay(bool hidden);

    QSize sizeHint() const override;
    QSize minimumSizeHint() const override;

signals:
    /**
     * @brief Emitted when the user chooses to hide the row for now from its context menu.
     */
    void dismissRequested();

    /**
     * @brief Emitted when the user checks or unchecks not showing the row on shark day.
     * @param hidden True if the row is not to be shown on shark day.
     */
    void hiddenOnSharkDayToggled(bool hidden);

protected:
    void paintEvent(QPaintEvent *event) override;
    void mousePressEvent(QMouseEvent *event) override;
    void contextMenuEvent(QContextMenuEvent *event) override;
    void hideEvent(QHideEvent *event) override;
    void changeEvent(QEvent *event) override;

private:
    /** @brief A bubble left behind by the shark, rising from where it was let out. */
    struct Bubble {
        int x;
        int y;
        int born_ms;
    };

    /** @brief Ticks while swimming; its current time is the clock of the swim. */
    QVariantAnimation *swim_animation_;

    /** @brief Current x position of the shark's left edge, in widget pixels. */
    qreal shark_x_;

    /** @brief Distance swum so far, in widget pixels. */
    qreal swum_;

    /** @brief Swim clock time of the previous tick. */
    int last_tick_ms_;

    /** @brief Swim clock time until which the shark swims faster. */
    int boost_until_ms_;

    /** @brief Distance swum at which the next bubble is let out. */
    qreal next_bubble_at_;

    /** @brief Bubbles still rising. */
    QList<Bubble> bubbles_;

    /** @brief True if the row is not shown on shark day. */
    bool hidden_on_shark_day_;

    /** @brief Moves the shark and the bubbles for the current swim clock time. */
    void advanceSwim();

    /** @brief Returns the tail frame to draw, which changes with the distance swum. */
    int tailFrame() const;

    /** @brief Returns the y position of the top of the shark for the given tail frame. */
    int sharkTop(int frame) const;

    /** @brief Size of one sprite cell in pixels at the current zoom level. */
    int cellSize() const;

    /** @brief Height of the row in pixels at the current zoom level. */
    int rowHeight() const;

    /** @brief Sets the translatable texts. */
    void retranslate();
};

#endif // SHARK_SWIM_WIDGET_H
