/* shark_swim_widget.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <ui/qt/widgets/shark_swim_widget.h>

#include <ui/qt/utils/font_manager.h>
#include <ui/qt/utils/zoom_scaling.h>

#include <QAction>
#include <QContextMenuEvent>
#include <QEvent>
#include <QMenu>
#include <QMouseEvent>
#include <QPainter>
#include <QRandomGenerator>
#include <QVariantAnimation>

#include <algorithm>
#include <iterator>

/*
 * The shark is drawn as pixel art, one filled square per '#' cell, in the
 * style of the dinosaur game in Chrome. The two frames differ only in the
 * tail, which flaps up and down while the shark swims.
 */
static constexpr int kSpriteCols = 26;
static constexpr int kSpriteRows = 11;

static const char * const kSharkFrames[2][kSpriteRows] = {
    {
        "...........#..............",
        "...........##.............",
        "#..........###............",
        "##.........#####..........",
        "###.....############......",
        ".###..#################...",
        "..###################.####",
        "..#######################.",
        ".##...################....",
        "##.......###########......",
        "............###...........",
    },
    {
        "...........#..............",
        "...........##.............",
        "...........###............",
        "#..........#####..........",
        "##......############......",
        ".##...#################...",
        "..###################.####",
        "..#######################.",
        ".###..################....",
        "###......###########......",
        "##..........###...........",
    },
};

/* Sea grass tufts, drawn with their bottom row on the sea floor. */
static const char * const kGrassTuft0[] = {
    "..#....",
    ".#...#.",
    ".#..#..",
    "#...#..",
    "#..#..#",
    ".#.#.#.",
    ".#.##..",
    "..##...",
    "..##...",
};

static const char * const kGrassTuft1[] = {
    "#...#",
    ".#..#",
    ".#.#.",
    "#..#.",
    "#.#..",
    ".##..",
    ".##..",
};

static const char * const kGrassTuft2[] = {
    "...#.",
    "..#..",
    ".#...",
    ".#..#",
    "#..#.",
    "#..#.",
    ".#.#.",
    ".#.#.",
    "..##.",
    "..##.",
    "..#..",
};

struct GrassTuft {
    const char * const *rows;
    int row_count;
};

static const GrassTuft kGrassTufts[] = {
    { kGrassTuft0, static_cast<int>(std::size(kGrassTuft0)) },
    { kGrassTuft1, static_cast<int>(std::size(kGrassTuft1)) },
    { kGrassTuft2, static_cast<int>(std::size(kGrassTuft2)) },
};

/* Fills one square of size cell for each '#', with (x, y) the top left corner. */
static void drawCells(QPainter &painter, const char * const *rows, int row_count,
                      int x, int y, int cell, const QColor &color)
{
    for (int row = 0; row < row_count; ++row) {
        const char *line = rows[row];
        int col = 0;
        while (line[col] != '\0') {
            if (line[col] != '#') {
                ++col;
                continue;
            }
            int run_start = col;
            while (line[col] == '#')
                ++col;
            painter.fillRect(x + run_start * cell, y + row * cell,
                             (col - run_start) * cell, cell, color);
        }
    }
}

/* Design values at zoom level 0. */
static constexpr int kCellSize      = 2;    /* Pixels per sprite cell. */
static constexpr int kSwimSpeed     = 180;  /* Pixels per second. */
static constexpr int kTailFlapMs    = 150;  /* Time between tail frames. */
static constexpr int kGrassSpacing  = 120;  /* Average cells between sea grass tufts. */
static constexpr int kBoostFactor   = 3;    /* Speed multiplier after a click while swimming. */
static constexpr int kBoostMs       = 600;  /* Duration of the speed-up. */
static constexpr int kBubbleRiseMs  = 70;   /* Time for a bubble to rise one cell. */
static constexpr int kBubbleGapMin  = 20;   /* Least cells swum between bubbles. */
static constexpr int kBubbleGapMax  = 60;   /* Most cells swum between bubbles. */

static int bubbleGapCells()
{
    return QRandomGenerator::global()->bounded(kBubbleGapMin, kBubbleGapMax + 1);
}

/* Distance swum between tail flaps, so that the tail flaps faster when swimming faster. */
static qreal flapDistance()
{
    return qMax(1.0, ZoomScaling::scaledPixels(kSwimSpeed) * kTailFlapMs / 1000.0);
}

/*
 * Row layout in cells, from the top: one cell of margin, one cell for the
 * bobbing of the shark, the sprite, one cell above the sea floor, the sea
 * floor line and one cell for the pebbles below it.
 */
static constexpr int kRowCells      = 1 + 1 + kSpriteRows + 1 + 1 + 1;

SharkSwimWidget::SharkSwimWidget(QWidget *parent) :
    QWidget(parent),
    swim_animation_(new QVariantAnimation(this)),
    shark_x_(0),
    swum_(0),
    last_tick_ms_(0),
    boost_until_ms_(0),
    next_bubble_at_(0),
    hidden_on_shark_day_(false)
{
    setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);
    setCursor(Qt::PointingHandCursor);
    retranslate();

    swim_animation_->setStartValue(0.0);
    swim_animation_->setEndValue(1.0);
    connect(swim_animation_, &QVariantAnimation::valueChanged, this, &SharkSwimWidget::advanceSwim);
    connect(swim_animation_, &QVariantAnimation::finished, this, [this]() { update(); });

    connect(FontManager::instance(), &FontManager::zoomChanged, this, [this]() {
        updateGeometry();
        update();
    });
}

void SharkSwimWidget::swim()
{
    if (isSwimming() || !isVisible() || width() <= 0)
        return;

    const int sprite_width = kSpriteCols * cellSize();
    const int distance = width() + sprite_width;
    const int speed = ZoomScaling::scaledPixels(kSwimSpeed);

    shark_x_ = -sprite_width;
    swum_ = 0;
    last_tick_ms_ = 0;
    boost_until_ms_ = 0;
    next_bubble_at_ = bubbleGapCells() * cellSize();
    bubbles_.clear();

    // Long enough for the whole swim at normal speed and for the last bubbles
    // to rise. advanceSwim() stops it earlier when all is done.
    swim_animation_->setDuration(distance * 1000 / speed + kRowCells * kBubbleRiseMs);
    swim_animation_->start();
}

void SharkSwimWidget::advanceSwim()
{
    const int cell = cellSize();
    const int now = swim_animation_->currentTime();
    const int elapsed = now - last_tick_ms_;
    last_tick_ms_ = now;

    if (shark_x_ < width()) {
        const bool boosted = now < boost_until_ms_;
        const qreal step = ZoomScaling::scaledPixels(kSwimSpeed) * (boosted ? kBoostFactor : 1) * elapsed / 1000.0;
        shark_x_ += step;
        swum_ += step;

        if (swum_ >= next_bubble_at_) {
            bubbles_.append({ qRound(shark_x_) + 5 * cell, sharkTop(tailFrame()) + 5 * cell, now });
            next_bubble_at_ = swum_ + bubbleGapCells() * cell;
        }
    }

    // Bubbles burst when they reach the top of the row.
    bubbles_.erase(std::remove_if(bubbles_.begin(), bubbles_.end(), [now, cell](const Bubble &bubble) {
        return bubble.y - (now - bubble.born_ms) / kBubbleRiseMs * cell < 0;
    }), bubbles_.end());

    if (shark_x_ >= width() && bubbles_.isEmpty())
        swim_animation_->stop();
    update();
}

int SharkSwimWidget::tailFrame() const
{
    return static_cast<int>(swum_ / flapDistance()) % 2;
}

int SharkSwimWidget::sharkTop(int frame) const
{
    const int cell = cellSize();
    const int floor_y = height() - 2 * cell;
    return floor_y - cell * (kSpriteRows + 1) - frame * cell;
}

bool SharkSwimWidget::isSwimming() const
{
    return swim_animation_->state() == QAbstractAnimation::Running;
}

void SharkSwimWidget::setHiddenOnSharkDay(bool hidden)
{
    hidden_on_shark_day_ = hidden;
}

QSize SharkSwimWidget::sizeHint() const
{
    return QSize(kSpriteCols * cellSize(), rowHeight());
}

QSize SharkSwimWidget::minimumSizeHint() const
{
    return sizeHint();
}

int SharkSwimWidget::cellSize() const
{
    return ZoomScaling::scaledPixels(kCellSize);
}

int SharkSwimWidget::rowHeight() const
{
    return kRowCells * cellSize();
}

void SharkSwimWidget::retranslate()
{
    setAccessibleName(tr("Swimming shark"));
    setToolTip(tr("Disturb the water and see what stirs…"));
}

void SharkSwimWidget::paintEvent(QPaintEvent *)
{
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing, false);

    const int cell = cellSize();
    const int floor_y = height() - 2 * cell;

    // Sea floor: a thin line with a few pebbles below it.
    QColor floor_color = palette().color(QPalette::WindowText);
    floor_color.setAlpha(70);
    painter.fillRect(0, floor_y, width(), qMax(1, cell / 2), floor_color);
    for (int col = 0; col * cell < width(); ++col) {
        unsigned hash = static_cast<unsigned>(col) * 2654435761U;
        if ((hash >> 27) == 0) {
            painter.fillRect(col * cell, floor_y + cell, cell * (1 + ((hash >> 26) & 1)), cell / 2 + 1, floor_color);
        }
    }

    if (!isSwimming())
        return;

    // A few sea grass tufts, behind the shark.
    const QColor grass_green(0x3C, 0x9A, 0x5F);
    int grass_col = kGrassSpacing / 4;
    for (unsigned i = 1; grass_col * cell < width(); ++i) {
        unsigned hash = i * 2654435761U;
        const GrassTuft &tuft = kGrassTufts[(hash >> 24) % std::size(kGrassTufts)];
        drawCells(painter, tuft.rows, tuft.row_count, grass_col * cell, floor_y - tuft.row_count * cell, cell, grass_green);
        // Random gap of 1/3 to 5/3 of kGrassSpacing.
        grass_col += kGrassSpacing / 3 + static_cast<int>((hash >> 12) % (kGrassSpacing * 4 / 3));
    }

    // Bubbles, rising where the shark let them out and wobbling a little.
    const QColor bubble_blue(0x8C, 0xCB, 0xEA);
    const int now = swim_animation_->currentTime();
    for (const Bubble &bubble : bubbles_) {
        const int risen = (now - bubble.born_ms) / kBubbleRiseMs;
        const int wobble = (risen / 2) % 2;
        painter.fillRect(bubble.x + wobble * cell, bubble.y - risen * cell, cell, cell, bubble_blue);
    }

    const int frame = tailFrame();
    const int top = sharkTop(frame);
    const QColor shark_blue(0x16, 0x79, 0xA7);
    drawCells(painter, kSharkFrames[frame], kSpriteRows, qRound(shark_x_), top, cell, shark_blue);
}

void SharkSwimWidget::mousePressEvent(QMouseEvent *event)
{
    if (event->button() == Qt::LeftButton) {
        if (isSwimming())
            boost_until_ms_ = swim_animation_->currentTime() + kBoostMs;
        else
            swim();
        event->accept();
        return;
    }
    QWidget::mousePressEvent(event);
}

void SharkSwimWidget::contextMenuEvent(QContextMenuEvent *event)
{
    QMenu *menu = new QMenu(this);
    menu->setAttribute(Qt::WA_DeleteOnClose);
    QAction *dismiss_action = menu->addAction(tr("Hide the Shark for Now"));
    connect(dismiss_action, &QAction::triggered, this, &SharkSwimWidget::dismissRequested);
    QAction *hide_action = menu->addAction(tr("Don't Show the Shark Again"));
    hide_action->setCheckable(true);
    hide_action->setChecked(hidden_on_shark_day_);
    connect(hide_action, &QAction::toggled, this, [this](bool hidden) {
        hidden_on_shark_day_ = hidden;
        emit hiddenOnSharkDayToggled(hidden);
    });
    menu->popup(event->globalPos());
    event->accept();
}

void SharkSwimWidget::hideEvent(QHideEvent *event)
{
    swim_animation_->stop();
    bubbles_.clear();
    QWidget::hideEvent(event);
}

void SharkSwimWidget::changeEvent(QEvent *event)
{
    if (event && event->type() == QEvent::LanguageChange)
        retranslate();
    QWidget::changeEvent(event);
}
