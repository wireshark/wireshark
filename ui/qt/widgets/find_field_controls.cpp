/* find_field_controls.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <ui/qt/widgets/find_field_controls.h>

#include <ui/qt/utils/font_manager.h>
#include <ui/qt/utils/theme_manager.h>
#include <ui/qt/utils/theme_styler.h>
#include <ui/qt/utils/themes/themed_icon.h>
#include <ui/qt/utils/zoom_scaling.h>

#include <QApplication>
#include <QEvent>
#include <QHBoxLayout>
#include <QIconEngine>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QPainter>
#include <QPainterPath>
#include <QToolButton>

namespace {

// Space between a divider and the buttons next to it.
const int divider_gap_ = 3;
// Icon size at zoom level 0.
const int icon_size_ = 14;
// Menu arrow size at zoom level 0.
const int arrow_size_ = 10;

// Draws an icon with a menu arrow to its right.
class MenuArrowIconEngine : public QIconEngine
{
public:
    MenuArrowIconEngine(const QIcon &icon, const QIcon &arrow) :
        icon_(icon), arrow_(arrow) {}

    void paint(QPainter *painter, const QRect &rect, QIcon::Mode mode, QIcon::State state) override
    {
        const int side = rect.height();
        const int arrow_side = side * arrow_size_ / icon_size_;
        icon_.paint(painter, QRect(rect.left(), rect.top(), side, side), Qt::AlignCenter, mode, state);
        arrow_.paint(painter, QRect(rect.right() + 1 - arrow_side, rect.top() + (side - arrow_side) / 2,
                                    arrow_side, arrow_side), Qt::AlignCenter, mode, state);
    }

    QPixmap pixmap(const QSize &size, QIcon::Mode mode, QIcon::State state) override
    {
        return scaledPixmap(size, mode, state, 1.0);
    }

    QPixmap scaledPixmap(const QSize &size, QIcon::Mode mode, QIcon::State state, qreal scale) override
    {
        QPixmap pm(size * scale);
        pm.setDevicePixelRatio(scale);
        pm.fill(Qt::transparent);
        QPainter painter(&pm);
        paint(&painter, QRect(QPoint(0, 0), size), mode, state);
        return pm;
    }

    QIconEngine *clone() const override
    {
        return new MenuArrowIconEngine(icon_, arrow_);
    }

private:
    QIcon icon_;
    QIcon arrow_;
};

// A group of controls on the field background, with a divider on the side
// that faces the text (leading) or between the count and the toggles
// (trailing).
class ControlStrip : public QWidget
{
public:
    ControlStrip(QWidget *parent, bool leading) :
        QWidget(parent), leading_(leading)
    {
        setCursor(Qt::ArrowCursor);
    }

    void setCountLabel(QLabel *count_label) { count_label_ = count_label; }

protected:
    // A key that a focused button leaves would reach the line edit, its
    // parent, and edit the text. Send it past the line edit; only Enter
    // and Find Next or Previous go to the field, to find from there, and
    // Enter opens a menu button.
    void keyPressEvent(QKeyEvent *event) override
    {
        const bool enter = event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter;
        if (enter) {
            QToolButton *button = qobject_cast<QToolButton *>(QApplication::focusWidget());
            if (button && button->parentWidget() == this && button->menu()) {
                button->showMenu();
                event->accept();
                return;
            }
        }
        QWidget *target = parentWidget();
        if (target && !enter && !event->matches(QKeySequence::FindNext)
                && !event->matches(QKeySequence::FindPrevious)) {
            target = target->parentWidget();
        }
        if (target) {
            QCoreApplication::sendEvent(target, event);
        }
        event->accept();
    }

    void paintEvent(QPaintEvent *) override
    {
        ThemeManager *tm = ThemeManager::instance();
        QPainter painter(this);
        qreal x = 0.5;
        if (leading_) {
            x = width() - 0.5;
        } else if (count_label_ && count_label_->isVisible()) {
            x = count_label_->geometry().right() + 1.5;
        }

        // The buttons are on the neutral field background, rounded on the
        // outer side as the inner edge of the line edit's style sheet
        // border: its 3px radius less the 1px border. The count is on the
        // field's own background, as the text is.
        const int radius = ZoomScaling::scaledPixels(3) - 1;
        QPainterPath clip;
        QRect buttons;
        if (leading_) {
            buttons = QRect(0, 0, width(), height());
            clip.addRoundedRect(QRect(0, 0, width() + radius, height()), radius, radius);
        } else {
            buttons = QRect(static_cast<int>(x), 0, width() - static_cast<int>(x), height());
            clip.addRoundedRect(QRect(-radius, 0, width() + radius, height()), radius, radius);
        }
        painter.save();
        painter.setClipPath(clip);
        painter.fillRect(buttons, tm->color(ThemeManager::PaletteBase));
        painter.restore();

        painter.setPen(QPen(tm->color(ThemeManager::BorderField), 1));
        painter.drawLine(QLineF(x, 0, x, height()));
    }

private:
    bool leading_;
    QLabel *count_label_ = nullptr;
};

} // namespace

FindFieldControls::FindFieldControls(QLineEdit *line_edit) :
    QObject(line_edit),
    line_edit_(line_edit),
    count_label_(nullptr),
    last_in_tab_order_(line_edit)
{
    leading_ = new ControlStrip(line_edit, true);
    leading_layout_ = new QHBoxLayout(leading_);
    leading_layout_->setContentsMargins(1, 1, divider_gap_, 1);
    leading_layout_->setSpacing(1);
    leading_->hide();

    ControlStrip *trailing = new ControlStrip(line_edit, false);
    trailing_ = trailing;
    trailing_layout_ = new QHBoxLayout(trailing_);
    trailing_layout_->setContentsMargins(0, 1, 1, 1);
    trailing_layout_->setSpacing(1);
    count_label_ = new QLabel(trailing_);
    trailing->setCountLabel(count_label_);
    count_label_->setAlignment(Qt::AlignCenter);
    count_label_->hide();
    trailing_layout_->addWidget(count_label_);
    trailing_layout_->addSpacing(divider_gap_);
    trailing_->hide();

    updateStyleSheet();
    connect(ThemeManager::instance(), &ThemeManager::themeChanged, this, [this]() {
        updateStyleSheet();
        leading_->update();
        trailing_->update();
    });
    connect(FontManager::instance(), &FontManager::zoomChanged, this, [this]() {
        updateIconSizes();
        align();
    });

    line_edit_->installEventFilter(this);
}

QToolButton *FindFieldControls::addMenuButton(QMenu *menu)
{
    QToolButton *button = new QToolButton(leading_);
    button->setMenu(menu);
    button->setPopupMode(QToolButton::InstantPopup);
    button->setAutoRaise(true);
    leading_layout_->addWidget(button);
    // The menu buttons are drawn before the text. setTabOrder() ignores a
    // widget that takes no Tab focus.
    QWidget *previous = line_edit_->previousInFocusChain();
    while (previous != line_edit_ && !(previous->focusPolicy() & Qt::TabFocus)) {
        previous = previous->previousInFocusChain();
    }
    QWidget::setTabOrder(previous, button);
    leading_->show();
    updateIconSizes();
    align();
    return button;
}

void FindFieldControls::setMenuButtonIcon(QToolButton *button, const QIcon &icon)
{
    button->setIcon(QIcon(new MenuArrowIconEngine(icon, ThemedIcon("find-menu"))));
}

void FindFieldControls::addToggle(QAction *action)
{
    QToolButton *button = new QToolButton(trailing_);
    button->setDefaultAction(action);
    button->setAutoRaise(true);
    trailing_layout_->addWidget(button);
    // The toggles follow the field in the order they are added.
    QWidget::setTabOrder(last_in_tab_order_, button);
    last_in_tab_order_ = button;
    trailing_->show();
    updateIconSizes();
    align();
}

void FindFieldControls::setCountText(const QString &text)
{
    if (text == count_label_->text() && count_label_->isHidden() == text.isEmpty()) {
        return;
    }
    count_label_->setText(text);
    count_label_->setVisible(!text.isEmpty());
    align();
}

bool FindFieldControls::eventFilter(QObject *obj, QEvent *event)
{
    if (obj == line_edit_) {
        switch (event->type()) {
        case QEvent::Resize:
        case QEvent::FontChange:
        case QEvent::MacSizeChange:
            align();
            break;
        case QEvent::PaletteChange:
            updateCountColor();
            break;
        default:
            break;
        }
    }
    return QObject::eventFilter(obj, event);
}

void FindFieldControls::updateStyleSheet()
{
    // The fills of the main toolbar buttons, on the field background.
    ThemeManager *tm = ThemeManager::instance();
    const QColor base = tm->color(ThemeManager::PaletteBase);
    const QColor text = tm->color(ThemeManager::PaletteText);
    auto fill = [&base, &text](ThemeStyler::ToolButtonState state) {
        return ThemeStyler::toolButtonFill(base, text, state).name(QColor::HexArgb);
    };

    const QString style_sheet = QStringLiteral(
        "QToolButton {"
        "  border: none;"
        "  border-radius: %1px;"
        "  background: transparent;"
        "  padding: 0px;"
        "  margin: 0px;"
        "}"
        "QToolButton:hover { background: %2; border: 1px solid %6; }"
        "QToolButton:pressed { background: %3; border: 1px solid %6; }"
        "QToolButton:checked { background: %4; border: 1px solid %6; }"
        "QToolButton:disabled { background: transparent; border: none; }"
        "QToolButton:checked:disabled { background: %5; border: none; }"
        "QToolButton:focus { border: 1px solid %7; }"
        "QToolButton::menu-indicator { image: none; width: 0px; }"
        "QLabel { background: transparent; }"
    )
        .arg(ThemeStyler::toolButtonRadius)
        .arg(fill(ThemeStyler::ToolButtonState::Hovered), fill(ThemeStyler::ToolButtonState::Pressed),
             fill(ThemeStyler::ToolButtonState::Checked), fill(ThemeStyler::ToolButtonState::CheckedInactive),
             tm->color(ThemeManager::ControlBorder).name(QColor::HexArgb),
             tm->color(ThemeManager::PaletteHighlight).name(QColor::HexArgb));
    leading_->setStyleSheet(style_sheet);
    trailing_->setStyleSheet(style_sheet);
    updateCountColor();
}

void FindFieldControls::updateCountColor()
{
    // The count is on the field's own background, so on a tinted field it
    // takes the text color of the field.
    ThemeManager *tm = ThemeManager::instance();
    QColor color = line_edit_->palette().color(QPalette::Text);
    if (color == tm->color(ThemeManager::PaletteText)) {
        color = tm->color(ThemeManager::MutedText);
    }
    const QString style_sheet = QStringLiteral("QLabel { color: %1; }").arg(color.name(QColor::HexArgb));
    if (count_label_->styleSheet() != style_sheet) {
        count_label_->setStyleSheet(style_sheet);
    }
}

void FindFieldControls::updateIconSizes()
{
    const int side = ZoomScaling::scaledPixels(icon_size_);
    const int arrow_side = ZoomScaling::scaledPixels(arrow_size_);
    const QList<QToolButton *> buttons = leading_->findChildren<QToolButton *>() + trailing_->findChildren<QToolButton *>();
    for (QToolButton *button : buttons) {
        if (button->parentWidget() == leading_) {
            button->setIconSize(QSize(side + arrow_side, side));
        } else {
            button->setIconSize(QSize(side, side));
        }
    }
}

void FindFieldControls::align()
{
#ifdef Q_OS_MACOS
    // The count has the control size of the field.
    for (Qt::WidgetAttribute attribute : { Qt::WA_MacNormalSize, Qt::WA_MacSmallSize, Qt::WA_MacMiniSize }) {
        if (count_label_->testAttribute(attribute) != line_edit_->testAttribute(attribute)) {
            count_label_->setAttribute(attribute, line_edit_->testAttribute(attribute));
        }
    }
#endif

    const QRect inner = line_edit_->rect().adjusted(1, 1, -1, -1);
    const int button_height = inner.height() - 2;

    const QList<QToolButton *> buttons = leading_->findChildren<QToolButton *>() + trailing_->findChildren<QToolButton *>();
    for (QToolButton *button : buttons) {
        button->setFixedSize(button->iconSize().width() + ZoomScaling::scaledPixels(6), button_height);
    }

    if (!count_label_->isHidden()) {
        count_label_->setFixedWidth(count_label_->fontMetrics().horizontalAdvance(count_label_->text())
                                    + ZoomScaling::scaledPixels(12));
    }

    int left = 0;
    if (!leading_->isHidden()) {
        leading_layout_->invalidate();
        left = leading_layout_->sizeHint().width();
        leading_->setGeometry(inner.left(), inner.top(), left, inner.height());
    }

    int right = 0;
    if (!trailing_->isHidden()) {
        trailing_layout_->invalidate();
        right = trailing_layout_->sizeHint().width();
        trailing_->setGeometry(inner.right() + 1 - right, inner.top(), right, inner.height());
        trailing_->update();
    }

    line_edit_->setTextMargins(left, 0, right, 0);
}
