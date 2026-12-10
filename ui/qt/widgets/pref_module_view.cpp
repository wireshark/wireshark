/* pref_module_view.cpp
 * Tree view of preference module data.
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "pref_module_view.h"
#include <ui/qt/models/pref_models.h>
#include <ui/qt/utils/theme_manager.h>

#include <QApplication>
#include <QHeaderView>
#include <QPainter>
#include <QStyledItemDelegate>

namespace {

// Draws the number of matches at the end of a page row while searching,
// and groups that are only shown for the pages under them in the muted
// text color.
class PrefModuleDelegate : public QStyledItemDelegate
{
public:
    explicit PrefModuleDelegate(QObject *parent) : QStyledItemDelegate(parent) {}

    void paint(QPainter *painter, const QStyleOptionViewItem &option, const QModelIndex &index) const override
    {
        const int count = index.data(ModulePrefsModel::SearchMatchCount).toInt();
        const bool dimmed = index.data(ModulePrefsModel::SearchDimmed).toBool();
        if (count <= 0 && !dimmed) {
            QStyledItemDelegate::paint(painter, option, index);
            return;
        }

        QStyleOptionViewItem opt(option);
        initStyleOption(&opt, index);
        const bool selected = opt.state & QStyle::State_Selected;
        if (dimmed && !selected) {
            opt.palette.setColor(QPalette::Text, ThemeManager::instance()->color(ThemeManager::MutedText));
        }
        if (count <= 0) {
            QStyledItemDelegate::paint(painter, opt, index);
            return;
        }

        // Shorten the name to leave room for the badge, and let the style
        // draw the row, so the name lines up with the rows without one.
        const QWidget *widget = opt.widget;
        QStyle *style = widget ? widget->style() : QApplication::style();
        const QString count_str = QString::number(count);
        const QRect text_rect = style->subElementRect(QStyle::SE_ItemViewItemText, &opt, widget);
        const int text_margin = style->pixelMetric(QStyle::PM_FocusFrameHMargin, nullptr, widget) + 1;
        const int badge_width = badgeWidth(opt.fontMetrics, count_str);
        const int badge_height = opt.fontMetrics.height();
        const int margin = opt.fontMetrics.averageCharWidth();
        QRect badge(text_rect.right() - text_margin - badge_width, 0, badge_width, badge_height);
        badge.moveTop(text_rect.top() + (text_rect.height() - badge_height) / 2);
        const int name_width = badge.left() - margin - text_rect.left() - text_margin;
        opt.text = opt.fontMetrics.elidedText(opt.text, Qt::ElideRight, qMax(name_width, 0));
        style->drawControl(QStyle::CE_ItemViewItem, &opt, painter, widget);

        const QPalette::ColorGroup group = (opt.state & QStyle::State_Enabled) ? QPalette::Normal : QPalette::Disabled;
        const QColor text_color = opt.palette.color(group, selected ? QPalette::HighlightedText : QPalette::Text);

        painter->save();
        painter->setFont(opt.font);
        QColor badge_color(text_color);
        badge_color.setAlphaF(selected ? 0.25 : 0.12);
        painter->setRenderHint(QPainter::Antialiasing);
        painter->setPen(Qt::NoPen);
        painter->setBrush(badge_color);
        painter->drawRoundedRect(badge, badge_height / 2.0, badge_height / 2.0);
        painter->setPen(text_color);
        painter->drawText(badge, Qt::AlignCenter, count_str);
        painter->restore();
    }

    QSize sizeHint(const QStyleOptionViewItem &option, const QModelIndex &index) const override
    {
        QSize size = QStyledItemDelegate::sizeHint(option, index);
        const int count = index.data(ModulePrefsModel::SearchMatchCount).toInt();
        if (count > 0) {
            size.rwidth() += badgeWidth(option.fontMetrics, QString::number(count))
                    + 2 * option.fontMetrics.averageCharWidth();
        }
        return size;
    }

private:
    static int badgeWidth(const QFontMetrics &fm, const QString &count_str)
    {
        return fm.horizontalAdvance(count_str) + fm.height();
    }
};

} // namespace

PrefModuleTreeView::PrefModuleTreeView(QWidget *parent) : QTreeView(parent),
    appearanceName_(PrefsModel::typeToString(PrefsModel::Appearance))
{
    setItemDelegate(new PrefModuleDelegate(this));
}

void PrefModuleTreeView::setPane(const QString module_name)
{
    QModelIndex newIndex, modelIndex, appearanceIndex, protocolIndex, statIndex;
    QString moduleName;
    int row;

    //look for the pane name in the main tree before trying children
    for (row = 0; row < model()->rowCount(); row++)
    {
        modelIndex = model()->index(row, ModulePrefsModel::colName);
        moduleName = model()->data(modelIndex, ModulePrefsModel::ModuleName).toString();

        if (moduleName.compare(appearanceName_) == 0) {
            appearanceIndex = modelIndex;
        } else if (moduleName.compare("Protocols") == 0) {
            protocolIndex = modelIndex;
        } else if (moduleName.compare("Statistics") == 0) {
            statIndex = modelIndex;
        }

        if (moduleName.compare(module_name) == 0) {
            newIndex = modelIndex;
            break;
        }
    }

    //Look through appearance children
    if (!newIndex.isValid()) {
        newIndex = findModule(appearanceIndex, module_name);
    }

    //Look through protocol children
    if (!newIndex.isValid()) {
        newIndex = findModule(protocolIndex, module_name);
    }

    //Look through stat children
    if (!newIndex.isValid()) {
        newIndex = findModule(statIndex, module_name);
    }

    setCurrentIndex(newIndex);
}

// NOLINTNEXTLINE(misc-no-recursion)
QModelIndex PrefModuleTreeView::findModule(QModelIndex& parent, const QString& name)
{
    QModelIndex findIndex, modelIndex;
    QString module_name;

    for (int row = 0; row < model()->rowCount(parent); row++)
    {
        modelIndex = model()->index(row, ModulePrefsModel::colName, parent);
        module_name = model()->data(modelIndex, ModulePrefsModel::ModuleName).toString();
        if (name.compare(module_name) == 0) {
            findIndex = modelIndex;
            break;
        }
        if (model()->rowCount(modelIndex) > 0) {
            // We recurse here, but our depth is limited
            findIndex = findModule(modelIndex, name);
            if (findIndex.isValid())
                break;
        }
    }

    return findIndex;
}


void PrefModuleTreeView::currentChanged(const QModelIndex &current, const QModelIndex &previous)
{
    if (current.isValid())
    {
        QString module_name = model()->data(current, ModulePrefsModel::ModuleName).toString();

        emit goToPane(module_name);
    }

    QTreeView::currentChanged(current, previous);
}
