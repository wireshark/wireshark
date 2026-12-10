/* preferences_search.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "preferences_search.h"

#include <epan/prefs-int.h>

#include <QAbstractButton>
#include <QAbstractItemView>
#include <QAbstractScrollArea>
#include <QAbstractSpinBox>
#include <QComboBox>
#include <QEvent>
#include <QGroupBox>
#include <QHeaderView>
#include <QLabel>
#include <QPainter>
#include <QScrollBar>
#include <QStyle>
#include <QStyleOptionGroupBox>
#include <QSet>
#include <QTextDocumentFragment>

// The marker is the same in light and dark themes: translucent enough
// for the text below to stay readable.
static const QColor marker_fill(255, 214, 10, 80);

void PreferencesSearch::setText(const QString &text)
{
    words_ = text.toLower().split(QLatin1Char(' '), Qt::SkipEmptyParts);
}

void PreferencesSearch::addPage(const QString &name, const QStringList &items)
{
    PageEntry entry;
    entry.heading = name.toLower();
    for (const QString &item : items) {
        entry.items << item.toLower();
    }
    pages_.insert(name, entry);
}

typedef struct {
    const char *module_name;
    QStringList items;
} module_items_t;

extern "C" {
static unsigned
add_pref_item(pref_t *pref, void *data)
{
    module_items_t *module_items = static_cast<module_items_t *>(data);

    switch (prefs_get_type(pref)) {
    case PREF_STATIC_TEXT:
    case PREF_COLOR:
    case PREF_CUSTOM:
        // Not settings the module pages show.
        return 0;
    default:
        break;
    }

    // What the module page shows for the preference: its title, enum
    // values and tooltip, which holds the description and the full name.
    QString item = QStringLiteral("%1 %2").arg(prefs_get_title(pref), prefs_get_description(pref));
    if (prefs_get_type(pref) == PREF_ENUM || prefs_get_type(pref) == PREF_PROTO_TCP_SNDAMB_ENUM) {
        for (const enum_val_t *ev = prefs_get_enumvals(pref); ev && ev->description; ev++) {
            item += QStringLiteral(" %1").arg(ev->description);
        }
    }
    // Lines: the title, all the text, the full name.
    item = QStringLiteral("%1\n%2\n%3.%4").arg(prefs_get_title(pref), item, module_items->module_name, prefs_get_name(pref));
    module_items->items.append(item.toLower());
    return 0;
}
} // extern "C"

// NOLINTNEXTLINE(misc-no-recursion)
unsigned PreferencesSearch::indexModule(module_t *module, void *data)
{
    PreferencesSearch *search = static_cast<PreferencesSearch *>(data);

    // As in the page tree, which leaves these out with their submodules.
    if (!module || !module->use_gui || (module->numprefs < 1 && !prefs_module_has_submodules(module))) {
        return 0;
    }

    if (module->name) {
        PageEntry entry;
        entry.heading = QStringLiteral("%1 %2 %3").arg(module->title, module->name, module->description).toLower();
        module_items_t module_items;
        module_items.module_name = module->name;
        prefs_pref_foreach(module, add_pref_item, &module_items);
        entry.items = module_items.items;
        search->pages_.insert(module->name, entry);
    }

    if (prefs_module_has_submodules(module)) {
        // We recurse here, but our depth is limited
        return prefs_modules_foreach_submodules(module->submodules, indexModule, data);
    }
    return 0;
}

void PreferencesSearch::indexModules()
{
    if (modules_indexed_) {
        return;
    }
    modules_indexed_ = true;
    prefs_modules_for_all_modules(indexModule, this);
}

QHash<QString, int> PreferencesSearch::matchPages()
{
    indexModules();

    QHash<QString, int> matches;
    if (!isActive()) {
        return matches;
    }

    for (auto it = pages_.cbegin(); it != pages_.cend(); ++it) {
        QStringList words;
        for (const QString &word : words_) {
            if (!it->heading.contains(word)) {
                words << word;
            }
        }
        // A page that matches by its heading counts the settings whose title
        // has all words; the descriptions and full names can say anything.
        const bool by_heading = words.isEmpty();
        if (by_heading) {
            words = words_;
        }
        int count = 0;
        for (const QString &item : it->items) {
            if (containsAll(by_heading ? item.section(QLatin1Char('\n'), 0, 0) : item, words)) {
                count++;
            }
        }
        if (count > 0 || by_heading) {
            matches.insert(it.key(), count);
        }
    }
    return matches;
}

QStringList PreferencesSearch::pageWords(const QString &name) const
{
    const QString heading = pages_.contains(name) ? pages_.value(name).heading : name.toLower();
    QStringList words;
    for (const QString &word : words_) {
        if (!heading.contains(word)) {
            words << word;
        }
    }
    return words;
}

bool PreferencesSearch::containsAll(const QString &text, const QStringList &words)
{
    for (const QString &word : words) {
        if (!text.contains(word)) {
            return false;
        }
    }
    return true;
}

QString PreferencesSearch::plainText(const QString &text)
{
    if (Qt::mightBeRichText(text)) {
        return QTextDocumentFragment::fromHtml(text).toPlainText().simplified();
    }

    // Drop mnemonic markers; "&&" is a literal "&".
    QString plain;
    plain.reserve(text.size());
    for (qsizetype i = 0; i < text.size(); i++) {
        if (text.at(i) == QLatin1Char('&') && i + 1 < text.size()) {
            i++;
        }
        plain += text.at(i);
    }
    return plain.simplified();
}

QList<PreferencesSearchTarget> PreferencesSearch::pageTargets(QWidget *page)
{
    QList<PreferencesSearchTarget> targets;
    if (!page) {
        return targets;
    }

    QHash<QString, int> by_tooltip;
    QHash<const QWidget *, int> by_widget;

    const QList<QWidget *> widgets = page->findChildren<QWidget *>();
    for (QWidget *widget : widgets) {
        if (!widget->isVisibleTo(page)) {
            continue;
        }

        // Skip the parts of composite widgets, such as the rows of a
        // view or the list of a combo box.
        bool part = false;
        for (QWidget *parent = widget->parentWidget(); parent && parent != page; parent = parent->parentWidget()) {
            if (qobject_cast<QAbstractItemView *>(parent) || qobject_cast<QComboBox *>(parent)
                    || qobject_cast<QAbstractSpinBox *>(parent)) {
                part = true;
                break;
            }
        }
        if (part || qobject_cast<QHeaderView *>(widget)) {
            continue;
        }

        QStringList texts;
        QWidget *buddy = nullptr;
        if (QLabel *label = qobject_cast<QLabel *>(widget)) {
            texts << label->text();
            buddy = label->buddy();
        } else if (QAbstractButton *button = qobject_cast<QAbstractButton *>(widget)) {
            if (button->text().isEmpty()) {
                // Icon buttons, such as those of a UAT, are the same on every page.
                continue;
            }
            texts << button->text();
        } else if (QGroupBox *group_box = qobject_cast<QGroupBox *>(widget)) {
            texts << group_box->title();
        } else if (QComboBox *combo_box = qobject_cast<QComboBox *>(widget)) {
            for (int i = 0; i < combo_box->count(); i++) {
                texts << combo_box->itemText(i);
            }
        } else if (QAbstractItemView *view = qobject_cast<QAbstractItemView *>(widget)) {
            // The column titles, such as the fields of a UAT.
            if (view->model()) {
                for (int column = 0; column < view->model()->columnCount(); column++) {
                    texts << view->model()->headerData(column, Qt::Horizontal).toString();
                }
            }
        } else if (widget->toolTip().isEmpty()) {
            continue;
        }

        QString text;
        for (const QString &part_text : texts) {
            const QString plain = plainText(part_text);
            if (!plain.isEmpty()) {
                text += text.isEmpty() ? plain : QStringLiteral(" %1").arg(plain);
            }
        }
        const QString description = plainText(widget->toolTip());
        if (text.isEmpty() && description.isEmpty()) {
            continue;
        }

        // A group box is a heading of its own, whatever its tooltip.
        int index = -1;
        if (buddy && by_widget.contains(buddy)) {
            index = by_widget.value(buddy);
        } else if (!description.isEmpty() && !qobject_cast<QGroupBox *>(widget) && by_tooltip.contains(description)) {
            index = by_tooltip.value(description);
        }
        if (index < 0) {
            index = static_cast<int>(targets.size());
            targets.append(PreferencesSearchTarget());
        }

        PreferencesSearchTarget &target = targets[index];
        target.widgets << widget;
        if (!text.isEmpty()) {
            target.text += target.text.isEmpty() ? text.toLower() : QStringLiteral(" %1").arg(text.toLower());
        }
        if (target.tooltip.isEmpty() && !description.isEmpty()) {
            target.tooltip = description.toLower();
        }

        by_widget.insert(widget, index);
        if (buddy) {
            by_widget.insert(buddy, index);
        }
        if (!description.isEmpty() && !qobject_cast<QGroupBox *>(widget)) {
            by_tooltip.insert(description, index);
        }
    }

    return targets;
}

PreferencesSearchHighlighter::PreferencesSearchHighlighter(QWidget *parent) :
    QWidget(parent)
{
    setAttribute(Qt::WA_TransparentForMouseEvents);
    setFocusPolicy(Qt::NoFocus);
    parent->installEventFilter(this);
    setGeometry(parent->rect());
    raise();
}

void PreferencesSearchHighlighter::setTargets(const QList<PreferencesSearchTarget> &targets)
{
    for (const QMetaObject::Connection &connection : scroll_connections_) {
        disconnect(connection);
    }
    scroll_connections_.clear();
    targets_.clear();

    // Repaint when a scroll area moves one of the matches.
    QSet<QAbstractScrollArea *> scroll_areas;
    for (const PreferencesSearchTarget &target : targets) {
        targets_ << target.widgets;
        for (const QPointer<QWidget> &widget : target.widgets) {
            for (QWidget *parent = widget ? widget->parentWidget() : nullptr; parent; parent = parent->parentWidget()) {
                if (QAbstractScrollArea *scroll_area = qobject_cast<QAbstractScrollArea *>(parent)) {
                    scroll_areas.insert(scroll_area);
                }
                if (parent == parentWidget()->window()) {
                    break;
                }
            }
        }
    }
    for (QAbstractScrollArea *scroll_area : scroll_areas) {
        const auto repaint = [this]() { update(); };
        scroll_connections_ << connect(scroll_area->verticalScrollBar(), &QScrollBar::valueChanged, this, repaint);
        scroll_connections_ << connect(scroll_area->horizontalScrollBar(), &QScrollBar::valueChanged, this, repaint);
    }

    setVisible(!targets_.isEmpty());
    raise();
    update();
}

QRect PreferencesSearchHighlighter::visibleRect(const QWidget *widget) const
{
    const QWidget *area = parentWidget();
    if (!widget || !widget->isVisible() || !area->isAncestorOf(widget)) {
        return QRect();
    }

    QRect rect(widget->mapTo(area, QPoint(0, 0)), widget->size());
    for (const QWidget *parent = widget->parentWidget(); parent && parent != area; parent = parent->parentWidget()) {
        rect &= QRect(parent->mapTo(area, QPoint(0, 0)), parent->size());
    }
    rect &= area->rect();
    return rect.translated(-pos());
}

void PreferencesSearchHighlighter::paintEvent(QPaintEvent *)
{
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.setPen(Qt::NoPen);
    painter.setBrush(marker_fill);

    const int margin = 2;
    const qreal radius = 4;
    for (const QList<QPointer<QWidget>> &target : targets_) {
        QRect rect;
        for (const QPointer<QWidget> &widget : target) {
            QRect widget_rect = visibleRect(widget);
            if (const QGroupBox *group_box = qobject_cast<const QGroupBox *>(widget)) {
                // Only the title; the box holds other settings.
                QStyleOptionGroupBox option;
                option.initFrom(group_box);
                option.text = group_box->title();
                option.subControls = QStyle::SC_GroupBoxLabel;
                const QRect title = group_box->style()->subControlRect(QStyle::CC_GroupBox, &option, QStyle::SC_GroupBoxLabel, group_box);
                widget_rect &= title.translated(widget_rect.topLeft() - group_box->rect().topLeft());
            }
            rect |= widget_rect;
        }
        if (rect.isEmpty()) {
            continue;
        }
        rect.adjust(-margin, -margin, margin, margin);
        painter.drawRoundedRect(rect, radius, radius);
    }
}

bool PreferencesSearchHighlighter::eventFilter(QObject *obj, QEvent *event)
{
    if (obj == parentWidget() && event->type() == QEvent::Resize) {
        setGeometry(parentWidget()->rect());
    }
    return QWidget::eventFilter(obj, event);
}
