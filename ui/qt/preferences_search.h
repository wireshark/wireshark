/** @file
 *
 * Search of the pages of the Preferences dialog.
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef PREFERENCES_SEARCH_H
#define PREFERENCES_SEARCH_H

#include <config.h>

#include <epan/prefs.h>

#include <QHash>
#include <QList>
#include <QMetaObject>
#include <QPointer>
#include <QString>
#include <QStringList>
#include <QWidget>

/**
 * @brief A control on a preference page, together with the widgets that
 * belong to it, such as its label.
 */
struct PreferencesSearchTarget {
    QList<QPointer<QWidget>> widgets; /**< The widgets, in page order. */
    QString text;        /**< The text they show, in lower case. */
    QString tooltip;     /**< Their tooltip as plain text, in lower case. */
};

/**
 * @brief Matches a search against the pages of the Preferences dialog.
 *
 * Each page has a heading (its name and, for a protocol, its short name
 * and description) and items (its settings). The search is split into
 * words; case is ignored. A page matches when its heading contains every
 * word. Otherwise the words its heading does not contain must all appear
 * in one item, and each such item is a match on the page.
 */
class PreferencesSearch
{
public:
    /**
     * @brief Sets the search text.
     * @param text The text, split into words at white space.
     */
    void setText(const QString &text);

    /**
     * @brief Returns whether there is anything to search for.
     * @return true if the search text has a word.
     */
    bool isActive() const { return !words_.isEmpty(); }
    /** @brief Returns the search words, in lower case. */
    const QStringList &words() const { return words_; }

    /**
     * @brief Adds a page that is not a preference module, or replaces it.
     * @param name The page name, as the page tree's ModuleName role gives it.
     * @param items The text of each control on the page.
     */
    void addPage(const QString &name, const QStringList &items);

    /**
     * @brief Returns the matching pages and the number of matches on each.
     *
     * Preference modules are indexed the first time this is called.
     * @return The match counts, by page name. A page that matches by its
     * heading alone has the count of its settings that match, possibly 0.
     */
    QHash<QString, int> matchPages();

    /**
     * @brief Returns the words of the search that the heading of a page
     * does not contain; a control on that page matches if it contains them all.
     * @param name The page name.
     * @return The words, empty if the heading contains them all.
     */
    QStringList pageWords(const QString &name) const;

    /**
     * @brief Returns whether a text contains every word.
     * @param text The text, in lower case.
     * @param words The words, in lower case.
     * @return true if every word is found.
     */
    static bool containsAll(const QString &text, const QStringList &words);

    /**
     * @brief Collects the controls on a page that have text or a tooltip.
     *
     * Controls with the same tooltip, and a label and its buddy, form one
     * target, so a preference and its label are matched and marked together.
     * @param page The page.
     * @return The targets, in the order their widgets were created.
     */
    static QList<PreferencesSearchTarget> pageTargets(QWidget *page);

    /**
     * @brief Returns text as the user sees it: without markup and mnemonics.
     * @param text Plain or rich text.
     * @return The plain text.
     */
    static QString plainText(const QString &text);

private:
    /**
     * @brief A page heading and the text of its items, in lower case.
     */
    struct PageEntry {
        QString heading;     /**< The page heading. */
        QStringList items;   /**< One string per setting. */
    };

    /**
     * @brief Adds every preference module the page tree shows.
     */
    void indexModules();

    QStringList words_;                 /**< The search words, in lower case. */
    QHash<QString, PageEntry> pages_;   /**< The indexed pages, by name. */
    bool modules_indexed_ = false;      /**< Whether indexModules() has run. */

    /**
     * @brief Adds a preference module and its submodules; a module_cb.
     * @param module The module.
     * @param data The PreferencesSearch.
     * @return 0, to go on with the next module.
     */
    static unsigned indexModule(module_t *module, void *data);
};

/**
 * @brief Marks search matches on top of the page area.
 *
 * A transparent widget that covers its parent, normally the viewport of
 * the scroll area holding the pages, and paints a marker over each match.
 */
class PreferencesSearchHighlighter : public QWidget
{
public:
    /**
     * @brief Constructs the highlighter over its parent.
     * @param parent The widget to cover.
     */
    explicit PreferencesSearchHighlighter(QWidget *parent);

    /**
     * @brief Sets the matches to mark.
     * @param targets The matches; widgets outside the parent are ignored.
     */
    void setTargets(const QList<PreferencesSearchTarget> &targets);

protected:
    /**
     * @brief Paints the markers.
     * @param event The paint event.
     */
    void paintEvent(QPaintEvent *event) override;

    /**
     * @brief Follows the size of the parent.
     * @param obj The watched object.
     * @param event The event.
     * @return Always false.
     */
    bool eventFilter(QObject *obj, QEvent *event) override;

private:
    /**
     * @brief Returns the part of a widget that is shown in the parent.
     * @param widget A widget inside the parent.
     * @return The rectangle in this widget's coordinates; empty if hidden.
     */
    QRect visibleRect(const QWidget *widget) const;

    QList<QList<QPointer<QWidget>>> targets_;      /**< The widgets of each match. */
    QList<QMetaObject::Connection> scroll_connections_; /**< Repaints when a scroll area moves a match. */
};

#endif // PREFERENCES_SEARCH_H
