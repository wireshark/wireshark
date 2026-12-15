/** @file
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef SEARCH_FRAME_H
#define SEARCH_FRAME_H

#include <config.h>

#include "accordion_frame.h"
#include "capture_event.h"

#include <epan/cfile.h>

#include <QByteArray>
#include <QElapsedTimer>
#include <QList>
#include <QTimer>
#include <QVector>

class FindFieldControls;
class InPacketSearch;
class QAction;
class QActionGroup;
class QMenu;
class QToolButton;

namespace Ui {
class SearchFrame;
}

/**
 * @brief Collapsible search bar that allows searching packet data by display
 *        filter, hex value, string, or regular expression, with forward and
 *        backward navigation through matching frames.
 */
class SearchFrame : public AccordionFrame
{
    Q_OBJECT

public:
    /**
     * @brief Constructs a SearchFrame in its collapsed (hidden) state.
     * @param parent Optional parent widget.
     */
    explicit SearchFrame(QWidget *parent = 0);

    /**
     * @brief Destroys the SearchFrame and releases all associated resources.
     */
    virtual ~SearchFrame();

    /**
     * @brief Expands the frame with an animation and focuses the search input.
     */
    void animatedShow();

    /**
     * @brief Navigates to the next frame matching the current search criteria.
     */
    void findNext();

    /**
     * @brief Navigates to the previous frame matching the current search criteria.
     */
    void findPrevious();

    /**
     * @brief Transfers keyboard focus to the search input field.
     */
    void setFocus();

    /**
     * @brief Attach in-packet search engine for the main-window proto tree.
     */
    void setInPacketSearch(InPacketSearch *search);

    /**
     * @brief Enable or disable in-packet search mode on the Find toolbar.
     */
    void setInPacketMode(bool enabled);

    /**
     * @brief Reflect packet list selection for in-packet find.
     *
     * @a single_selected is @c true only when exactly one packet is selected and
     * multi-select is not active.
     */
    void setSelectedFrames(const QList<int> &frames, bool single_selected);

    bool inPacketMode() const;

public slots:
    /**
     * @brief Updates the capture file pointer used for frame searches.
     * @param cf New capture file; may be @c NULL when no file is open.
     */
    void setCaptureFile(capture_file *cf);

    /**
     * @brief Refreshes widget enablement and validation state.
     */
    void refreshWidgets();

    /**
     * @brief Populates the search field with @p filter, switches the search
     *        type to display filter, and immediately executes a forward search.
     * @param filter Display filter expression to search for.
     */
    void findFrameWithFilter(QString &filter);

    /**
     * @brief Collapses the search frame and clears any active search highlight.
     */
    void cancelSearch();

protected:
    /**
     * @brief Handles key press events; maps Enter/Return to findNext() and
     *        Escape to collapsing the frame.
     * @param event The key event to process.
     */
    virtual void keyPressEvent(QKeyEvent *event) override;

    /**
     * @brief Responds to language or palette change events by retranslating
     *        and refreshing the UI.
     * @param event The change event.
     */
    void changeEvent(QEvent *event) override;

    /**
     * @brief Enables or disables UI controls based on the current search type,
     *        direction, and validity of the search expression.
     */
    void updateWidgets();

    /**
     * @brief Returns the "Search in" menu choices: packet list, packet
     *        details and packet bytes.
     */
    QList<QAction *> searchInActions() const;

    /**
     * @brief Returns the text shown below the name in the "Search in"
     *        button tooltip.
     */
    virtual QString searchInDescription() const;

    /**
     * @brief Shows the current choices on the menu buttons.
     */
    void updateMenuButtons();

    /** @brief Sets the name and tooltip description of "Find in selected packet". */
    void setInPacketText(const QString &text, const QString &description);

    bool eventFilter(QObject *obj, QEvent *event) override;

private:
    /**
     * @brief Compiles the current search text as a regular expression into @c regex_.
     * @return @c true if compilation succeeded; @c false if the pattern is invalid,
     *         with @c regex_error_ populated with the error message.
     */
    bool regexCompile();

    /**
     * @brief Restores the search type, direction, and encoding selections from
     *        the recent-settings store.
     */
    void applyRecentSearchSettings();

    /**
     * @brief Run a within-packet search using Find toolbar settings.
     */
    void executeInPacketSearch();

    /**
     * @brief Search if needed, then move to the next or previous in-packet match.
     */
    void advanceInPacketSearch(bool backward);

    /**
     * @brief Re-run in-packet search after the proto tree has been repopulated.
     */
    void refreshInPacketSearchForSelectedFrame();

    /**
     * @brief Creates the menus and toggles in the search field.
     */
    void createOptionControls();

    /**
     * @brief Sets the texts of the menus and toggles.
     */
    void retranslateOptionControls();

    /**
     * @brief Current search area (packet list, details or bytes).
     */
    int searchIn() const;

    /**
     * @brief Current character set for string searches.
     */
    int charSet() const;

    /**
     * @brief Search type from the "Search for" menu and the regular
     *        expression toggle (display filter, hex, string, or regex).
     */
    int fullSearchType() const;

    /**
     * @brief Current search type, which is string or regex in in-packet mode.
     */
    int searchTypeIndex() const;

    /**
     * @brief Searches for the next or previous packet that matches.
     * @param backward @c true to search backward.
     */
    void searchPackets(bool backward);

    /**
     * @brief Update the search field for the current search type.
     */
    void applySearchLineEditForSearchType(int search_type);

    /**
     * @brief Persist the current search type to recent settings.
     */
    void saveRecentSearchType(int search_type);

    /** @brief Gives in-packet mode its own regular expression toggle, set from the full search type. */
    void enterInPacketRegex();

    /** @brief Restores the regular expression toggle of the full search. */
    void leaveInPacketRegex();

    /**
     * @brief Set Find toolbar syntax tint while in-packet mode is active.
     */
    void updateInPacketSearchSyntax();

    /**
     * @brief Set the find field tint and tool tip for a regular expression.
     * @param pattern The regular expression, or empty for no search.
     */
    void updateRegexSyntax(const QString &pattern);

    /**
     * @brief Show the find-in-packet match count in the search field.
     */
    void updateInPacketFindCounter();

    /**
     * @brief Start counting the packets that match the search, unless the
     *        same search is already counted.
     */
    void startMatchCount(const QByteArray &string);

    /**
     * @brief Stop counting and clear the match count.
     */
    void stopMatchCount();

    /**
     * @brief Show the match count in the search field.
     */
    void updateMatchCount();

    /**
     * @brief Key identifying the current search text and options.
     */
    QString matchCountKey() const;

    InPacketSearch *in_packet_search_;
    QTimer *in_packet_debounce_timer_;
    Ui::SearchFrame *sf_ui_;   /**< Qt Designer-generated UI object for this frame. */
    capture_file    *cap_file_; /**< Capture file currently being searched. */
    ws_regex_t      *regex_;    /**< Compiled regular expression, or @c nullptr if not in regex mode. */
    QString          regex_error_; /**< Human-readable error from the last failed regex compilation. */
    bool             searching_;   /**< A search is running. */
    QString          in_packet_last_pattern_; /**< Last in-packet search pattern (Enter navigation). */
    int              full_search_regex_ = -1; /**< Regular expression toggle of the full search while in-packet mode has its own; -1 outside in-packet mode. */
    bool             packet_selected_; /**< Exactly one packet is selected in the list. */
    int              selected_frame_; /**< Selected frame number, or -1. */
    int              last_searched_frame_; /**< Frame last searched in-packet, or -1. */
    FindFieldControls *controls_;    /**< Menus, toggles and match count in the search field. */
    QMenu           *char_set_menu_;    /**< Character set submenu of "Search for". */
    QActionGroup    *search_in_group_;  /**< Packet list, details or bytes. */
    QActionGroup    *search_for_group_; /**< Display filter, hex value or string. */
    QActionGroup    *char_set_group_;   /**< Narrow and wide, narrow or wide characters. */
    QToolButton     *search_in_button_;
    QToolButton     *search_for_button_;
    QAction         *case_action_;      /**< Match case. */
    QAction         *regex_action_;     /**< Regular expression. */
    QAction         *multiple_action_;  /**< Multiple occurrences. */
    QAction         *in_packet_action_; /**< Find in the selected packet. */
    QTimer          *count_timer_;   /**< Runs the match count in time slices. */
    QElapsedTimer    count_update_;  /**< Time since the match count was last shown. */
    QString          count_key_;     /**< Search counted, or empty when there is no count. */
    QVector<uint32_t> count_matches_; /**< Matching frame numbers, in order. */
    uint32_t         count_frame_;   /**< Next frame to check. */
    bool             count_done_;    /**< All frames have been checked. */
    dfilter_t       *count_dfp_;     /**< Display filter being counted. */
    ws_regex_t      *count_regex_;   /**< Regular expression being counted. */
    QByteArray       count_string_;  /**< String or bytes being counted. */

private slots:
    /**
     * @brief Recompiles the regex (if applicable) and updates the buttons
     *        and the field as the user types in the search field.
     */
    void on_searchLineEdit_textChanged(const QString &);

    /**
     * @brief Applies a changed search area, search type or character set.
     */
    void searchOptionChanged();

    /**
     * @brief Applies a changed match case or regular expression toggle.
     */
    void matchOptionToggled();

    /**
     * @brief Toggles in-packet search mode (search current packet proto tree).
     * @param checked Checked state of the toggle.
     */
    void inPacketToggled(bool checked);

    /**
     * @brief Called when application focus changes so the toggles can update.
     */
    void onApplicationFocusChanged(QWidget *old, QWidget *now);

    /**
     * @brief Checks the next frames for the match count.
     */
    void countMatches();

    /**
     * @brief Stops or pauses the match count while the capture file changes.
     */
    void captureEvent(CaptureEvent e);

    /**
     * @brief Searches for the next packet that matches.
     */
    void executeSearch();
};

#endif // SEARCH_FRAME_H
