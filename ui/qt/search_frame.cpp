/* search_frame.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "search_frame.h"
#include <ui_search_frame.h>

#include "file.h"
#include "ui/recent.h"

#include <epan/frame_data_sequence.h>
#include <epan/proto.h>
#include <epan/strutil.h>

#include <wsutil/utf8_entities.h>
#include <wsutil/regex.h>
#include "main_window.h"
#include "main_application.h"
#include "utils/qt_ui_utils.h"
#include <ui/qt/utils/zoom_scaling.h>
#include <ui/qt/utils/themes/themed_icon.h>

#include <QKeyEvent>
#include <QActionGroup>
#include <QMenu>
#include <QPixmap>
#include <QPushButton>
#include <QToolButton>
#include <QApplication>
#include <QScopedValueRollback>
#include <QSignalBlocker>
#include <QCompleter>
#include "capture_file.h"
#include "in_packet_search.h"
#include "widgets/find_field_controls.h"

#include <algorithm>

enum {
    in_packet_list_,
    in_proto_tree_,
    in_bytes_
};

enum {
    df_search_,
    hex_search_,
    string_search_,
    regex_search_
};

enum {
    narrow_and_wide_chars_,
    narrow_chars_,
    wide_chars_
};

SearchFrame::SearchFrame(QWidget *parent) :
    AccordionFrame(parent),
    in_packet_search_(nullptr),
    in_packet_debounce_timer_(new QTimer(this)),
    sf_ui_(new Ui::SearchFrame),
    cap_file_(nullptr),
    regex_(nullptr),
    searching_(false),
    packet_selected_(false),
    selected_frame_(-1),
    last_searched_frame_(-1),
    controls_(nullptr),
    char_set_menu_(nullptr),
    search_in_group_(nullptr),
    search_for_group_(nullptr),
    char_set_group_(nullptr),
    search_in_button_(nullptr),
    search_for_button_(nullptr),
    case_action_(nullptr),
    regex_action_(nullptr),
    multiple_action_(nullptr),
    in_packet_action_(nullptr),
    count_timer_(new QTimer(this)),
    count_frame_(0),
    count_done_(false),
    count_dfp_(nullptr),
    count_regex_(nullptr)
{
    sf_ui_->setupUi(this);
    controls_ = new FindFieldControls(sf_ui_->searchLineEdit);
    createOptionControls();
    sf_ui_->previousButton->setIcon(ThemedIcon("find-previous"));
    sf_ui_->nextButton->setIcon(ThemedIcon("find-next"));
    ZoomScaling::scaleIconSize(sf_ui_->previousButton);
    ZoomScaling::scaleIconSize(sf_ui_->nextButton);
    ZoomScaling::scaleSizeLimits(sf_ui_->previousButton);
    ZoomScaling::scaleSizeLimits(sf_ui_->nextButton);
    ZoomScaling::scaleSizeLimits(sf_ui_->doneButton);
    sf_ui_->searchLineEdit->setSyntaxState(SyntaxLineEdit::Invalid);

    connect(sf_ui_->previousButton, &QPushButton::clicked, this, [this]() { searchPackets(true); });
    connect(sf_ui_->nextButton, &QPushButton::clicked, this, &SearchFrame::executeSearch);
    connect(sf_ui_->doneButton, &QPushButton::clicked, this, &SearchFrame::cancelSearch);
    connect(sf_ui_->searchLineEdit, &QLineEdit::returnPressed, this, &SearchFrame::executeSearch);

    if (sf_ui_->searchLineEdit->completer()) {
        connect(sf_ui_->searchLineEdit->completer(), QOverload<const QString &>::of(&QCompleter::activated),
                [this](const QString &s){
                    sf_ui_->searchLineEdit->setText(s);
                    executeSearch();
                });
    }

#ifdef Q_OS_MACOS
    ZoomScaling::keepMacRegularSize(sf_ui_->searchLineEdit);
    ZoomScaling::scaleMacControlSizes(this);
#endif

    applyRecentSearchSettings();

    connect(qApp, &QApplication::focusChanged, this, &SearchFrame::onApplicationFocusChanged);

    sf_ui_->searchLineEdit->installEventFilter(this);

    in_packet_debounce_timer_->setSingleShot(true);
    in_packet_debounce_timer_->setInterval(50);
    connect(in_packet_debounce_timer_, &QTimer::timeout,
            this, &SearchFrame::executeInPacketSearch);

    connect(count_timer_, &QTimer::timeout, this, &SearchFrame::countMatches);
    mainApp->whenInitialized(this, [this]() {
        connect(mainApp->mainWindow()->captureFile(), &CaptureFile::captureEvent,
                this, &SearchFrame::captureEvent);
    });

    updateWidgets();
}

SearchFrame::~SearchFrame()
{
    stopMatchCount();
    if (regex_) {
        ws_regex_free(regex_);
    }
    delete sf_ui_;
}

QList<QAction *> SearchFrame::searchInActions() const
{
    return search_in_group_->actions();
}

void SearchFrame::createOptionControls()
{
    // The menus before the text.
    QMenu *search_in_menu = new QMenu(this);
    search_in_menu->setToolTipsVisible(true);
    search_in_group_ = new QActionGroup(this);
    const char *search_in_icons[] = { "find-in-list", "find-in-details", "find-in-bytes" };
    for (int i = in_packet_list_; i <= in_bytes_; i++) {
        QAction *action = search_in_menu->addAction(ThemedIcon(search_in_icons[i]), QString());
        action->setCheckable(true);
        action->setData(i);
        search_in_group_->addAction(action);
    }
    search_in_button_ = controls_->addMenuButton(search_in_menu);

    QMenu *search_for_menu = new QMenu(this);
    search_for_menu->setToolTipsVisible(true);
    search_for_group_ = new QActionGroup(this);
    const char *search_for_icons[] = { "find-type-filter", "find-type-hex", "find-type-string" };
    for (int i = df_search_; i <= string_search_; i++) {
        QAction *action = search_for_menu->addAction(ThemedIcon(search_for_icons[i]), QString());
        action->setCheckable(true);
        action->setData(i);
        search_for_group_->addAction(action);
    }
    search_for_menu->addSeparator();
    char_set_menu_ = search_for_menu->addMenu(QString());
    // An empty icon lines the text up with the items above, which have icons.
    QPixmap no_icon(16, 16);
    no_icon.fill(Qt::transparent);
    char_set_menu_->menuAction()->setIcon(QIcon(no_icon));
    char_set_menu_->setToolTipsVisible(true);
    char_set_group_ = new QActionGroup(this);
    for (int i = narrow_and_wide_chars_; i <= wide_chars_; i++) {
        QAction *action = char_set_menu_->addAction(QString());
        action->setCheckable(true);
        action->setData(i);
        char_set_group_->addAction(action);
    }
    search_for_button_ = controls_->addMenuButton(search_for_menu);

    // The toggles after the text.
    case_action_ = new QAction(ThemedIcon("find-match-case"), QString(), this);
    regex_action_ = new QAction(ThemedIcon("find-regex"), QString(), this);
    multiple_action_ = new QAction(ThemedIcon("find-multiple"), QString(), this);
    in_packet_action_ = new QAction(ThemedIcon("find-in-packet"), QString(), this);
    for (QAction *action : { case_action_, regex_action_, multiple_action_, in_packet_action_ }) {
        action->setCheckable(true);
        controls_->addToggle(action);
    }

    retranslateOptionControls();

    connect(search_in_group_, &QActionGroup::triggered, this, &SearchFrame::searchOptionChanged);
    connect(search_for_group_, &QActionGroup::triggered, this, &SearchFrame::searchOptionChanged);
    connect(char_set_group_, &QActionGroup::triggered, this, &SearchFrame::searchOptionChanged);
    connect(case_action_, &QAction::toggled, this, &SearchFrame::matchOptionToggled);
    connect(regex_action_, &QAction::toggled, this, &SearchFrame::matchOptionToggled);
    connect(multiple_action_, &QAction::toggled, this, [](bool checked) {
        recent.gui_search_multiple_occurs = checked;
    });
    connect(in_packet_action_, &QAction::toggled, this, &SearchFrame::inPacketToggled);
}

// Rich text, so that Qt wraps the tooltip.
static QString richToolTip(const QString &title, const QString &description)
{
    return QStringLiteral("<p>%1</p><p>%2</p>").arg(title.toHtmlEscaped(), description.toHtmlEscaped());
}

void SearchFrame::retranslateOptionControls()
{
    const QList<QAction *> search_in = search_in_group_->actions();
    search_in[in_packet_list_]->setText(tr("Packet list"));
    search_in[in_packet_list_]->setToolTip(tr("Search the Info column of the packet list (summary pane)."));
    search_in[in_proto_tree_]->setText(tr("Packet details"));
    search_in[in_proto_tree_]->setToolTip(tr("Search the decoded packet display labels (tree view pane)."));
    search_in[in_bytes_]->setText(tr("Packet bytes"));
    search_in[in_bytes_]->setToolTip(tr("Search the ASCII-converted packet data (hex view pane)."));

    const QList<QAction *> search_for = search_for_group_->actions();
    search_for[df_search_]->setText(tr("Display filter"));
    search_for[df_search_]->setToolTip(tr("Search for data using display filter syntax (e.g. ip.addr==10.1.1.1)."));
    search_for[hex_search_]->setText(tr("Hex value"));
    search_for[hex_search_]->setToolTip(tr("Search for a hexadecimal string (e.g. fffffda5)."));
    search_for[string_search_]->setText(tr("String"));
    search_for[string_search_]->setToolTip(tr("Search for a plain string (e.g. My String), or a regular expression (e.g. colou?r) when Regular expression is on."));

    char_set_menu_->setTitle(tr("Character set"));
    char_set_menu_->menuAction()->setToolTip(tr("Search for strings containing narrow (UTF-8 and ASCII) or wide (UTF-16) characters."));
    const QList<QAction *> char_set = char_set_group_->actions();
    char_set[narrow_and_wide_chars_]->setText(tr("Narrow && Wide"));
    char_set[narrow_chars_]->setText(tr("Narrow (UTF-8 / ASCII)"));
    char_set[wide_chars_]->setText(tr("Wide (UTF-16)"));

    case_action_->setText(tr("Match case"));
    regex_action_->setText(tr("Regular expression"));
    multiple_action_->setText(tr("Multiple occurrences"));
    multiple_action_->setToolTip(richToolTip(multiple_action_->text(),
        tr("Search for a subsequent occurrence in the current packet before advancing to the next packet.")));
    setInPacketText(tr("Find in selected packet"), tr("Search the selected packet details tree."));

    updateMenuButtons();
}

QString SearchFrame::searchInDescription() const
{
    return tr("Search the Info column of the packet list (summary pane), decoded packet "
              "display labels (tree view pane) or the ASCII-converted packet data (hex view pane).");
}

void SearchFrame::updateMenuButtons()
{
    if (QAction *action = search_in_group_->checkedAction()) {
        controls_->setMenuButtonIcon(search_in_button_, action->icon());
        search_in_button_->setToolTip(richToolTip(tr("Search in: %1").arg(action->iconText()), searchInDescription()));
        search_in_button_->setAccessibleName(tr("Search in: %1").arg(action->iconText()));
    }

    // Find in selected packet searches for strings.
    QAction *action = search_for_group_->checkedAction();
    if (in_packet_action_->isChecked()) {
        action = search_for_group_->actions().at(string_search_);
    }
    if (action) {
        controls_->setMenuButtonIcon(search_for_button_, action->icon());
        const QString description = tr("Search for data using display filter syntax (e.g. ip.addr==10.1.1.1), "
            "a hexadecimal string (e.g. fffffda5), a plain string (e.g. My String) or a regular "
            "expression (e.g. colou?r).");
        search_for_button_->setToolTip(richToolTip(tr("Search for: %1").arg(action->iconText()), description));
        search_for_button_->setAccessibleName(tr("Search for: %1").arg(action->iconText()));
    }
}

int SearchFrame::searchIn() const
{
    QAction *action = search_in_group_->checkedAction();
    return action ? action->data().toInt() : in_packet_list_;
}

int SearchFrame::charSet() const
{
    QAction *action = char_set_group_->checkedAction();
    return action ? action->data().toInt() : narrow_and_wide_chars_;
}

int SearchFrame::fullSearchType() const
{
    QAction *action = search_for_group_->checkedAction();
    const int search_type = action ? action->data().toInt() : df_search_;
    const bool regex = full_search_regex_ >= 0 ? full_search_regex_ > 0 : regex_action_->isChecked();
    if (search_type == string_search_ && regex) {
        return regex_search_;
    }
    return search_type;
}

void SearchFrame::setInPacketText(const QString &text, const QString &description)
{
    in_packet_action_->setText(text);
    in_packet_action_->setToolTip(richToolTip(text, description));
}

void SearchFrame::setInPacketSearch(InPacketSearch *search)
{
    in_packet_search_ = search;
    if (in_packet_search_) {
        connect(in_packet_search_, &InPacketSearch::matchesChanged,
                this, &SearchFrame::updateWidgets, Qt::UniqueConnection);
    }
}

void SearchFrame::setInPacketMode(bool enabled)
{
    if (enabled && !packet_selected_) {
        return;
    }
    {
        QSignalBlocker blocker(in_packet_action_);
        in_packet_action_->setChecked(enabled);
    }
    inPacketToggled(enabled);
}

void SearchFrame::setSelectedFrames(const QList<int> &frames, bool single_selected)
{
    const int new_frame = (single_selected && frames.count() == 1) ? frames.at(0) : -1;
    const bool frame_changed = (selected_frame_ != new_frame);
    const bool selection_changed = (packet_selected_ != single_selected);

    if (!frame_changed && !selection_changed) {
        return;
    }

    packet_selected_ = single_selected;
    selected_frame_ = new_frame;

    if (!packet_selected_) {
        selected_frame_ = -1;
        last_searched_frame_ = -1;
        if (in_packet_action_->isChecked()) {
            QSignalBlocker blocker(in_packet_action_);
            in_packet_action_->setChecked(false);
            inPacketToggled(false);
        }
        updateWidgets();
        return;
    }

    if (frame_changed && in_packet_action_->isChecked() && in_packet_search_) {
        in_packet_debounce_timer_->stop();
        in_packet_search_->clearMatches();
        in_packet_last_pattern_.clear();
        last_searched_frame_ = -1;
        // Defer until ProtoTree::selectedFrameChanged has repopulated the model.
        QTimer::singleShot(0, this, &SearchFrame::refreshInPacketSearchForSelectedFrame);
    }

    updateWidgets();
}

void SearchFrame::refreshInPacketSearchForSelectedFrame()
{
    if (!in_packet_action_->isChecked() || !in_packet_search_ || selected_frame_ < 0) {
        return;
    }

    if (!sf_ui_->searchLineEdit->text().isEmpty()) {
        executeInPacketSearch();
    } else {
        updateInPacketFindCounter();
    }
}

bool SearchFrame::inPacketMode() const
{
    return in_packet_action_->isChecked();
}

void SearchFrame::animatedShow()
{
    AccordionFrame::animatedShow();

    sf_ui_->searchLineEdit->setFocus();
}

void SearchFrame::findNext()
{
    if (!cap_file_) return;

    if (in_packet_action_->isChecked() && in_packet_search_) {
        if (isHidden()) {
            animatedShow();
            return;
        }
        if (in_packet_search_->matchCount() == 0
                || last_searched_frame_ != selected_frame_) {
            // A new search already selects the first match.
            if (!sf_ui_->searchLineEdit->text().isEmpty()) {
                executeInPacketSearch();
            }
            return;
        }
        in_packet_search_->findNext();
        return;
    }

    if (isHidden()) {
        animatedShow();
        return;
    }
    executeSearch();
}

void SearchFrame::findPrevious()
{
    if (!cap_file_) return;

    if (in_packet_action_->isChecked() && in_packet_search_) {
        if (isHidden()) {
            animatedShow();
            return;
        }
        if (in_packet_search_->matchCount() == 0
                || last_searched_frame_ != selected_frame_) {
            if (!sf_ui_->searchLineEdit->text().isEmpty()) {
                executeInPacketSearch();
                if (in_packet_search_->matchCount() == 0) {
                    return;
                }
            } else {
                return;
            }
        }
        in_packet_search_->findPrevious();
        return;
    }

    if (isHidden()) {
        animatedShow();
        return;
    }
    searchPackets(true);
}

void SearchFrame::setFocus()
{
    sf_ui_->searchLineEdit->setFocus();
    sf_ui_->searchLineEdit->selectAll();
}

void SearchFrame::setCaptureFile(capture_file *cf)
{
    stopMatchCount();
    cap_file_ = cf;
    if (!cf && isVisible()) {
        animatedHide();
    }
    updateWidgets();
}

void SearchFrame::refreshWidgets()
{
    updateWidgets();
}

void SearchFrame::findFrameWithFilter(QString &filter)
{
    animatedShow();
    sf_ui_->searchLineEdit->setText(filter);
    sf_ui_->searchLineEdit->setCursorPosition(0);
    in_packet_action_->setChecked(false);
    search_for_group_->actions().at(df_search_)->setChecked(true);
    searchOptionChanged();
    searchPackets(false);
}

bool SearchFrame::eventFilter(QObject *obj, QEvent *event)
{
    if (obj == sf_ui_->searchLineEdit && event->type() == QEvent::KeyPress) {
        QKeyEvent *ke = static_cast<QKeyEvent *>(event);
        if ((ke->key() == Qt::Key_Return || ke->key() == Qt::Key_Enter)
                && (ke->modifiers() & Qt::ShiftModifier)) {
            // Enter searches forward on returnPressed.
            searchPackets(true);
            return true;
        }
    }
    return AccordionFrame::eventFilter(obj, event);
}

void SearchFrame::keyPressEvent(QKeyEvent *event)
{
    if (event->modifiers() == Qt::NoModifier && event->key() == Qt::Key_Escape) {
        cancelSearch();
    } else if ((event->modifiers() & ~(Qt::ShiftModifier | Qt::KeypadModifier)) == Qt::NoModifier
            && (event->key() == Qt::Key_Enter || event->key() == Qt::Key_Return)
            && !sf_ui_->searchLineEdit->isAncestorOf(QApplication::focusWidget())) {
        // Enter on a focused button clicks it. The search field and its
        // toggles search on returnPressed.
        QPushButton *button = qobject_cast<QPushButton *>(QApplication::focusWidget());
        if (button && isAncestorOf(button)) {
            button->click();
        } else {
            searchPackets(event->modifiers() & Qt::ShiftModifier);
        }
    }

    AccordionFrame::keyPressEvent(event);
}

bool SearchFrame::regexCompile()
{
    unsigned flags = 0;
    if (!case_action_->isChecked()) {
        flags |= WS_REGEX_CASELESS;
    }

    if (regex_) {
        ws_regex_free(regex_);
    }

    if (sf_ui_->searchLineEdit->text().isEmpty()) {
        regex_ = nullptr;
        return false;
    }

    char *errmsg = nullptr;
    regex_ = ws_regex_compile_ex(sf_ui_->searchLineEdit->text().toUtf8().constData(), -1,
                         &errmsg, flags);

    if (errmsg != nullptr) {
        regex_error_ = errmsg;
    }

    return regex_ ? true : false;
}

void SearchFrame::applyRecentSearchSettings()
{
    int search_in_idx = in_packet_list_;
    int char_encoding_idx = narrow_and_wide_chars_;
    int search_type_idx = df_search_;

    switch (recent.gui_search_in) {
    case SEARCH_IN_PACKET_LIST:
        search_in_idx = in_packet_list_;
        break;
    case SEARCH_IN_PACKET_DETAILS:
        search_in_idx = in_proto_tree_;
        break;
    case SEARCH_IN_PACKET_BYTES:
        search_in_idx = in_bytes_;
        break;
    default:
        break;
    }

    switch (recent.gui_search_char_set) {
    case SEARCH_CHAR_SET_NARROW_AND_WIDE:
        char_encoding_idx = narrow_and_wide_chars_;
        break;
    case SEARCH_CHAR_SET_NARROW:
        char_encoding_idx = narrow_chars_;
        break;
    case SEARCH_CHAR_SET_WIDE:
        char_encoding_idx = wide_chars_;
        break;
    default:
        break;
    }

    switch (recent.gui_search_type) {
    case SEARCH_TYPE_DISPLAY_FILTER:
        search_type_idx = df_search_;
        break;
    case SEARCH_TYPE_HEX_VALUE:
        search_type_idx = hex_search_;
        break;
    case SEARCH_TYPE_STRING:
        search_type_idx = string_search_;
        break;
    case SEARCH_TYPE_REGEX:
        search_type_idx = regex_search_;
        break;
    default:
        break;
    }

    search_in_group_->actions().at(search_in_idx)->setChecked(true);
    char_set_group_->actions().at(char_encoding_idx)->setChecked(true);
    search_for_group_->actions().at(search_type_idx == regex_search_ ? string_search_ : search_type_idx)->setChecked(true);
    const QSignalBlocker case_blocker(case_action_);
    const QSignalBlocker regex_blocker(regex_action_);
    const QSignalBlocker multiple_blocker(multiple_action_);
    case_action_->setChecked(recent.gui_search_case_sensitive);
    regex_action_->setChecked(search_type_idx == regex_search_);
    multiple_action_->setChecked(recent.gui_search_multiple_occurs);
    applySearchLineEditForSearchType(searchTypeIndex());
    updateMenuButtons();
}

int SearchFrame::searchTypeIndex() const
{
    if (in_packet_action_->isChecked()) {
        return regex_action_->isChecked() ? regex_search_ : string_search_;
    }
    return fullSearchType();
}

void SearchFrame::updateWidgets()
{
    if (cap_file_) {
        setEnabled(true);
    } else {
        setEnabled(false);
        return;
    }

    if (!count_key_.isEmpty() && count_key_ != matchCountKey()) {
        stopMatchCount();
    }
    updateMatchCount();

    int search_type = searchTypeIndex();
    const bool string_type = (search_type == string_search_ || search_type == regex_search_);
    search_in_button_->setEnabled(string_type);
    search_for_button_->setEnabled(true);
    case_action_->setEnabled(string_type);
    regex_action_->setEnabled(string_type);
    // The encoding only is used when searching the raw Packet Bytes
    // (otherwise all strings have already been converted to UTF-8)
    char_set_menu_->menuAction()->setEnabled(search_type == string_search_ && searchIn() == in_bytes_);

    // We can search for multiple matches in the same frame if we're doing
    // a Proto Tree search or a Frame Bytes search, but not a string/regex
    // search in the Packet List, or a display filter search (since those
    // don't highlight what fields / offsets caused the match.)
    multiple_action_->setEnabled((string_type && searchIn() != in_packet_list_) || search_type == hex_search_);

    // In-packet search needs a dissected packet in the details tree.
    in_packet_action_->setEnabled(packet_selected_);

    const bool in_packet_mode = in_packet_action_->isChecked();
    if (in_packet_mode) {
        search_in_button_->setEnabled(false);
        search_for_button_->setEnabled(false);
        char_set_menu_->menuAction()->setEnabled(false);
        multiple_action_->setEnabled(false);

        updateInPacketSearchSyntax();
        bool can_find = !sf_ui_->searchLineEdit->text().isEmpty();
        if (can_find && search_type == regex_search_) {
            can_find = regexCompile();
        }
        sf_ui_->previousButton->setEnabled(can_find);
        sf_ui_->nextButton->setEnabled(can_find);
        updateInPacketFindCounter();
        return;
    }

    switch (search_type) {
    case df_search_:
        sf_ui_->searchLineEdit->checkDisplayFilter(sf_ui_->searchLineEdit->text());
        break;
    case hex_search_:
        if (sf_ui_->searchLineEdit->text().isEmpty()) {
            sf_ui_->searchLineEdit->setSyntaxState(SyntaxLineEdit::Empty);
        } else {
            uint8_t *bytes;
            size_t nbytes;
            bytes = convert_string_to_hex(sf_ui_->searchLineEdit->text().toUtf8().constData(), &nbytes);
            if (bytes == nullptr)
                sf_ui_->searchLineEdit->setSyntaxState(SyntaxLineEdit::Invalid);
            else {
              g_free(bytes);
              sf_ui_->searchLineEdit->setSyntaxState(SyntaxLineEdit::Valid);
            }
        }
        break;
    case string_search_:
        sf_ui_->searchLineEdit->setSyntaxState(SyntaxLineEdit::Empty);
        break;
    case regex_search_:
        updateRegexSyntax(sf_ui_->searchLineEdit->text());
        break;
    default:
        return;
    }

    const bool can_find = !sf_ui_->searchLineEdit->text().isEmpty()
            && sf_ui_->searchLineEdit->syntaxState() != SyntaxLineEdit::Invalid;
    sf_ui_->previousButton->setEnabled(can_find);
    sf_ui_->nextButton->setEnabled(can_find);
    updateInPacketFindCounter();
}

void SearchFrame::searchOptionChanged()
{
    switch (searchIn()) {
    case in_packet_list_:
        recent.gui_search_in = SEARCH_IN_PACKET_LIST;
        break;
    case in_proto_tree_:
        recent.gui_search_in = SEARCH_IN_PACKET_DETAILS;
        break;
    case in_bytes_:
        recent.gui_search_in = SEARCH_IN_PACKET_BYTES;
        break;
    default:
        break;
    }

    switch (charSet()) {
    case narrow_and_wide_chars_:
        recent.gui_search_char_set = SEARCH_CHAR_SET_NARROW_AND_WIDE;
        break;
    case narrow_chars_:
        recent.gui_search_char_set = SEARCH_CHAR_SET_NARROW;
        break;
    case wide_chars_:
        recent.gui_search_char_set = SEARCH_CHAR_SET_WIDE;
        break;
    default:
        break;
    }

    saveRecentSearchType(fullSearchType());
    applySearchLineEditForSearchType(searchTypeIndex());
    updateMenuButtons();
    updateWidgets();
}

void SearchFrame::matchOptionToggled()
{
    recent.gui_search_case_sensitive = case_action_->isChecked();
    saveRecentSearchType(fullSearchType());
    regexCompile();
    if (in_packet_action_->isChecked() && in_packet_search_
            && !sf_ui_->searchLineEdit->text().isEmpty()) {
        in_packet_last_pattern_.clear();
        in_packet_debounce_timer_->start();
    }
    applySearchLineEditForSearchType(searchTypeIndex());
    updateWidgets();
}

void SearchFrame::saveRecentSearchType(int search_type)
{
    switch (search_type) {
    case df_search_:
        recent.gui_search_type = SEARCH_TYPE_DISPLAY_FILTER;
        break;
    case hex_search_:
        recent.gui_search_type = SEARCH_TYPE_HEX_VALUE;
        break;
    case string_search_:
        recent.gui_search_type = SEARCH_TYPE_STRING;
        break;
    case regex_search_:
        recent.gui_search_type = SEARCH_TYPE_REGEX;
        break;
    default:
        break;
    }
}

void SearchFrame::applySearchLineEditForSearchType(int search_type)
{
    sf_ui_->searchLineEdit->allowCompletion(search_type == df_search_);

    if (search_type == df_search_) {
        sf_ui_->searchLineEdit->setPlaceholderText(DisplayFilterEdit::tr("Enter a display filter %1").arg(UTF8_HORIZONTAL_ELLIPSIS));
        sf_ui_->searchLineEdit->setAccessibleName(DisplayFilterEdit::tr("Display filter entry"));
        sf_ui_->searchLineEdit->checkFilter();
    } else {
        QString placeholder;
        if (search_type == hex_search_) {
            placeholder = tr("Enter a hex value %1");
        } else if (search_type == regex_search_) {
            placeholder = tr("Enter a regular expression %1");
        } else {
            placeholder = tr("Enter a string %1");
        }
        sf_ui_->searchLineEdit->setPlaceholderText(placeholder.arg(UTF8_HORIZONTAL_ELLIPSIS));
        sf_ui_->searchLineEdit->setToolTip(QString());
        sf_ui_->searchLineEdit->setAccessibleName(tr("Find"));
        mainApp->popStatus(MainApplication::FilterSyntax);
    }
}

void SearchFrame::on_searchLineEdit_textChanged(const QString &)
{
    if (in_packet_action_->isChecked() && in_packet_search_) {
        const QString pattern = sf_ui_->searchLineEdit->text();
        if (pattern.isEmpty()) {
            in_packet_debounce_timer_->stop();
            mainApp->popStatus(MainApplication::FilterSyntax);
            in_packet_search_->clearMatches();
            in_packet_last_pattern_.clear();
            last_searched_frame_ = -1;
        } else {
            in_packet_debounce_timer_->start();
        }
    }
    updateWidgets();
}

void SearchFrame::executeSearch()
{
    searchPackets(false);
}

void SearchFrame::searchPackets(bool backward)
{
    if (!cap_file_) {
        return;
    }

    if (in_packet_action_->isChecked()) {
        advanceInPacketSearch(backward);
        return;
    }

    // The search handles events while it runs. Don't start another one.
    if (searching_) {
        return;
    }
    QScopedValueRollback<bool> searching(searching_, true);

    uint8_t *bytes = nullptr;
    size_t nbytes = 0;
    char *string = nullptr;
    dfilter_t *dfp = nullptr;
    ws_regex_t *regex = nullptr;
    bool found_packet = false;
    bool searched = false;
    QByteArray count_input;
    QString err_string;

    cap_file_->hex = false;
    cap_file_->string = false;
    cap_file_->case_type = false;
    cap_file_->regex = nullptr;
    cap_file_->packet_data  = false;
    cap_file_->decode_data  = false;
    cap_file_->summary_data = false;
    cap_file_->scs_type = SCS_NARROW_AND_WIDE;
    cap_file_->dir = backward ? SD_BACKWARD : SD_FORWARD;
    bool multiple_occurrences = multiple_action_->isChecked();

    int search_type = searchTypeIndex();
    switch (search_type) {
    case df_search_:
        if (!dfilter_compile(sf_ui_->searchLineEdit->text().toUtf8().constData(), &dfp, nullptr)) {
            err_string = tr("Invalid filter.");
            goto search_done;
        }

        if (dfp == nullptr) {
            err_string = tr("That filter doesn't test anything.");
            goto search_done;
        }
        break;
    case hex_search_:
        bytes = convert_string_to_hex(sf_ui_->searchLineEdit->text().toUtf8().constData(), &nbytes);
        if (bytes == nullptr) {
            err_string = tr("That's not a valid hex string.");
            goto search_done;
        }
        cap_file_->hex = true;
        count_input = QByteArray(reinterpret_cast<const char *>(bytes), static_cast<qsizetype>(nbytes));
        break;
    case string_search_:
    case regex_search_:
        if (sf_ui_->searchLineEdit->text().isEmpty()) {
            err_string = tr("You didn't specify any text for which to search.");
            goto search_done;
        }
        cap_file_->string = true;
        cap_file_->case_type = case_action_->isChecked() ? false : true;
        if (search_type == regex_search_) {
            // Take the regex, as regex_ is compiled again when the
            // widgets are updated during the search.
            if (!regexCompile()) {
                err_string = regex_error_;
                goto search_done;
            }
            regex = regex_;
            regex_ = nullptr;
            cap_file_->regex = regex;
        }
        switch (charSet()) {
        case narrow_and_wide_chars_:
            cap_file_->scs_type = SCS_NARROW_AND_WIDE;
            break;
        case narrow_chars_:
            cap_file_->scs_type = SCS_NARROW;
            break;
        case wide_chars_:
            cap_file_->scs_type = SCS_WIDE;
            break;
        default:
            err_string = tr("No valid character set selected. Please report this to the development team.");
            goto search_done;
        }
        string = convert_string_case(sf_ui_->searchLineEdit->text().toUtf8().constData(), cap_file_->case_type);
        count_input = QByteArray(string);
        break;
    default:
        err_string = tr("No valid search type selected. Please report this to the development team.");
        goto search_done;
    }

    switch (searchIn()) {
    case in_packet_list_:
        cap_file_->summary_data = true;
        break;
    case in_proto_tree_:
        cap_file_->decode_data  = true;
        break;
    case in_bytes_:
        cap_file_->packet_data  = true;
        break;
    default:
        err_string = tr("No valid search area selected. Please report this to the development team.");
        goto search_done;
    }

    g_free(cap_file_->sfilter);
    cap_file_->sfilter = qstring_strdup(sf_ui_->searchLineEdit->text());
    mainApp->popStatus(MainApplication::FileStatus);
    mainApp->pushStatus(MainApplication::FileStatus, tr("Searching for %1…").arg(sf_ui_->searchLineEdit->text()));
    searched = true;

    if (cap_file_->hex) {
        /* Hex value in packet data */
        found_packet = cf_find_packet_data(cap_file_, bytes, nbytes, cap_file_->dir, multiple_occurrences);
        g_free(bytes);
        if (!found_packet) {
            /* We didn't find a packet */
            err_string = tr("No packet contained those bytes.");
            goto search_done;
        }
    } else if (cap_file_->string) {
        if (cap_file_->summary_data) {
            /* String in the Info column of the summary line */
            found_packet = cf_find_packet_summary_line(cap_file_, string, cap_file_->dir);
            g_free(string);
            if (!found_packet) {
                err_string = tr("No packet contained that string in its Info column.");
                goto search_done;
            }
        } else if (cap_file_->decode_data) {
            /* String in the protocol tree headings */
            found_packet = cf_find_packet_protocol_tree(cap_file_, string, cap_file_->dir, multiple_occurrences);
            g_free(string);
            if (!found_packet) {
                err_string = tr("No packet contained that string in its dissected display.");
                goto search_done;
            }
        } else if (cap_file_->packet_data && string) {
            /* String in the ASCII-converted packet data */
            found_packet = cf_find_packet_data(cap_file_, (uint8_t *) string, strlen(string), cap_file_->dir, multiple_occurrences);
            g_free(string);
            if (!found_packet) {
                err_string = tr("No packet contained that string in its converted data.");
                goto search_done;
            }
        }
    } else {
        /* Search via display filter */
        found_packet = cf_find_packet_dfilter(cap_file_, dfp, cap_file_->dir, true);
        dfilter_free(dfp);
        if (!found_packet) {
            err_string = tr("No packet matched that filter.");
            g_free(bytes);
            goto search_done;
        }
    }

    search_done:
    mainApp->popStatus(MainApplication::FileStatus);
    if (!err_string.isEmpty()) {
        mainApp->pushStatus(MainApplication::FilterSyntax, err_string);
    }
    if (searched) {
        startMatchCount(count_input);
    }
    if (regex) {
        cap_file_->regex = nullptr;
        ws_regex_free(regex);
    }
}

QString SearchFrame::matchCountKey() const
{
    return QStringLiteral("%1\n%2\n%3\n%4\n%5")
            .arg(searchTypeIndex())
            .arg(searchIn())
            .arg(charSet())
            .arg(case_action_->isChecked())
            .arg(sf_ui_->searchLineEdit->text());
}

void SearchFrame::startMatchCount(const QByteArray &string)
{
    const QString key = matchCountKey();
    if (key == count_key_) {
        updateMatchCount();
        return;
    }
    stopMatchCount();

    if (searchTypeIndex() == df_search_) {
        if (!dfilter_compile(sf_ui_->searchLineEdit->text().toUtf8().constData(), &count_dfp_, nullptr) || !count_dfp_) {
            return;
        }
    } else if (cap_file_->regex) {
        char *errmsg = nullptr;
        count_regex_ = ws_regex_compile_ex(sf_ui_->searchLineEdit->text().toUtf8().constData(), -1,
                &errmsg, case_action_->isChecked() ? 0 : WS_REGEX_CASELESS);
        g_free(errmsg);
        if (!count_regex_) {
            return;
        }
    }

    count_key_ = key;
    count_string_ = string;
    count_frame_ = 1;
    count_update_.start();
    count_timer_->start(0);
    updateMatchCount();
}

void SearchFrame::stopMatchCount()
{
    count_timer_->stop();
    count_key_.clear();
    count_matches_.clear();
    count_done_ = false;
    count_string_.clear();
    if (count_dfp_) {
        dfilter_free(count_dfp_);
        count_dfp_ = nullptr;
    }
    if (count_regex_) {
        ws_regex_free(count_regex_);
        count_regex_ = nullptr;
    }
    controls_->setCountText(QString());
}

void SearchFrame::countMatches()
{
    if (!cap_file_ || cap_file_->read_lock || cap_file_->redissecting) {
        stopMatchCount();
        return;
    }

    QElapsedTimer slice;
    slice.start();
    ws_regex_t *regex = cap_file_->regex;
    cap_file_->regex = count_regex_;
    while (count_frame_ <= cap_file_->count && slice.elapsed() < 20) {
        frame_data *fdata = frame_data_sequence_find(cap_file_->provider.frames, count_frame_);
        if (fdata && fdata->passed_dfilter
                && cf_packet_matches_search(cap_file_, fdata, count_dfp_,
                        reinterpret_cast<const uint8_t *>(count_string_.constData()),
                        static_cast<size_t>(count_string_.size()))) {
            count_matches_.append(count_frame_);
        }
        count_frame_++;
    }
    cap_file_->regex = regex;

    if (count_frame_ > cap_file_->count) {
        count_done_ = true;
        count_timer_->stop();
    }
    if (count_done_ || count_update_.elapsed() >= 1000) {
        count_update_.start();
        updateMatchCount();
    }
}

void SearchFrame::updateMatchCount()
{
    if (in_packet_action_->isChecked()) {
        return;
    }
    if (count_key_.isEmpty()) {
        controls_->setCountText(QString());
        return;
    }

    const QString more = count_done_ ? QString() : QStringLiteral(UTF8_HORIZONTAL_ELLIPSIS);
    const qsizetype total = count_matches_.size();
    QString text;
    if (total == 0 && count_done_) {
        text = tr("Not found");
    } else {
        const uint32_t frame = selected_frame_ > 0 ? static_cast<uint32_t>(selected_frame_) : 0;
        auto it = std::lower_bound(count_matches_.cbegin(), count_matches_.cend(), frame);
        if (it != count_matches_.cend() && *it == frame) {
            text = tr("%1 of %2").arg(it - count_matches_.cbegin() + 1).arg(total) + more;
        } else {
            text = tr("%n match(es)", "", static_cast<int>(total)) + more;
        }
    }
    controls_->setCountText(text);
}

void SearchFrame::captureEvent(CaptureEvent e)
{
    if (count_key_.isEmpty()) {
        return;
    }

    switch (e.captureContext()) {
    case CaptureEvent::Retap:
        if (e.eventType() == CaptureEvent::Started) {
            count_timer_->stop();
        } else if (e.eventType() == CaptureEvent::Finished && !count_done_) {
            count_timer_->start(0);
        }
        break;
    case CaptureEvent::Reload:
    case CaptureEvent::Rescan:
        if (e.eventType() == CaptureEvent::Started) {
            stopMatchCount();
        }
        break;
    case CaptureEvent::File:
        if (e.eventType() == CaptureEvent::Closing) {
            stopMatchCount();
        }
        break;
    default:
        break;
    }
}

void SearchFrame::executeInPacketSearch()
{
    if (!in_packet_search_) {
        return;
    }

    mainApp->popStatus(MainApplication::FilterSyntax);
    const int search_type = searchTypeIndex();
    if (search_type != string_search_ && search_type != regex_search_) {
        mainApp->pushStatus(MainApplication::FilterSyntax,
                tr("Find in Packet supports string and regular expression search only."));
        return;
    }

    const QString pattern = sf_ui_->searchLineEdit->text();
    if (pattern.isEmpty()) {
        in_packet_search_->clearMatches();
        in_packet_search_->setHighlightEnabled(true);
        in_packet_last_pattern_.clear();
        last_searched_frame_ = -1;
        updateWidgets();
        return;
    }

    if (search_type == regex_search_ && !regexCompile()) {
        in_packet_search_->clearMatches();
        last_searched_frame_ = -1;
        mainApp->pushStatus(MainApplication::FilterSyntax, regex_error_);
        updateWidgets();
        return;
    }

    in_packet_search_->setHighlightEnabled(true);
    const bool case_sensitive = case_action_->isChecked();
    const bool use_regex = (search_type == regex_search_);
    in_packet_search_->search(pattern, case_sensitive, use_regex);
    in_packet_last_pattern_ = pattern;
    last_searched_frame_ = selected_frame_;

    updateWidgets();
}

void SearchFrame::advanceInPacketSearch(bool backward)
{
    if (!in_packet_search_) {
        return;
    }

    const QString pattern = sf_ui_->searchLineEdit->text();
    bool searched = false;
    if (pattern != in_packet_last_pattern_ || last_searched_frame_ != selected_frame_) {
        in_packet_debounce_timer_->stop();
        if (pattern.isEmpty()) {
            updateWidgets();
            return;
        }
        executeInPacketSearch();
        searched = true;
    }
    // A new search already selects the first match.
    if (in_packet_search_->matchCount() > 0 && !(searched && !backward)) {
        if (backward) {
            in_packet_search_->findPrevious();
        } else {
            in_packet_search_->findNext();
        }
    }
    sf_ui_->searchLineEdit->setFocus();
}

void SearchFrame::inPacketToggled(bool checked)
{
    if (checked && !packet_selected_) {
        QSignalBlocker blocker(in_packet_action_);
        in_packet_action_->setChecked(false);
        return;
    }

    if (!checked) {
        in_packet_debounce_timer_->stop();
        leaveInPacketRegex();
        applySearchLineEditForSearchType(searchTypeIndex());
        updateMenuButtons();
        if (in_packet_search_) {
            in_packet_search_->setHighlightEnabled(false);
            in_packet_search_->clearMatches();
        }
        in_packet_last_pattern_.clear();
        last_searched_frame_ = -1;
        updateWidgets();
        return;
    }

    enterInPacketRegex();
    applySearchLineEditForSearchType(searchTypeIndex());
    updateMenuButtons();
    if (!in_packet_search_) {
        updateWidgets();
        return;
    }

    in_packet_search_->setHighlightEnabled(true);
    if (!sf_ui_->searchLineEdit->text().isEmpty()) {
        executeInPacketSearch();
    }
    updateWidgets();
    sf_ui_->searchLineEdit->setFocus();
}

void SearchFrame::enterInPacketRegex()
{
    if (full_search_regex_ >= 0) {
        return;
    }
    const bool regex = fullSearchType() == regex_search_;
    full_search_regex_ = regex_action_->isChecked() ? 1 : 0;
    QSignalBlocker blocker(regex_action_);
    regex_action_->setChecked(regex);
}

void SearchFrame::leaveInPacketRegex()
{
    if (full_search_regex_ < 0) {
        return;
    }
    QSignalBlocker blocker(regex_action_);
    regex_action_->setChecked(full_search_regex_ > 0);
    full_search_regex_ = -1;
}

void SearchFrame::updateInPacketSearchSyntax()
{
    const QString pattern = sf_ui_->searchLineEdit->text();
    if (searchTypeIndex() == regex_search_) {
        updateRegexSyntax(pattern);
    } else {
        sf_ui_->searchLineEdit->setSyntaxState(SyntaxLineEdit::Empty);
    }
}

void SearchFrame::updateRegexSyntax(const QString &pattern)
{
    const bool valid = regexCompile();
    if (pattern.isEmpty()) {
        sf_ui_->searchLineEdit->setSyntaxState(SyntaxLineEdit::Empty);
        sf_ui_->searchLineEdit->setToolTip(QString());
    } else if (valid) {
        sf_ui_->searchLineEdit->setSyntaxState(SyntaxLineEdit::Valid);
        sf_ui_->searchLineEdit->setToolTip(QString());
    } else {
        sf_ui_->searchLineEdit->setSyntaxState(SyntaxLineEdit::Invalid);
        sf_ui_->searchLineEdit->setToolTip(tr("Invalid regular expression: %1").arg(regex_error_));
    }
}

void SearchFrame::updateInPacketFindCounter()
{
    if (!in_packet_action_->isChecked()) {
        return;
    }

    QString text;
    const QString pattern = sf_ui_->searchLineEdit->text();
    if (!in_packet_search_ || pattern.isEmpty()
            || (searchTypeIndex() == regex_search_ && !regexCompile())
            || in_packet_search_->isRegexInvalid()) {
        // No count for an empty or invalid search.
    } else {
        text = in_packet_search_->countText();
    }
    controls_->setCountText(text);
}

void SearchFrame::onApplicationFocusChanged(QWidget *old, QWidget *now)
{
    Q_UNUSED(old)
    Q_UNUSED(now)
    // Re-evaluate the toggles when focus changes
    updateWidgets();
}

void SearchFrame::cancelSearch()
{
    stopMatchCount();
    in_packet_debounce_timer_->stop();
    if (in_packet_search_) {
        in_packet_search_->setHighlightEnabled(false);
        in_packet_search_->clearMatches();
    }
    in_packet_last_pattern_.clear();
    last_searched_frame_ = -1;
    if (in_packet_action_->isChecked()) {
        QSignalBlocker blocker(in_packet_action_);
        in_packet_action_->setChecked(false);
        leaveInPacketRegex();
        applySearchLineEditForSearchType(searchTypeIndex());
        updateMenuButtons();
    }
    updateWidgets();
    mainApp->popStatus(MainApplication::FilterSyntax);
    animatedHide();
}

void SearchFrame::changeEvent(QEvent* event)
{
    if (event)
    {
        switch (event->type())
        {
        case QEvent::LanguageChange:
            sf_ui_->retranslateUi(this);
            retranslateOptionControls();
            applySearchLineEditForSearchType(searchTypeIndex());
            updateInPacketFindCounter();
            break;
        default:
            break;
        }
    }
    AccordionFrame::changeEvent(event);
}
