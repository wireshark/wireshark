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
#include "main_status_bar.h"
#include "utils/qt_ui_utils.h"
#include <ui/qt/utils/zoom_scaling.h>

#include <QKeyEvent>
#include <QCheckBox>
#include <QApplication>
#include <QScopedValueRollback>
#include <QSignalBlocker>
#include <QCompleter>
#include "capture_file.h"
#include "in_packet_search.h"
#include "widgets/match_count_label.h"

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
    saved_full_search_type_(-1),
    match_count_label_(nullptr),
    count_timer_(new QTimer(this)),
    count_frame_(0),
    count_done_(false),
    count_dfp_(nullptr),
    count_regex_(nullptr)
{
    sf_ui_->setupUi(this);
    match_count_label_ = new MatchCountLabel(sf_ui_->searchLineEdit);
    ZoomScaling::scaleSizeLimits(sf_ui_->findButton);
    ZoomScaling::scaleSizeLimits(sf_ui_->cancelButton);
    sf_ui_->searchLineEdit->setSyntaxState(SyntaxLineEdit::Invalid);

    connect(sf_ui_->findButton, &QPushButton::clicked, this, &SearchFrame::executeSearch);
    connect(sf_ui_->cancelButton, &QPushButton::clicked, this, &SearchFrame::cancelSearch);
    connect(sf_ui_->searchLineEdit, &QLineEdit::returnPressed, this, &SearchFrame::executeSearch);

    if (sf_ui_->searchLineEdit->completer()) {
        connect(sf_ui_->searchLineEdit->completer(), QOverload<const QString &>::of(&QCompleter::activated),
                [this](const QString &s){
                    sf_ui_->searchLineEdit->setText(s);
                    executeSearch();
                });
    }

#ifdef Q_OS_MACOS
    ZoomScaling::scaleMacControlSizes(this);
#endif

    applyRecentSearchSettings();

    connect(qApp, &QApplication::focusChanged, this, &SearchFrame::onApplicationFocusChanged);
    connect(sf_ui_->inPacketCheckBox, &QCheckBox::toggled, this, &SearchFrame::inPacketCheckBoxToggled);

    full_search_type_tooltip_ = sf_ui_->searchTypeComboBox->toolTip();
    in_packet_string_tooltip_ = tr("Search for a plain text string in the current packet details tree (e.g. My String).");
    in_packet_regex_tooltip_ = tr("Search using a regular expression in the current packet details tree (e.g. colou?r).");

    connect(sf_ui_->searchTypeComboBox, QOverload<int>::of(&QComboBox::highlighted),
            this, &SearchFrame::updateSearchTypeToolTip);

    sf_ui_->inPacketCheckBox->setToolTip(tr("Search the selected packet details tree"));

    sf_ui_->searchLineEdit->installEventFilter(this);
    sf_ui_->findButton->installEventFilter(this);
    sf_ui_->inPacketCheckBox->installEventFilter(this);

    /* Enter is handled in the search field event filter; don't auto-click Find. */
    sf_ui_->findButton->setAutoDefault(false);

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

QComboBox* SearchFrame::searchInComboBox() const
{
    return sf_ui_->searchInComboBox;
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
        QSignalBlocker blocker(sf_ui_->inPacketCheckBox);
        sf_ui_->inPacketCheckBox->setChecked(enabled);
    }
    inPacketCheckBoxToggled(enabled);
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
        if (sf_ui_->inPacketCheckBox->isChecked()) {
            QSignalBlocker blocker(sf_ui_->inPacketCheckBox);
            sf_ui_->inPacketCheckBox->setChecked(false);
            inPacketCheckBoxToggled(false);
        }
        updateWidgets();
        return;
    }

    if (frame_changed && sf_ui_->inPacketCheckBox->isChecked() && in_packet_search_) {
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
    if (!sf_ui_->inPacketCheckBox->isChecked() || !in_packet_search_ || selected_frame_ < 0) {
        return;
    }

    if (!sf_ui_->searchLineEdit->text().trimmed().isEmpty()) {
        executeInPacketSearch();
    } else {
        updateInPacketFindCounter();
    }
}

bool SearchFrame::inPacketMode() const
{
    return sf_ui_->inPacketCheckBox->isChecked();
}

void SearchFrame::animatedShow()
{
    AccordionFrame::animatedShow();

    sf_ui_->searchLineEdit->setFocus();
}

void SearchFrame::findNext()
{
    if (!cap_file_) return;

    if (sf_ui_->inPacketCheckBox->isChecked() && in_packet_search_) {
        if (isHidden()) {
            animatedShow();
            return;
        }
        if (in_packet_search_->matchCount() == 0
                || last_searched_frame_ != selected_frame_) {
            if (!sf_ui_->searchLineEdit->text().trimmed().isEmpty()) {
                executeInPacketSearch();
                if (in_packet_search_->matchCount() == 0) {
                    return;
                }
            } else {
                return;
            }
        }
        in_packet_search_->findNext();
        return;
    }

    sf_ui_->dirCheckBox->setChecked(false);
    if (isHidden()) {
        animatedShow();
        return;
    }
    executeSearch();
}

void SearchFrame::findPrevious()
{
    if (!cap_file_) return;

    if (sf_ui_->inPacketCheckBox->isChecked() && in_packet_search_) {
        if (isHidden()) {
            animatedShow();
            return;
        }
        if (in_packet_search_->matchCount() == 0
                || last_searched_frame_ != selected_frame_) {
            if (!sf_ui_->searchLineEdit->text().trimmed().isEmpty()) {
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

    sf_ui_->dirCheckBox->setChecked(true);
    if (isHidden()) {
        animatedShow();
        return;
    }
    executeSearch();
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
    sf_ui_->searchTypeComboBox->setCurrentIndex(df_search_);
    updateWidgets();
    executeSearch();
}

bool SearchFrame::eventFilter(QObject *obj, QEvent *event)
{
    if (event->type() == QEvent::KeyPress
            && sf_ui_->inPacketCheckBox->isChecked() && in_packet_search_) {
        QKeyEvent *ke = static_cast<QKeyEvent *>(event);
        if (ke->key() == Qt::Key_Return || ke->key() == Qt::Key_Enter) {
            if (obj == sf_ui_->searchLineEdit || obj == sf_ui_->findButton
                    || obj == sf_ui_->inPacketCheckBox) {
                advanceInPacketSearch(ke->modifiers() & Qt::ShiftModifier);
                return true;
            }
        }
    }
    return AccordionFrame::eventFilter(obj, event);
}

void SearchFrame::keyPressEvent(QKeyEvent *event)
{
    if ((event->key() == Qt::Key_Enter || event->key() == Qt::Key_Return)
            && sf_ui_->inPacketCheckBox->isChecked() && in_packet_search_) {
        advanceInPacketSearch(event->modifiers() & Qt::ShiftModifier);
        event->accept();
        return;
    }
    if (event->modifiers() == Qt::NoModifier) {
        if (event->key() == Qt::Key_Escape) {
            cancelSearch();
        } else if ((event->key() == Qt::Key_Enter || event->key() == Qt::Key_Return)
                && !sf_ui_->searchLineEdit->hasFocus()) {
            // The search field searches on returnPressed.
            executeSearch();
        }
    }

    AccordionFrame::keyPressEvent(event);
}

bool SearchFrame::regexCompile()
{
    unsigned flags = 0;
    if (!sf_ui_->caseCheckBox->isChecked()) {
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

    sf_ui_->searchInComboBox->setCurrentIndex(search_in_idx);
    sf_ui_->charEncodingComboBox->setCurrentIndex(char_encoding_idx);
    sf_ui_->caseCheckBox->setChecked(recent.gui_search_case_sensitive);
    sf_ui_->searchTypeComboBox->setCurrentIndex(search_type_idx);
    sf_ui_->dirCheckBox->setChecked(recent.gui_search_reverse_dir);
    sf_ui_->multipleCheckBox->setChecked(recent.gui_search_multiple_occurs);
}

int SearchFrame::searchTypeIndex() const
{
    const QComboBox *cb = sf_ui_->searchTypeComboBox;
    const int idx = cb->currentIndex();
    if (cb->count() == 2) {
        return idx == 1 ? regex_search_ : string_search_;
    }
    return idx;
}

void SearchFrame::configureSearchTypeComboBox(bool in_packet_mode)
{
    QComboBox *cb = sf_ui_->searchTypeComboBox;
    QSignalBlocker blocker(cb);

    if (in_packet_mode) {
        if (cb->count() != 2) {
            saved_full_search_type_ = searchTypeIndex();
        }
        const int in_packet_type = (saved_full_search_type_ == regex_search_)
                ? regex_search_ : string_search_;

        cb->clear();
        cb->addItem(tr("String"));
        cb->setItemData(0, in_packet_string_tooltip_, Qt::ToolTipRole);
        cb->addItem(tr("Regular Expression"));
        cb->setItemData(1, in_packet_regex_tooltip_, Qt::ToolTipRole);
        cb->setCurrentIndex(in_packet_type == regex_search_ ? 1 : 0);
        updateSearchTypeToolTip(cb->currentIndex());
        applySearchLineEditForSearchType(in_packet_type);
    } else {
        int restore_type = saved_full_search_type_;
        if (restore_type < df_search_ || restore_type > regex_search_) {
            restore_type = searchTypeIndex();
            if (cb->count() == 2) {
                restore_type = (cb->currentIndex() == 1) ? regex_search_ : string_search_;
            }
        }
        saved_full_search_type_ = -1;

        cb->clear();
        cb->addItem(tr("Display filter"));
        cb->addItem(tr("Hex value"));
        cb->addItem(tr("String"));
        cb->addItem(tr("Regular Expression"));
        cb->setToolTip(full_search_type_tooltip_);
        cb->setCurrentIndex(restore_type);
        saveRecentSearchType(restore_type);
        applySearchLineEditForSearchType(restore_type);
    }
}

void SearchFrame::updateSearchTypeToolTip(int combo_index)
{
    if (sf_ui_->searchTypeComboBox->count() != 2) {
        sf_ui_->searchTypeComboBox->setToolTip(full_search_type_tooltip_);
        return;
    }
    if (combo_index < 0) {
        combo_index = sf_ui_->searchTypeComboBox->currentIndex();
    }
    if (combo_index == 1) {
        sf_ui_->searchTypeComboBox->setToolTip(in_packet_regex_tooltip_);
    } else if (combo_index == 0) {
        sf_ui_->searchTypeComboBox->setToolTip(in_packet_string_tooltip_);
    }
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
    sf_ui_->searchInComboBox->setEnabled(search_type == string_search_ || search_type == regex_search_);
    sf_ui_->caseCheckBox->setEnabled(search_type == string_search_ || search_type == regex_search_);
    // The encoding only is used when searching the raw Packet Bytes
    // (otherwise all strings have already been converted to UTF-8)
    sf_ui_->charEncodingComboBox->setEnabled(search_type == string_search_ && sf_ui_->searchInComboBox->currentIndex() == in_bytes_);

    // We can search for multiple matches in the same frame if we're doing
    // a Proto Tree search or a Frame Bytes search, but not a string/regex
    // search in the Packet List, or a display filter search (since those
    // don't highlight what fields / offsets caused the match.)
    sf_ui_->multipleCheckBox->setEnabled((sf_ui_->searchInComboBox->isEnabled() && sf_ui_->searchInComboBox->currentIndex() != in_packet_list_) || search_type == hex_search_);

    // In-packet search needs a dissected packet in the details tree.
    sf_ui_->inPacketCheckBox->setEnabled(packet_selected_);

    const bool in_packet_mode = sf_ui_->inPacketCheckBox->isChecked();
    if (in_packet_mode) {
        sf_ui_->searchInComboBox->setEnabled(false);
        sf_ui_->charEncodingComboBox->setEnabled(false);
        sf_ui_->multipleCheckBox->setEnabled(false);
        sf_ui_->dirCheckBox->setEnabled(false);

        updateInPacketSearchSyntax();
        bool can_find = !sf_ui_->searchLineEdit->text().trimmed().isEmpty();
        if (can_find && search_type == regex_search_) {
            can_find = regexCompile();
        }
        sf_ui_->findButton->setEnabled(can_find);
        updateInPacketFindCounter();
        return;
    }

    sf_ui_->dirCheckBox->setEnabled(true);

    switch (search_type) {
    case df_search_:
        sf_ui_->searchLineEdit->checkDisplayFilter(sf_ui_->searchLineEdit->text());
        break;
    case hex_search_:
        if (sf_ui_->searchLineEdit->text().isEmpty()) {
            sf_ui_->searchLineEdit->setSyntaxState(SyntaxLineEdit::Invalid);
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
        if (sf_ui_->searchLineEdit->text().isEmpty()) {
            sf_ui_->searchLineEdit->setSyntaxState(SyntaxLineEdit::Invalid);
        } else {
            sf_ui_->searchLineEdit->setSyntaxState(SyntaxLineEdit::Valid);
        }
        break;
    case regex_search_:
        if (regexCompile()) {
            sf_ui_->searchLineEdit->setSyntaxState(SyntaxLineEdit::Valid);
        } else {
            sf_ui_->searchLineEdit->setSyntaxState(SyntaxLineEdit::Invalid);
        }
        break;
    default:
        // currentIndex is probably -1. Nothing is selected or list is empty.
        return;
    }

    if (sf_ui_->searchLineEdit->text().isEmpty() || sf_ui_->searchLineEdit->syntaxState() == SyntaxLineEdit::Invalid) {
        sf_ui_->findButton->setEnabled(false);
    } else {
        sf_ui_->findButton->setEnabled(true);
    }
    updateInPacketFindCounter();
}

void SearchFrame::on_searchInComboBox_currentIndexChanged(int idx)
{
    switch (idx) {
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

    // We only search for multiple occurrences in packet list and bytes
    updateWidgets();
}

void SearchFrame::on_charEncodingComboBox_currentIndexChanged(int idx)
{
    switch (idx) {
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
}

void SearchFrame::on_caseCheckBox_toggled(bool checked)
{
    recent.gui_search_case_sensitive = checked;
    regexCompile();
    if (sf_ui_->inPacketCheckBox->isChecked() && in_packet_search_
            && !sf_ui_->searchLineEdit->text().trimmed().isEmpty()) {
        in_packet_debounce_timer_->start();
    }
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
        sf_ui_->searchLineEdit->checkFilter();
    } else {
        sf_ui_->searchLineEdit->setPlaceholderText(QString());
        sf_ui_->searchLineEdit->setToolTip(QString());
        mainApp->popStatus(MainApplication::FilterSyntax);
    }
}

void SearchFrame::on_searchTypeComboBox_currentIndexChanged(int idx)
{
    const int search_type = searchTypeIndex();

    if (!sf_ui_->inPacketCheckBox->isChecked()) {
        saveRecentSearchType(search_type);
    }

    applySearchLineEditForSearchType(search_type);

    if (sf_ui_->inPacketCheckBox->isChecked()) {
        in_packet_last_pattern_.clear();
        updateSearchTypeToolTip(idx);
    }

    updateWidgets();
}

void SearchFrame::on_searchLineEdit_textChanged(const QString &)
{
    if (sf_ui_->inPacketCheckBox->isChecked() && in_packet_search_) {
        const QString pattern = sf_ui_->searchLineEdit->text();
        if (pattern.trimmed().isEmpty()) {
            in_packet_debounce_timer_->stop();
            in_packet_search_->clearMatches();
            in_packet_last_pattern_.clear();
            last_searched_frame_ = -1;
        } else {
            in_packet_debounce_timer_->start();
        }
    }
    updateWidgets();
}

void SearchFrame::on_dirCheckBox_toggled(bool checked)
{
    recent.gui_search_reverse_dir = checked;
}

void SearchFrame::on_multipleCheckBox_toggled(bool checked)
{
    recent.gui_search_multiple_occurs = checked;
}

void SearchFrame::executeSearch()
{
    if (!cap_file_) {
        return;
    }

    if (sf_ui_->inPacketCheckBox->isChecked()) {
        advanceInPacketSearch(false);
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
    cap_file_->dir = sf_ui_->dirCheckBox->isChecked() ? SD_BACKWARD : SD_FORWARD;
    bool multiple_occurrences = sf_ui_->multipleCheckBox->isChecked();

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
        cap_file_->case_type = sf_ui_->caseCheckBox->isChecked() ? false : true;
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
        switch (sf_ui_->charEncodingComboBox->currentIndex()) {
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

    switch (sf_ui_->searchInComboBox->currentIndex()) {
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
            .arg(sf_ui_->searchInComboBox->currentIndex())
            .arg(sf_ui_->charEncodingComboBox->currentIndex())
            .arg(sf_ui_->caseCheckBox->isChecked())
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
                &errmsg, sf_ui_->caseCheckBox->isChecked() ? 0 : WS_REGEX_CASELESS);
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
    match_count_label_->setCountText(QString());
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
    if (count_key_.isEmpty() || sf_ui_->inPacketCheckBox->isChecked()) {
        match_count_label_->setCountText(QString());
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
    match_count_label_->setCountText(text);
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

    const int search_type = searchTypeIndex();
    if (search_type != string_search_ && search_type != regex_search_) {
        mainApp->pushStatus(MainApplication::FilterSyntax,
                tr("Find in Packet supports string and regular expression search only."));
        return;
    }

    const QString pattern = sf_ui_->searchLineEdit->text();
    if (pattern.trimmed().isEmpty()) {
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
    const bool case_sensitive = sf_ui_->caseCheckBox->isChecked();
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
    if (pattern != in_packet_last_pattern_ || last_searched_frame_ != selected_frame_) {
        in_packet_debounce_timer_->stop();
        if (pattern.trimmed().isEmpty()) {
            updateWidgets();
            return;
        }
        executeInPacketSearch();
    }
    if (in_packet_search_->matchCount() > 0) {
        if (backward) {
            in_packet_search_->findPrevious();
        } else {
            in_packet_search_->findNext();
        }
    }
    sf_ui_->searchLineEdit->setFocus();
}

void SearchFrame::inPacketCheckBoxToggled(bool checked)
{
    if (checked && !packet_selected_) {
        QSignalBlocker blocker(sf_ui_->inPacketCheckBox);
        sf_ui_->inPacketCheckBox->setChecked(false);
        return;
    }

    if (!checked) {
        in_packet_debounce_timer_->stop();
        configureSearchTypeComboBox(false);
        if (in_packet_search_) {
            in_packet_search_->setHighlightEnabled(false);
            in_packet_search_->clearMatches();
        }
        in_packet_last_pattern_.clear();
        last_searched_frame_ = -1;
        updateWidgets();
        return;
    }

    configureSearchTypeComboBox(true);
    if (!in_packet_search_) {
        updateWidgets();
        return;
    }

    in_packet_search_->setHighlightEnabled(true);
    if (!sf_ui_->searchLineEdit->text().trimmed().isEmpty()) {
        executeInPacketSearch();
    }
    updateWidgets();
    sf_ui_->searchLineEdit->setFocus();
}

void SearchFrame::updateInPacketSearchSyntax()
{
    const QString pattern = sf_ui_->searchLineEdit->text();
    if (pattern.trimmed().isEmpty()) {
        sf_ui_->searchLineEdit->setSyntaxState(SyntaxLineEdit::Invalid);
        return;
    }

    const int search_type = searchTypeIndex();
    if (search_type == regex_search_ && !regexCompile()) {
        sf_ui_->searchLineEdit->setSyntaxState(SyntaxLineEdit::Invalid);
        return;
    }

    sf_ui_->searchLineEdit->setSyntaxState(SyntaxLineEdit::Valid);
}

void SearchFrame::updateInPacketFindCounter()
{
    MainWindow *mw = mainApp->mainWindow();
    if (!mw) {
        return;
    }
    MainStatusBar *status_bar = mw->statusBar();
    if (!status_bar) {
        return;
    }

    auto clearFieldStatusSupplement = [status_bar]() {
        status_bar->setFieldStatusSupplement(QString());
        mainApp->popStatus(MainApplication::FilterSyntax);
    };

    if (!sf_ui_->inPacketCheckBox->isChecked() || !in_packet_search_) {
        clearFieldStatusSupplement();
        return;
    }

    const QString pattern = sf_ui_->searchLineEdit->text();
    if (pattern.isEmpty()) {
        clearFieldStatusSupplement();
        return;
    }

    const int search_type = searchTypeIndex();
    if (search_type == regex_search_ && !regexCompile()) {
        clearFieldStatusSupplement();
        return;
    }

    mainApp->popStatus(MainApplication::FilterSyntax);

    if (in_packet_search_->isRegexInvalid()) {
        status_bar->setFieldStatusSupplement(QString());
    } else if (in_packet_search_->matchCount() == 0) {
        const QString search_type_name = (search_type == regex_search_)
                ? tr("Regular Expression") : tr("String");
        status_bar->setFieldStatusSupplement(
                tr("[no matches] %1").arg(tr("No %1 found.").arg(search_type_name)),
                false);
    } else {
        status_bar->setFieldStatusSupplement(tr("[%1 of %2]")
                .arg(in_packet_search_->currentMatchIndex() + 1)
                .arg(in_packet_search_->matchCount()));
    }
}

void SearchFrame::onApplicationFocusChanged(QWidget *old, QWidget *now)
{
    Q_UNUSED(old)
    Q_UNUSED(now)
    // Re-evaluate checkbox state when focus changes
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
    if (sf_ui_->inPacketCheckBox->isChecked()) {
        QSignalBlocker blocker(sf_ui_->inPacketCheckBox);
        sf_ui_->inPacketCheckBox->setChecked(false);
        configureSearchTypeComboBox(false);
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
            full_search_type_tooltip_ = sf_ui_->searchTypeComboBox->toolTip();
            in_packet_string_tooltip_ = tr("Search for a plain text string/char in the current packet details tree (e.g. 'flag' or 'f').");
            in_packet_regex_tooltip_ = tr("Search using a regular expression in the current packet details tree (e.g. 'd').");
            sf_ui_->inPacketCheckBox->setToolTip(tr("Search the selected packet details tree"));
            configureSearchTypeComboBox(sf_ui_->inPacketCheckBox->isChecked());
            updateInPacketFindCounter();
            break;
        default:
            break;
        }
    }
    AccordionFrame::changeEvent(event);
}
