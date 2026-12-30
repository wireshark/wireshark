/* packet_dialog.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "packet_dialog.h"
#include <ui_packet_dialog.h>

#include "file.h"

#include "epan/column.h"
#include "epan/ftypes/ftypes.h"
#include "epan/prefs.h"
#include "epan/prefs-int.h"
#include "ui/preference_utils.h"

#include <wsutil/utf8_entities.h>

#include "data_source_tab.h"
#include "proto_tree.h"
#include "in_packet_search.h"
#include "main_application.h"
#include "widgets/find_field_controls.h"

#include <ui/qt/utils/field_information.h>
#include <ui/qt/utils/theme_manager.h>
#include <ui/qt/utils/themes/themed_icon.h>
#include <ui/qt/utils/zoom_scaling.h>
#include <QAction>
#include <QKeyEvent>
#include <QKeySequence>
#include <QRegularExpression>
#include <QTimer>
#include <QTreeWidgetItemIterator>
#include <QApplication>

Q_DECLARE_METATYPE(splitter_layout_e)

// To do:
// - Copy over experimental packet editing code.
// - Fix ElidedText width.

PacketDialog::PacketDialog(QWidget &parent, CaptureFile &cf, frame_data *fdata) :
    WiresharkDialog(parent, cf),
    ui(new Ui::PacketDialog),
    pref_packet_dialog_layout_(nullptr),
    proto_tree_(NULL),
    search_(nullptr),
    find_controls_(nullptr),
    case_action_(nullptr),
    regex_action_(nullptr),
    find_timer_(nullptr),
    data_source_tab_(NULL),
    fdata_(fdata)
{
    ui->setupUi(this);
    loadGeometry(parent.width() * 4 / 5, parent.height() * 4 / 5);
    ui->hintLabel->setSmallText();
    ui->actionFindInPacket->setShortcuts({ QKeySequence::Find, QKeySequence(Qt::CTRL | Qt::ALT | Qt::Key_F) });
    connect(ui->actionFindInPacket, &QAction::triggered, this, &PacketDialog::focusFindField);
    addAction(ui->actionFindInPacket);
    ui->actionFindInPacket->setShortcutContext(Qt::WidgetWithChildrenShortcut);
    ui->prefsLayout->insertSpacing(1, 20);
    ui->prefsLayout->addStretch();

    wtap_rec_init(&rec_, DEFAULT_INIT_BUFFER_SIZE_2048);

    edt_.session = NULL;
    edt_.tvb = NULL;
    edt_.tree = NULL;

    memset(&edt_.pi, 0x0, sizeof(edt_.pi));

    setWindowSubtitle(tr("Packet %1").arg(fdata->num));

    if (!cf_read_record(cap_file_.capFile(), fdata, &rec_)) {
        reject();
        return;
    }

    /* proto tree, visible. We need a proto tree if there are custom columns */
    epan_dissect_init(&edt_, cap_file_.capFile()->epan, true, true);
    col_custom_prime_edt(&edt_, &(cap_file_.capFile()->cinfo));

    epan_dissect_run(&edt_, cap_file_.capFile()->cd_t, &rec_,
                     fdata, &(cap_file_.capFile()->cinfo));
    epan_dissect_fill_in_columns(&edt_, true, true);

    proto_tree_ = new ProtoTree(ui->protoContainer, &edt_);
    // Do not call proto_tree_->setCaptureFile, ProtoTree only needs the
    // dissection context.
    proto_tree_->setRootNode(edt_.tree);

    ui->protoVBox->addWidget(proto_tree_);

    search_ = new InPacketSearch(proto_tree_, this);
    search_->installDelegate();
    search_->setHighlightEnabled(true);
    connect(search_, &InPacketSearch::matchesChanged, this, &PacketDialog::updateFindCounter);

    find_controls_ = new FindFieldControls(ui->leFind);
    case_action_ = new QAction(ThemedIcon("find-match-case"), QString(), this);
    regex_action_ = new QAction(ThemedIcon("find-regex"), QString(), this);
    for (QAction *action : { case_action_, regex_action_ }) {
        action->setCheckable(true);
        find_controls_->addToggle(action);
        connect(action, &QAction::toggled, this, &PacketDialog::performSearch);
    }
    retranslateFind();
    ui->leFind->installEventFilter(this);
    proto_tree_->installEventFilter(this);

    QAction *find_next_action = new QAction(this);
    find_next_action->setShortcuts(QKeySequence::FindNext);
    QAction *find_previous_action = new QAction(this);
    find_previous_action->setShortcuts(QKeySequence::FindPrevious);
    for (QAction *action : { find_next_action, find_previous_action }) {
        action->setShortcutContext(Qt::WidgetWithChildrenShortcut);
        addAction(action);
    }
    connect(find_next_action, &QAction::triggered, this, [this]() { advanceSearch(false); });
    connect(find_previous_action, &QAction::triggered, this, [this]() { advanceSearch(true); });

    find_timer_ = new QTimer(this);
    find_timer_->setSingleShot(true);
    find_timer_->setInterval(50);
    connect(find_timer_, &QTimer::timeout, this, &PacketDialog::performSearch);
    connect(ui->leFind, &QLineEdit::textChanged, this, [this]() {
        find_timer_->start();
        updateFindButtonState();
    });

    ui->bFindPrevious->setIcon(ThemedIcon("find-previous"));
    ui->bFindNext->setIcon(ThemedIcon("find-next"));
    ZoomScaling::scaleIconSize(ui->bFindPrevious);
    ZoomScaling::scaleIconSize(ui->bFindNext);
    connect(ui->bFindPrevious, &QPushButton::clicked, this, [this]() { advanceSearch(true); });
    connect(ui->bFindNext, &QPushButton::clicked, this, [this]() { advanceSearch(false); });
    updateFindButtonState();

    data_source_tab_ = new DataSourceTab(ui->packetSplitter, &edt_);
    data_source_tab_->setCaptureFile(cap_file_.capFile());
    data_source_tab_->selectedFrameChanged(QList<int>() << 0);

    // We have to load the splitter state after adding the proto tree
    // and byte view.
    loadSplitterState(ui->packetSplitter);

    module_t *gui_module = prefs_find_module("gui");
    if (gui_module != nullptr) {
        pref_packet_dialog_layout_ = prefs_find_preference(gui_module, "packet_dialog_layout");
        if (pref_packet_dialog_layout_ != nullptr) {
            for (const enum_val_t *ev = prefs_get_enumvals(pref_packet_dialog_layout_); ev && ev->description; ev++) {
                ui->layoutComboBox->addItem(ev->description, QVariant(ev->value));
            }
        }
    }
    ui->layoutComboBox->setCurrentIndex(ui->layoutComboBox->findData(QVariant(prefs.gui_packet_dialog_layout)));
    Qt::Orientation pref_orientation = Qt::Vertical;
    switch(prefs.gui_packet_dialog_layout) {
    case(layout_vertical):
        pref_orientation = Qt::Vertical;
        break;
    case(layout_horizontal):
        pref_orientation = Qt::Horizontal;
        break;
    }

    if (ui->packetSplitter->orientation() != pref_orientation) {
        ui->packetSplitter->setOrientation(pref_orientation);
        // If the orientation is different than the restore one,
        // reset the sizes to 50-50.
        QList<int> sizes = ui->packetSplitter->sizes();
        int totalsize = sizes.at(0) + sizes.at(1);
        sizes[0] = totalsize / 2;
        sizes[1] = totalsize / 2;
        ui->packetSplitter->setSizes(sizes);
    }

    QStringList col_parts;
    for (unsigned i = 0; i < cap_file_.capFile()->cinfo.num_cols; ++i) {
        // ElidedLabel doesn't support rich text / HTML
        col_parts << QStringLiteral("%1: %2")
                     .arg(get_column_title(i))
                     .arg(get_column_text(&cap_file_.capFile()->cinfo, i));
    }
    col_info_ = col_parts.join(" " UTF8_MIDDLE_DOT " ");

    ui->hintLabel->setText(col_info_);

    /* Handle preference value correctly */
    Qt::CheckState state = Qt::Checked;
    if (!prefs.gui_packet_details_show_byteview) {
        state = Qt::Unchecked;
        data_source_tab_->setVisible(false);
    }
    ui->chkShowByteView->setCheckState(state);
    ui->layoutComboBox->setEnabled(state);

    connect(data_source_tab_, SIGNAL(fieldSelected(FieldInformation *)),
            proto_tree_, SLOT(selectedFieldChanged(FieldInformation *)));
    connect(proto_tree_, SIGNAL(fieldSelected(FieldInformation *)),
            data_source_tab_, SLOT(selectedFieldChanged(FieldInformation *)));

    connect(data_source_tab_, SIGNAL(fieldHighlight(FieldInformation *)),
            this, SLOT(setHintText(FieldInformation *)));
    connect(data_source_tab_, &DataSourceTab::fieldSelected,
            this, &PacketDialog::setHintTextSelected);
    connect(proto_tree_, &ProtoTree::fieldSelected,
            this, &PacketDialog::setHintTextSelected);

    connect(proto_tree_, SIGNAL(showProtocolPreferences(QString)),
            this, SIGNAL(showProtocolPreferences(QString)));
    connect(proto_tree_, SIGNAL(editProtocolPreference(pref_t*,module_t*)),
            this, SIGNAL(editProtocolPreference(pref_t*,module_t*)));

    connect(ui->layoutComboBox, &QComboBox::currentIndexChanged, this, &PacketDialog::layoutChanged, Qt::AutoConnection);
#if QT_VERSION >= QT_VERSION_CHECK(6, 7, 0)
    connect(ui->chkShowByteView, &QCheckBox::checkStateChanged, this, &PacketDialog::viewVisibilityStateChanged);
#else
    connect(ui->chkShowByteView, &QCheckBox::stateChanged, this, &PacketDialog::viewVisibilityStateChanged);
#endif

    // The find field comes first in the focus chain. A tree view with no
    // current item set makes its first item current when it gets focus,
    // so Down would select the second item.
    proto_tree_->setCurrentIndex(QModelIndex());
    proto_tree_->setFocus();
}

void PacketDialog::focusFindField()
{
    ui->leFind->setFocus();
    ui->leFind->selectAll();
}

bool PacketDialog::eventFilter(QObject *obj, QEvent *event)
{
    if (obj == ui->leFind && event->type() == QEvent::KeyPress) {
        QKeyEvent *key_event = static_cast<QKeyEvent *>(event);
        if (key_event->key() == Qt::Key_Return || key_event->key() == Qt::Key_Enter) {
            advanceSearch(key_event->modifiers() & Qt::ShiftModifier);
            return true;
        }
        if (key_event->key() == Qt::Key_Escape && !ui->leFind->text().isEmpty()) {
            ui->leFind->clear();
            return true;
        }
    }
    // Typing in the tree starts a new search; "/" only moves there.
    // The tree keeps the keys that expand, collapse and select items.
    if (obj == proto_tree_ && event->type() == QEvent::KeyPress) {
        QKeyEvent *key_event = static_cast<QKeyEvent *>(event);
        const QString text = key_event->text();
        const Qt::KeyboardModifiers modifiers = key_event->modifiers()
                & (Qt::ControlModifier | Qt::AltModifier | Qt::MetaModifier);
#ifdef Q_OS_MACOS
        // Option types characters.
        const bool shortcut = modifiers & (Qt::ControlModifier | Qt::MetaModifier);
#else
        // AltGr, which Windows reports as Ctrl+Alt, types characters.
        const bool shortcut = (modifiers & Qt::MetaModifier)
                || modifiers == Qt::ControlModifier || modifiers == Qt::AltModifier;
#endif
        if (!text.isEmpty() && text.at(0).isPrint() && !text.at(0).isSpace()
                && !QStringLiteral("+-*").contains(text.at(0)) && !shortcut) {
            focusFindField();
            if (text != QLatin1String("/")) {
                ui->leFind->insert(text);
            }
            return true;
        }
    }
    return WiresharkDialog::eventFilter(obj, event);
}

void PacketDialog::keyPressEvent(QKeyEvent *event)
{
    // Escape on a find field toggle or button clears the field, as in the
    // field.
    QWidget *focus = QApplication::focusWidget();
    if (event->key() == Qt::Key_Escape && !ui->leFind->text().isEmpty()
            && (ui->leFind->isAncestorOf(focus) || focus == ui->bFindPrevious || focus == ui->bFindNext)) {
        ui->leFind->clear();
        return;
    }
    WiresharkDialog::keyPressEvent(event);
}

void PacketDialog::changeEvent(QEvent *event)
{
    // The find controls are missing if the packet could not be read.
    if (event->type() == QEvent::LanguageChange && search_) {
        retranslateFind();
        updateFindCounter();
    }
    WiresharkDialog::changeEvent(event);
}

void PacketDialog::retranslateFind()
{
    case_action_->setText(tr("Match case"));
    regex_action_->setText(tr("Regular expression"));
    ui->leFind->setPlaceholderText(tr("Find"));
    ui->leFind->setAccessibleName(tr("Find"));
}

void PacketDialog::performSearch()
{
    find_timer_->stop();
    last_search_pattern_ = ui->leFind->text();
    if (last_search_pattern_.isEmpty()) {
        search_->clearMatches();
    } else {
        search_->search(last_search_pattern_, case_action_->isChecked(), regex_action_->isChecked());
    }
    updateFindButtonState();
}

void PacketDialog::advanceSearch(bool backward)
{
    bool searched = false;
    if (ui->leFind->text() != last_search_pattern_ || find_timer_->isActive()) {
        performSearch();
        searched = true;
    }
    // A new search already selects the first match.
    if (search_->matchCount() > 0 && !(searched && !backward)) {
        if (backward) {
            search_->findPrevious();
        } else {
            search_->findNext();
        }
    }
    ui->leFind->setFocus();
}

void PacketDialog::updateFindButtonState()
{
    bool can_find = !ui->leFind->text().isEmpty();
    QString error;
    QString validation;
    if (can_find && regex_action_->isChecked()) {
        const QRegularExpression re(ui->leFind->text());
        if (!re.isValid()) {
            can_find = false;
            error = tr("Invalid regular expression: %1").arg(re.errorString());
        }
        validation = re.isValid() ? QStringLiteral("valid") : QStringLiteral("invalid");
    }
    ThemeManager::setValidationState(ui->leFind, validation);
    ui->leFind->setToolTip(error);
    ui->bFindPrevious->setEnabled(can_find);
    ui->bFindNext->setEnabled(can_find);
}

void PacketDialog::updateFindCounter()
{
    QString text;
    if (ui->leFind->text().isEmpty() || search_->isRegexInvalid()) {
        // No count for an empty or invalid search.
    } else {
        text = search_->countText();
    }
    find_controls_->setCountText(text);
}

void PacketDialog::redissect()
{
    if (!proto_tree_ || !data_source_tab_) {
        return;
    }

    // The tree and the byte views point into the dissection.
    proto_tree_->clear();
    data_source_tab_->selectedFrameChanged(QList<int>());
    // The matches index the old tree.
    search_->clearMatches();

    if (fileClosed()) {
        // There is nothing to dissect again. Leave the views empty, as
        // fields in the dissection may be freed.
        return;
    }

    epan_dissect_cleanup(&edt_);
    epan_dissect_init(&edt_, cap_file_.capFile()->epan, true, true);
    col_custom_prime_edt(&edt_, &(cap_file_.capFile()->cinfo));
    epan_dissect_run(&edt_, cap_file_.capFile()->cd_t, &rec_,
                     fdata_, &(cap_file_.capFile()->cinfo));
    epan_dissect_fill_in_columns(&edt_, true, true);

    proto_tree_->setRootNode(edt_.tree);
    data_source_tab_->selectedFrameChanged(QList<int>() << 0);
    performSearch();
}

PacketDialog::~PacketDialog()
{
    delete ui;
    epan_dissect_cleanup(&edt_);
    wtap_rec_cleanup(&rec_);
}

void PacketDialog::captureFileClosing()
{
    QString closed_title = tr("[%1 closed] " UTF8_MIDDLE_DOT " %2")
            .arg(cap_file_.fileName())
            .arg(col_info_);
    ui->hintLabel->setText(closed_title);
    data_source_tab_->captureFileClosing();
    WiresharkDialog::captureFileClosing();
}

void PacketDialog::on_buttonBox_helpRequested()
{
    mainApp->helpTopicAction(HELP_NEW_PACKET_DIALOG);
}

void PacketDialog::setHintText(FieldInformation * finfo)
{
    QString hint;

     if (finfo)
     {
         FieldInformation::Position pos = finfo->position();
         QString field_str;

         if (pos.length < 2) {
             hint = tr("Byte %1").arg(pos.start);
         } else {
             hint = tr("Bytes %1-%2").arg(pos.start).arg(pos.start + pos.length - 1);
         }
         hint += QStringLiteral(": %1 (%2)")
                 .arg(finfo->headerInfo().name)
                 .arg(finfo->headerInfo().abbreviation);
     }
     else {
         hint = col_info_;
     }
     ui->hintLabel->setText(hint);
}

void PacketDialog::setHintTextSelected(FieldInformation* finfo)
{
    QString hint;

    if (finfo)
    {
        FieldInformation::HeaderInfo hInfo = finfo->headerInfo();

        if (hInfo.isValid)
        {
            if (hInfo.description.length() > 0) {
                hint.append(hInfo.description);
            }
            else {
                hint.append(hInfo.name);
            }
        }

        if (!hint.isEmpty()) {
            int finfo_length;
            if (hInfo.isValid)
                hint.append(" (" + hInfo.abbreviation + ")");

            finfo_length = finfo->position().length + finfo->appendix().length;
            if (finfo_length > 0) {
                int finfo_bits = FI_GET_BITS_SIZE(finfo->fieldInfo());
                if (finfo_bits % 8 == 0) {
                    hint.append(", " + tr("%Ln byte(s)", "", finfo_length));
                } else {
                    hint.append(", " + tr("%Ln bit(s)", "", finfo_bits));
                }
            }
        }
    }
    else {
        hint = col_info_;
    }
    ui->hintLabel->setText(hint);
}

#if QT_VERSION >= QT_VERSION_CHECK(6, 7, 0)
void PacketDialog::viewVisibilityStateChanged(Qt::CheckState state)
#else
void PacketDialog::viewVisibilityStateChanged(int state)
#endif
{
    // Qt::PartiallyChecked is not possible
    data_source_tab_->setVisible(state == Qt::Checked);
    ui->layoutComboBox->setEnabled(state == Qt::Checked);

    prefs.gui_packet_details_show_byteview = (state == Qt::Checked ? true : false);
    prefs_main_write();
}

void PacketDialog::layoutChanged(int index _U_)
{
    splitter_layout_e layout = ui->layoutComboBox->currentData().value<splitter_layout_e>();
    switch(layout) {
    case(layout_vertical):
        ui->packetSplitter->setOrientation(Qt::Vertical);
        break;
    case(layout_horizontal):
        ui->packetSplitter->setOrientation(Qt::Horizontal);
        break;
    }
    prefs_set_enum_value(pref_packet_dialog_layout_, layout, pref_current);
}
