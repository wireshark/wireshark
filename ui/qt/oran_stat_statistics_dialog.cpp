/* oran_stat_statistics_dialog.cpp
 *
 * Dialog for display of O-RAN statistics
 * Copyright 2026, David Castelow <david.castelow@gmail.com>
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "oran_stat_statistics_dialog.h"

#include <QFormLayout>
#include <QTreeWidgetItem>
#include <QMessageBox>

#include <ui/qt/utils/color_utils.h>
#include <ui/qt/utils/theme_manager.h>
#include <ui/qt/utils/stat_table_exporter.h>

#include "main_application.h"

// TODO: have never tested in a live capture.

enum {
    col_plane_,
    col_eaxc_,
    col_direction_,
    col_frames_,
    col_largest_,
    col_section_types_,
    col_section_ids_,
    col_extensions_,
    col_beams_,
    col_highest_slot_,
    col_missing_SNs_,
    col_prbs_,
    col_zero_prbs_,
    col_res_,
    col_zero_res_,
    col_comp_meth_,
    col_comp_width_
};

enum {
    oran_row_type_ = 1000
};

static const char* direction_text[] = {"DL", "UL"};
static const char* plane_text[] = {"C", "U"};
static const char* comp_names[] = {
    "None", "BFP", "Block Scaling", "uLaw", "ModCompr", "BFP+SelRE", "ModComp+SelRE"
};

//-------------------------------------------------------------------
// Per eaxc item.
//-------------------------------------------------------------------
class OranTreeWidgetItem : public QTreeWidgetItem
{
public:
    OranTreeWidgetItem(QTreeWidget *parent,
		       const oran_tap_info *oran_info) :
        QTreeWidgetItem(parent, oran_row_type_)
    {
        userplane_ = oran_info->userplane;
        eaxc_ = oran_info->eaxc;
        uplink_ = oran_info->uplink;
        eaxc_du_port_id_ = oran_info->eaxc_du_port_id;
        eaxc_bandsector_id_ = oran_info->eaxc_bandsector_id;
        eaxc_cc_id_ = oran_info->eaxc_cc_id;
        eaxc_ru_port_id_ = oran_info->eaxc_ru_port_id;
        c_eaxc_ = QStringLiteral("%1:%2:%3:%4").arg(eaxc_du_port_id_,0,16)
            .arg(eaxc_bandsector_id_,0,16).arg(eaxc_cc_id_,0,16).arg(eaxc_ru_port_id_,0,16);
        setText(col_eaxc_, c_eaxc_);
        setText(col_direction_, direction_text[(int)uplink_]);
        setText(col_plane_, plane_text[(int)userplane_]);
        // Zero out stats.
        frames  = 0;
        control = 0;
        largest_pdu = 0;
        highest_slot = 0;
        missing_sns = 0;
        num_prbs = 0;
        num_res = 0;
        num_prbs_zero = 0;
        num_res_zero = 0;
        compression_methods = 0;
        compression_width = 0;
    }

    bool isMatch(const oran_tap_info *oran_info)
    {
        return (userplane_ == oran_info->userplane) &&
            (eaxc_ == oran_info->eaxc) &&
            (uplink_ == oran_info->uplink);
    }

    bool isUplink() {
        return uplink_;
    }
    bool isUserplane() {
        return userplane_;
    }

    const std::vector<unsigned> &get_beams() const {
        return beams_;
    }

    // Update line item statistics from tap info.
    void update(const oran_tap_info *tap_info) {
        if ( tap_info->pdu_size > largest_pdu) {
            largest_pdu = tap_info->pdu_size;
        }
        if ( tap_info->slot > highest_slot ) {
            highest_slot = tap_info->slot;
        }
        if (!tap_info->userplane) {
            control++;
        }
        compression_methods = tap_info->compression_methods;
        compression_width = tap_info->compression_width;
        frames++;
        missing_sns += tap_info->missing_sns;
        num_prbs += tap_info->num_prbs;
        num_res += tap_info->num_res;
        num_prbs_zero += tap_info->num_prbs_zero;
        num_res_zero += tap_info->num_res_zero;
        update_sections(tap_info);
        update_beams(tap_info);
        update_extensions(tap_info);
    }

    // Draw line entry.
    void draw() {
        std::sort(section_ids_.begin(),section_ids_.end());
        setText(col_frames_,  QString::number(frames));
        setText(col_largest_,   QString::number(largest_pdu));
        setText(col_section_ids_, get_section_ids());
        setText(col_highest_slot_,  QString::number(highest_slot));
        setText(col_missing_SNs_,  QString::number(missing_sns));
        if ( userplane_ ) {
            setText(col_prbs_,  QString::number(num_prbs));
            setText(col_zero_prbs_,  QString::number(num_prbs_zero));
            setText(col_res_,  QString::number(num_res));
            setText(col_zero_res_,  QString::number(num_res_zero));
            setText(col_comp_meth_,  get_compression_method());
            setText(col_comp_width_,  QString::number(compression_width));
        } else {
            std::sort(section_types_.begin(),section_types_.end());
            std::sort(extensions_.begin(),extensions_.end());
            std::sort(beams_.begin(),beams_.end());
            setText(col_beams_,   get_beams_list_text());
            setText(col_extensions_, get_extensions());
            setText(col_section_types_, get_section_types());
        }
    }

    bool operator< (const QTreeWidgetItem &other) const override
    {
        if (other.type() != oran_row_type_) return QTreeWidgetItem::operator< (other);
        const OranTreeWidgetItem *other_row = static_cast<const OranTreeWidgetItem *>(&other);

        // Switch by selected column.
        switch (treeWidget()->sortColumn()) {
        case col_eaxc_:
            return eaxc_ < other_row->eaxc_;
        case col_largest_:
            return largest_pdu < other_row->largest_pdu;
        case col_highest_slot_:
            return highest_slot < other_row->highest_slot;
        case col_missing_SNs_:
            return missing_sns < other_row->missing_sns;
        case col_prbs_:
            return num_prbs < other_row->num_prbs;
        case col_zero_prbs_:
            return num_prbs_zero < other_row->num_prbs_zero;
        case col_res_:
            return num_res < other_row->num_res;
        case col_zero_res_:
            return num_res_zero < other_row->num_res_zero;
        case col_comp_width_:
            return compression_width < other_row->compression_width;

        default:
            break;
        }
        return QTreeWidgetItem::operator< (other);
    }

    // Filter expression for this bearer.
    const QString filterExpression(void) {
        // Create an expression to match with all traffic for this item.
        // The conversion to ecpri.type might fail if data neither
        // data (0) or real-time-control (2).  Alternative would be to add ecpri.type to tap info.
        QString filter_expr;
        filter_expr += QStringLiteral("ecpri.type==0x") + QString::number((!userplane_)<<1,16);
        filter_expr += QStringLiteral(" and oran_fh_cus.c_eaxc_id==\"%1\"").arg(c_eaxc_);
        filter_expr += QStringLiteral(" and oran_fh_cus.data_direction==%1").arg(!uplink_);
        return filter_expr;
    }

    // Accessors
    const char * get_compression_method() const {
        const char *method = "none";
        for (int c=0; c <=6; c++) {
            if ((1 << c) & compression_methods) {
                method = comp_names[c];
                break;
            }
        }
        return method;
    }

    QList<QVariant> rowData() {
        // Output is messy as you have to get the order correct.
        QList<QVariant> row_data;
        std::sort(section_ids_.begin(),section_ids_.end());
        QString sids = get_section_ids();
        const char * cm = get_compression_method();
        row_data << plane_text[userplane_] << c_eaxc_ << direction_text[(int)uplink_];
        row_data << frames << largest_pdu;
        if ( userplane_ ) {
            row_data << "";
        } else {
            std::sort(section_types_.begin(),section_types_.end());
            QString sts = get_section_types();
            row_data << sts;
        }
        row_data << sids;
        if ( userplane_ ) {
            row_data << "" << "";
        } else {
            std::sort(extensions_.begin(),extensions_.end());
            std::sort(beams_.begin(),beams_.end());
            QString extens = get_extensions();
            QString beams = get_beams_list_text();
            row_data << extens << beams;
        }
        row_data << highest_slot << missing_sns;
        if ( userplane_ ) {
            row_data << num_prbs << num_prbs_zero << num_res << num_res_zero << cm << compression_width;
        }
        return row_data;
    }
private:
    // get_section_ids - returns a QString of the (sorted) section IDs vector.
    QString get_section_ids() const {
        QString reply;
        for(unsigned b=0;b<section_ids_.size();b++) {
            reply = reply + QString::number(section_ids_[b]) + ",";
        }
        // Remove trailing comma.
        reply.remove(reply.size()-1,1);
        return reply;
    }
    // get_beams_list_text - returns a QString of the (sorted) beams vector.
    QString get_beams_list_text() const {
        QString reply;
        for(unsigned b=0;b<beams_.size();b++) {
            reply = reply + QString::number(beams_[b]) + ",";
        }
        // Remove trailing comma.
        reply.remove(reply.size()-1,1);
        return reply;
    }
    // get_section_types - returns a QString of the (sorted) section types vector.
    QString get_section_types() {
        QString reply;
        std::sort(section_types_.begin(),section_types_.end());
        for(unsigned b=0;b<section_types_.size();b++) {
            reply = reply + QString::number(section_types_[b]) + ",";
        }
        // Remove trailing comma.
        reply.remove(reply.size()-1,1);
        return reply;
    }
    // get_extensions - returns a QString of the (sorted) extensions vector.
    QString get_extensions() {
        QString reply;
        for(unsigned b=0;b<extensions_.size();b++) {
            reply = reply + QString::number(extensions_[b]) + ",";
        }
        // Remove trailing comma.
        reply.remove(reply.size()-1,1);
        return reply;
    }
    // update_extensions - for each extension type, add to extensions vector.
    void update_extensions(const oran_tap_info *tap_info) {
        for (unsigned int e=0; e <= HIGHEST_EXTTYPE; e++) {
            if (tap_info->extensions[e]) {
                std::vector<unsigned>::iterator found = find(extensions_.begin(),extensions_.end(),e);
                if ( found == extensions_.end() ) {
                    extensions_.insert(extensions_.end(),e);
                }
            }
        }
    }
    // update_sections - update both section_types and section_ids
    void update_sections(const oran_tap_info *tap_info) {
        for(unsigned s=0;s<SEC_C_MAX_INDEX;s++) {
            if ( tap_info->section_types[s] ) {
                std::vector<unsigned>::iterator found = find(section_types_.begin(),section_types_.end(),s);
                if ( found == section_types_.end() ) {
                    section_types_.insert(section_types_.end(),s);
                }
            }
        }
        for(unsigned s=0;s<tap_info->num_section_ids;s++) {
            std::vector<unsigned>::iterator found = find(section_ids_.begin(),section_ids_.end(),tap_info->section_ids[s]);
            if ( found == section_ids_.end() ) {
                section_ids_.insert(section_ids_.end(),(int) tap_info->section_ids[s]);
            }
        }
    }
    // update_beams - update beams vector
    void update_beams(const oran_tap_info *tap_info) {
        for(uint16_t b=0; b<tap_info->num_beams;b++) {
            std::vector<unsigned>::iterator found = std::find(beams_.begin(),beams_.end(),tap_info->beams[b]);
            if (found == beams_.end() ) {
                beams_.insert(beams_.end(),tap_info->beams[b]);
            }
        }
    }

    unsigned eaxc_;
    QString c_eaxc_;
    // Subsections of eaxc_:
    uint16_t eaxc_du_port_id_;
    uint16_t eaxc_bandsector_id_;
    uint16_t eaxc_cc_id_;
    uint16_t eaxc_ru_port_id_;

    bool uplink_;
    bool userplane_;

    uint32_t frames;
    uint32_t control;
    uint32_t largest_pdu;
    uint32_t highest_slot;
    uint32_t missing_sns;
    uint32_t num_prbs;
    uint32_t num_res;
    uint32_t num_prbs_zero;
    uint32_t num_res_zero;
    uint32_t compression_methods;
    uint32_t compression_width;
    // Dynamic elements.
    std::vector<unsigned> beams_;
    std::vector<unsigned> section_types_;
    std::vector<unsigned> section_ids_;
    std::vector<unsigned> extensions_;
};

//------------------------------------------------------------------------------------------
// Dialog

// Constructor.
OranStatStatisticsDialog::OranStatStatisticsDialog(QWidget &parent, CaptureFile &cf, const char *filter) :
    TapParameterDialog(parent, cf, HELP_STATS_ORAN_DIALOG),
    df_(0),
    cf_(cf),
    packet_count_(0),
    first_frame_(-1),last_frame_(-1),max_ul_delay_(0),frames_within_limit_(0),frames_after_limit_(0),
    largest_ul_delay_(0)
{
    setWindowSubtitle(tr("O-RAN Statistics"));
    loadGeometry((parent.width() * 5) / 5, (parent.height() * 3) / 4, "ORanStatisticsDialog");

    // Create a grid for filtering-related widgets to also appear in layout.
    int filter_controls_layout_idx = verticalLayout()->indexOf(filterLayout()->widget());
    QGridLayout *filter_controls_grid = new QGridLayout();
    textbox_ = new QLabel();
    filter_controls_grid->addWidget(textbox_);
    // Insert into the vertical layout
    verticalLayout()->insertLayout(filter_controls_layout_idx, filter_controls_grid);

    int one_em = fontMetrics().height();
    filter_controls_grid->setColumnMinimumWidth(2, one_em * 2);
    filter_controls_grid->setColumnStretch(2, 1);
    filter_controls_grid->setColumnMinimumWidth(5, one_em * 2);
    filter_controls_grid->setColumnStretch(5, 1);

    QStringList header_labels = QStringList()
      << tr("Plane") << tr("Eaxc ID") << tr("Direction")
      << tr("Frames") << tr("Largest\nPDU") << tr("Section\nTypes")
      << tr("Section\nIDs") << tr("Extensions") << tr("Beams")
      << tr("Highest\nSlot") << tr("Missing\nSNs") << tr("PRBs")
      << tr("Zero PRBS") << tr("REs") << tr("Zero-REs")
      << tr("Compression\nMethod") << tr("Compression\nWidth") ;
    statsTreeWidget()->setHeaderLabels(header_labels);

    statsTreeWidget()->sortByColumn(col_eaxc_, Qt::AscendingOrder);

    // resizeColumnToContents doesn't work well here, so set sizes manually.
    for (int col = 0; col < statsTreeWidget()->columnCount() - 1; col++) {
      switch (col) {
      case col_direction_:
      case col_eaxc_:
      case col_frames_:
      case col_section_ids_:
	statsTreeWidget()->setColumnWidth(col, one_em * 5);
	break;
      case col_comp_meth_:
      case col_comp_width_:
      case col_highest_slot_:
      case col_largest_:
      case col_missing_SNs_:
      case col_section_types_:
      case col_prbs_:
      case col_zero_prbs_:
      case col_res_:
      case col_zero_res_:
	statsTreeWidget()->setColumnWidth(col, one_em * 6);
	break;
      case col_beams_:
      case col_extensions_:
	statsTreeWidget()->setColumnWidth(col, one_em * 10);
	break;
      default:
	// The rest are numeric.
	statsTreeWidget()->setColumnWidth(col, one_em * 4);
	break;
      }
    }

    addFilterActions();

    if (filter) {
        setDisplayFilter(filter);
    }

    // Set handler for when the tree item changes to set the appropriate labels.
    connect(statsTreeWidget(), SIGNAL(itemSelectionChanged()),
            this, SLOT(updateItemSelectionChanged()));

    // Set handler for when display filter string is changed.
    connect(this, SIGNAL(updateFilter(QString)),
            this, SLOT(filterUpdated(QString)));
    updateWidgets();
}

// Destructor.
OranStatStatisticsDialog::~OranStatStatisticsDialog()
{
}

void OranStatStatisticsDialog::tapReset(void *ws_dlg_ptr)
{
    OranStatStatisticsDialog *ws_dlg = static_cast<OranStatStatisticsDialog *>(ws_dlg_ptr);
    if (!ws_dlg) {
        return;
    }

    // Clears/deletes all counters.
    ws_dlg->statsTreeWidget()->clear();
    ws_dlg->packet_count_ = 0;
    ws_dlg->first_frame_ = -1;
    ws_dlg->last_frame_ = -1;
    ws_dlg->max_ul_delay_ = 0;
    ws_dlg->frames_within_limit_ = 0;
    ws_dlg->frames_after_limit_ = 0;
    ws_dlg->largest_ul_delay_ = 0;
}

// Process the tap info from a dissected O-RAN PDU.
// Returns TAP_PACKET_REDRAW if a redraw is needed, TAP_PACKET_DONT_REDRAW otherwise.
tap_packet_status OranStatStatisticsDialog::tapPacket(void *ws_dlg_ptr, struct _packet_info *, epan_dissect * edt, const void *oran_tap_info_ptr, tap_flags_t)
{
    // Look up dialog.
    OranStatStatisticsDialog *ws_dlg = static_cast<OranStatStatisticsDialog *>(ws_dlg_ptr);
    const oran_tap_info *oran_info  = (const oran_tap_info *) oran_tap_info_ptr;
    if (!ws_dlg || !oran_info) {
        return TAP_PACKET_DONT_REDRAW;
    }

    if ( !ws_dlg->applyFilter(edt) ) {
        return TAP_PACKET_DONT_REDRAW;
    }

    ws_dlg->incFrameCount();
    ws_dlg->updateFrameInfo(oran_info);
    if ( oran_info->ul_delay_configured_max > ws_dlg->max_ul_delay_ )  ws_dlg->max_ul_delay_ = oran_info->ul_delay_configured_max;
    if ( oran_info->ul_delay_in_us > 0 ) {
        ws_dlg->frames_within_limit_++;
    }
    if ( oran_info->ul_delay_in_us > oran_info->ul_delay_configured_max ) {
      ws_dlg->frames_after_limit_++;
    }
    if ( oran_info->ul_delay_in_us > ws_dlg->largest_ul_delay_ ) {
      ws_dlg->largest_ul_delay_ = oran_info->ul_delay_in_us;
    }

    // Look for this EAXC (TODO: avoid linear search if have lots of EAXCs in capture?)
    OranTreeWidgetItem *oran_ti = NULL;
    for (int i = 0; i < ws_dlg->statsTreeWidget()->topLevelItemCount(); i++) {
        QTreeWidgetItem *ti = ws_dlg->statsTreeWidget()->topLevelItem(i);
        if (ti->type() != oran_row_type_) continue;
        // Get object for this entry
        OranTreeWidgetItem *cur_oran_ti = static_cast<OranTreeWidgetItem*>(ti);

        // Does it match this tap?
        if (cur_oran_ti->isMatch(oran_info)) {
            oran_ti = cur_oran_ti;
            break;
        }
    }

    if (!oran_ti) {
        // Existing line item wasn't found so create a new one.
        oran_ti = new OranTreeWidgetItem(ws_dlg->statsTreeWidget(), oran_info);
        for (int col = 0; col < ws_dlg->statsTreeWidget()->columnCount(); col++) {
            // int QTreeWidgetItem::textAlignment(int column) const
            // Returns the text alignment for the label in the given column.
            // Note: This function returns an int for historical reasons. It will be corrected to return Qt::Alignment in Qt 7.
            oran_ti->setTextAlignment(col, static_cast<Qt::Alignment>(ws_dlg->statsTreeWidget()->headerItem()->textAlignment(col)));
        }
    }

    // Update from the information in the tap structure.
    oran_ti->update(oran_info);

    return TAP_PACKET_REDRAW;
}

void OranStatStatisticsDialog::tapDraw(void *ws_dlg_ptr)
{
    // Find the StatisticsDialog and draw each line item.
    OranStatStatisticsDialog *ws_dlg = static_cast<OranStatStatisticsDialog *>(ws_dlg_ptr);
    if (!ws_dlg) {
        return;
    }
    // Update each line item
    for (int i = 0; i < ws_dlg->statsTreeWidget()->topLevelItemCount(); i++) {
        QTreeWidgetItem *ti = ws_dlg->statsTreeWidget()->topLevelItem(i);
        if (ti->type() != oran_row_type_) continue;

        OranTreeWidgetItem *oran_ti = static_cast<OranTreeWidgetItem*>(ti);
        oran_ti->draw();
        // Set colours - use ConversationClient and ConversationServer to distinguish UL and DL items.
	if ( oran_ti->isUplink() ) {
            QBrush fg, bg;
            if ( oran_ti->isUserplane() ) {
                bg = QBrush(ThemeManager::instance()->color(ThemeManager::ConversationClient));
                fg = QBrush(ThemeManager::instance()->color(ThemeManager::ConversationClientText));
            } else {
                fg = QBrush(ThemeManager::instance()->color(ThemeManager::ConversationClient));
                bg = QBrush(ThemeManager::instance()->color(ThemeManager::ConversationClientText));
            }
            for(int col=0; col < ws_dlg->statsTreeWidget()->columnCount(); col++) {
                oran_ti->setBackground(col,bg);
                oran_ti->setForeground(col,fg);
            }
	} else {
            QBrush fg, bg;
            if ( oran_ti->isUserplane() ) {
                bg = QBrush(ThemeManager::instance()->color(ThemeManager::ConversationServer));
                fg = QBrush(ThemeManager::instance()->color(ThemeManager::ConversationServerText));
            } else {
                fg = QBrush(ThemeManager::instance()->color(ThemeManager::ConversationServer));
                bg = QBrush(ThemeManager::instance()->color(ThemeManager::ConversationServerText));
            }
            for(int col=0; col < ws_dlg->statsTreeWidget()->columnCount(); col++) {
                oran_ti->setBackground(col,bg);
                oran_ti->setForeground(col,fg);
            }
	}
        // Update the overall beams lists.
	if ( oran_ti->isUplink() ) {
            // Update the list of beams for the uplink
            std::vector<unsigned> bs = oran_ti->get_beams();
            for(unsigned i = 0;i<bs.size();i++) {
                if ( std::find(ws_dlg->ul_beams_.begin(),ws_dlg->ul_beams_.end(),bs[i]) == ws_dlg->ul_beams_.end() ) {
                    ws_dlg->ul_beams_.insert(ws_dlg->ul_beams_.end(),bs[i]);
                }
            }
	} else {
            // Update the list of beams for the downlink
            std::vector<unsigned> bs = oran_ti->get_beams();
            for(unsigned i = 0;i<bs.size();i++) {
                if ( std::find(ws_dlg->dl_beams_.begin(),ws_dlg->dl_beams_.end(),bs[i]) == ws_dlg->dl_beams_.end() ) {
                    ws_dlg->dl_beams_.insert(ws_dlg->dl_beams_.end(),bs[i]);
                }
            }
	}
    }

    // Update title
    ws_dlg->setWindowSubtitle(tr("O-RAN Statistics (%1 flows, %2 frames)").
                                  arg(ws_dlg->statsTreeWidget()->topLevelItemCount()).arg(ws_dlg->getFrameCount()));
    // Update textbox
    QString text;
    text = "First Radio Frame: " + QString::number(ws_dlg->first_frame_);
    text = text + "\t\tLast Radio Frame: " + QString::number(ws_dlg->last_frame_);
    text = text + "\nConfigured Max UL delay: " + QString::number(ws_dlg->max_ul_delay_);
    text = text + "\tUL Frames within limit: " + QString::number(ws_dlg->frames_within_limit_);
    text = text + "\tUL Frames after limit: " + QString::number(ws_dlg->frames_after_limit_);
    text = text + "\tLargest UL delay: " + QString::number(ws_dlg->largest_ul_delay_);
    text = text + "\nUnique DL beams: " + QString::number(ws_dlg->dl_beams_.size());
    text = text + "\t\tUnique UL beams: " + QString::number(ws_dlg->ul_beams_.size());
    ws_dlg->textbox_->setText(text);
}

// Return a filter expression
const QString OranStatStatisticsDialog::filterExpression()
{
    QString filter_expr;
    if (statsTreeWidget()->selectedItems().count() > 0) {
        QTreeWidgetItem *ti = statsTreeWidget()->selectedItems()[0];
        // Generate expression according to what type of item is selected.
        if (ti->type() == oran_row_type_) {
            OranTreeWidgetItem *oran_ti = static_cast<OranTreeWidgetItem*>(ti);
            filter_expr = oran_ti->filterExpression();
        }
    }
    return filter_expr;
}

void OranStatStatisticsDialog::fillTree()
{
    if (!registerTapListener("oran-fh-cus",
                             this,
                             displayFilter_.toLatin1().data(),
                             TL_REQUIRES_NOTHING,
                             tapReset,
                             tapPacket,
                             tapDraw)) {
        reject();
        return;
    }

    cap_file_.retapPackets();
    tapDraw(this);
    removeTapListeners();
}

void OranStatStatisticsDialog::updateItemSelectionChanged()
{
}

void OranStatStatisticsDialog::captureFileClosing()
{
  WiresharkDialog::captureFileClosing();
}

// Store filter from signal, and update the compiled dfilter_
void OranStatStatisticsDialog::filterUpdated(QString filter)
{
    if ( filter.compare(displayFilter_) ) {
        displayFilter_ = filter;
        if ( df_ ) { dfilter_free(df_); df_ = NULL; }
        if ( displayFilter_.length() > 0 ) {
            df_error_t *df_err = NULL;
            if ( !dfilter_compile(displayFilter_.toLatin1().data(),&df_,&df_err) ) {
                /* Not valid. Tell the user */
                QMessageBox::warning(this, tr("Invalid Read Filter"),
                                     tr("The filter expression \"%1\" isn't a valid read filter.\n(%2).").arg(displayFilter_, df_err->msg),
                                     QMessageBox::Ok);
                df_error_free(&df_err);
            }
        }
    }
}

// Get the item for the row, depending upon the type of tree item.
QList<QVariant> OranStatStatisticsDialog::treeItemData(QTreeWidgetItem *item) const
{
    // Cast up to our type.
    OranTreeWidgetItem *line_item = dynamic_cast<OranTreeWidgetItem*>(item);
    if (line_item) {
        return line_item->rowData();
    }
    // Need to return something..
    return QList<QVariant>();
}

/* Override getTreeAsString in order to
   1) substitute spaces for the newlines added to improve readability in graphic display.
   2) append the textbox info.
*/
QByteArray OranStatStatisticsDialog::getTreeAsString(st_format_type format)
{
    StatTableExporter::Table table;
    table.title = windowSubtitle();
    table.file_name = cap_file_.fileDisplayName();
    for (int col = 0; col < statsTreeWidget()->columnCount(); col++) {
        QString item = statsTreeWidget()->headerItem()->text(col);
        table.headers << item.replace('\n',' ');
    }
    QTreeWidgetItemIterator it(statsTreeWidget(), QTreeWidgetItemIterator::NotHidden);
    while (*it) {
        table.rows << treeItemData(*it);
        ++it;
    }

    QByteArray array;
    array = StatTableExporter::toByteArray(format, table);

    if ( (format == ST_FORMAT_PLAIN) || (format == ST_FORMAT_CSV) ) {
        // Append the text box data (with terminating newline):
        // Not working for XML/YAML, not great for CSV.
        // Append the text box data (with terminating newline):
        QString text = textbox_->text() + "\n";
        // If saving as CSV, replace TAB with ,
        if ( format == ST_FORMAT_CSV ) {
            text.replace('\t',',');
        }
        array.append(text.toUtf8());
    }

    return array;
}

// Stat command + args
static bool
oran_stat_statistics_init(const char *args, void*)
{
    QStringList args_l = QString(args).split(',');
    QByteArray filter;
    if (args_l.length() > 2) {
        filter = QStringList(args_l.mid(2)).join(",").toUtf8();
    }
    mainApp->emitStatCommandSignal("OranStatStatistics", filter.constData(), NULL);
    return true;
}

static stat_tap_ui oran_stat_statistics_ui = {
    REGISTER_TELEPHONY_GROUP_3GPP_UU,
    QT_TRANSLATE_NOOP("OranStatStatisticsDialog", "O-RAN Statistics"),
    "oran-fh-cus,stat2",            // cli_string
    oran_stat_statistics_init,
    0,                          // nparams
    NULL                        // params
};

extern "C" {

void register_tap_listener_qt_oran_stat_statistics(void);

void
register_tap_listener_qt_oran_stat_statistics(void)
{
    register_stat_tap_ui(&oran_stat_statistics_ui, NULL);
}

}
