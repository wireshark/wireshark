/* oran_power_statistics_dialog.cpp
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

#define _USE_MATH_DEFINES
#include "oran_power_statistics_dialog.h"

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
    col_pdu_size_av_,
    col_pdu_size_min_,
    col_pdu_size_max_,
    col_num_prb_av_,
    col_num_prb_min_,
    col_num_prb_max_,
    col_power_av_,
    col_power_min_,
    col_power_max_,
    col_papr_av_,
    col_papr_min_,
    col_papr_max_,
    col_max_items_
};

enum {
    oran_row_type_ = 1000
};

static const char* direction_text[] = {"DL", "UL"};
static const char* plane_text[] = {"C", "U"};

//-------------------------------------------------------------------
// Line item.
//-------------------------------------------------------------------
class OranPowerTreeWidgetItem : public QTreeWidgetItem
{
public:
    OranPowerTreeWidgetItem(QTreeWidget *parent,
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
        frames = 0;
        frames_non_zero = 0;
        control = 0;
        pdu_size_sum_ = 0;
        pdu_size_min_ = ~0;
        pdu_size_max_ = 0;
        num_prb_sum_ = 0;
        num_prb_min_ = ~0;
        num_prb_max_ = 0;
        power_sum_ = 0.0;
        power_min_ = INFINITY;
        power_min_inc = INFINITY;
        power_max_ = -INFINITY;
        papr_sum_ = 0.0;
        papr_min_ = INFINITY;
        papr_min_inc = INFINITY;
        papr_max_ = -INFINITY;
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

    // Update line item statistics from tap info.
    void update(const oran_tap_info *tap_info) {
        pdu_size_sum_ += tap_info->pdu_size;
        if ( tap_info->pdu_size > pdu_size_max_) {
            pdu_size_max_ = tap_info->pdu_size;
        }
        if ( tap_info->pdu_size < pdu_size_min_) {
            pdu_size_min_ = tap_info->pdu_size;
        }
        if (!tap_info->userplane) {
            control++;
        }
        frames++;
        if ( tap_info->power_dBFS != -INFINITY ) {
            frames_non_zero++;
        }
        num_prb_sum_ += tap_info->num_prbs;
        if ( tap_info->num_prbs < num_prb_min_ ) {
            num_prb_min_ = tap_info->num_prbs;
        }
        if ( tap_info->num_prbs > num_prb_max_ ) {
            num_prb_max_ = tap_info->num_prbs;
        }
        power_sum_ += pow(10.0,tap_info->power_dBFS/10.0);
        if ( tap_info->power_dBFS > power_max_ ) {
            power_max_ = tap_info->power_dBFS;
        }
        if ( (tap_info->power_dBFS > -INFINITY)  && (tap_info->power_dBFS < power_min_) ) {
            power_min_ = tap_info->power_dBFS;
        }
        if ( (tap_info->power_dBFS < power_min_inc) ) {
            power_min_inc = tap_info->power_dBFS;
        }
        papr_sum_ += pow(10.0,tap_info->papr/10.0);
        if ( tap_info->papr > papr_max_ ) {
            papr_max_ = tap_info->papr;
        }
        if ( (tap_info->papr > -INFINITY) && (tap_info->papr < papr_min_) ) {
            papr_min_ = tap_info->papr;
        }
        if ( tap_info->papr < papr_min_inc ) {
            papr_min_inc = tap_info->papr;
        }
    }

    // Draw line entry.
    void draw(bool includesZeros) {
        if ( includesZeros ) {
             setText(col_frames_,  QString::number(frames));
        } else {
            setText(col_frames_,  QString::number(frames_non_zero));
        }
        if ( frames ) {
            if ( pdu_size_min_ == pdu_size_max_ ) {
                setText(col_pdu_size_av_,   QString::number(((float)pdu_size_sum_)/frames));
            } else {
                setText(col_pdu_size_av_,   QString::number(((float)pdu_size_sum_)/frames,'f', 2));
            }
        }
        setText(col_pdu_size_min_, QString::number(pdu_size_min_));
        setText(col_pdu_size_max_,  QString::number(pdu_size_max_));
        setText(col_num_prb_min_,  QString::number(num_prb_min_));
        setText(col_num_prb_max_,  QString::number(num_prb_max_));
        if ( frames ) {
            if ( num_prb_min_ == num_prb_max_ ) {
                setText(col_num_prb_av_,  QString::number(((float)num_prb_sum_)/frames));
            } else {
                setText(col_num_prb_av_,  QString::number(((float)num_prb_sum_)/frames,'f',2));
            }
        }
        if ( userplane_ ) {
            if ( frames ) {
                if ( includesZeros || (0==frames_non_zero) ) {
                    setText(col_power_av_, QString::number(10.0*log10(power_sum_/frames),'f',2));
                    setText(col_papr_av_,  QString::number(10.0*log10(papr_sum_/frames),'f',2));
                } else {
                    setText(col_power_av_, QString::number(10.0*log10(power_sum_/frames_non_zero),'f',2));
                    setText(col_papr_av_,  QString::number(10.0*log10(papr_sum_/frames_non_zero),'f',2));
                }
            }
            if ( includesZeros ) {
                setText(col_power_min_,  QString::number(power_min_inc,'f',2));
                setText(col_papr_min_,  QString::number(papr_min_inc,'f',2));
            } else {
                setText(col_power_min_,  QString::number(power_min_,'f',2));
                setText(col_papr_min_,  QString::number(papr_min_,'f',2));
            }
            setText(col_power_max_,  QString::number(power_max_,'f',2));
            setText(col_papr_max_,  QString::number(papr_max_,'f',2));
        }
    }

    bool operator< (const QTreeWidgetItem &other) const override
    {
        if (other.type() != oran_row_type_) return QTreeWidgetItem::operator< (other);
        const OranPowerTreeWidgetItem *other_row = static_cast<const OranPowerTreeWidgetItem *>(&other);

        // Switch by selected column.
        switch (treeWidget()->sortColumn()) {
        case col_eaxc_:
            return eaxc_ < other_row->eaxc_;
        case col_frames_:
            return frames < other_row->frames;
        case col_pdu_size_av_:
            return (((float)pdu_size_sum_)/frames) < (((float)other_row->pdu_size_sum_)/other_row->frames);
        case col_pdu_size_min_:
            return pdu_size_min_ < other_row->pdu_size_min_;
        case col_pdu_size_max_:
            return pdu_size_max_ < other_row->pdu_size_max_;
        case col_num_prb_min_:
            return num_prb_min_ < other_row->num_prb_min_;
        case col_num_prb_max_:
            return num_prb_max_ < other_row->num_prb_max_;
        case col_power_av_:
            return (power_sum_/frames) < (other_row->power_sum_/other_row->frames);
        case col_power_min_:
            return power_min_ < other_row->power_min_;
        case col_power_max_:
            return power_max_ < other_row->power_max_;
        case col_papr_av_:
            return (papr_sum_/frames) < (other_row->papr_sum_/other_row->frames);
        case col_papr_min_:
            return power_min_ < other_row->power_min_;
        case col_papr_max_:
            return power_max_ < other_row->power_max_;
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

    QList<QVariant> rowData() const
    {
        QList<QVariant> row_data(col_max_items_);
        row_data.replace(col_plane_,plane_text[(int)userplane_]);
        row_data.replace(col_eaxc_, c_eaxc_);
        row_data.replace(col_direction_,direction_text[(int)uplink_]);
        row_data.replace(col_frames_,frames);
        if ( frames ) {
            row_data.replace(col_pdu_size_av_,QString::number(((float)pdu_size_sum_)/frames,'f',2));
        }
        row_data.replace(col_pdu_size_min_,pdu_size_min_);
        row_data.replace(col_pdu_size_max_,pdu_size_max_);
        if ( userplane_ ) {
            row_data.replace(col_num_prb_min_,QString::number(num_prb_min_));
            row_data.replace(col_num_prb_max_,QString::number(num_prb_max_));
            if ( frames ) {
                row_data.replace(col_num_prb_av_,QString::number(((float)num_prb_sum_)/frames,'f',2));
                row_data.replace(col_power_av_,QString::number(10.0*log10(power_sum_/frames),'f',2));
                row_data.replace(col_papr_av_,QString::number(10.0*log10(papr_sum_/frames),'f',2));
            }
            //            if ( includesZeros ) {
            //                row_data.replace(col_power_min_,QString::number(power_min_inc,'f',2));
            //            } else {
                row_data.replace(col_power_min_,QString::number(power_min_,'f',2));
                //            }
            row_data.replace(col_power_max_,QString::number(power_max_,'f',2));
            row_data.replace(col_papr_min_,QString::number(papr_min_,'f',2));
            row_data.replace(col_papr_max_,QString::number(papr_max_,'f',2));
        }
        return row_data;
    }

private:
    unsigned eaxc_;
    QString c_eaxc_;
    // Subsections of eaxc_:
    uint16_t eaxc_du_port_id_;
    uint16_t eaxc_bandsector_id_;
    uint16_t eaxc_cc_id_;
    uint16_t eaxc_ru_port_id_;

    bool uplink_;
    bool userplane_;

    /* Data accumulated over lifetime of flow */
    uint32_t frames;
    uint32_t frames_non_zero;
    uint32_t control;
    uint32_t pdu_size_sum_;
    uint32_t pdu_size_min_;
    uint32_t pdu_size_max_;
    uint32_t num_prb_sum_;
    uint32_t num_prb_min_;
    uint32_t num_prb_max_;
    float power_sum_;
    float power_min_;
    float power_min_inc;
    float power_max_;
    float papr_sum_;
    float papr_min_;
    float papr_min_inc;
    float papr_max_;
};

//------------------------------------------------------------------------------------------
// Dialog
// Constructor.
OranPowerStatisticsDialog::OranPowerStatisticsDialog(QWidget &parent, CaptureFile &cf, const char *filter) :
    TapParameterDialog(parent, cf, HELP_STATS_ORAN_DIALOG),
    df_(0),
    cf_(cf),
    packet_count_(0),
    first_frame_(-1),last_frame_(-1),max_ul_delay_(0),frames_within_limit_(0),frames_after_limit_(0),
    largest_ul_delay_(0)
{
    setWindowSubtitle(tr("O-RAN Statistics"));
    loadGeometry((parent.width() * 5) / 5, (parent.height() * 3) / 4, "ORanStatisticsDialog");

    // Create a textbox for report of statistics such as number of beams.
    textbox_ = new QLabel();
    textbox_->setText("This is a test of adding a label.");
    // Create a grid for filtering-related widgets to also appear in layout.
    int filter_controls_layout_idx = verticalLayout()->indexOf(filterLayout()->widget());
    QGridLayout *filter_controls_grid = new QGridLayout();
    filter_controls_grid->addWidget(textbox_);
    // Insert into the vertical layout
    verticalLayout()->insertLayout(filter_controls_layout_idx, filter_controls_grid);

    int one_em = fontMetrics().height();
    filter_controls_grid->setColumnMinimumWidth(2, one_em * 2);
    filter_controls_grid->setColumnStretch(2, 1);
    filter_controls_grid->setColumnMinimumWidth(5, one_em * 2);
    filter_controls_grid->setColumnStretch(5, 1);

    // Add individual controls into the grid
    averageIncludesZeros_ = new QCheckBox(tr("Include all-zero packets in power averages"));
    filter_controls_grid->addWidget(averageIncludesZeros_);
    // Write the header labels.
    QStringList header_labels = QStringList()
      << tr("Plane") << tr("Eaxc ID") << tr("Direction")
      << tr("Frames") << tr("PDU Size\n(average)") << tr("PDU Size\n(Min)")
      << tr("PDU Size\n(Max)") << tr("Num PRB\n(average)") << tr("Num PRB\n(Min)")
      << tr("Num PRB\n(Max)") << tr("Average\nPower\n(dBFS)") << tr("Min Power\n(dBFS)")
      << tr("Max Power\n(dBFS)") << tr("PAPR\n(dB)") << tr("Min PAPR\n(dB)")
      << tr("Max PAPR\n(dB)");
    statsTreeWidget()->setHeaderLabels(header_labels);

    statsTreeWidget()->sortByColumn(col_eaxc_, Qt::AscendingOrder);

    // resizeColumnToContents doesn't work well here, so set sizes manually.
    for (int col = 0; col < statsTreeWidget()->columnCount() - 1; col++) {
      switch (col) {
      case col_plane_:
          statsTreeWidget()->setColumnWidth(col, one_em * 3);
          break;
      case col_eaxc_:
          statsTreeWidget()->setColumnWidth(col, one_em * 6);
          break;
      case col_direction_:
      case col_frames_:
      case col_papr_av_:
      case col_papr_max_:
          statsTreeWidget()->setColumnWidth(col, one_em * 4);
          break;
      default:
	// The rest are numeric.
	statsTreeWidget()->setColumnWidth(col, one_em * 5);
	break;
      }
    }

    addFilterActions();

    if (filter) {
        setDisplayFilter(filter);
    }

    // Set handler for when the checkbox is altered.
#if QT_VERSION >= QT_VERSION_CHECK(6,7,0)
    connect(averageIncludesZeros_, &QCheckBox::checkStateChanged,
            this, &OranPowerStatisticsDialog::updateItemSelectionChanged);
#else
    connect(averageIncludesZeros_, &QCheckBox::stateChanged,
            this, &OranPowerStatisticsDialog::updateItemSelectionChanged);
#endif
    // Set handler for when display filter string is changed.
    connect(this, SIGNAL(updateFilter(QString)),
            this, SLOT(filterUpdated(QString)));
    updateWidgets();
}

// Destructor.
OranPowerStatisticsDialog::~OranPowerStatisticsDialog()
{
}

void OranPowerStatisticsDialog::updateItemSelectionChanged()
{
    tapDraw(this);
}

void OranPowerStatisticsDialog::tapReset(void *ws_dlg_ptr)
{
    OranPowerStatisticsDialog *ws_dlg = static_cast<OranPowerStatisticsDialog *>(ws_dlg_ptr);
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
tap_packet_status OranPowerStatisticsDialog::tapPacket(void *ws_dlg_ptr, struct _packet_info *, epan_dissect * edt, const void *oran_tap_info_ptr, tap_flags_t)
{
    // Look up dialog.
    OranPowerStatisticsDialog *ws_dlg = static_cast<OranPowerStatisticsDialog *>(ws_dlg_ptr);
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
    OranPowerTreeWidgetItem *oran_ti = NULL;
    for (int i = 0; i < ws_dlg->statsTreeWidget()->topLevelItemCount(); i++) {
        QTreeWidgetItem *ti = ws_dlg->statsTreeWidget()->topLevelItem(i);
        if (ti->type() != oran_row_type_) continue;
        // Get object for this entry
        OranPowerTreeWidgetItem *cur_oran_ti = static_cast<OranPowerTreeWidgetItem*>(ti);

        // Does it match this tap?
        if (cur_oran_ti->isMatch(oran_info)) {
            oran_ti = cur_oran_ti;
            break;
        }
    }

    if (!oran_ti) {
        // Existing line item wasn't found so create a new one.
        oran_ti = new OranPowerTreeWidgetItem(ws_dlg->statsTreeWidget(), oran_info);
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

void OranPowerStatisticsDialog::tapDraw(void *ws_dlg_ptr)
{
    // Look up and draw each line of the StatisticsDialog
    OranPowerStatisticsDialog *ws_dlg = static_cast<OranPowerStatisticsDialog *>(ws_dlg_ptr);
    if (!ws_dlg) {
        return;
    }
    // Update each line item
    for (int i = 0; i < ws_dlg->statsTreeWidget()->topLevelItemCount(); i++) {
        QTreeWidgetItem *ti = ws_dlg->statsTreeWidget()->topLevelItem(i);
        if (ti->type() != oran_row_type_) continue;

        OranPowerTreeWidgetItem *oran_ti = static_cast<OranPowerTreeWidgetItem*>(ti);
        oran_ti->draw(ws_dlg->averageIncludesZeros_->checkState() > Qt::Unchecked);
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
    ws_dlg->textbox_->setText(text);
}

// Return a filter expression
const QString OranPowerStatisticsDialog::filterExpression()
{
    QString filter_expr;
    if (statsTreeWidget()->selectedItems().count() > 0) {
        QTreeWidgetItem *ti = statsTreeWidget()->selectedItems()[0];
        // Generate expression according to what type of item is selected.
        if (ti->type() == oran_row_type_) {
            OranPowerTreeWidgetItem *oran_ti = static_cast<OranPowerTreeWidgetItem*>(ti);
            filter_expr = oran_ti->filterExpression();
        }
    }
    return filter_expr;
}

void OranPowerStatisticsDialog::fillTree()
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

//void OranPowerStatisticsDialog::updateItemSelectionChanged()
//{
//}

void OranPowerStatisticsDialog::captureFileClosing()
{
  WiresharkDialog::captureFileClosing();
}

// Store filter from signal, and update the compiled dfilter_
void OranPowerStatisticsDialog::filterUpdated(QString filter)
{
    if ( filter.compare(displayFilter_) ) {
        ws_debug("Comparison does not match: re-compile filter.");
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
    } else {
        ws_debug("Filter comparison matches.");
    }
}

// Get the item for the row, depending upon the type of tree item.
QList<QVariant> OranPowerStatisticsDialog::treeItemData(QTreeWidgetItem *item) const
{
    // Cast up to our type.
    OranPowerTreeWidgetItem *line_item = dynamic_cast<OranPowerTreeWidgetItem*>(item);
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
QByteArray OranPowerStatisticsDialog::getTreeAsString(st_format_type format)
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
oran_power_statistics_init(const char *args, void*)
{
    QStringList args_l = QString(args).split(',');
    QByteArray filter;
    if (args_l.length() > 2) {
        filter = QStringList(args_l.mid(2)).join(",").toUtf8();
    }
    mainApp->emitStatCommandSignal("OranPowerStatistics", filter.constData(), NULL);
    return true;
}

static stat_tap_ui oran_power_statistics_ui = {
    REGISTER_TELEPHONY_GROUP_3GPP_UU,
    QT_TRANSLATE_NOOP("OranPowerStatisticsDialog", "O-RAN Statistics"),
    "oran-fh-cus,stat2",            // cli_string
    oran_power_statistics_init,
    0,                          // nparams
    NULL                        // params
};

extern "C" {

void register_tap_listener_qt_oran_power_statistics(void);

void
register_tap_listener_qt_oran_power_statistics(void)
{
    register_stat_tap_ui(&oran_power_statistics_ui, NULL);
}

}
