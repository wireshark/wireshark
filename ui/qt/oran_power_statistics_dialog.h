/** @file
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef __ORAN_POWER_STATISTICS_DIALOG_H__
#define __ORAN_POWER_STATISTICS_DIALOG_H__

#include "tap_parameter_dialog.h"

#include <epan/dissectors/packet-oran.h>

#include <QCheckBox>
#include <QLabel>

/**
 * @brief Dialog for displaying O-RAN power statistics.
 */
class OranPowerStatisticsDialog : public TapParameterDialog
{
    Q_OBJECT

public:
    /**
     * @brief Constructs a new OranPowerStatisticsDialog.
     * @param parent The parent widget.
     * @param cf The capture file associated with the dialog.
     * @param filter The display filter to apply.
     */
    OranPowerStatisticsDialog(QWidget &parent, CaptureFile &cf, const char *filter);

    /**
     * @brief Destroys the OranPowerStatisticsDialog.
     */
    ~OranPowerStatisticsDialog();

protected:
    /**
     * @brief Handles the event when the capture file is closing.
     */
    void captureFileClosing() override;

signals:

private:
    /** Checkbox for adjusting power computations */
    QCheckBox *averageIncludesZeros_;

    /** The active display filter string. */
    QString     displayFilter_;
    dfilter_t *df_;
    df_error_t *err_;

    /** text item into which some statistics are added */
    QLabel *textbox_;

    /** Reference to the capture file. */
    CaptureFile &cf_;

    /** Counter for the number of packets processed. */
    int packet_count_;

    /** Record first and last frames seen */
    int first_frame_;
    int last_frame_;
    unsigned max_ul_delay_;
    int frames_within_limit_;
    int frames_after_limit_;
    unsigned largest_ul_delay_;

    /**
     * @brief Callback to reset the tap data.
     * @param ws_dlg_ptr Pointer to the dialog instance.
     */
    static void tapReset(void *ws_dlg_ptr);

    /**
     * @brief Callback to process a tapped packet.
     * @param ws_dlg_ptr Pointer to the dialog instance.
     * @param oran_tap_info_ptr Pointer to the O-RAN tap information.
     * @param flags Tap flags.
     * @return The tap packet status.
     */
    static tap_packet_status tapPacket(void *ws_dlg_ptr, struct _packet_info *, struct epan_dissect *, const void *oran_tap_info_ptr, tap_flags_t flags);

    /**
     * @brief Callback to draw the tap results.
     * @param ws_dlg_ptr Pointer to the dialog instance.
     */
    static void tapDraw(void *ws_dlg_ptr);

    /**
     * @brief Gets the current filter expression.
     * @return The filter expression as a string.
     */
    virtual const QString filterExpression() override;

    /**
     * @brief Retrieves the data associated with a tree item.
     * @param item The tree widget item to inspect.
     * @return A list of variants containing the item's data.
     */
    QList<QVariant> treeItemData(QTreeWidgetItem *item) const override;

    /**
     * @brief Serialise the current tree contents as a formatted string.
     * @param format The output format (@c ST_FORMAT_PLAIN, @c ST_FORMAT_CSV,
     *               or @c ST_FORMAT_XML).
     * @return A @c QByteArray containing the formatted tree data.
     */
    virtual QByteArray getTreeAsString(st_format_type format) override;

    /**
     * @brief Retrieves the current frame count.
     * @return The number of packets processed.
     */
    unsigned getFrameCount() { return packet_count_; }

    /**
     * @brief Increments the frame count.
     */
    void     incFrameCount() { ++packet_count_; }

    /**
     * @brief Apply a dfilter to the edt and return result
     */
    bool applyFilter(epan_dissect * edt) {
        if ( df_ ) {
            return dfilter_apply_edt(df_,edt);
        } else {
            return true;
        }
    }
    /**
     * @brief Update the frames.
     */
    void     updateFrameInfo(const oran_tap_info *oran_info) {
      if ( first_frame_== -1 ) first_frame_ = oran_info->frame;
      last_frame_ = oran_info->frame;
    }

private slots:
    /**
     * @brief Fills the tree with O-RAN statistics data.
     */
    virtual void fillTree() override;

    /**
     * @brief Slot triggered when the display option changes.
     */
    void updateItemSelectionChanged();

    /**
     * @brief Slot triggered when the filter is updated.
     * @param filter The new filter string.
     */
    void filterUpdated(QString filter);
};

#endif // __ORAN_POWER_STATISTICS_DIALOG_H__
