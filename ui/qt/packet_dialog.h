/** @file
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef PACKET_DIALOG_H
#define PACKET_DIALOG_H

#include "wireshark_dialog.h"

#include "epan/epan_dissect.h"
#include "wiretap/wtap.h"
#include "wsutil/buffer.h"

#include <ui/qt/utils/field_information.h>

class DataSourceTab;
class FindFieldControls;
class InPacketSearch;
class ProtoTree;
class QAction;
class QTimer;

namespace Ui {
class PacketDialog;
}

/**
 * @brief Dialog for displaying details of a specific packet.
 */
class PacketDialog : public WiresharkDialog
{
    Q_OBJECT

public:
    /**
     * @brief Constructs a new PacketDialog object.
     * @param parent The parent widget.
     * @param cf The capture file containing the packet.
     * @param fdata The frame data for the packet to display.
     */
    explicit PacketDialog(QWidget &parent, CaptureFile &cf, frame_data *fdata);

    /**
     * @brief Destroys the PacketDialog object.
     */
    ~PacketDialog();

    /**
     * @brief Dissects the packet again and shows the new dissection.
     *
     * Call this when packets have been redissected, before deregistered
     * fields are freed: the old dissection may use those fields.
     */
    void redissect();

protected:
    /**
     * @brief Called when the capture file is closing.
     */
    void captureFileClosing() override;

    bool eventFilter(QObject *obj, QEvent *event) override;
    void keyPressEvent(QKeyEvent *event) override;
    void changeEvent(QEvent *event) override;

signals:
    /**
     * @brief Signal emitted to show preferences for a protocol.
     * @param module_name The name of the protocol module.
     */
    void showProtocolPreferences(const QString module_name);

    /**
     * @brief Signal emitted to edit a specific protocol preference.
     * @param pref Pointer to the preference to edit.
     * @param module Pointer to the protocol module containing the preference.
     */
    void editProtocolPreference(pref_t *pref, module_t *module);

private slots:
    /**
     * @brief Handles the event when the help button is clicked in the dialog's button box.
     */
    void on_buttonBox_helpRequested();

#if QT_VERSION >= QT_VERSION_CHECK(6, 7, 0)
    /**
     * @brief Handles changes in the view visibility state.
     * @param state The new check state.
     */
    void viewVisibilityStateChanged(Qt::CheckState state);
#else
    /**
     * @brief Handles changes in the view visibility state.
     * @param state The new state value.
     */
    void viewVisibilityStateChanged(int state);
#endif

    /**
     * @brief Handles changes to the dialog's layout.
     */
    void layoutChanged(int);

    /**
     * @brief Sets the hint text in the status bar based on a field.
     * @param finfo Pointer to the field information to display.
     */
    void setHintText(FieldInformation *finfo);

    /**
     * @brief Sets the hint text for the selected field.
     * @param finfo Pointer to the selected field information.
     */
    void setHintTextSelected(FieldInformation *finfo);

private:
    void focusFindField();
    void performSearch();
    void advanceSearch(bool backward);
    void updateFindButtonState();
    void updateFindCounter();
    void retranslateFind();

    /** @brief Pointer to the user interface object for this dialog. */
    Ui::PacketDialog *ui;

    /** @brief Layout preference for the packet dialog. */
    pref_t *pref_packet_dialog_layout_;

    /** @brief The column information text for the packet. */
    QString col_info_;

    /** @brief Pointer to the protocol tree representation. */
    ProtoTree *proto_tree_;

    /** @brief Finds text in the packet details tree. */
    InPacketSearch *search_;

    /** @brief The toggles and match count in the find field. */
    FindFieldControls *find_controls_;
    QAction *case_action_;
    QAction *regex_action_;

    /** @brief Delays the search while the find text is typed. */
    QTimer *find_timer_;

    /** @brief The find text of the last search. */
    QString last_search_pattern_;

    /** @brief Pointer to the data source tab widget. */
    DataSourceTab *data_source_tab_;

    /** @brief The wiretap record containing packet data. */
    wtap_rec rec_;

    /** @brief The epan dissection state for the packet. */
    epan_dissect_t edt_;

    /** @brief The frame shown. Valid until the capture file is closed. */
    frame_data *fdata_;
};

#endif // PACKET_DIALOG_H
