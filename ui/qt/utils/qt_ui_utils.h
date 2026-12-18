/** @file
 *
 * Declarations of Qt-specific UI utility routines
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef __QT_UI_UTILS_H__
#define __QT_UI_UTILS_H__

// xxx - copied from ui/gtk/gui_utils.h

/** @file
 *  Utility functions for working with the Wireshark and GLib APIs.
 */

#include <config.h>

#include <glib.h>

#include "ui/rtp_stream.h"

#include <QString>
#include <QUuid>

class QAction;
class QDialogButtonBox;
class QFont;
class QGroupBox;
class QLabel;
class QRect;
class QTextEdit;
class QWidget;

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

// These are defined elsewhere in ../gtk/
#define RECENT_KEY_CAPTURE_FILE   "recent.capture_file"
#define RECENT_KEY_REMOTE_HOST "recent.remote_host"

struct _address;
struct epan_range;
struct _e_guid_t;

#ifdef __cplusplus
}
#endif /* __cplusplus */

/*
 * Helper macro, to prevent old-style-cast warnings, when using GList in c++ code
 */
#define gxx_list_next(list) ((list) ? ((reinterpret_cast<GList *>(list))->next) : Q_NULLPTR)
#define gxx_constlist_next(list) ((list) ? ((reinterpret_cast<const GList *>(list))->next) : Q_NULLPTR)
#define gxx_list_previous(list) ((list) ? ((reinterpret_cast<GList *>(list))->prev) : Q_NULLPTR)
#define gxx_constlist_previous(list) ((list) ? ((reinterpret_cast<const GList *>(list))->prev) : Q_NULLPTR)

#define gxx_list_data(type, list) ((list) ? ((reinterpret_cast<type>(list->data))) : Q_NULLPTR)

/** Create a glib-compatible copy of a QString.
 *
 * @param q_string A QString.
 *
 * @return A copy of the QString. UTF-8 allocated with g_malloc().
 */
char *qstring_strdup(QString q_string);

/** Transfer ownership of a GLib character string to a newly constructed QString
 *
 * @param glib_string A string allocated with g_malloc() or NULL. Will be
 * freed.
 *
 * @return A QString instance created from the input string.
 */
QString gchar_free_to_qstring(char *glib_string);

/** Transfer ownership of a GLib character string to a newly constructed QString
 *
 * @param glib_string A string allocated with g_malloc() or NULL. Will be
 * freed.
 *
 * @return A QByteArray instance created from the input string.
 */
QByteArray gchar_free_to_qbytearray(char *glib_string);

/** Transfer ownership of a GLib character string to a newly constructed QByteArray
 *
 * @param glib_gstring A string allocated with g_malloc() or NULL. Will be
 * freed.
 *
 * @return A QByteArray instance created from the input string.
 */
QByteArray gstring_free_to_qbytearray(GString *glib_gstring);

/** Transfer ownership of a GByteArray to a newly constructed QByteArray
 *
 * @param glib_array A GByteArray or NULL. Will be freed.
 * @return A QByteArray instance created from the input array.
 */
QByteArray gbytearray_free_to_qbytearray(GByteArray *glib_array);

/** Transfer ownership of a GBytes to a newly constructed QByteArray
 *
 * @param glib_bytes A GBytes or NULL. Will be freed.
 * @return A QByteArray instance created from the input array.
 *
 * @note Do not call this if the GBytes has more than SSIZE_MAX bytes.
 * QByteArray can store qsizetype (ssize_t), whereas QBytes can store size_t
 * bytes. Cf. the warning on g_bytes_unref_to_array().
 */
QByteArray gbytes_free_to_qbytearray(GBytes *glib_bytes);

/** Convert an integer to a formatted string representation.
 *
 * @param value The integer to format.
 * @param field_width Width of the output, not including any base prefix.
 *        Output will be zero-padded.
 * @param base Number base between 2 and 36 (limited by QString::arg).
 *
 * @return A QString representation of the integer
 */
const QString int_to_qstring(qint64 value, int field_width = 0, int base = 10);

/** Convert an address to a QString using address_to_str().
 *
 * @param address A pointer to an address.
 * @param enclose Enclose IPv6 addresses in square brackets.
 *
 * @return A QString representation of the address. May be the null string (QString())
 */
const QString address_to_qstring(const struct _address *address, bool enclose = false);

/** Convert an address to a QString using address_to_display().
 *
 * @param address A pointer to an address.
 *
 * @return A QString representation of the address. May be the null string (QString())
 */
const QString address_to_display_qstring(const struct _address *address);

/** Convert a value_string to a QString using val_to_str().
 *
 * @param val The value to convert to string.
 * @param vs value_string array.
 * @param fmt Formatting for value not in array.
 *
 * @return A QString representation of the value_string.
 */
const QString val_to_qstring(const uint32_t val, const struct _value_string *vs, const char *fmt)
G_GNUC_PRINTF(3, 0);

/** Convert a value_string_ext to a QString using val_to_str_ext().
 *
 * @param val The value to convert to string.
 * @param vse value_string_ext array.
 * @param fmt Formatting for value not in array.
 *
 * @return A QString representation of the value_string_ext.
 */
const QString val_ext_to_qstring(const uint32_t val, struct _value_string_ext *vse, const char *fmt)
G_GNUC_PRINTF(3, 0);

/** Convert a range to a QString using range_convert_range().
 *
 * @param range A pointer to a range_string struct.
 *
 * @return A QString representation of the range_string. May be the null string (QString())
 */
const QString range_to_qstring(const range_string *range);

/** Convert a bits per second value to a human-readable QString using format_size().
 *
 * @param bits_s The value to convert to string.
 *
 * @return A QString representation of the data rate in SI units.
 */
const QString bits_s_to_qstring(const double bits_s);

/** Convert a file size value to a human-readable QString using format_size().
 *
 * @param size The value to convert to string.
 *
 * @return A QString representation of the file size in SI units.
 */
const QString file_size_to_qstring(const int64_t size);

/** Convert a time_t value to a human-readable QString using QDateTime.
 *
 * @param ti_time The value to convert.
 *
 * @return A QString representation of the date time value.
 */
const QString time_t_to_qstring(time_t ti_time);

/** Convert a e_guid_t value to a QUuid.
 *
 * @param guid The value to convert.
 *
 * @return A QUuid instance created from the e_guid_t.
 */
QUuid e_guid_t_to_quuid(const struct _e_guid_t &guid);

/** Escape HTML metacharacters in a string.
 *
 * @param plain_string String to convert.
 *
 * @return A QString with escaped metacharacters.
 */
QString html_escape(const QString plain_string);

/** Remove line terminators from a string. Similar to QString::simplified,
 * but does not remove long stretches of spaces or tabs where no newline
 * or carriage return is present.
 *
 * @param multiline_string String to sanitize.
 *
 * @return A QString with line terminators (and whitespace before and after)
 * replaced with a single space.
*/
QString join_lines(const QString multiline_string);

/**
 * Round the current size of a font up to its next "smooth" size.
 * If a smooth size can't be found the font is left unchanged.
 *
 * @param font The font to smooth.
 */
void smooth_font_size(QFont &font);

/**
 * Give a preferences section group box a bold title 2 points larger than
 * the application font, and keep the font every widget inside it has.
 * Call it after all child widgets exist and Qt::WA_MacSmallSize is set.
 *
 * @param box The group box.
 */
void set_section_title_font(QGroupBox *box);

/**
 * Commit an open item view cell editor when a button in the button box is
 * clicked. Clicked buttons don't take focus on macOS, so the editor would
 * otherwise keep its text when the dialog is accepted.
 *
 * @param button_box The button box.
 */
void commit_editor_on_click(QDialogButtonBox *button_box);

/**
 * Style a hint label: the application font in italic, drawn in the
 * disabled window text color.
 *
 * @param label The hint label.
 */
void set_hint_label_style(QLabel *label);

/**
 * Prevent a text edit (or text browser) from loading external resources
 * such as images referenced by its HTML content.
 *
 * Qt resolves resource URLs through QFile, which can open UNC
 * connections that might leak NTLM credentials. Use this on any widget
 * that renders HTML derived from untrusted data, such as capture file
 * contents. This restricts paths to resources embedded in the
 * application (the ":" and "qrc" schemes). The document's default font
 * and style sheet are preserved.
 *
 * @param text_edit The widget to restrict. Must not be null.
 */
void restrict_text_resources(QTextEdit *text_edit);

/**
 * Compare the text of two QActions. Useful for passing to std::sort.
 *
 * @param a1 First action
 * @param a2 Second action
 */
bool qActionLessThan(const QAction *a1, const QAction *a2);

/**
 * Compare two QStrings, ignoring case. Useful for passing to std::sort.
 *
 * @param s1 First string
 * @param s2 Second string
 */
bool qStringCaseLessThan(const QString &s1, const QString &s2);

/**
 * Given the path to a file, open its containing folder in the desktop
 * shell. Highlight the file if possible.
 *
 * @param file_path Path to the file.
 */
void desktop_show_in_folder(const QString file_path);

/**
 * Open a folder in the desktop file manager.  When the folder does not
 * exist, ask whether to create it first.
 *
 * @param dir_path Path to the folder.
 * @param parent Parent of the question and error message boxes.
 * @return true if the folder exists and was handed to the desktop shell; false
 *         for an empty path, which opens nothing.
 */
bool desktop_open_folder(const QString &dir_path, QWidget *parent);

/**
 * Test to see if a rect is visible on screen.
 *
 * @param rect The rect to test, typically a "recent.gui_geometry_*" setting.
 * @return true if the rect is completely enclosed by one of the display
 * screens, false otherwise.
 */
bool rect_on_screen(const QRect &rect);

/**
 * Create copy of all rtpstream_ids to new QVector
 * => caller must release it with qvector_rtpstream_ids_free()
 *
 * @param stream_ids List of infos
 * @return Vector of rtpstream_ids
 */
QVector<rtpstream_id_t *>qvector_rtpstream_ids_copy(QVector<rtpstream_id_t *> stream_ids);

/**
 * Free all rtpstream_ids in QVector
 *
 * @param stream_ids List of infos
 */
void qvector_rtpstream_ids_free(QVector<rtpstream_id_t *> stream_ids);

/**
 * Make display filter from list of rtpstream_id
 *
 * @param stream_ids List of ids
 * @return Filter or empty string
 */
QString make_filter_based_on_rtpstream_id(QVector<rtpstream_id_t *> stream_ids);

/**
 * @brief Return the last directory that had been opened.
 *
 * This can be influenced by prefs.gui_fileopen_style which will allow to either
 * open the real last dir or have the user set one specifically.
 *
 * @return a reference to that directory.
 */
QString openDialogInitialDir();

/**
 * @brief Store the directory as last directory being used
 */
void storeLastDir(QString dir);

/**
 * Compare two file paths for equality using platform-aware logic.
 *
 * When both files exist on disk, QFileInfo::operator== is used,
 * which resolves symlinks, normalizes paths, and respects the
 * filesystem's case sensitivity.  When at least one file is
 * missing, absolute paths are compared with platform-appropriate
 * case sensitivity:
 *
 *  - Windows: always case-insensitive.
 *  - macOS / FreeBSD (where _PC_CASE_SENSITIVE is available):
 *    pathconf() is queried at runtime to detect whether the
 *    underlying volume is case-sensitive or not.
 *  - Other Unix: case-sensitive.
 *
 * @param path1 First file path.
 * @param path2 Second file path.
 * @return true if the two paths refer to the same file.
 */
bool filePathsMatch(const QString &path1, const QString &path2);

/**
 * Directory in which to create temporary files.
 *
 * The directory the user asked for - from --temp-dir, the Capture Options
 * dialog, or the capture.temp_dir preference - and QDir::tempPath() when
 * none of those chose one. Use this rather than QDir::tempPath() for any
 * scratch file whose size follows the capture, so that a user who has
 * pointed Wireshark at a roomier disk actually gets it.
 *
 * @return The directory, without a trailing separator.
 */
QString tempPath();

#endif /* __QT_UI_UTILS__H__ */

// XXX Add a routine to fetch the HWND corresponding to a widget using QPlatformIntegration
