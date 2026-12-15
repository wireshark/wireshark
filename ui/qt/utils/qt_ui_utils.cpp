/* qt_ui_utils.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ws_posix_compat.h> // SSIZE_MAX

#ifndef _WIN32
#include <unistd.h>
#endif

#include <ui/qt/utils/qt_ui_utils.h>

#include <epan/addr_resolv.h>
#include <epan/guid-utils.h>
#include <epan/range.h>
#include <epan/to_str.h>
#include <wsutil/value_string.h>

#include <ui/recent.h>
#ifdef HAVE_LIBPCAP
#include <ui/capture_opts.h>
#include <ui/capture_globals.h>
#endif
#include <ui/util.h>
#include "ui/ws_ui_util.h"

#include <wsutil/str_util.h>
#include <wsutil/file_util.h>

#include <QAbstractButton>
#include <QAbstractItemView>
#include <QAction>
#include <QApplication>
#include <QDateTime>
#include <QDesktopServices>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileInfo>
#include <QFontDatabase>
#include <QGroupBox>
#include <QLabel>
#include <QMessageBox>
#include <QPalette>
#include <QProcess>
#include <QRegularExpression>
#include <QUrl>
#include <QScreen>
#include <QTextDocument>
#include <QTextEdit>

#if defined(Q_OS_MACOS)
#include <ui/macosx/cocoa_bridge.h>
#elif !defined(Q_OS_WIN) && defined(QT_DBUS_LIB)
#include <QtDBus/QDBusConnection>
#include <QtDBus/QDBusMessage>
#include <QtDBus/QDBusUnixFileDescriptor>
#endif

/*
 * We might want to create our own "wsstring" class with convenience
 * methods for handling g_malloc()ed strings, GStrings, and a shortcut
 * to .toUtf8().constData().
 */

char *qstring_strdup(QString q_string) {
    return g_strdup(qUtf8Printable(q_string));
}

QString gchar_free_to_qstring(char *glib_string) {
    return QString(gchar_free_to_qbytearray(glib_string));
}

QByteArray gchar_free_to_qbytearray(char *glib_string)
{
    QByteArray qt_bytearray(glib_string);
    g_free(glib_string);
    return qt_bytearray;
}

QByteArray gstring_free_to_qbytearray(GString *glib_gstring)
{
    QByteArray qt_ba(glib_gstring->str);
    g_string_free(glib_gstring, TRUE);
    return qt_ba;
}

QByteArray gbytearray_free_to_qbytearray(GByteArray *glib_array)
{
    QByteArray qt_ba(reinterpret_cast<char *>(glib_array->data), glib_array->len);
    g_byte_array_free(glib_array, true);
    return qt_ba;
}

QByteArray gbytes_free_to_qbytearray(GBytes *glib_bytes)
{
    size_t size;
    const char* bytes = reinterpret_cast<const char *>(g_bytes_get_data(glib_bytes, &size));
    Q_ASSERT(size <= SSIZE_MAX);
    QByteArray qt_ba(bytes, size);
    g_bytes_unref(glib_bytes);
    return qt_ba;
}

const QString int_to_qstring(qint64 value, int field_width, int base)
{
    // Qt deprecated QString::sprintf in Qt 5.0, then added ::asprintf in
    // Qt 5.5. Rather than navigate a maze of QT_VERSION_CHECKs, just use
    // QString::arg.
    QString int_qstr;

    switch (base) {
    case 8:
        int_qstr = "0";
        break;
    case 16:
        int_qstr = "0x";
        break;
    default:
        break;
    }

    int_qstr += QStringLiteral("%1").arg(value, field_width, base, QChar('0'));
    return int_qstr;
}

const QString address_to_qstring(const _address *address, bool enclose)
{
    QString address_qstr = QString();
    if (address) {
        if (enclose && address->type == AT_IPv6) address_qstr += "[";
        char *address_gchar_p = address_to_str(NULL, address);
        address_qstr += address_gchar_p;
        wmem_free(NULL, address_gchar_p);
        if (enclose && address->type == AT_IPv6) address_qstr += "]";
    }
    return address_qstr;
}

const QString address_to_display_qstring(const _address *address)
{
    QString address_qstr = QString();
    if (address) {
        char *address_gchar_p = address_to_display(NULL, address);
        address_qstr = address_gchar_p;
        wmem_free(NULL, address_gchar_p);
    }
    return address_qstr;
}

const QString val_to_qstring(const uint32_t val, const value_string *vs, const char *fmt)
{
    QString val_qstr;
    char* gchar_p = val_to_str(NULL, val, vs, fmt);
    val_qstr = gchar_p;
    wmem_free(NULL, gchar_p);

    return val_qstr;
}

const QString val_ext_to_qstring(const uint32_t val, value_string_ext *vse, const char *fmt)
{
    QString val_qstr;
    char* gchar_p = val_to_str_ext(NULL, val, vse, fmt);
    val_qstr = gchar_p;
    wmem_free(NULL, gchar_p);

    return val_qstr;
}

const QString range_to_qstring(const range_string *range)
{
    QString range_qstr = QString();
    if (range) {
        range_qstr += QStringLiteral("%1-%2").arg(range->value_min).arg(range->value_max);
    }
    return range_qstr;
}

const QString bits_s_to_qstring(const double bits_s)
{
    return gchar_free_to_qstring(
                format_size(bits_s, FORMAT_SIZE_UNIT_NONE, FORMAT_SIZE_PREFIX_SI));
}

const QString file_size_to_qstring(const int64_t size)
{
    return gchar_free_to_qstring(
                format_size(size, FORMAT_SIZE_UNIT_BYTES, FORMAT_SIZE_PREFIX_SI));
}

const QString time_t_to_qstring(time_t ti_time)
{
    QDateTime date_time = QDateTime::fromSecsSinceEpoch(qint64(ti_time));
    QString time_str = date_time.toLocalTime().toString("yyyy-MM-dd hh:mm:ss");
    return time_str;
}

QUuid e_guid_t_to_quuid(const e_guid_t &guid)
{
    return QUuid(guid.data1, guid.data2, guid.data3,
        guid.data4[0], guid.data4[1], guid.data4[2], guid.data4[3],
        guid.data4[4], guid.data4[5], guid.data4[6], guid.data4[7]);
}

QString html_escape(const QString plain_string) {
    return plain_string.toHtmlEscaped();
}

// This matches line terminators plus whitespace before or after.
static const QRegularExpression join_lines_regexp("\\s*\\R\\s*");

QString join_lines(const QString multiline_string) {
    // Replace all nonoverlapping matches with a single space.
    // Certain file formats (prefs, filter files, etc.) expect one entry
    // per line and newlines create unexpected behavior.
    // Removing line terminators outside quotes doesn't change the behavior
    // of a filter, but it does to remove non-escaped line terminators inside
    // string and character literals (which are arguably user error.)
    // A more complicated algorithm could try to escape things inside
    // quotes, which would work for normal string and character literals
    // but not for raw string literals, which just break with newlines.
    return QString(multiline_string).replace(join_lines_regexp, QStringLiteral(" "));
}

void smooth_font_size(QFont &font) {
    QList<int> size_list = QFontDatabase::smoothSizes(font.family(), font.styleName());

    if (size_list.size() < 2) return;

    int last_size = size_list.takeFirst();
    foreach (int cur_size, size_list) {
        if (font.pointSize() > last_size && font.pointSize() <= cur_size) {
            font.setPointSize(cur_size);
            return;
        }
        last_size = cur_size;
    }
}

// QApplication::font() has an empty resolve mask, so a child font derived
// from it would resolve weight and size against a parent's bold, larger
// font. Mark both as explicitly set so a reset to it takes effect.
static QFont explicit_application_font()
{
    QFont font = QApplication::font();
    font.setWeight(font.weight());
    font.setPointSizeF(font.pointSizeF());
    return font;
}

void set_section_title_font(QGroupBox *box)
{
    // Qt propagates a widget's font to its children, so set the emphasized
    // font on the group box (which renders its title with it), then restore
    // the font each widget inside had so only the title grows. That also
    // keeps the smaller font of widgets with Qt::WA_MacSmallSize.
    const QList<QWidget *> children = box->findChildren<QWidget *>();
    QList<QFont> child_fonts;
    for (const QWidget *child : children) {
        QFont font = child->font();
        font.setWeight(font.weight());
        font.setPointSizeF(font.pointSizeF());
        child_fonts.append(font);
    }
    QFont title_font = explicit_application_font();
    title_font.setBold(true);
    title_font.setPointSizeF(title_font.pointSizeF() + 2);
    box->setFont(title_font);
    for (qsizetype i = 0; i < children.size(); i++) {
        children[i]->setFont(child_fonts[i]);
    }
}

void commit_editor_on_click(QDialogButtonBox *button_box)
{
    // QDialogButtonBox emits clicked() before accepted() and rejected()
    QObject::connect(button_box, &QDialogButtonBox::clicked, button_box, []() {
        // A focused widget inside an item view is a cell editor
        QWidget *focus = QApplication::focusWidget();
        for (QWidget *widget = focus ? focus->parentWidget() : nullptr; widget; widget = widget->parentWidget()) {
            if (QAbstractItemView *view = qobject_cast<QAbstractItemView *>(widget)) {
                view->setFocus();
                return;
            }
        }
    });
}

namespace {
// A QTextDocument that refuses to load anything that isn't embedded in
// the application.
class LocalResourceTextDocument : public QTextDocument
{
public:
    explicit LocalResourceTextDocument(QObject *parent = nullptr) : QTextDocument(parent) {}

protected:
    QVariant loadResource(int type, const QUrl &name) override
    {
        if (name.scheme() == QLatin1String("qrc") ||
            name.toString().startsWith(QLatin1Char(':'))) {
            return QTextDocument::loadResource(type, name);
        }
        return QVariant();
    }
};
} // namespace

void restrict_text_resources(QTextEdit *text_edit)
{
    QTextDocument *old_doc = text_edit->document();
    LocalResourceTextDocument *new_doc = new LocalResourceTextDocument(text_edit);
    new_doc->setDefaultFont(old_doc->defaultFont());
    new_doc->setDefaultStyleSheet(old_doc->defaultStyleSheet());
    new_doc->setDocumentMargin(old_doc->documentMargin());
    text_edit->setDocument(new_doc);
}

void set_hint_label_style(QLabel *label)
{
    QFont hint_font = explicit_application_font();
    hint_font.setItalic(true);
    label->setFont(hint_font);
    QPalette hint_palette = label->palette();
    hint_palette.setColor(QPalette::WindowText,
                          hint_palette.color(QPalette::Disabled, QPalette::WindowText));
    label->setPalette(hint_palette);
}

bool qActionLessThan(const QAction * a1, const QAction * a2) {
    return a1->text().compare(a2->text()) < 0;
}

bool qStringCaseLessThan(const QString &s1, const QString &s2)
{
    return s1.compare(s2, Qt::CaseInsensitive) < 0;
}

void desktop_show_in_folder(const QString file_path)
{
    bool success = false;

    // https://stackoverflow.com/questions/3490336/how-to-reveal-in-finder-or-show-in-explorer-with-qt

#if defined(Q_OS_WIN)
    //
    // See
    //
    //    https://stackoverflow.com/questions/13680415/how-to-open-explorer-with-a-specific-file-selected
    //
    // for a way to do this using Windows Shell APIs, rather than having
    // to fire up a separate instance of Windows Explorer.
    //
    QString command = "explorer.exe";
    QStringList arguments;
    QString path = QDir::toNativeSeparators(file_path);
    arguments << "/select," << path + "";
    success = QProcess::startDetached(command, arguments);
#elif defined(Q_OS_MACOS)
    CocoaBridge::showInFinder(file_path.toUtf8());
    success = true;
#elif defined(QT_DBUS_LIB)
    // First, try the FileManager1 DBus interface's "ShowItems" method.
    // https://www.freedesktop.org/wiki/Specifications/file-manager-interface/
    QDBusMessage message = QDBusMessage::createMethodCall(QLatin1String("org.freedesktop.FileManager1"),
                                                          QLatin1String("/org/freedesktop/FileManager1"),
                                                          QLatin1String("org.freedesktop.FileManager1"),
                                                          QLatin1String("ShowItems"));
    QStringList uris(QUrl::fromLocalFile(file_path).toString());
    message << uris << QString();

    message = QDBusConnection::sessionBus().call(message);
    success = message.type() == QDBusMessage::ReplyMessage;

    // If that failed, perhaps we are sandboxed.  Try using Portal Services.
    // https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.OpenURI.html
    if (!success) {
        const int flags =
#ifdef O_PATH
            O_CLOEXEC | O_PATH; /* Get an fd, but refrain from opening the file for I/O. */
#else
            O_CLOEXEC | O_RDONLY;
#endif

        const int fd = ws_open(QFile::encodeName(file_path), flags, 0000);
        if (fd != -1) {
            QDBusUnixFileDescriptor descriptor;
            descriptor.giveFileDescriptor(fd);
            QDBusMessage message = QDBusMessage::createMethodCall(QLatin1String("org.freedesktop.portal.Desktop"),
                                                                  QLatin1String("/org/freedesktop/portal/desktop"),
                                                                  QLatin1String("org.freedesktop.portal.OpenURI"),
                                                                  QLatin1String("OpenDirectory"));
            message << QString() << QVariant::fromValue(descriptor) << QVariantMap();

            message = QDBusConnection::sessionBus().call(message);
            success = message.type() == QDBusMessage::ReplyMessage;
            ws_close(fd);
        }
    }
#else
    // Any other possibilities to highlight the file before falling back to showing the folder?
#endif
    if (!success) {
        QFileInfo file_info(file_path);
        QDesktopServices::openUrl(QUrl::fromLocalFile(file_info.dir().absolutePath()));
    }
}

bool desktop_open_folder(const QString &dir_path, QWidget *parent)
{
    if (dir_path.isEmpty())
        return false;

    if (!QDir(dir_path).exists()) {
        if (QMessageBox::question(parent, QObject::tr("The directory does not exist"),
                                  QObject::tr("Should the directory %1 be created?").arg(dir_path))
                != QMessageBox::Yes)
            return false;
        if (!QDir().mkpath(dir_path)) {
            QMessageBox::warning(parent, QObject::tr("The directory could not be created"),
                                 QObject::tr("The directory %1 could not be created.").arg(dir_path));
            return false;
        }
    }
    const QUrl url = QUrl::fromLocalFile(dir_path);
    return url.isValid() && QDesktopServices::openUrl(url);
}

bool rect_on_screen(const QRect &rect)
{
    foreach (QScreen *screen, qApp->screens()) {
        if (screen->availableGeometry().contains(rect)) {
            return true;
        }
    }

    return false;
}

QVector<rtpstream_id_t *>qvector_rtpstream_ids_copy(QVector<rtpstream_id_t *> stream_ids)
{
    QVector<rtpstream_id_t *>new_ids;

    foreach(rtpstream_id_t *id, stream_ids) {
        rtpstream_id_t *new_id = g_new0(rtpstream_id_t, 1);
        rtpstream_id_copy(id, new_id);
        new_ids << new_id;
    }

    return new_ids;
}

void qvector_rtpstream_ids_free(QVector<rtpstream_id_t *> stream_ids)
{
    foreach(rtpstream_id_t *id, stream_ids) {
        rtpstream_id_free(id);
    }
}

QString make_filter_based_on_rtpstream_id(QVector<rtpstream_id_t *> stream_ids)
{
    QStringList stream_filters;
    QString filter;

    foreach(rtpstream_id_t *id, stream_ids) {
        QString ip_proto = id->src_addr.type == AT_IPv6 ? "ipv6" : "ip";
        stream_filters << QStringLiteral("(%1.src==%2 && udp.srcport==%3 && %1.dst==%4 && udp.dstport==%5 && rtp.ssrc==0x%6)")
                         .arg(ip_proto) // %1
                         .arg(address_to_qstring(&id->src_addr)) // %2
                         .arg(id->src_port) // %3
                         .arg(address_to_qstring(&id->dst_addr)) // %4
                         .arg(id->dst_port) // %5
                         .arg(id->ssrc, 0, 16);
    }
    if (stream_filters.length() > 0) {
        filter = stream_filters.join(" || ");
    }

    return filter;
}

QString openDialogInitialDir()
{
    QString result;

    result = QString(get_open_dialog_initial_dir());
    QDir ld(result);
    if (ld.exists())
        return result;

    return QString();
}

void storeLastDir(QString dir)
{
    /* XXX - printable? */
    if (dir.length() > 0)
        set_last_open_dir(qUtf8Printable(dir));
}

bool filePathsMatch(const QString &path1, const QString &path2)
{
    QFileInfo fi1(path1);
    QFileInfo fi2(path2);

    if (fi1.exists() && fi2.exists()) {
        return fi1 == fi2;
    }

    QString abs1 = fi1.absoluteFilePath();
    QString abs2 = fi2.absoluteFilePath();

#if defined(Q_OS_WIN)
    return abs1.compare(abs2, Qt::CaseInsensitive) == 0;
#endif

    Qt::CaseSensitivity cs = Qt::CaseSensitive;

#ifdef _PC_CASE_SENSITIVE
    // Determine case sensitivity from the actual filesystem.
    // Try the paths themselves first, then their parent directories.
    // Default to case-insensitive since platforms that define
    // _PC_CASE_SENSITIVE (macOS, FreeBSD) are typically
    // case-insensitive by default (APFS, HFS+).
    QString probe;
    if (fi1.exists())
        probe = abs1;
    else if (fi2.exists())
        probe = abs2;
    else if (QFileInfo(fi1.absolutePath()).exists())
        probe = fi1.absolutePath();
    else if (QFileInfo(fi2.absolutePath()).exists())
        probe = fi2.absolutePath();

    if (probe.isEmpty()) {
        cs = Qt::CaseInsensitive;
    } else {
        auto ret = pathconf(probe.toUtf8().constData(), _PC_CASE_SENSITIVE);
        if (ret != 1)
            cs = Qt::CaseInsensitive;
    }
#endif

    return abs1.compare(abs2, cs) == 0;
}

QString tempPath()
{
#ifdef HAVE_LIBPCAP
    /* One place decides this, so the C and Qt sides cannot disagree. */
    return QString(capture_opts_get_temp_dir(&global_capture_opts));
#else
    return QDir::tempPath();
#endif
}
