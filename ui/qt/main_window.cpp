/* main_window.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include "ui/preference_utils.h"

#include "main_window.h"

#include "file.h"

#include "epan/dfilter/dfilter-translator.h"

#include <app/application_flavor.h>
#include <wsutil/filesystem.h>
#include <wsutil/version_info.h>
#include "wsutil/file_util.h"

#include <ui/commandline.h>
#include <ui/qt/utils/software_update.h>

#include <QAction>
#include <QClipboard>
#include <QFileInfo>
#include <QMenu>
#include <glib.h>

#include "distribution_dialog.h"
#include "funnel_statistics.h"
#include "main_application.h"
#include "manager/interface_list_manager.h"
#include "manager/interface_statistics.h"
#include "packet_list.h"
#include "utils/profile_switcher.h"
#include "utils/qt_ui_utils.h"
#include "utils/workspace_state.h"
#include "widgets/display_filter_entry.h"

#ifdef Q_OS_MACOS
#include <ui/macosx/cocoa_bridge.h>
#endif

// Packet Menu actions
static QList<QAction *> dynamic_packet_menu_actions;

MainWindow::MainWindow(QWidget *parent) :
    QMainWindow(parent),
    main_stack_(nullptr),
    welcome_page_(nullptr),
    cur_layout_(QVector<unsigned>()),
    packet_list_(nullptr),
    packet_list_pane_(nullptr),
    proto_tree_(nullptr),
    data_source_tab_(nullptr),
    packet_diagram_(nullptr),
    df_combo_box_(nullptr),
    main_status_bar_(nullptr),
    profile_switcher_(new ProfileSwitcher(this)),
    interface_list_manager_(new InterfaceListManager(this)),
    use_capturing_title_(false),
    recent_captures_menu_(nullptr),
    no_recent_files_action_(nullptr)
#if defined(Q_OS_MACOS)
    , dock_menu_(nullptr)
#endif
{
    findTextCodecs();

    if (SoftwareUpdate::plattformSupported()) {
        connect(SoftwareUpdate::instance(), &SoftwareUpdate::appShutdownRequested, this, [this](ShutdownEvent* shutdownEvent) {
            // tryClosingCaptureFile doesn't use this string because we aren't
            // going to launch another dialog, but maybe we'll change that.
            QString before_what(tr(" before updating"));
            if (tryClosingCaptureFile(before_what, Update)) {
                // The dumpcap -S process behind the interface sparklines holds
                // its own "Wireshark is running" mutex, and the installer
                // can't replace dumpcap.exe while it runs.
                if (interface_list_manager_ && interface_list_manager_->statistics()) {
                    interface_list_manager_->statistics()->stopForShutdown();
                }
                #ifdef _WIN32
                    close_app_running_mutex();
                #endif
                shutdownEvent->accept();
            } else {
                shutdownEvent->reject(tr("Please close the current file before updating."));
            }
        }, Qt::BlockingQueuedConnection);
    }

    // Tell the interface manager when a capture is active; it propagates that to
    // the statistics it owns (pause sampling) and defers rescans accordingly.
    connect(mainApp, &MainApplication::captureActive, this, [this](int active) {
        interface_list_manager_->setCaptureActive(active > 0);
    });
}

MainWindow::~MainWindow()
{
    clearAddedPacketMenus();
}

InterfaceListManager *MainWindow::interfaceListManager() const
{
    return interface_list_manager_;
}

void MainWindow::findTextCodecs() {
    static const struct {
        char category;      /* sort group: A=Unicode, B=ISO-8859, C=Windows,
                               D=IBM/DOS, E=CJK, F=Cyrillic, G=Other */
        const char *name;   /* iconv encoding name */
    } encodings[] = {
        /* Unicode */
        { 'A', "UTF-7" },
        { 'A', "UTF-16" },
        { 'A', "UTF-16BE" },
        { 'A', "UTF-16LE" },
        { 'A', "UTF-32" },
        { 'A', "UTF-32BE" },
        { 'A', "UTF-32LE" },
        /* ISO-8859 */
        { 'B', "ISO-8859-1" },         /* Western European */
        { 'B', "ISO-8859-2" },         /* Central European */
        { 'B', "ISO-8859-3" },         /* South European (Turkish, Maltese, Esperanto) */
        { 'B', "ISO-8859-4" },         /* North European (Baltic) */
        { 'B', "ISO-8859-5" },         /* Cyrillic */
        { 'B', "ISO-8859-6" },         /* Arabic */
        { 'B', "ISO-8859-7" },         /* Greek */
        { 'B', "ISO-8859-8" },         /* Hebrew */
        { 'B', "ISO-8859-9" },         /* Turkish */
        { 'B', "ISO-8859-10" },        /* Nordic */
        { 'B', "ISO-8859-11" },        /* Thai */
        { 'B', "ISO-8859-13" },        /* Baltic */
        { 'B', "ISO-8859-14" },        /* Celtic */
        { 'B', "ISO-8859-15" },        /* Western European (with Euro sign) */
        { 'B', "ISO-8859-16" },        /* South-Eastern European (Romanian) */
        /* Windows codepages */
        { 'C', "WINDOWS-874" },        /* Thai */
        { 'C', "WINDOWS-1250" },       /* Central European */
        { 'C', "WINDOWS-1251" },       /* Cyrillic */
        { 'C', "WINDOWS-1252" },       /* Western European */
        { 'C', "WINDOWS-1253" },       /* Greek */
        { 'C', "WINDOWS-1254" },       /* Turkish */
        { 'C', "WINDOWS-1255" },       /* Hebrew */
        { 'C', "WINDOWS-1256" },       /* Arabic */
        { 'C', "WINDOWS-1257" },       /* Baltic */
        { 'C', "WINDOWS-1258" },       /* Vietnamese */
        /* IBM/DOS codepages */
        { 'D', "IBM437" },             /* US English */
        { 'D', "IBM775" },             /* Baltic */
        { 'D', "IBM850" },             /* Western European */
        { 'D', "IBM852" },             /* Central European */
        { 'D', "IBM855" },             /* Cyrillic */
        { 'D', "IBM857" },             /* Turkish */
        { 'D', "IBM858" },             /* Western European (with Euro sign) */
        { 'D', "IBM860" },             /* Portuguese */
        { 'D', "IBM861" },             /* Icelandic */
        { 'D', "IBM862" },             /* Hebrew */
        { 'D', "IBM863" },             /* Canadian French */
        { 'D', "IBM864" },             /* Arabic */
        { 'D', "IBM865" },             /* Nordic */
        { 'D', "IBM866" },             /* Russian */
        { 'D', "IBM869" },             /* Greek */
        /* CJK */
        { 'E', "BIG5" },              /* Traditional Chinese (Taiwan) */
        { 'E', "BIG5-HKSCS" },        /* Traditional Chinese (Hong Kong) */
        { 'E', "EUC-JP" },            /* Japanese (Unix) */
        { 'E', "EUC-JISX0213" },      /* Japanese (extended) */
        { 'E', "EUC-KR" },            /* Korean */
        { 'E', "EUC-TW" },            /* Traditional Chinese (Unix) */
        { 'E', "GB2312" },            /* Simplified Chinese (legacy) */
        { 'E', "GB18030" },           /* Chinese (modern standard) */
        { 'E', "GBK" },               /* Simplified Chinese (Windows) */
        { 'E', "ISO-2022-JP" },       /* Japanese (email) */
        { 'E', "SHIFT_JIS" },         /* Japanese (Windows/DOS) */
        { 'E', "SHIFT_JISX0213" },    /* Japanese (extended Shift-JIS) */
        { 'E', "WINDOWS-31J" },       /* Japanese (Microsoft variant) */
        /* Cyrillic */
        { 'F', "KOI8-R" },            /* Russian */
        { 'F', "KOI8-RU" },           /* Belarusian/Ukrainian */
        { 'F', "KOI8-T" },            /* Tajik */
        { 'F', "KOI8-U" },            /* Ukrainian */
        /* Other */
        { 'G', "ARMSCII-8" },         /* Armenian */
        { 'G', "GEORGIAN-ACADEMY" },  /* Georgian */
        { 'G', "GEORGIAN-PS" },       /* Georgian (Parliament) */
        { 'G', "MACINTOSH" },         /* Western European (Mac) */
        { 'G', "MAC-CENTRALEUROPE" }, /* Central European (Mac) */
        { 'G', "MAC-CYRILLIC" },      /* Cyrillic (Mac) */
        { 'G', "TCVN-5712" },         /* Vietnamese */
        { 'G', "TIS-620" },           /* Thai */
        { 'G', "VISCII" },            /* Vietnamese */
    };

    for (size_t i = 0; i < G_N_ELEMENTS(encodings); i++) {
        GIConv cd = g_iconv_open("UTF-8", encodings[i].name);
        if (cd == (GIConv)-1)
            continue;
        g_iconv_close(cd);
        QString key = QString(QChar(encodings[i].category)) +
                      QString::fromUtf8(encodings[i].name);
        text_codec_map_.insert(key, encodings[i].name);
    }
}

bool MainWindow::hasSelection()
{
    if (packet_list_)
        return packet_list_->multiSelectActive();
    return false;
}

/*
 * As hasSelection() is not looking for one single packet
 * selection, but at least 2, this method returns true in
 * this specific case.
 */
bool MainWindow::hasUniqueSelection()
{
    if (packet_list_)
        return packet_list_->uniqueSelectActive();
    return false;
}

QList<int> MainWindow::selectedRows(bool useFrameNum)
{
    if (packet_list_)
        return packet_list_->selectedRows(useFrameNum);
    return QList<int>();
}

QList<frame_data *> MainWindow::selectedFrames()
{
    if (packet_list_)
        return packet_list_->selectedFrames();
    return QList<frame_data *>();
}

void MainWindow::insertColumn(QString name, QString abbrev, int pos)
{
    int colnr = 0;
    if (name.length() > 0 && abbrev.length() > 0)
    {
        colnr = column_prefs_add_custom(COL_CUSTOM, name.toStdString().c_str(), abbrev.toStdString().c_str(), pos);
        packet_list_->columnsChanged();
        packet_list_->resizeColumnToContents(colnr);
        prefs_main_write();
    }
}

void MainWindow::gotoFrame(int packet_num)
{
    if (packet_num > 0) {
        packet_list_->goToPacket(packet_num);
    }
}

QString MainWindow::getFilter()
{
    return df_combo_box_->text();
}

MainStatusBar *MainWindow::statusBar()
{
    return main_status_bar_;
}

void MainWindow::setDisplayFilter(QString filter, FilterAction::Action action, FilterAction::ActionType filterType)
{
    emit filterAction(filter, action, filterType);
}

void MainWindow::showDistributionDialog(const QString &fields)
{
    DistributionDialog *dis_dialog = new DistributionDialog(*this, capture_file_, fields);
    dis_dialog->show();
    connect(dis_dialog, &DistributionDialog::filterAction, this, &MainWindow::filterAction);
    connect(dis_dialog, &DistributionDialog::showIOGraph, this, &MainWindow::showIOGraphDialogForFilters);
}

void MainWindow::statCommandDistribution(const char *arg, void *)
{
    showDistributionDialog(QString::fromUtf8(arg));
}

void MainWindow::filterPackets(QString filter, bool)
{
    // Ignore the force parameter. We could add a new action type, and make
    // the main DisplayFilterEntry check. (Note a filter can have the same text
    // but compile differently if field references, macros, etc. have changed.)
    emit filterAction(filter, FilterAction::ActionApply, FilterAction::ActionTypePlain);
}

/*
 * Used for registering custom packet menus
 *
 * @param funnel_action a custom packet menu action
 */
void MainWindow::appendPacketMenu(FunnelAction* funnel_action)
{
    dynamic_packet_menu_actions.append(funnel_action);
    connect(funnel_action, &FunnelAction::triggered, funnel_action, &FunnelAction::triggerPacketCallback);
}

/*
 * Returns the list of registered packet menu actions
 *
 * After ensuring that all stored custom packet menu actions
 * are registered with the Wireshark GUI, it returns them as a list
 * so that they can potentially be displayed to a user.
 *
 * @return the list of registered packet menu actions
 */
QList<QAction *> MainWindow::getPacketMenuActions()
{
    if (funnel_statistics_packet_menus_modified()) {
        // If the packet menus were modified, we need to clear the already
        // loaded packet menus to avoid duplicates
        this->clearAddedPacketMenus();
        funnel_statistics_load_packet_menus();
    }
    return dynamic_packet_menu_actions;
}

/*
 * Clears the list of registered packet menu actions
 *
 * Clears the list of registered packet menu actions
 * and frees all associated memory.
 */
void MainWindow::clearAddedPacketMenus()
{
    for( int i=0; i<dynamic_packet_menu_actions.count(); ++i )
    {
        delete dynamic_packet_menu_actions[i];
    }
    dynamic_packet_menu_actions.clear();
}


/*
 * Adds the custom packet menus to the supplied QMenu
 *
 * This method takes in QMenu and the selected packet's data
 * and adds all applicable custom packet menus to it.
 *
 * @param ctx_menu The menu to add the packet menu entries to
 * @param finfo_array The data in the selected packet
 * @return true if a packet menu was added to the ctx_menu
 */
bool MainWindow::addPacketMenus(QMenu * ctx_menu, GPtrArray *finfo_array)
{
    bool insertedPacketMenu = false;
    QList<QAction *> myPacketMenuActions = this->getPacketMenuActions();
    if (myPacketMenuActions.isEmpty()) {
        return insertedPacketMenu;
    }

    // Build a set of fields present for efficient lookups
    QSet<QString> fieldsPresent = QSet<QString>();
    for (unsigned fieldInfoIndex = 0; fieldInfoIndex < finfo_array->len; fieldInfoIndex++) {
        field_info *fi = (field_info *)g_ptr_array_index (finfo_array, fieldInfoIndex);
        fieldsPresent.insert(QString(fi->hfinfo->abbrev));
    }

    // Place actions in the relevant (sub)menu
    // The 'root' menu is the ctx_menu, so map NULL to that
    QHash<QString, QMenu *> menuTextToMenus;
    menuTextToMenus.insert(NULL, ctx_menu);
    foreach (QAction * action, myPacketMenuActions) {
        if (! qobject_cast<FunnelAction *>(action)) {
            continue;
        }
        FunnelAction * packetAction = qobject_cast<FunnelAction *>(action);

        // Only display a menu if all required fields are present
        if (!fieldsPresent.contains(packetAction->getPacketRequiredFields())) {
            continue;
        }

        packetAction->setPacketData(finfo_array);
        packetAction->addToMenu(ctx_menu, menuTextToMenus);
        insertedPacketMenu = true;
    }
    return insertedPacketMenu;
}

const char *MainWindow::translator_ = "translator";
const char *MainWindow::translated_filter_ = "translated filter";

void MainWindow::addDisplayFilterTranslationActions(QMenu *copy_menu) {
    if (!copy_menu) {
        return;
    }

    char **df_translators = get_dfilter_translator_list();

    if (df_translators == NULL || df_translators[0] == NULL) {
        g_free(df_translators);
        return;
    }

    copy_menu->addSeparator();

    for (size_t idx = 0; df_translators[idx]; idx++) {
        QString translator = df_translators[idx];
        QString action_text;
        if (idx == 0) {
            action_text = tr("Display filter as %1").arg(translator);
        } else {
            action_text = tr("…as %1").arg(translator);
        }
        QAction *xlate_action = copy_menu->addAction(action_text);
        xlate_action->setProperty(translator_, QVariant::fromValue(translator));
        xlate_action->setEnabled(false);
        connect(xlate_action, &QAction::triggered, this, &MainWindow::copyDisplayFilterTranslation);
        df_translate_actions_ += xlate_action;
    }

    g_free(df_translators);
}

void MainWindow::updateDisplayFilterTranslationActions(const QString &df_text)
{
    for (QAction *xlate_action : df_translate_actions_) {
        bool enable = false;
        QString translated_filter;
        if (!df_text.isEmpty()) {
            QString translator = xlate_action->property(translator_).toString();
            translated_filter = gchar_free_to_qstring((char *)translate_dfilter(qUtf8Printable(translator),
                                                                                 qUtf8Printable(df_text)));
            if (!translated_filter.isEmpty()) {
                enable = true;
            }
        }
        xlate_action->setEnabled(enable);
        xlate_action->setProperty(translated_filter_, QVariant::fromValue(translated_filter));
    }
}

void MainWindow::copyDisplayFilterTranslation()
{
    QAction *xlate_action = qobject_cast<QAction *>(sender());
    if (!xlate_action) {
        return;
    }

    QString translated_filter = xlate_action->property(translated_filter_).toString();
    mainApp->clipboard()->setText(translated_filter);
}

QString MainWindow::replaceWindowTitleVariables(QString title)
{
    title.replace("%P", get_profile_name());
    title.replace("%V", application_get_vcs_version_info());

#ifdef HAVE_LIBPCAP
    char* capture_comment = commandline_get_first_capture_comment();
    if (capture_comment) {
        // Use the first capture comment from command line.
        title.replace("%C", capture_comment);
    } else {
        // No capture comment.
        title.remove("%C");
    }
#else
    title.remove("%C");
#endif

    if (title.contains("%F")) {
        // %F is file path of the capture file.
        if (capture_file_.capFile()) {
            // get_dirname() will overwrite the argument so make a copy first
            char *filename = g_strdup(capture_file_.capFile()->filename);
            QString file(get_dirname(filename));
            g_free(filename);
#ifndef _WIN32
            // Substitute HOME with ~
            QString homedir(g_getenv("HOME"));
            if (!homedir.isEmpty()) {
                homedir.remove(QRegularExpression("[/]+$"));
                file.replace(homedir, "~");
            }
#endif
            title.replace("%F", file);
        } else {
            // No file loaded, no folder name
            title.remove("%F");
        }
    }

    if (title.contains("%S")) {
        // %S is a conditional separator (" - ") that only shows when surrounded by variables
        // with values or static text. Remove repeating, leading and trailing separators.
        title.replace(QRegularExpression("(%S)+"), "%S");
        title.remove(QRegularExpression("^%S|%S$"));
#ifdef __APPLE__
        // On macOS we separate with a unicode em dash
        title.replace("%S", " " UTF8_EM_DASH " ");
#else
        title.replace("%S", " - ");
#endif
    }

    return title;
}

void MainWindow::setMainWindowTitle(QString title)
{
    if (title.isEmpty()) {
        if (application_flavor_is_wireshark()) {
            title = tr("The Wireshark Network Analyzer");
        } else {
            title = tr("The Stratoshark System Call and Log Analyzer");
        }
    }

    if (prefs.gui_prepend_window_title && prefs.gui_prepend_window_title[0]) {
        QString custom_title = replaceWindowTitleVariables(prefs.gui_prepend_window_title);
        if (custom_title.length() > 0) {
            title.prepend(QStringLiteral("[%1] ").arg(custom_title));
        }
    }

    if (prefs.gui_window_title && prefs.gui_window_title[0]) {
        QString custom_title = replaceWindowTitleVariables(prefs.gui_window_title);
        if (custom_title.length() > 0) {
#ifdef __APPLE__
            // On macOS we separate the titles with a unicode em dash
            title.append(QStringLiteral(" %1 %2").arg(UTF8_EM_DASH, custom_title));
#else
            title.append(QStringLiteral(" [%1]").arg(custom_title));
#endif
        }
    }

    setWindowTitle(title);
    setWindowFilePath(NULL);
}

void MainWindow::setTitlebarForCaptureInProgress()
{
    use_capturing_title_ = true;
    updateTitlebar();
}

void MainWindow::updateTitlebar()
{
    if (use_capturing_title_ && capture_file_.capFile()) {
        setMainWindowTitle(tr("Capturing from %1").arg(cf_get_tempfile_source(capture_file_.capFile())));
    } else if (capture_file_.capFile() && capture_file_.capFile()->filename) {
        setMainWindowTitle(QStringLiteral("[*]%1").arg(capture_file_.fileDisplayName()));
        //
        // XXX - on non-Mac platforms, put in the application
        // name?  Or do so only for temporary files?
        //
        if (!capture_file_.capFile()->is_tempfile) {
            //
            // Set the file path; that way, for macOS, it'll set the
            // "proxy icon".
            //
            setWindowFilePath(capture_file_.filePath());
        }
        setWindowModified(cf_has_unsaved_data(capture_file_.capFile()));
    } else {
        /* We have no capture file. */
        setMainWindowTitle();
    }
}

void MainWindow::setIconForCaptureInProgress(bool capture_in_progress)
{
#ifdef Q_OS_MACOS
    CocoaBridge::setCaptureIcon(capture_in_progress);
#else
    const QIcon &icon = capture_in_progress ? mainApp->captureIcon() : mainApp->normalIcon();
    mainApp->setWindowIcon(icon);
    QMainWindow::setWindowIcon(icon);
#endif
}

/**
 * Populate the recent captures menu with files from WorkspaceState.
 * Calls openRecentCaptureFile() (pure virtual) when user selects a file.
 */
void MainWindow::populateRecentCapturesMenu()
{
    if (!recent_captures_menu_) {
        return;
    }
    recent_captures_menu_->clear();

#if defined(Q_OS_MACOS)
    if (dock_menu_) {
        dock_menu_->clear();
    }
#endif

    const QList<RecentFileInfo>& recentFiles = WorkspaceState::instance()->recentCaptureFiles();

#if defined(Q_OS_MACOS)
    int shortcut = Qt::Key_0;
#endif

    int rFSize = static_cast<int>(recentFiles.size());
    for (int i = rFSize - 1; i >= 0; i--) {
        const RecentFileInfo& rfi = recentFiles.at(i);
        QString filename = rfi.filename;

        // Add the new item
        QAction *ra = new QAction(recent_captures_menu_);
        ra->setText(filename);
        ra->setEnabled(rfi.accessible);
        recent_captures_menu_->insertAction(NULL, ra);

#if defined(Q_OS_MACOS)
        if (shortcut <= Qt::Key_9) {
            ra->setShortcut(Qt::META | (Qt::Key)shortcut);
            shortcut++;
        }
#endif

        if (rfi.accessible) {
            connect(ra, &QAction::triggered, this, [this, filename]() {
                openRecentCaptureFile(filename);
            });
        }

#if defined(Q_OS_MACOS)
        if (dock_menu_) {
            QAction *rda = new QAction(dock_menu_);
            QFileInfo fi(filename);
            rda->setText(fi.fileName());
            dock_menu_->insertAction(NULL, rda);

            connect(rda, &QAction::triggered, this, [this, filename]() {
                openRecentCaptureFile(filename);
            });
        }
#endif

        if (recent_captures_menu_->actions().count() == static_cast<qsizetype>(prefs.gui_recent_files_count_max)) {
            break;
        }
    }

    if (recent_captures_menu_->actions().count() > 0) {
        // Separator + "Clear"
        recent_captures_menu_->insertSeparator(NULL);
        QAction *ra = new QAction(recent_captures_menu_);
        ra->setObjectName("clearRecentCapturesAction");
        ra->setText(tr("Clear Menu"));
        recent_captures_menu_->insertAction(NULL, ra);
        connect(ra, &QAction::triggered, this, []() {
            WorkspaceState::instance()->clearRecentCaptureFiles();
        });
    } else {
        if (no_recent_files_action_) {
            recent_captures_menu_->addAction(no_recent_files_action_);
        }
    }
}

void MainWindow::retranslateUiElements()
{
    if (recent_captures_menu_) {
        const QList<RecentFileInfo>& recentFiles = WorkspaceState::instance()->recentCaptureFiles();
        QAction *action = recent_captures_menu_->findChild<QAction*>("clearRecentCapturesAction");
        if (recentFiles.size() > 0 && action) {
            action->setText(tr("Clear Menu"));
        }
    }
}
