/* stratoshark_application.cpp
 *
 * Stratoshark - System call and event log analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <QString>

#include "app/application_flavor.h"
#include "stratoshark_application.h"

StratosharkApplication *ssApp;

StratosharkApplication::StratosharkApplication(int &argc, char **argv) :
    MainApplication(argc, argv)
{
    ssApp = this;
#ifndef Q_OS_MACOS
    Q_INIT_RESOURCE(ssicon);
#endif
    setApplicationName("Stratoshark");
    // On some platforms, such as Windows, macOS and other Apple OSes,
    // Android, and HarmonyOS, this may already have been set. If not,
    // set it.
    if (applicationVersion().isEmpty())
        setApplicationVersion(application_get_vcs_version_info_short());
}

StratosharkApplication::~StratosharkApplication()
{
    ssApp = NULL;
}

void StratosharkApplication::initializeIcons()
{
    // Do this as late as possible in order to allow time for
    // MimeDatabaseInitThread to do its work.
#ifndef Q_OS_MACOS
    QList<int> icon_sizes = QList<int>() << 256 << 64 << 48 << 32 << 24 << 16;
    foreach (int icon_size, icon_sizes) {
        QString icon_path = QStringLiteral(":/ssicon/ssicon%1.png").arg(icon_size);
        normal_icon_.addFile(icon_path);
        icon_path = QStringLiteral(":/ssicon/ssiconcap%1.png").arg(icon_size);
        capture_icon_.addFile(icon_path);
    }
#endif
}
