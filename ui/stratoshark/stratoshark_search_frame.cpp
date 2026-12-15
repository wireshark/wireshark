/* stratoshark_search_frame.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "stratoshark_search_frame.h"
#include "search_frame.h"

#include <QAction>

StratosharkSearchFrame::StratosharkSearchFrame(QWidget *parent) :
    SearchFrame(parent)
{
    retranslateSearchIn();
    updateWidgets();
}

StratosharkSearchFrame::~StratosharkSearchFrame()
{
}

void StratosharkSearchFrame::changeEvent(QEvent *event)
{
    SearchFrame::changeEvent(event);
    if (event && event->type() == QEvent::LanguageChange) {
        retranslateSearchIn();
    }
}

void StratosharkSearchFrame::retranslateSearchIn()
{
    const QList<QAction *> search_in = searchInActions();
    search_in[0]->setText(tr("Event List"));
    search_in[0]->setToolTip(tr("Search the Info column of the event list (summary pane)."));
    search_in[1]->setText(tr("Event Details"));
    search_in[1]->setToolTip(tr("Search the decoded event display labels (tree view pane)."));
    search_in[2]->setText(tr("Event Bytes"));
    search_in[2]->setToolTip(tr("Search the ASCII-converted event data (hex view pane)."));
    setInPacketText(tr("Find in selected Event"), tr("Search the selected event details tree."));
    updateMenuButtons();
}

QString StratosharkSearchFrame::searchInDescription() const
{
    return tr("Search the Info column of the event list (summary pane), decoded event "
              "display labels (tree view pane) or the ASCII-converted event data (hex view pane).");
}
