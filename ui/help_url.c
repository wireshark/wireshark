/* help_url.c
 *
 * Some content from gtk/help_dlg.c by Laurent Deniel <laurent.deniel@free.fr>
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 2000 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <string.h>

#include <glib.h>

#include "help_url.h"
#include "urls.h"
#include "wsutil/filesystem.h"
#include <wsutil/ws_assert.h>
#include <app/application_flavor.h>

// To do:
// - Automatically generate part or all of this, e.g. by parsing
//   the DocBook XML or the chunked HTML.

/*
 * Open the help dialog and show a specific HTML help page.
 */
char *
user_guide_url(const char *page) {
    GString *url = g_string_new("");

#if defined(_WIN32)
    /*
     * The User's Guide is in a directory named "Wireshark User's Guide" in
     * the program directory.
     */

    GString *ug_dir = g_string_new("");
    g_string_printf(ug_dir, "%s\\Wireshark User's Guide", get_datafile_dir(application_configuration_environment_prefix()));
    if (g_file_test(ug_dir->str, G_FILE_TEST_IS_DIR)) {
        g_string_printf(url, "file:///%s/%s", ug_dir->str, page);
    }
    g_string_free(ug_dir, TRUE);
#else
    char *path = g_build_filename(get_doc_dir(application_configuration_environment_prefix()), "wsug_html_chunked", page, NULL);
    if (g_file_test(path, G_FILE_TEST_IS_REGULAR)) {
        /* try to open the HTML page from the filesystem */
        g_string_printf(url, "file://%s", path);
    }
    g_free(path);
    path = NULL;
#endif /* _WIN32 */


    /* Fall back to wireshark.org. */
    if (url->len == 0) {
        g_string_printf(url, WS_DOCS_URL "wsug_html_chunked/%s", page);
    }
    return g_string_free(url, FALSE);
}

char *
topic_action_url(topic_action_e action)
{
    char *url;

    switch(action) {
    /* pages online at www.wireshark.org */
    case(ONLINEPAGE_WIRESHARK_HOME):
        url = g_strdup(WS_HOME_PAGE_URL);
        break;
    case(ONLINEPAGE_WIRESHARK_WIKI):
        url = g_strdup(WS_WIKI_HOME_URL);
        break;
    case(ONLINEPAGE_WIRESHARK_DOWNLOAD):
        url = g_strdup(WS_DOWNLOAD_URL);
        break;
    case(ONLINEPAGE_DOCS):
        url = g_strdup(WS_DOCS_URL);
        break;
    case(ONLINEPAGE_USERGUIDE):
        url = g_strdup(WS_DOCS_URL "wsug_html_chunked/");
        break;
    case(ONLINEPAGE_FAQ):
        url = g_strdup(WS_FAQ_URL);
        break;
    case(ONLINEPAGE_DISCORD):
        url = g_strdup(WS_DISCORD_URL);
        break;
    case(ONLINEPAGE_SAMPLE_FILES):
        url = g_strdup(WS_WIKI_URL("SampleCaptures"));
        break;
    case(ONLINEPAGE_CAPTURE_SETUP):
        url = g_strdup(WS_WIKI_URL("CaptureSetup"));
        break;
    case(ONLINEPAGE_NETWORK_MEDIA):
        url = g_strdup(WS_WIKI_URL("CaptureSetup/NetworkMedia"));
        break;
    case(ONLINEPAGE_SAMPLE_CAPTURES):
        url = g_strdup(WS_WIKI_URL("SampleCaptures"));
        break;
    case(ONLINEPAGE_SECURITY):
        url = g_strdup(WS_WIKI_URL("Security"));
        break;
    case(ONLINEPAGE_DFILTER_REF):
        url = g_strdup(WS_DOCS_URL "dfref/");
        break;

    /* pages online at stratoshark.org */
    case(ONLINEPAGE_STRATOSHARK_HOME):
        url = g_strdup(SS_HOME_PAGE_URL);
        break;
    case(ONLINEPAGE_STRATOSHARK_WIKI):
        url = g_strdup(SS_WIKI_HOME_URL);
        break;
    case(ONLINEPAGE_STRATOSHARK_DOWNLOAD):
        url = g_strdup(SS_DOWNLOAD_URL);
        break;

    /* local manual pages */
    case(LOCALPAGE_MAN_WIRESHARK):
        url = doc_file_url("wireshark.html", application_configuration_environment_prefix());
        break;
    case(LOCALPAGE_MAN_STRATOSHARK):
        url = doc_file_url("stratoshark.html", application_configuration_environment_prefix());
        break;
    case(LOCALPAGE_MAN_WIRESHARK_FILTER):
        url = doc_file_url("wireshark-filter.html", application_configuration_environment_prefix());
        break;
    case(LOCALPAGE_MAN_CAPINFOS):
        url = doc_file_url("capinfos.html", application_configuration_environment_prefix());
        break;
    case(LOCALPAGE_MAN_DUMPCAP):
        url = doc_file_url("dumpcap.html", application_configuration_environment_prefix());
        break;
    case(LOCALPAGE_MAN_EDITCAP):
        url = doc_file_url("editcap.html", application_configuration_environment_prefix());
        break;
    case(LOCALPAGE_MAN_MERGECAP):
        url = doc_file_url("mergecap.html", application_configuration_environment_prefix());
        break;
    case(LOCALPAGE_MAN_RAWSHARK):
        url = doc_file_url("rawshark.html", application_configuration_environment_prefix());
        break;
    case(LOCALPAGE_MAN_REORDERCAP):
        url = doc_file_url("reordercap.html", application_configuration_environment_prefix());
        break;
    case(LOCALPAGE_MAN_TEXT2PCAP):
        url = doc_file_url("text2pcap.html", application_configuration_environment_prefix());
        break;
    case(LOCALPAGE_MAN_TSHARK):
        url = doc_file_url("tshark.html", application_configuration_environment_prefix());
        break;

    /* Release Notes */
    case(LOCALPAGE_WIRESHARK_RELEASE_NOTES):
        url = doc_file_url("Wireshark Release Notes.html", application_configuration_environment_prefix());
        break;
    case(LOCALPAGE_STRATOSHARK_RELEASE_NOTES):
        url = doc_file_url("Stratoshark Release Notes.html", application_configuration_environment_prefix());
        break;

    /* local help pages (User's Guide) */
    case(HELP_CONTENT):
        url = user_guide_url( "index.html");
        break;
    case(HELP_CAPTURE_OPTIONS):
        url = user_guide_url("ChCapCaptureOptions.html");
        break;
    case(HELP_CAPTURE_FILTERS_DIALOG):
        url = user_guide_url("ChWorkDefineFilterSection.html");
        break;
    case(HELP_DISPLAY_FILTERS_DIALOG):
        url = user_guide_url("ChWorkDefineFilterSection.html");
        break;
    case(HELP_DISPLAY_MACRO_DIALOG):
        url = user_guide_url("ChWorkDefineFilterMacrosSection.html");
        break;
    case(HELP_FILTER_EXPRESSION_DIALOG):
        url = user_guide_url("ChWorkFilterAddExpressionSection.html");
        break;
    case(HELP_COLORING_RULES_DIALOG):
        url = user_guide_url("ChCustColorizationSection.html");
        break;
    case(HELP_CONFIG_PROFILES_DIALOG):
        url = user_guide_url("ChCustConfigProfilesSection.html");
        break;
    case(HELP_PRINT_DIALOG):
        url = user_guide_url("ChIOPrintSection.html");
        break;
    case(HELP_FIND_DIALOG):
        url = user_guide_url("ChWorkFindPacketSection.html");
        break;
    case(HELP_FIREWALL_DIALOG):
        url = user_guide_url("ChUseToolsMenuSection.html");
        break;
    case(HELP_GOTO_DIALOG):
        url = user_guide_url("ChWorkGoToPacketSection.html");
        break;
    case(HELP_CAPTURE_OPTIONS_DIALOG):
        url = user_guide_url("ChCapCaptureOptions.html");
        break;
    case(HELP_CAPTURE_INFO_DIALOG):
        url = user_guide_url("ChCapRunningSection.html");
        break;
    case(HELP_CAPTURE_MANAGE_INTERFACES_DIALOG):
        url = user_guide_url("ChCapManageInterfacesSection.html");
        break;
    case(HELP_ENABLED_PROTOCOLS_DIALOG):
        url = user_guide_url("ChCustProtocolDissectionSection.html");
        break;
    case(HELP_ENABLED_HEURISTICS_DIALOG):
        url = user_guide_url("ChCustProtocolDissectionSection.html");
        break;
    case(HELP_DECODE_AS_DIALOG):
        url = user_guide_url("ChCustProtocolDissectionSection.html");
        break;
    case(HELP_DECODE_AS_SHOW_DIALOG):
        url = user_guide_url("ChCustProtocolDissectionSection.html");
        break;
    case(HELP_FOLLOW_STREAM_DIALOG):
        url = user_guide_url("ChAdvFollowStreamSection.html");
        break;
    case(HELP_SHOW_PACKET_BYTES_DIALOG):
        url = user_guide_url("ChAdvShowPacketBytes.html");
        break;
    case(HELP_EXPERT_INFO_DIALOG):
        url = user_guide_url("ChAdvExpert.html");
        break;
    case(HELP_EXTCAP_OPTIONS_DIALOG):
        url = doc_file_url("extcap.html", application_configuration_environment_prefix());
        break;
    case(HELP_STATS_SUMMARY_DIALOG):
        url = user_guide_url("ChStatSummary.html");
        break;
    case(HELP_STATS_PROTO_HIERARCHY_DIALOG):
        url = user_guide_url("ChStatHierarchy.html");
        break;
    case(HELP_STATS_ENDPOINTS_DIALOG):
        url = user_guide_url("ChStatEndpoints.html");
        break;
    case(HELP_STATS_CONVERSATIONS_DIALOG):
        url = user_guide_url("ChStatConversations.html");
        break;
    case(HELP_STATS_IO_GRAPH_DIALOG):
        url = user_guide_url("ChStatIOGraphs.html");
        break;
    case(HELP_STATS_LTE_MAC_TRAFFIC_DIALOG):
        url = user_guide_url("ChTelLTE.html#ChTelLTEMACTraffic");
        break;
    case(HELP_STATS_LTE_RLC_TRAFFIC_DIALOG):
        url = user_guide_url("ChTelLTE.html#ChTelLTERLCTraffic");
        break;
    case(HELP_STATS_ORAN_DIALOG):
        url = user_guide_url("ChTelOran.html");
        break;
    case(HELP_STATS_TCP_STREAM_GRAPHS_DIALOG):
        url = user_guide_url("ChStatTCPStreamGraphs.html");
        break;
    case(HELP_STATS_WLAN_TRAFFIC_DIALOG):
        url = user_guide_url("ChWirelessWLANTraffic.html");
        break;
    case(HELP_FILESET_DIALOG):
        url = user_guide_url("ChIOFileSetSection.html");
        break;
    case(HELP_CAPTURE_INTERFACE_OPTIONS_DIALOG):
        url = user_guide_url("ChCustPreferencesSection.html#ChCustInterfaceOptionsSection");
        break;
    case(HELP_PREFERENCES_DIALOG):
        url = user_guide_url("ChCustPreferencesSection.html");
        break;
    case(HELP_EXPORT_FILE_DIALOG):
    case(HELP_EXPORT_FILE_WIN32_DIALOG):
        url = user_guide_url("ChIOExportSection.html");
        break;
    case(HELP_EXPORT_BYTES_DIALOG):
        url = user_guide_url("ChIOExportSection.html#ChIOExportSelectedDialog");
        break;
    case(HELP_EXPORT_PDUS_DIALOG):
        url = user_guide_url("ChIOExportSection.html#ChIOExportPDUSDialog");
        break;
    case(HELP_STRIP_HEADERS_DIALOG):
        url = user_guide_url("ChIOExportSection.html#ChIOStripHeadersDialog");
        break;
    case(HELP_EXPORT_OBJECT_LIST):
        url = user_guide_url("ChIOExportSection.html#ChIOExportObjectsDialog");
        break;
    case(HELP_OPEN_DIALOG):
    case(HELP_OPEN_WIN32_DIALOG):
        url = user_guide_url("ChIOOpenSection.html");
        break;
    case(HELP_MERGE_DIALOG):
    case(HELP_MERGE_WIN32_DIALOG):
        url = user_guide_url("ChIOMergeSection.html");
        break;
    case(HELP_IMPORT_DIALOG):
        url = user_guide_url("ChIOImportSection.html");
        break;
    case(HELP_SAVE_DIALOG):
    case(HELP_SAVE_WIN32_DIALOG):
        url = user_guide_url("ChIOSaveSection.html");
        break;
    case(HELP_TIME_SHIFT_DIALOG):
        url = user_guide_url("ChWorkShiftTimePacketSection.html");
        break;
    case(HELP_TELEPHONY_VOIP_CALLS_DIALOG):
        url = user_guide_url("ChTelVoipCalls.html");
        break;
    case(HELP_TELEPHONY_RTP_ANALYSIS_DIALOG):
        url = user_guide_url("ChTelRTP.html#ChTelRTPAnalysis");
        break;
    case(HELP_TELEPHONY_RTP_STREAMS_DIALOG):
        url = user_guide_url("ChTelRTP.html#ChTelRTPStreams");
        break;
    case(HELP_NEW_PACKET_DIALOG):
        url = user_guide_url("ChapterWork.html#ChWorkPacketSepView");
        break;
    case(HELP_IAX2_ANALYSIS_DIALOG):
        url = user_guide_url("ChTelIAX2Analysis.html");
        break;
    case(HELP_TELEPHONY_RTP_PLAYER_DIALOG):
        url = user_guide_url("ChTelRTP.html#ChTelRtpPlayer");
        break;
    case(HELP_STAT_FLOW_GRAPH):
        url = user_guide_url("ChStatFlowGraph.html");
        break;
    case(HELP_STATS_PLOT_DIALOG):
        url = user_guide_url("ChStatPlots.html");
        break;
    case(HELP_THEME_DESIGNER_DIALOG):
        url = user_guide_url("ChCustThemesSection.html#ChCustThemeDesigner");
        break;
    case(HELP_STATS_DISTRIBUTION_DIALOG):
        url = user_guide_url("ChStatDistribution.html");
        break;
    case(HELP_TAGGING_RULES_DIALOG):
        url = user_guide_url("ChCustTaggingSection.html");
        break;
    case(HELP_STATS_RESOLVED_ADDRESSES_DIALOG):
        url = user_guide_url("ChStatResolvedAddresses.html");
        break;
    case(HELP_BLUETOOTH_ATT_SERVER_ATTRIBUTES_DIALOG):
        url = user_guide_url("ChWirelessBluetoothATTServerAttributes.html");
        break;
    case(HELP_BLUETOOTH_DEVICES_DIALOG):
        url = user_guide_url("ChWirelessBluetoothDevices.html");
        break;
    case(HELP_BLUETOOTH_HCI_SUMMARY_DIALOG):
        url = user_guide_url("ChWirelessBluetoothHCISummary.html");
        break;

    case(TOPIC_ACTION_NONE):
    default:
        url = g_strdup(WS_HOME_PAGE_URL);
        ws_assert_not_reached();
    }

    return url;
}
