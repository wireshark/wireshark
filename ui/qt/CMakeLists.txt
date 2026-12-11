# CMakeLists.txt
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
#

set(qtver "6")

ADD_CUSTOM_CMAKE_INCLUDE()

set(WIRESHARK_WIDGET_HEADERS
	widgets/adaptive_tool_button.h
	widgets/additional_toolbar.h
	widgets/apply_line_edit.h
	widgets/search_line_edit.h
	widgets/base_data_source_view.h
	widgets/capture_card_widget.h
	widgets/capture_filter_entry.h
	widgets/display_filter_entry.h
	widgets/clickable_label.h
	widgets/collapsible_section.h
	widgets/compression_group_box.h
	widgets/copy_from_profile_button.h
	widgets/detachable_tabwidget.h
	widgets/display_filter_edit.h
	widgets/dissector_syntax_line_edit.h
	widgets/dissector_tables_view.h
	widgets/drag_drop_toolbar.h
	widgets/drag_label.h
	widgets/editor_file_dialog.h
	widgets/elided_label.h
	widgets/expert_info_view.h
	widgets/export_objects_view.h
	widgets/field_filter_edit.h
	widgets/filter_edit.h
	widgets/in_packet_find_edit.h
	widgets/filter_expression_edit.h
	widgets/filter_expression_toolbar.h
	widgets/find_line_edit.h
	widgets/follow_stream_text.h
	widgets/font_selection_widget.h
	widgets/hex_data_source_view.h
	widgets/interface_toolbar_lineedit.h
	widgets/json_data_source_view.h
	widgets/label_stack.h
	widgets/match_count_label.h
	widgets/info_banner_widget.h
	widgets/learn_card_widget.h
	widgets/overlay_scroll_bar.h
	widgets/adaptive_header_view.h
	widgets/packet_list_header.h
	widgets/packet_list_pane.h
	widgets/pinned_column_header.h
	widgets/pinned_column_view.h
	widgets/pinned_overlay_view.h
	widgets/pinned_row_view.h
	widgets/path_selection_edit.h
	widgets/pref_module_view.h
	widgets/list_edit_buttons.h
	widgets/include_parent_check_box.h
	widgets/profile_tree_view.h
	widgets/qcp_axis_ticker_elided.h
	widgets/qcp_axis_ticker_si.h
	widgets/qcp_spacer_legend_item.h
	widgets/qcp_string_legend_item.h
	widgets/range_syntax_lineedit.h
	widgets/resize_header_view.h
	widgets/resolved_addresses_view.h
	widgets/rowmove_tree_view.h
	widgets/rtp_audio_graph.h
	widgets/shark_swim_widget.h
	widgets/splash_overlay.h
	widgets/syntax_line_edit.h
	widgets/text_finder.h
	widgets/tabnav_tree_view.h
	widgets/theme_code_view.h
	widgets/theme_color_editor.h
	widgets/theme_preview_pick.h
	widgets/theme_preview_widget.h
	widgets/theme_welcome_preview.h
	widgets/traffic_tab.h
	widgets/traffic_tree.h
	widgets/traffic_types_list.h
	widgets/welcome_header_widget.h
	widgets/wireless_timeline.h
	widgets/wireshark_file_dialog.h
	widgets/customplot.h
)

set(WIRESHARK_3RD_PARTY_WIDGET_HEADERS
	widgets/qcustomplot.h
)

set(WIRESHARK_MANAGER_HEADERS
	manager/interface_list_manager.h
	manager/interface_statistics.h
	manager/interface_stats_worker.h
	manager/preference_manager.h
	manager/wireshark_preference.h
)

set(WIRESHARK_UTILS_HEADERS
	utils/byte_view_text_cells.h
	utils/color_utils.h
	utils/coloring_rule_utils.h
	utils/data_printer.h
	utils/field_information.h
	utils/font_manager.h
	utils/frame_information.h
	utils/idata_printable.h
	utils/jsonc_document.h
	utils/plot_theme.h
	utils/profile_switcher.h
	utils/proto_node.h
	utils/qt_ui_utils.h
	utils/rtp_audio_file.h
	utils/rtp_audio_routing_filter.h
	utils/rtp_audio_routing.h
	utils/rtp_audio_silence_generator.h
	utils/software_update.h
	utils/software_update_backend.h
	utils/stat_table_exporter.h
	utils/text_match_count.h
	utils/theme_manager.h
	utils/zoom_scaling.h
	utils/theme_styler.h
	utils/themes/color_math.h
	utils/themes/legacy_color_prefs_migration.h
	utils/themes/native_title_bar.h
	utils/themes/native_push_button.h
	utils/themes/system_theme_detector.h
	utils/themes/theme_format.h
	utils/themes/theme_palette_builder.h
	utils/themes/theme_parser.h
	utils/themes/theme_stylesheet_loader.h
	utils/themes/theme_token_handler.h
	utils/themes/theme_writer.h
	utils/themes/themed_icon.h
	utils/themes/token_palette.h
	utils/themes/contrast_adapt_icon.h
	utils/themes/themed_shape_icon.h
	utils/themes/icon_engine_utils.h
	utils/unique_name.h
	utils/variant_pointer.h
	utils/wireshark_mime_data.h
	utils/wireshark_zip_helper.h
	utils/workspace_state.h
)

set(WIRESHARK_MODEL_HEADERS
	models/astringlist_list_model.h
	models/atap_data_model.h
	models/bookmark_model.h
	models/cache_proxy_model.h
	models/capture_filter_bookmark_model.h
	models/display_filter_bookmark_model.h
	models/capture_filter_completer.h
	models/display_filter_completer.h
	models/capture_filter_history_model.h
	models/display_filter_history_model.h
	models/capture_filter_validator.h
	models/display_filter_validator.h
	models/coloring_rules_delegate.h
	models/coloring_rules_model.h
	models/tag_column_delegate.h
	models/tagging_rules_delegate.h
	models/tagging_rules_model.h
	models/column_list_model.h
	models/credentials_model.h
	models/decode_as_delegate.h
	models/decode_as_model.h
	models/dissector_tables_model.h
	models/distribution_model.h
	models/enabled_protocols_model.h
	models/expert_info_model.h
	models/expert_info_proxy_model.h
	models/export_objects_model.h
	models/fileset_entry_model.h
	models/filter_completer.h
	models/filter_history_model.h
	models/filter_list_model.h
	models/filter_validator.h
	models/info_proxy_model.h
	models/inherited_rules_model.h
	models/interface_sort_filter_model.h
	models/interface_tree_cache_model.h
	models/interface_tree_model.h
	models/manuf_table_model.h
	models/numeric_value_chooser_delegate.h
	models/packet_list_model.h
	models/packet_list_proxy_model.h
	models/packet_list_record.h
	models/pinned_rows_model.h
	models/path_selection_delegate.h
	models/percent_bar_delegate.h
	models/pref_delegate.h
	models/pref_models.h
	models/profile_model.h
	models/proto_tree_model.h
	models/recentcapturefiles_list_model.h
	models/related_packet_delegate.h
	models/resolved_addresses_models.h
	models/sparkline_delegate.h
	models/supported_protocols_model.h
	models/timeline_delegate.h
	models/tree_model_helpers.h
	models/uat_delegate.h
	models/uat_model.h
	models/url_link_delegate.h
	models/voip_calls_info_model.h
)

# All .h files which inherit from QObject aka which use the Q_OBJECT macro
# need to go here.
set(WIRESHARK_QT_HEADERS
	about_dialog.h
	accordion_frame.h
	address_editor_frame.h
	bluetooth_att_server_attributes_dialog.h
	bluetooth_device_dialog.h
	bluetooth_devices_dialog.h
	bluetooth_hci_summary_dialog.h
	capture_comment_dialog.h
	capture_file_dialog.h
	capture_file_properties_dialog.h
	capture_file.h
	capture_options_dialog.h
	capture_preferences_frame.h
	coloring_rules_dialog.h
	tagging_rules_dialog.h
	column_editor_frame.h
	column_preferences_frame.h
	compiled_filter_output.h
	conversation_colorize_action.h
	conversation_dialog.h
	conversation_hash_tables_dialog.h
	credentials_dialog.h
	data_source_tab.h
	decode_as_dialog.h
	display_filter_expression_dialog.h
	dissector_tables_dialog.h
	distribution_dialog.h
	dis_audio_stream.h
	dis_stream_dialog.h
	dis_stream_analysis_dialog.h
	enabled_protocols_dialog.h
	endpoint_dialog.h
	expert_info_dialog.h
	export_dissection_dialog.h
	export_object_action.h
	export_object_dialog.h
	export_pdu_dialog.h
	extcap_argument_file.h
	extcap_argument_multiselect.h
	extcap_argument.h
	extcap_options_dialog.h
	file_set_dialog.h
	filter_action.h
	filter_dialog.h
	filter_expression_frame.h
	firewall_rules_dialog.h
	follow_stream_action.h
	follow_stream_dialog.h
	font_color_preferences_frame.h
	font_preferences_frame.h
	font_selection_dialog.h
	funnel_statistics.h
	funnel_string_dialog.h
	funnel_text_dialog.h
	geometry_state_dialog.h
	glib_mainloop_on_qeventloop.h
	graph.h
	graph_dialog.h
	gsm_map_summary_dialog.h
	iax2_analysis_dialog.h
	imsi_list_dialog.h
	import_text_dialog.h
	interface_frame.h
	interface_toolbar.h
	keyboard_shortcuts_dialog.h
	io_console_dialog.h
	io_graph.h
	io_graph_action.h
	io_graph_dialog.h
	layout_preferences_frame.h
	lbm_lbtrm_transport_dialog.h
	lbm_lbtru_transport_dialog.h
	lbm_stream_dialog.h
	lte_mac_statistics_dialog.h
	lte_rlc_graph_dialog.h
	lte_rlc_statistics_dialog.h
	main_application.h
	main_status_bar.h
	main_window_preferences_frame.h
	main_window.h
	manage_interfaces_dialog.h
	manuf_dialog.h
	module_preferences_scroll_area.h
	mtp3_summary_dialog.h
	mka_ca_dialog.h
	multicast_statistics_dialog.h
	oran_power_statistics_dialog.h
	oran_stat_statistics_dialog.h
	packet_comment_dialog.h
	packet_diagram.h
	packet_dialog.h
	packet_format_group_box.h
	packet_format_stack.h
	packet_list.h
	packet_range_group_box.h
	plot.h
	plot_action.h
	plot_dialog.h
	marker_dialog.h
	preference_editor_frame.h
	preferences_dialog.h
	preferences_page_buttons.h
	print_dialog.h
	profile_dialog.h
	progress_frame.h
	proto_tree.h
	protocol_hierarchy_dialog.h
	protocol_preferences_menu.h
	resolved_addresses_dialog.h
	response_time_delay_dialog.h
	rpc_service_response_time_dialog.h
	rsa_keys_frame.h
	rtp_analysis_dialog.h
	rtp_audio_stream.h
	rtp_player_dialog.h
	rtp_stream_dialog.h
	scsi_service_response_time_dialog.h
	sctp_all_assocs_dialog.h
	sctp_assoc_analyse_dialog.h
	sctp_chunk_statistics_dialog.h
	sctp_graph_arwnd_dialog.h
	sctp_graph_byte_dialog.h
	sctp_graph_dialog.h
	search_frame.h
	sequence_diagram.h
	sequence_dialog.h
	service_response_time_dialog.h
	show_packet_bytes_dialog.h
	simple_statistics_dialog.h
	tlskeylog_launcher_dialog.h
	stats_tree_dialog.h
	strip_headers_dialog.h
	supported_protocols_dialog.h
	tabnav_tree_widget.h
	tap_parameter_dialog.h
	tcp_dedup_dialog.h
	tcp_stream_dialog.h
	theme_debug_dialog.h
	theme_designer_dialog.h
	time_shift_dialog.h
	traffic_table_dialog.h
	uat_dialog.h
	uat_frame.h
	voip_calls_dialog.h
	welcome_page.h
	welcome_page_preferences_frame.h
	wireless_frame.h
	wireshark_application.h
	wireshark_dialog.h
	wireshark_main_window.h
	wlan_statistics_dialog.h
	${WIRESHARK_CUSTOM_QT_HEADERS}
)

if(ENABLE_PCAP)
	list(APPEND WIRESHARK_QT_HEADERS
		capture_info_dialog.h
	)
	if(HAVE_PCAP_REMOTE)
		list(APPEND WIRESHARK_QT_HEADERS
			remote_capture_dialog.h
			remote_settings_dialog.h
		)
	endif()
endif()

if(LUA_FOUND)
	include(${CMAKE_CURRENT_SOURCE_DIR}/lua_debugger/CMakeLists.txt)
	list(APPEND WIRESHARK_QT_HEADERS
		${WIRESHARK_LUA_DEBUGGER_HEADERS}
		widgets/theme_lua_code_preview.h
	)
endif()

set(WIRESHARK_WIDGET_SRCS
	widgets/adaptive_tool_button.cpp
	widgets/additional_toolbar.cpp
	widgets/apply_line_edit.cpp
	widgets/search_line_edit.cpp
	widgets/capture_card_widget.cpp
	widgets/capture_filter_entry.cpp
	widgets/display_filter_entry.cpp
	widgets/clickable_label.cpp
	widgets/collapsible_section.cpp
	widgets/compression_group_box.cpp
	widgets/copy_from_profile_button.cpp
	widgets/detachable_tabwidget.cpp
	widgets/display_filter_edit.cpp
	widgets/dissector_syntax_line_edit.cpp
	widgets/dissector_tables_view.cpp
	widgets/drag_drop_toolbar.cpp
	widgets/drag_label.cpp
	widgets/editor_file_dialog.cpp
	widgets/elided_label.cpp
	widgets/expert_info_view.cpp
	widgets/export_objects_view.cpp
	widgets/field_filter_edit.cpp
	widgets/filter_edit.cpp
	widgets/in_packet_find_edit.cpp
	widgets/filter_expression_edit.cpp
	widgets/filter_expression_toolbar.cpp
	widgets/find_line_edit.cpp
	widgets/follow_stream_text.cpp
	widgets/font_selection_widget.cpp
	widgets/hex_data_source_view.cpp
	widgets/interface_toolbar_lineedit.cpp
	widgets/json_data_source_view.cpp
	widgets/label_stack.cpp
	widgets/match_count_label.cpp
	widgets/info_banner_widget.cpp
	widgets/learn_card_widget.cpp
	widgets/overlay_scroll_bar.cpp
	widgets/adaptive_header_view.cpp
	widgets/packet_list_header.cpp
	widgets/packet_list_pane.cpp
	widgets/pinned_column_header.cpp
	widgets/pinned_column_view.cpp
	widgets/pinned_row_view.cpp
	widgets/path_selection_edit.cpp
	widgets/pref_module_view.cpp
	widgets/list_edit_buttons.cpp
	widgets/include_parent_check_box.cpp
	widgets/profile_tree_view.cpp
	widgets/qcp_axis_ticker_elided.cpp
	widgets/qcp_axis_ticker_si.cpp
	widgets/qcp_spacer_legend_item.cpp
	widgets/qcp_string_legend_item.cpp
	widgets/range_syntax_lineedit.cpp
	widgets/resize_header_view.cpp
	widgets/resolved_addresses_view.cpp
	widgets/rowmove_tree_view.cpp
	widgets/rtp_audio_graph.cpp
	widgets/shark_swim_widget.cpp
	widgets/splash_overlay.cpp
	widgets/syntax_line_edit.cpp
	widgets/text_finder.cpp
	widgets/tabnav_tree_view.cpp
	widgets/theme_code_view.cpp
	widgets/theme_color_editor.cpp
	widgets/theme_preview_pick.cpp
	widgets/theme_preview_widget.cpp
	widgets/theme_welcome_preview.cpp
	widgets/traffic_tab.cpp
	widgets/traffic_tree.cpp
	widgets/traffic_types_list.cpp
	widgets/welcome_header_widget.cpp
	widgets/wireless_timeline.cpp
	widgets/wireshark_file_dialog.cpp
	widgets/customplot.cpp
)

set(WIRESHARK_3RD_PARTY_WIDGET_SRCS
	widgets/qcustomplot.cpp
)

set(WIRESHARK_MANAGER_SRCS
	manager/interface_list_manager.cpp
	manager/interface_statistics.cpp
	manager/interface_stats_worker.cpp
	manager/preference_manager.cpp
	manager/wireshark_preference.cpp
)

if(APPLE)
	set(WIRESHARK_THEMES_PLATFORM_SRC
		utils/themes/system_theme_detector_mac.mm
		utils/themes/native_title_bar_mac.mm
		utils/themes/native_push_button_mac.mm
	)
elseif(WIN32)
	set(WIRESHARK_THEMES_PLATFORM_SRC
		utils/themes/system_theme_detector_win.cpp
		utils/themes/native_title_bar_win.cpp
	)
elseif(UNIX)
	set(WIRESHARK_THEMES_PLATFORM_SRC
		utils/themes/system_theme_detector_unix.cpp
		utils/themes/native_title_bar_stub.cpp
	)
else()
	set(WIRESHARK_THEMES_PLATFORM_SRC
		utils/themes/system_theme_detector_stub.cpp
		utils/themes/native_title_bar_stub.cpp
	)
endif()

if(HAVE_SOFTWARE_UPDATE AND WIN32)
	set(WIRESHARK_SOFTWARE_UPDATE_PLATFORM_SRC utils/software_update_backend_win.cpp)
elseif(HAVE_SOFTWARE_UPDATE AND APPLE)
	set(WIRESHARK_SOFTWARE_UPDATE_PLATFORM_SRC utils/software_update_backend_mac.cpp)
elseif(HAVE_SOFTWARE_UPDATE)
	set(WIRESHARK_SOFTWARE_UPDATE_PLATFORM_SRC utils/software_update_backend_linux.cpp)
else()
	set(WIRESHARK_SOFTWARE_UPDATE_PLATFORM_SRC utils/software_update_backend_stub.cpp)
endif()

set(WIRESHARK_UTILS_SRCS
	utils/byte_view_text_cells.cpp
	utils/color_utils.cpp
	utils/coloring_rule_utils.cpp
	utils/data_printer.cpp
	utils/field_information.cpp
	utils/font_manager.cpp
	utils/frame_information.cpp
	utils/jsonc_document.cpp
	utils/plot_theme.cpp
	utils/profile_switcher.cpp
	utils/proto_node.cpp
	utils/qt_ui_utils.cpp
	utils/rtp_audio_file.cpp
	utils/rtp_audio_routing_filter.cpp
	utils/rtp_audio_routing.cpp
	utils/rtp_audio_silence_generator.cpp
	utils/software_update.cpp
	${WIRESHARK_SOFTWARE_UPDATE_PLATFORM_SRC}
	utils/stat_table_exporter.cpp
	utils/text_match_count.cpp
	utils/theme_manager.cpp
	utils/zoom_scaling.cpp
	utils/zoom_scaling_widgets.cpp
	utils/theme_styler.cpp
	utils/themes/color_math.cpp
	utils/themes/legacy_color_prefs_migration.cpp
	utils/themes/theme_palette_builder.cpp
	utils/themes/theme_parser.cpp
	utils/themes/theme_stylesheet_loader.cpp
	utils/themes/theme_token_handler.cpp
	utils/themes/theme_writer.cpp
	utils/themes/themed_icon.cpp
	utils/themes/contrast_adapt_icon.cpp
	utils/themes/themed_shape_icon.cpp
	utils/themes/system_theme_detector_common.cpp
	utils/themes/native_title_bar_common.cpp
	${WIRESHARK_THEMES_PLATFORM_SRC}
	utils/wireshark_mime_data.cpp
	utils/wireshark_zip_helper.cpp
	utils/workspace_state.cpp
)

set(WIRESHARK_MODEL_SRCS
	models/astringlist_list_model.cpp
	models/atap_data_model.cpp
	models/bookmark_model.cpp
	models/cache_proxy_model.cpp
	models/capture_filter_bookmark_model.cpp
	models/display_filter_bookmark_model.cpp
	models/capture_filter_completer.cpp
	models/display_filter_completer.cpp
	models/capture_filter_history_model.cpp
	models/display_filter_history_model.cpp
	models/capture_filter_validator.cpp
	models/display_filter_validator.cpp
	models/coloring_rules_delegate.cpp
	models/coloring_rules_model.cpp
	models/tag_column_delegate.cpp
	models/tagging_rules_delegate.cpp
	models/tagging_rules_model.cpp
	models/column_list_model.cpp
	models/credentials_model.cpp
	models/decode_as_delegate.cpp
	models/decode_as_model.cpp
	models/dissector_tables_model.cpp
	models/distribution_model.cpp
	models/enabled_protocols_model.cpp
	models/expert_info_model.cpp
	models/expert_info_proxy_model.cpp
	models/export_objects_model.cpp
	models/fileset_entry_model.cpp
	models/filter_completer.cpp
	models/filter_history_model.cpp
	models/filter_list_model.cpp
	models/filter_validator.cpp
	models/in_packet_find_delegate.cpp
	models/info_proxy_model.cpp
	models/interface_sort_filter_model.cpp
	models/interface_tree_cache_model.cpp
	models/interface_tree_model.cpp
	models/manuf_table_model.cpp
	models/numeric_value_chooser_delegate.cpp
	models/packet_list_model.cpp
	models/packet_list_proxy_model.cpp
	models/packet_list_record.cpp
	models/pinned_rows_model.cpp
	models/path_selection_delegate.cpp
	models/percent_bar_delegate.cpp
	models/pref_delegate.cpp
	models/pref_models.cpp
	models/profile_model.cpp
	models/proto_tree_model.cpp
	models/recentcapturefiles_list_model.cpp
	models/related_packet_delegate.cpp
	models/multi_color_packet_delegate.cpp
	models/resolved_addresses_models.cpp
	models/sparkline_delegate.cpp
	models/supported_protocols_model.cpp
	models/timeline_delegate.cpp
	models/uat_delegate.cpp
	models/uat_model.cpp
	models/url_link_delegate.cpp
	models/voip_calls_info_model.cpp
)

set(WIRESHARK_QT_SRC
	about_dialog.cpp
	accordion_frame.cpp
	address_editor_frame.cpp
	bluetooth_att_server_attributes_dialog.cpp
	bluetooth_device_dialog.cpp
	bluetooth_devices_dialog.cpp
	bluetooth_hci_summary_dialog.cpp
	capture_comment_dialog.cpp
	capture_file_dialog.cpp
	capture_file_properties_dialog.cpp
	capture_file.cpp
	capture_options_dialog.cpp
	capture_preferences_frame.cpp
	coloring_rules_dialog.cpp
	tagging_rules_dialog.cpp
	column_editor_frame.cpp
	column_preferences_frame.cpp
	compiled_filter_output.cpp
	conversation_colorize_action.cpp
	conversation_dialog.cpp
	conversation_hash_tables_dialog.cpp
	credentials_dialog.cpp
	data_source_tab.cpp
	decode_as_dialog.cpp
	display_filter_expression_dialog.cpp
	dissector_tables_dialog.cpp
	dis_audio_stream.cpp
	dis_stream_dialog.cpp
	dis_stream_analysis_dialog.cpp
	enabled_protocols_dialog.cpp
	endpoint_dialog.cpp
	export_dissection_dialog.cpp
	export_object_action.cpp
	export_object_dialog.cpp
	export_pdu_dialog.cpp
	extcap_argument_file.cpp
	extcap_argument_multiselect.cpp
	extcap_argument.cpp
	extcap_options_dialog.cpp
	file_set_dialog.cpp
	filter_action.cpp
	filter_dialog.cpp
	filter_expression_frame.cpp
	firewall_rules_dialog.cpp
	follow_stream_action.cpp
	follow_stream_dialog.cpp
	font_color_preferences_frame.cpp
	font_preferences_frame.cpp
	font_selection_dialog.cpp
	funnel_string_dialog.cpp
	funnel_text_dialog.cpp
	geometry_state_dialog.cpp
	glib_mainloop_on_qeventloop.cpp
	graph_dialog.cpp
	iax2_analysis_dialog.cpp
	imsi_list_dialog.cpp
	import_text_dialog.cpp
	in_packet_find_bar.cpp
	in_packet_search.cpp
	interface_frame.cpp
	interface_toolbar.cpp
	keyboard_shortcuts_dialog.cpp
	io_console_dialog.cpp
	io_graph_action.cpp
	layout_preferences_frame.cpp
	lbm_lbtrm_transport_dialog.cpp
	lbm_lbtru_transport_dialog.cpp
	lbm_stream_dialog.cpp
	lte_mac_statistics_dialog.cpp
	lte_rlc_graph_dialog.cpp
	lte_rlc_statistics_dialog.cpp
	main_application.cpp
	main_status_bar.cpp
	main_window_layout.cpp
	main_window_preferences_frame.cpp
	main_window.cpp
	main.cpp
	manage_interfaces_dialog.cpp
	manuf_dialog.cpp
	module_preferences_scroll_area.cpp
	oran_power_statistics_dialog.cpp
	oran_stat_statistics_dialog.cpp
	packet_comment_dialog.cpp
	packet_diagram.cpp
	packet_dialog.cpp
	packet_format_group_box.cpp
	packet_format_stack.cpp
	packet_list.cpp
	packet_range_group_box.cpp
	plot_action.cpp
	marker_dialog.cpp
	preference_editor_frame.cpp
	preferences_dialog.cpp
	print_dialog.cpp
	profile_dialog.cpp
	progress_frame.cpp
	proto_tree.cpp
	protocol_hierarchy_dialog.cpp
	protocol_preferences_menu.cpp
	resolved_addresses_dialog.cpp
	response_time_delay_dialog.cpp
	rpc_service_response_time_dialog.cpp
	rsa_keys_frame.cpp
	rtp_analysis_dialog.cpp
	rtp_audio_stream.cpp
	rtp_player_dialog.cpp
	rtp_stream_dialog.cpp
	scsi_service_response_time_dialog.cpp
	sctp_all_assocs_dialog.cpp
	sctp_assoc_analyse_dialog.cpp
	sctp_chunk_statistics_dialog.cpp
	sctp_graph_arwnd_dialog.cpp
	sctp_graph_byte_dialog.cpp
	sctp_graph_dialog.cpp
	search_frame.cpp
	sequence_diagram.cpp
	sequence_dialog.cpp
	service_response_time_dialog.cpp
	show_packet_bytes_dialog.cpp
	simple_dialog.cpp
	simple_statistics_dialog.cpp
	tlskeylog_launcher_dialog.cpp
	strip_headers_dialog.cpp
	supported_protocols_dialog.cpp
	tabnav_tree_widget.cpp
	tap_parameter_dialog.cpp
	tcp_dedup_dialog.cpp
	tcp_stream_dialog.cpp
	theme_debug_dialog.cpp
	theme_designer_dialog.cpp
	time_shift_dialog.cpp
	traffic_table_dialog.cpp
	uat_dialog.cpp
	uat_frame.cpp
	voip_calls_dialog.cpp
	welcome_page.cpp
	welcome_page_preferences_frame.cpp
	wireless_frame.cpp
	wireshark_application.cpp
	wireshark_dialog.cpp
	wireshark_main_window.cpp
	wireshark_main_window_slots.cpp
	${WIRESHARK_CUSTOM_QT_SRCS}
)

if(ENABLE_PCAP)
	list(APPEND WIRESHARK_QT_SRC
		capture_info_dialog.cpp
	)
	if(HAVE_PCAP_REMOTE)
		list(APPEND WIRESHARK_QT_SRC
			remote_capture_dialog.cpp
			remote_settings_dialog.cpp
		)
	endif()
endif()

if(LUA_FOUND)
	list(APPEND WIRESHARK_QT_SRC
		${WIRESHARK_LUA_DEBUGGER_SRCS}
		widgets/theme_lua_code_preview.cpp
	)
endif()

set(WIRESHARK_QT_TAP_SRC
	${CMAKE_CURRENT_SOURCE_DIR}/distribution_dialog.cpp
	${CMAKE_CURRENT_SOURCE_DIR}/expert_info_dialog.cpp
	${CMAKE_CURRENT_SOURCE_DIR}/funnel_statistics.cpp
	${CMAKE_CURRENT_SOURCE_DIR}/graph.cpp
	${CMAKE_CURRENT_SOURCE_DIR}/gsm_map_summary_dialog.cpp
	${CMAKE_CURRENT_SOURCE_DIR}/io_graph.cpp
	${CMAKE_CURRENT_SOURCE_DIR}/io_graph_dialog.cpp
	${CMAKE_CURRENT_SOURCE_DIR}/lte_mac_statistics_dialog.cpp
	${CMAKE_CURRENT_SOURCE_DIR}/lte_rlc_statistics_dialog.cpp
	${CMAKE_CURRENT_SOURCE_DIR}/mtp3_summary_dialog.cpp
	${CMAKE_CURRENT_SOURCE_DIR}/mka_ca_dialog.cpp
	${CMAKE_CURRENT_SOURCE_DIR}/multicast_statistics_dialog.cpp
	${CMAKE_CURRENT_SOURCE_DIR}/oran_power_statistics_dialog.cpp
	${CMAKE_CURRENT_SOURCE_DIR}/oran_stat_statistics_dialog.cpp
	${CMAKE_CURRENT_SOURCE_DIR}/plot.cpp
	${CMAKE_CURRENT_SOURCE_DIR}/plot_dialog.cpp
	${CMAKE_CURRENT_SOURCE_DIR}/rtp_stream_dialog.cpp
	${CMAKE_CURRENT_SOURCE_DIR}/sctp_all_assocs_dialog.cpp
	${CMAKE_CURRENT_SOURCE_DIR}/sctp_assoc_analyse_dialog.cpp
	${CMAKE_CURRENT_SOURCE_DIR}/stats_tree_dialog.cpp
	${CMAKE_CURRENT_SOURCE_DIR}/wlan_statistics_dialog.cpp
	${WIRESHARK_CUSTOM_TAP_SRC}
)

set(WIRESHARK_QT_NONGENERATED_SRC
	${WIRESHARK_QT_SRC}
	${WIRESHARK_QT_TAP_SRC}
	${WIRESHARK_MODEL_SRCS}
	${WIRESHARK_UTILS_SRCS}
	${WIRESHARK_MANAGER_SRCS}
	${WIRESHARK_WIDGET_SRCS}
	# WIRESHARK_3RD_PARTY_WIDGET_SRCS is allowed to have warnings
	#${WIRESHARK_3RD_PARTY_WIDGET_SRCS}
)

set(WIRESHARK_QT_UI
	about_dialog.ui
	address_editor_frame.ui
	bluetooth_att_server_attributes_dialog.ui
	bluetooth_device_dialog.ui
	bluetooth_devices_dialog.ui
	bluetooth_hci_summary_dialog.ui
	capture_comment_dialog.ui
	capture_file_properties_dialog.ui
	capture_info_dialog.ui
	capture_options_dialog.ui
	capture_preferences_frame.ui
	coloring_rules_dialog.ui
	tagging_rules_dialog.ui
	column_editor_frame.ui
	column_preferences_frame.ui
	compiled_filter_output.ui
	conversation_hash_tables_dialog.ui
	credentials_dialog.ui
	decode_as_dialog.ui
	display_filter_expression_dialog.ui
	dissector_tables_dialog.ui
	distribution_dialog.ui
	enabled_protocols_dialog.ui
	expert_info_dialog.ui
	export_object_dialog.ui
	export_pdu_dialog.ui
	extcap_options_dialog.ui
	file_set_dialog.ui
	filter_dialog.ui
	filter_expression_frame.ui
	firewall_rules_dialog.ui
	follow_stream_dialog.ui
	font_color_preferences_frame.ui
	font_preferences_frame.ui
	font_selection_dialog.ui
	funnel_string_dialog.ui
	funnel_text_dialog.ui
	gsm_map_summary_dialog.ui
	iax2_analysis_dialog.ui
	imsi_list_dialog.ui
	import_text_dialog.ui
	interface_frame.ui
	interface_toolbar.ui
	keyboard_shortcuts_dialog.ui
	io_console_dialog.ui
	io_graph_dialog.ui
	layout_preferences_frame.ui
	lbm_lbtrm_transport_dialog.ui
	lbm_lbtru_transport_dialog.ui
	lbm_stream_dialog.ui
	lte_rlc_graph_dialog.ui
	main_window_preferences_frame.ui
	manage_interfaces_dialog.ui
	manuf_dialog.ui
	module_preferences_scroll_area.ui
	mtp3_summary_dialog.ui
	packet_comment_dialog.ui
	packet_dialog.ui
	packet_format_group_box.ui
	packet_format_carrays_group_box.ui
	packet_format_csv_group_box.ui
	packet_format_json_group_box.ui
	packet_range_group_box.ui
	plot_dialog.ui
	preference_editor_frame.ui
	preferences_dialog.ui
	print_dialog.ui
	profile_dialog.ui
	progress_frame.ui
	protocol_hierarchy_dialog.ui
	resolved_addresses_dialog.ui
	rsa_keys_frame.ui
	rtp_analysis_dialog.ui
	rtp_player_dialog.ui
	rtp_stream_dialog.ui
	sctp_all_assocs_dialog.ui
	sctp_assoc_analyse_dialog.ui
	sctp_chunk_statistics_dialog.ui
	sctp_graph_arwnd_dialog.ui
	sctp_graph_byte_dialog.ui
	sctp_graph_dialog.ui
	search_frame.ui
	in_packet_find_bar.ui
	sequence_dialog.ui
	show_packet_bytes_dialog.ui
	tlskeylog_launcher_dialog.ui
	strip_headers_dialog.ui
	supported_protocols_dialog.ui
	tap_parameter_dialog.ui
	tcp_stream_dialog.ui
	theme_designer_dialog.ui
	theme_import_error_dialog.ui
	theme_name_dialog.ui
	time_shift_dialog.ui
	traffic_table_dialog.ui
	uat_dialog.ui
	uat_frame.ui
	voip_calls_dialog.ui
	welcome_page.ui
	welcome_page_preferences_frame.ui
	wireless_frame.ui
	wireshark_main_window.ui
)

set(WIRESHARK_QT_WIDGETS_UI
	widgets/capture_card_widget.ui
	widgets/font_selection_widget.ui
	widgets/learn_card_widget.ui
	widgets/theme_color_editor.ui
	widgets/theme_welcome_preview.ui
	widgets/welcome_header_widget.ui
)

if(HAVE_PCAP_REMOTE)
	list(APPEND WIRESHARK_QT_UI
		remote_capture_dialog.ui
		remote_settings_dialog.ui
	)
endif()

if(LUA_FOUND)
	list(APPEND WIRESHARK_QT_UI ${WIRESHARK_LUA_DEBUGGER_UI})
endif()

set(WIRESHARK_QT_UI_SRCS
	${WIRESHARK_QT_UI}
	${WIRESHARK_QT_WIDGETS_UI}
)

set(WIRESHARK_QT_TS
	wireshark_ca.ts
	wireshark_de.ts
	wireshark_en.ts # lupdate -pluralonly
	wireshark_es.ts
	wireshark_fr.ts
	wireshark_ga_IE.ts
	wireshark_hu.ts
	wireshark_id.ts
	wireshark_it.ts
	wireshark_ja_JP.ts
	wireshark_ko.ts
	wireshark_pl.ts
	wireshark_pt_BR.ts
	wireshark_ru.ts
	wireshark_sv.ts
	wireshark_tr_TR.ts
	wireshark_uk.ts
	wireshark_zh_CN.ts
)

# Authors file
add_custom_command(
    OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/authors.csv
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tools/make-authors-csv.py
                    < ${CMAKE_SOURCE_DIR}/AUTHORS
                    > ${CMAKE_CURRENT_BINARY_DIR}/authors.csv
    DEPENDS
        ${CMAKE_SOURCE_DIR}/tools/make-authors-csv.py
        ${CMAKE_SOURCE_DIR}/AUTHORS
)

qrc_register(NAME authors PREFIX "/about")
qrc_add_file(NAME authors FILE "${CMAKE_CURRENT_BINARY_DIR}/authors.csv" ALIAS "authors.csv"
             COMPRESS "zstd" GENERATED ON)
qrc_finalize(NAME authors OUTPUT_VAR AUTHORS_QRC)

# Generate translatable strings from JSON data files for lupdate
GENERATE_JSON_TR_STRINGS(
	INPUT   ${CMAKE_SOURCE_DIR}/resources/json/slides.json
	OUTPUT  ${CMAKE_CURRENT_BINARY_DIR}/slide_tr_strings.cpp
	CONTEXT InfoBannerWidget
	EXTRACT slides:tag,title,description,description_sub,body_text,button_label,url
)

GENERATE_JSON_TR_STRINGS(
	INPUT   ${CMAKE_SOURCE_DIR}/resources/json/learn_card.json
	OUTPUT  ${CMAKE_CURRENT_BINARY_DIR}/learn_card_tr_strings.cpp
	CONTEXT LearnCardWidget
	EXTRACT links:label,short_label,tooltip
	        buttons:label,tooltip
)

# Stylesheet resources
qrc_register(
	NAME stylesheets
	PREFIX "/stylesheets"
)
qrc_add_files(
	NAME stylesheets
	BASE_DIR "${CMAKE_SOURCE_DIR}/ui/stylesheets"
	FILES
	${CMAKE_SOURCE_DIR}/ui/stylesheets/application.qss
	${CMAKE_SOURCE_DIR}/ui/stylesheets/welcome-page.qss
	${CMAKE_SOURCE_DIR}/ui/stylesheets/widgets/accordion-frame.qss
	${CMAKE_SOURCE_DIR}/ui/stylesheets/widgets/capture-card.qss
	${CMAKE_SOURCE_DIR}/ui/stylesheets/widgets/interface-toolbar-lineedit.qss
	${CMAKE_SOURCE_DIR}/ui/stylesheets/widgets/learn-card.qss
	${CMAKE_SOURCE_DIR}/ui/stylesheets/widgets/welcome-header.qss
)
qrc_finalize(NAME stylesheets OUTPUT_VAR STYLESHEETS_QRC)

# JSON data resources
qrc_register(NAME json_resource PREFIX "/json")
qrc_add_file(NAME json_resource FILE  "${CMAKE_SOURCE_DIR}/resources/json/slides.json" ALIAS "slides.json")
qrc_add_file(NAME json_resource FILE  "${CMAKE_SOURCE_DIR}/resources/json/learn_card.json" ALIAS "learn_card.json")
if(CUSTOM_SLIDES_JSON AND EXISTS "${CUSTOM_SLIDES_JSON}")
    qrc_add_file(NAME json_resource FILE  "${CUSTOM_SLIDES_JSON}" ALIAS "slides_custom.json")
endif()
qrc_add_glob(NAME json_resource GLOB "${CMAKE_SOURCE_DIR}/resources/json/banners/*" BASE_DIR "${CMAKE_SOURCE_DIR}/resources/json/banners/" ALIAS_PREFIX "banners/")
qrc_finalize(NAME json_resource OUTPUT_VAR JSON_QRC)

# Theme resources
qrc_register(NAME themes PREFIX "/themes")
add_bundled_themes()
qrc_finalize(NAME themes OUTPUT_VAR THEMES_QRC)

# Drop the file modification time of source files from generated files
# to help with reproducible builds. We do not use QFileInfo.lastModified
# so this has no unwanted side effects. This mtime started appearing in
# Qt 5.8. The option to force the old file format without mtime was
# added in Qt 5.9. See https://bugreports.qt.io/browse/QTBUG-58769.
# Force the compression algorithm to zlib, since zstd requires format
# version 3. See https://gitlab.com/wireshark/wireshark/-/issues/18100.
# Use the number of dashes for each argument as documented at
# https://doc.qt.io/qt-6/rcc.html.
set(CMAKE_AUTORCC_OPTIONS --format-version 1)
list(APPEND CMAKE_AUTORCC_OPTIONS -compress-algo zlib)

if(NOT APPLE)
	set(WSICON_QRC ${CMAKE_SOURCE_DIR}/resources/wsicon.qrc)
endif()

qt_add_resources(WIRESHARK_QT_QRC
	../../resources/about.qrc
	../../resources/languages/languages.qrc
	../../resources/theme_icons.qrc
	${WSICON_QRC}
	${I18N_QRC}
	${AUTHORS_QRC}
	${JSON_QRC}
	${STYLESHEETS_QRC}
	${THEMES_QRC}
	OPTIONS ${CMAKE_AUTORCC_OPTIONS}
)

set_source_files_properties(
	${WIRESHARK_QT_NONGENERATED_SRC}
	PROPERTIES
	COMPILE_FLAGS "${WERROR_COMMON_FLAGS}"
)

set_source_files_properties(
	wireshark-tap-register.c
	PROPERTIES
	SKIP_AUTOGEN ON
)

register_tap_files(wireshark-tap-register.c
	${WIRESHARK_QT_TAP_SRC}
)

source_group("ui\\UIC Files" FILES ${WIRESHARK_QT_UI_SRCS})
source_group("ui\\qrc" FILES ${WIRESHARK_QT_QRC})
source_group("ui\\Header" FILES ${WIRESHARK_QT_HEADERS})
source_group("ui\\Widget Header" FILES ${WIRESHARK_WIDGET_HEADERS})
source_group("ui\\Widget Source" FILES ${WIRESHARK_WIDGET_SRCS})
source_group("ui\\Utils Headers Files" FILES ${WIRESHARK_UTILS_HEADERS})
source_group("ui\\Utils Source" FILES ${WIRESHARK_UTILS_SRCS})
source_group("ui\\Models Headers" FILES ${WIRESHARK_MODEL_HEADERS})
source_group("ui\\Models Source" FILES ${WIRESHARK_MODEL_SRCS})
source_group("ui\\Manager Headers" FILES ${WIRESHARK_MANAGER_HEADERS})
source_group("ui\\Manager Source" FILES ${WIRESHARK_MANAGER_SRCS})

add_library(qtui OBJECT
	#Included so that Visual Studio can properly put header files in solution
	${WIRESHARK_QT_HEADERS}
	${WIRESHARK_WIDGET_HEADERS}
	${WIRESHARK_3RD_PARTY_WIDGET_HEADERS}
	${WIRESHARK_MANAGER_HEADERS}
	${WIRESHARK_UTILS_HEADERS}
	${WIRESHARK_MODEL_HEADERS}

	${WIRESHARK_QT_NONGENERATED_SRC}
	${WIRESHARK_3RD_PARTY_WIDGET_SRCS}

	# Generated translation markers for JSON data (lupdate only)
	${CMAKE_CURRENT_BINARY_DIR}/slide_tr_strings.cpp
	${CMAKE_CURRENT_BINARY_DIR}/learn_card_tr_strings.cpp

	# For AUTOUIC and AUTORCC.
	${WIRESHARK_QT_UI_SRCS}
	${WIRESHARK_QT_QRC}

	${WIRESHARK_QT_TAP_SRC}
	wireshark-tap-register.c
)

target_link_libraries(qtui PUBLIC
	Qt6::Concurrent
	Qt6::Network
	Qt6::PrintSupport
	Qt6::Svg
	Qt6::Widgets
)
if(Qt6Multimedia_FOUND)
	target_link_libraries(qtui PUBLIC Qt6::Multimedia)
endif()
if(Qt6DBus_FOUND)
	target_link_libraries(qtui PUBLIC Qt6::DBus)
endif()

target_link_libraries(qtui
	PRIVATE
		GCrypt::GCrypt
		$<TARGET_NAME_IF_EXISTS:Minizipng::Minizipng>
		$<TARGET_NAME_IF_EXISTS:ZLIB::ZLIB>
		$<TARGET_NAME_IF_EXISTS:ZLIBNG::ZLIBNG>
)

target_include_directories(qtui
	SYSTEM PRIVATE
		${MINIZIP_INCLUDE_DIRS}
		${PCAP_INCLUDE_DIRS}
		${SPEEXDSP_INCLUDE_DIRS}
		${WINSPARKLE_INCLUDE_DIRS}
	PRIVATE
		${CMAKE_CURRENT_BINARY_DIR}
		${CMAKE_CURRENT_SOURCE_DIR}
		${CMAKE_CURRENT_SOURCE_DIR}/lua_debugger
)

set_target_properties(qtui PROPERTIES
	LINK_FLAGS "${WS_LINK_FLAGS}"
	AUTOMOC ON
	AUTOUIC ON
	# AUTORCC not needed with qt_add_resources
	#AUTORCC ON
)

# Regression test for the stylesheet length scaling; Qt Core and Widgets
# headers only, no QApplication. Run by test/suite_unittests.py.
add_executable(qt_zoom_scaling_test EXCLUDE_FROM_ALL
	utils/zoom_scaling.cpp
	utils/zoom_scaling_test.cpp
)

target_include_directories(qt_zoom_scaling_test
	PRIVATE
		${CMAKE_SOURCE_DIR}
		${CMAKE_BINARY_DIR}
)

target_link_libraries(qt_zoom_scaling_test Qt${qtver}::Core Qt${qtver}::Widgets)

set_target_properties(qt_zoom_scaling_test PROPERTIES
	FOLDER "Tests"
	EXCLUDE_FROM_DEFAULT_BUILD True
	AUTOMOC OFF
	AUTOUIC OFF
	AUTORCC OFF
	COMPILE_FLAGS "${WERROR_COMMON_FLAGS}"
)

# Qt also provides translation catalogs for strings used in Qt modules
# https://doc.qt.io/qt-6/localization.html#available-catalogs
# main_application.cpp loads these too via QLibraryInfo::TranslationPath
# On UN*X systems these will tend to be located in a common directory, e.g.
# /usr/share/qt6/translations
# On Windows that path will map to a relative path translations within the
# app installation directory, but windeployqt will handle merging the
# translations catalogs for all modules we find (we need the qtbase catalog
# and optionally qtmultimedia) and then deploying them to the application
# subdirectory.
# However, on MinGW QLibraryInfo::TranslationPath resolves to the common
# directory both when cross-compiling or for MSYS2 (and sometimes apparently
# as the common directory but relative to the application directory), which
# doesn't work for building a NSIS package and windeployqt does not fix this.
# So to make this work properly we would need to manually do those merging
# and deploying steps.
#
# Below uses the Qt 6.2 signature for qt_add_lrelease. Eventually it would
# be good to use the newer signature in order to merge the Qt provided
# translation catalogs.
# https://doc.qt.io/qt-6/qtlinguist-cmake-qt-add-lrelease.html
qt_add_lrelease(qtui
	TS_FILES ${WIRESHARK_QT_TS}
	QM_FILES_OUTPUT_VARIABLE WIRESHARK_QT_QM
	OPTIONS -silent
)
# Translation resource (i18n)
qt_add_resources(qtui "i18n"
	PREFIX "/i18n"
	BASE "${CMAKE_CURRENT_BINARY_DIR}"
	FILES "${WIRESHARK_QT_QM}"
)

if(MSVC)
	set_target_properties(qtui PROPERTIES LINK_FLAGS_DEBUG "${WS_MSVC_DEBUG_LINK_FLAGS}")
	# https://bugreports.qt.io/browse/QTBUG-118993
	if(Qt${qtver}Widgets_VERSION VERSION_LESS "6.5.4")
		target_compile_definitions(qtui PUBLIC _SILENCE_STDEXT_ARR_ITERS_DEPRECATION_WARNING)
	endif()
endif()

CHECKAPI(
	NAME
		ui-qt
	SWITCHES
		--nocheck-shadow
	SOURCES
		# QCustomPlot (WIRESHARK_3RD_PARTY_WIDGET_{HEADERS,SRCS}) uses
		# prohibited APIs.
		${WIRESHARK_QT_HEADERS}
		${WIRESHARK_WIDGET_HEADERS}
		${WIRESHARK_MANAGER_HEADERS}
		${WIRESHARK_UTILS_HEADERS}
		${WIRESHARK_MODEL_HEADERS}

		${WIRESHARK_QT_SRC}
		${WIRESHARK_WIDGET_SRCS}
		${WIRESHARK_MANAGER_SRCS}
		${WIRESHARK_UTILS_SRCS}
		${WIRESHARK_MODEL_SRCS}
		${WIRESHARK_QT_TAP_SRC}
)

#
# Editor modelines  -  https://www.wireshark.org/tools/modelines.html
#
# Local variables:
# c-basic-offset: 8
# tab-width: 8
# indent-tabs-mode: t
# End:
#
# vi: set shiftwidth=8 tabstop=8 noexpandtab:
# :indentSize=8:tabSize=8:noTabs=false:
#
