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
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/adaptive_tool_button.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/additional_toolbar.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/apply_line_edit.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/search_line_edit.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/base_data_source_view.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/capture_card_widget.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/capture_filter_entry.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/display_filter_entry.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/clickable_label.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/collapsible_section.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/compression_group_box.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/copy_from_profile_button.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/detachable_tabwidget.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/display_filter_edit.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/dissector_syntax_line_edit.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/dissector_tables_view.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/drag_drop_toolbar.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/drag_label.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/editor_file_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/elided_label.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/expert_info_view.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/field_filter_edit.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/filter_edit.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/in_packet_find_edit.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/filter_expression_edit.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/filter_expression_toolbar.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/find_line_edit.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/follow_stream_text.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/font_selection_widget.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/hex_data_source_view.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/interface_toolbar_lineedit.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/json_data_source_view.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/label_stack.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/match_count_label.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/info_banner_widget.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/learn_card_widget.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/overlay_scroll_bar.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/adaptive_header_view.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/packet_list_header.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/packet_list_pane.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/path_selection_edit.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/pinned_column_header.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/pinned_column_view.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/pinned_overlay_view.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/pinned_row_view.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/pref_module_view.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/list_edit_buttons.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/include_parent_check_box.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/profile_tree_view.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/qcp_axis_ticker_elided.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/qcp_axis_ticker_si.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/qcp_spacer_legend_item.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/qcp_string_legend_item.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/range_syntax_lineedit.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/resize_header_view.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/resolved_addresses_view.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/rowmove_tree_view.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/shark_swim_widget.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/splash_overlay.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/syntax_line_edit.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/text_finder.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/tabnav_tree_view.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/theme_code_view.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/theme_color_editor.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/theme_preview_pick.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/theme_preview_widget.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/theme_welcome_preview.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/traffic_tab.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/traffic_tree.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/traffic_types_list.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/welcome_header_widget.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/wireshark_file_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/customplot.h
)

set (STRATOSHARK_WIDGET_HEADERS ${WIRESHARK_WIDGET_HEADERS})

set(WIRESHARK_3RD_PARTY_WIDGET_HEADERS
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/qcustomplot.h
)

set (STRATOSHARK_3RD_PARTY_WIDGET_HEADERS ${WIRESHARK_3RD_PARTY_WIDGET_HEADERS})

set(WIRESHARK_MANAGER_HEADERS
	${CMAKE_SOURCE_DIR}/ui/qt/manager/interface_list_manager.h
	${CMAKE_SOURCE_DIR}/ui/qt/manager/interface_statistics.h
	${CMAKE_SOURCE_DIR}/ui/qt/manager/interface_stats_worker.h
	${CMAKE_SOURCE_DIR}/ui/qt/manager/preference_manager.h
	${CMAKE_SOURCE_DIR}/ui/qt/manager/wireshark_preference.h
)

set (STRATOSHARK_MANAGER_HEADERS ${WIRESHARK_MANAGER_HEADERS})

set(WIRESHARK_UTILS_HEADERS
	${CMAKE_SOURCE_DIR}/ui/qt/utils/byte_view_text_cells.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/color_utils.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/coloring_rule_utils.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/data_printer.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/field_information.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/font_manager.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/frame_information.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/idata_printable.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/jsonc_document.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/plot_theme.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/profile_switcher.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/proto_node.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/qt_ui_utils.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/software_update.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/software_update_backend.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/stat_table_exporter.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/text_match_count.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/theme_manager.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/zoom_scaling.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/theme_styler.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/color_math.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/legacy_color_prefs_migration.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/native_title_bar.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/native_push_button.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/system_theme_detector.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/theme_format.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/theme_palette_builder.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/theme_parser.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/theme_stylesheet_loader.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/theme_token_handler.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/theme_writer.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/themed_icon.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/contrast_adapt_icon.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/themed_shape_icon.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/icon_engine_utils.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/unique_name.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/variant_pointer.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/wireshark_mime_data.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/wireshark_zip_helper.h
	${CMAKE_SOURCE_DIR}/ui/qt/utils/workspace_state.h
)

set (STRATOSHARK_UTILS_HEADERS ${WIRESHARK_UTILS_HEADERS})

set(WIRESHARK_MODEL_HEADERS
	${CMAKE_SOURCE_DIR}/ui/qt/models/astringlist_list_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/atap_data_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/bookmark_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/cache_proxy_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/capture_filter_bookmark_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/display_filter_bookmark_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/capture_filter_completer.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/display_filter_completer.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/capture_filter_history_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/display_filter_history_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/capture_filter_validator.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/display_filter_validator.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/coloring_rules_delegate.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/coloring_rules_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/tag_column_delegate.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/tagging_rules_delegate.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/tagging_rules_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/column_list_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/decode_as_delegate.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/decode_as_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/dissector_tables_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/distribution_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/enabled_protocols_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/expert_info_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/expert_info_proxy_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/fileset_entry_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/filter_completer.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/filter_history_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/filter_list_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/filter_validator.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/info_proxy_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/inherited_rules_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/interface_sort_filter_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/interface_tree_cache_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/interface_tree_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/numeric_value_chooser_delegate.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/packet_list_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/packet_list_proxy_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/packet_list_record.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/pinned_rows_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/path_selection_delegate.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/percent_bar_delegate.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/pref_delegate.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/pref_models.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/profile_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/proto_tree_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/recentcapturefiles_list_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/multi_color_packet_delegate.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/related_packet_delegate.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/in_packet_find_delegate.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/resolved_addresses_models.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/sparkline_delegate.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/supported_protocols_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/timeline_delegate.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/tree_model_helpers.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/uat_delegate.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/uat_model.h
	${CMAKE_SOURCE_DIR}/ui/qt/models/url_link_delegate.h
)

set (STRATOSHARK_MODEL_HEADERS ${WIRESHARK_MODEL_HEADERS})

# All .h files which inherit from QObject aka which use the Q_OBJECT macro
# need to go here.
set(WIRESHARK_QT_HEADERS
	${CMAKE_SOURCE_DIR}/ui/qt/about_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/accordion_frame.h
	${CMAKE_SOURCE_DIR}/ui/qt/address_editor_frame.h
	${CMAKE_SOURCE_DIR}/ui/qt/capture_comment_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/capture_file_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/capture_file_properties_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/capture_file.h
	${CMAKE_SOURCE_DIR}/ui/qt/capture_options_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/capture_preferences_frame.h
	${CMAKE_SOURCE_DIR}/ui/qt/coloring_rules_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/tagging_rules_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/column_editor_frame.h
	${CMAKE_SOURCE_DIR}/ui/qt/column_preferences_frame.h
	${CMAKE_SOURCE_DIR}/ui/qt/compiled_filter_output.h
	${CMAKE_SOURCE_DIR}/ui/qt/conversation_colorize_action.h
	${CMAKE_SOURCE_DIR}/ui/qt/conversation_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/conversation_hash_tables_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/data_source_tab.h
	${CMAKE_SOURCE_DIR}/ui/qt/decode_as_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/display_filter_expression_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/dissector_tables_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/distribution_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/enabled_protocols_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/endpoint_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/expert_info_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/export_dissection_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/extcap_argument_file.h
	${CMAKE_SOURCE_DIR}/ui/qt/extcap_argument_multiselect.h
	${CMAKE_SOURCE_DIR}/ui/qt/extcap_argument.h
	${CMAKE_SOURCE_DIR}/ui/qt/extcap_options_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/file_set_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/filter_action.h
	${CMAKE_SOURCE_DIR}/ui/qt/filter_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/filter_expression_frame.h
	${CMAKE_SOURCE_DIR}/ui/qt/follow_stream_action.h
	${CMAKE_SOURCE_DIR}/ui/qt/follow_stream_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/font_color_preferences_frame.h
	${CMAKE_SOURCE_DIR}/ui/qt/font_preferences_frame.h
	${CMAKE_SOURCE_DIR}/ui/qt/font_selection_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/funnel_statistics.h
	${CMAKE_SOURCE_DIR}/ui/qt/funnel_string_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/funnel_text_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/geometry_state_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/glib_mainloop_on_qeventloop.h
	${CMAKE_SOURCE_DIR}/ui/qt/graph.h
	${CMAKE_SOURCE_DIR}/ui/qt/graph_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/import_text_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/interface_frame.h
	${CMAKE_SOURCE_DIR}/ui/qt/interface_toolbar.h
	${CMAKE_SOURCE_DIR}/ui/qt/in_packet_find_bar.h
	${CMAKE_SOURCE_DIR}/ui/qt/in_packet_search.h
	${CMAKE_SOURCE_DIR}/ui/qt/io_console_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/io_graph.h
	${CMAKE_SOURCE_DIR}/ui/qt/io_graph_action.h
	${CMAKE_SOURCE_DIR}/ui/qt/io_graph_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/layout_preferences_frame.h
	${CMAKE_SOURCE_DIR}/ui/qt/main_application.h
	${CMAKE_SOURCE_DIR}/ui/qt/main_status_bar.h
	${CMAKE_SOURCE_DIR}/ui/qt/main_window_preferences_frame.h
	${CMAKE_SOURCE_DIR}/ui/qt/main_window.h
	${CMAKE_SOURCE_DIR}/ui/qt/manage_interfaces_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/module_preferences_scroll_area.h
	${CMAKE_SOURCE_DIR}/ui/qt/packet_comment_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/packet_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/packet_format_group_box.h
	${CMAKE_SOURCE_DIR}/ui/qt/packet_format_stack.h
	${CMAKE_SOURCE_DIR}/ui/qt/packet_list.h
	${CMAKE_SOURCE_DIR}/ui/qt/packet_range_group_box.h
	${CMAKE_SOURCE_DIR}/ui/qt/plot.h
	${CMAKE_SOURCE_DIR}/ui/qt/plot_action.h
	${CMAKE_SOURCE_DIR}/ui/qt/plot_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/preference_editor_frame.h
	${CMAKE_SOURCE_DIR}/ui/qt/preferences_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/print_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/profile_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/progress_frame.h
	${CMAKE_SOURCE_DIR}/ui/qt/proto_tree.h
	${CMAKE_SOURCE_DIR}/ui/qt/protocol_hierarchy_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/protocol_preferences_menu.h
	${CMAKE_SOURCE_DIR}/ui/qt/resolved_addresses_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/response_time_delay_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/rsa_keys_frame.h
	${CMAKE_SOURCE_DIR}/ui/qt/search_frame.h
	# XXX Depends on RTP Stream Dialog
	# ${CMAKE_SOURCE_DIR}/ui/qt/sequence_diagram.h
	# ${CMAKE_SOURCE_DIR}/ui/qt/sequence_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/show_packet_bytes_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/simple_statistics_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/stats_tree_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/keyboard_shortcuts_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/supported_protocols_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/tabnav_tree_widget.h
	${CMAKE_SOURCE_DIR}/ui/qt/tap_parameter_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/tcp_stream_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/theme_debug_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/theme_designer_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/time_shift_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/traffic_table_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/uat_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/uat_frame.h
	${CMAKE_SOURCE_DIR}/ui/qt/welcome_page.h
	${CMAKE_SOURCE_DIR}/ui/qt/welcome_page_preferences_frame.h
	${CMAKE_SOURCE_DIR}/ui/qt/wireshark_dialog.h
	${CMAKE_SOURCE_DIR}/ui/qt/marker_dialog.h
)

if(WIRESHARK_CUSTOM_QT_HEADERS)
	list(APPEND WIRESHARK_QT_HEADERS
		${CMAKE_SOURCE_DIR}/ui/qt/${WIRESHARK_CUSTOM_QT_HEADERS}
	)
endif()

if(ENABLE_PCAP)
	list(APPEND WIRESHARK_QT_HEADERS
		${CMAKE_SOURCE_DIR}/ui/qt/capture_info_dialog.h
	)
	if(HAVE_PCAP_REMOTE)
		list(APPEND WIRESHARK_QT_HEADERS
			${CMAKE_SOURCE_DIR}/ui/qt/remote_capture_dialog.h
			${CMAKE_SOURCE_DIR}/ui/qt/remote_settings_dialog.h
		)
	endif()
endif()

if(LUA_FOUND)
	include(${CMAKE_SOURCE_DIR}/ui/qt/lua_debugger/CMakeLists.txt)
	list(APPEND WIRESHARK_QT_HEADERS
		${WIRESHARK_LUA_DEBUGGER_HEADERS}
		${CMAKE_SOURCE_DIR}/ui/qt/widgets/theme_lua_code_preview.h
	)
endif()

set (STRATOSHARK_QT_HEADERS
	stratoshark_application.h
	stratoshark_main_window.h
	stratoshark_about_dialog.h
	stratoshark_capture_file_properties_dialog.h
	stratoshark_follow_stream_dialog.h
	stratoshark_io_graph_dialog.h
	stratoshark_main_status_bar.h
	stratoshark_plot_dialog.h
	stratoshark_profile_dialog.h
	stratoshark_search_frame.h
	${WIRESHARK_QT_HEADERS}
)

set(WIRESHARK_WIDGET_SRCS
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/adaptive_tool_button.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/additional_toolbar.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/apply_line_edit.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/search_line_edit.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/capture_card_widget.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/capture_filter_entry.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/display_filter_entry.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/clickable_label.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/collapsible_section.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/compression_group_box.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/copy_from_profile_button.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/detachable_tabwidget.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/display_filter_edit.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/dissector_syntax_line_edit.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/dissector_tables_view.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/drag_drop_toolbar.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/drag_label.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/editor_file_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/elided_label.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/expert_info_view.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/field_filter_edit.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/filter_edit.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/in_packet_find_edit.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/filter_expression_edit.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/filter_expression_toolbar.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/find_line_edit.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/follow_stream_text.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/font_selection_widget.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/hex_data_source_view.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/interface_toolbar_lineedit.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/json_data_source_view.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/label_stack.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/match_count_label.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/info_banner_widget.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/learn_card_widget.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/overlay_scroll_bar.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/adaptive_header_view.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/packet_list_header.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/packet_list_pane.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/pinned_column_header.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/pinned_column_view.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/pinned_row_view.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/path_selection_edit.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/pref_module_view.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/list_edit_buttons.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/include_parent_check_box.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/profile_tree_view.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/qcp_axis_ticker_elided.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/qcp_axis_ticker_si.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/qcp_spacer_legend_item.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/qcp_string_legend_item.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/range_syntax_lineedit.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/resize_header_view.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/resolved_addresses_view.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/rowmove_tree_view.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/shark_swim_widget.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/splash_overlay.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/syntax_line_edit.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/text_finder.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/tabnav_tree_view.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/theme_code_view.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/theme_color_editor.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/theme_preview_pick.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/theme_preview_widget.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/theme_welcome_preview.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/traffic_tab.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/traffic_tree.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/traffic_types_list.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/welcome_header_widget.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/wireshark_file_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/customplot.cpp
)

set (STRATOSHARK_WIDGET_SRCS ${WIRESHARK_WIDGET_SRCS})

set(WIRESHARK_3RD_PARTY_WIDGET_SRCS
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/qcustomplot.cpp
)

set (STRATOSHARK_3RD_PARTY_WIDGET_SRCS ${WIRESHARK_3RD_PARTY_WIDGET_SRCS})

set(WIRESHARK_MANAGER_SRCS
	${CMAKE_SOURCE_DIR}/ui/qt/manager/interface_list_manager.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/manager/interface_statistics.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/manager/interface_stats_worker.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/manager/preference_manager.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/manager/wireshark_preference.cpp
)

set (STRATOSHARK_MANAGER_SRCS ${WIRESHARK_MANAGER_SRCS})

if(APPLE)
	set(WIRESHARK_THEMES_PLATFORM_SRC
		${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/system_theme_detector_mac.mm
		${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/native_title_bar_mac.mm
		${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/native_push_button_mac.mm
	)
elseif(WIN32)
	set(WIRESHARK_THEMES_PLATFORM_SRC
		${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/system_theme_detector_win.cpp
		${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/native_title_bar_win.cpp
	)
elseif(UNIX)
	set(WIRESHARK_THEMES_PLATFORM_SRC
		${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/system_theme_detector_unix.cpp
		${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/native_title_bar_stub.cpp
	)
else()
	set(WIRESHARK_THEMES_PLATFORM_SRC
		${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/system_theme_detector_stub.cpp
		${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/native_title_bar_stub.cpp
	)
endif()

if(HAVE_SOFTWARE_UPDATE AND WIN32)
	set(WIRESHARK_SOFTWARE_UPDATE_PLATFORM_SRC ${CMAKE_SOURCE_DIR}/ui/qt/utils/software_update_backend_win.cpp)
elseif(HAVE_SOFTWARE_UPDATE AND APPLE)
	set(WIRESHARK_SOFTWARE_UPDATE_PLATFORM_SRC ${CMAKE_SOURCE_DIR}/ui/qt/utils/software_update_backend_mac.cpp)
elseif(HAVE_SOFTWARE_UPDATE)
	set(WIRESHARK_SOFTWARE_UPDATE_PLATFORM_SRC ${CMAKE_SOURCE_DIR}/ui/qt/utils/software_update_backend_linux.cpp)
else()
	set(WIRESHARK_SOFTWARE_UPDATE_PLATFORM_SRC ${CMAKE_SOURCE_DIR}/ui/qt/utils/software_update_backend_stub.cpp)
endif()

set(WIRESHARK_UTILS_SRCS
	${CMAKE_SOURCE_DIR}/ui/qt/utils/byte_view_text_cells.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/color_utils.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/coloring_rule_utils.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/data_printer.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/field_information.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/font_manager.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/frame_information.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/jsonc_document.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/plot_theme.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/profile_switcher.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/proto_node.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/qt_ui_utils.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/software_update.cpp
	${WIRESHARK_SOFTWARE_UPDATE_PLATFORM_SRC}
	${CMAKE_SOURCE_DIR}/ui/qt/utils/stat_table_exporter.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/text_match_count.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/theme_manager.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/zoom_scaling.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/zoom_scaling_widgets.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/theme_styler.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/color_math.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/legacy_color_prefs_migration.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/theme_palette_builder.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/theme_parser.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/theme_stylesheet_loader.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/theme_token_handler.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/theme_writer.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/themed_icon.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/contrast_adapt_icon.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/themed_shape_icon.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/system_theme_detector_common.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/themes/native_title_bar_common.cpp
	${WIRESHARK_THEMES_PLATFORM_SRC}
	${CMAKE_SOURCE_DIR}/ui/qt/utils/wireshark_mime_data.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/wireshark_zip_helper.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/utils/workspace_state.cpp
)

set (STRATOSHARK_UTILS_SRCS ${WIRESHARK_UTILS_SRCS})

set(WIRESHARK_MODEL_SRCS
	${CMAKE_SOURCE_DIR}/ui/qt/models/astringlist_list_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/atap_data_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/bookmark_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/cache_proxy_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/capture_filter_bookmark_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/display_filter_bookmark_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/capture_filter_completer.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/display_filter_completer.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/capture_filter_history_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/display_filter_history_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/capture_filter_validator.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/display_filter_validator.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/coloring_rules_delegate.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/coloring_rules_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/tag_column_delegate.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/tagging_rules_delegate.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/tagging_rules_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/column_list_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/decode_as_delegate.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/decode_as_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/dissector_tables_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/distribution_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/enabled_protocols_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/expert_info_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/expert_info_proxy_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/fileset_entry_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/filter_completer.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/filter_history_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/filter_list_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/filter_validator.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/info_proxy_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/interface_sort_filter_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/interface_tree_cache_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/interface_tree_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/numeric_value_chooser_delegate.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/packet_list_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/packet_list_proxy_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/packet_list_record.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/pinned_rows_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/path_selection_delegate.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/percent_bar_delegate.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/pref_delegate.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/pref_models.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/profile_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/proto_tree_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/recentcapturefiles_list_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/multi_color_packet_delegate.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/related_packet_delegate.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/in_packet_find_delegate.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/resolved_addresses_models.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/sparkline_delegate.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/supported_protocols_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/timeline_delegate.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/uat_delegate.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/uat_model.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/models/url_link_delegate.cpp
)

set (STRATOSHARK_MODEL_SRCS ${WIRESHARK_MODEL_SRCS})

set(WIRESHARK_QT_SRC
	${CMAKE_SOURCE_DIR}/ui/qt/about_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/accordion_frame.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/address_editor_frame.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/capture_comment_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/capture_file_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/capture_file_properties_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/capture_file.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/capture_options_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/capture_preferences_frame.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/coloring_rules_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/tagging_rules_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/column_editor_frame.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/column_preferences_frame.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/compiled_filter_output.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/conversation_colorize_action.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/conversation_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/conversation_hash_tables_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/data_source_tab.cpp
	# XXX Required by packet list
	${CMAKE_SOURCE_DIR}/ui/qt/decode_as_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/display_filter_expression_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/dissector_tables_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/enabled_protocols_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/endpoint_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/export_dissection_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/extcap_argument_file.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/extcap_argument_multiselect.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/extcap_argument.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/extcap_options_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/file_set_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/filter_action.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/filter_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/filter_expression_frame.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/follow_stream_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/follow_stream_action.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/font_color_preferences_frame.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/font_preferences_frame.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/font_selection_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/funnel_string_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/funnel_text_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/geometry_state_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/glib_mainloop_on_qeventloop.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/graph_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/import_text_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/interface_frame.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/interface_toolbar.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/in_packet_find_bar.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/in_packet_search.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/io_console_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/io_graph_action.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/layout_preferences_frame.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/main_application.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/main_status_bar.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/main_window_layout.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/main_window_preferences_frame.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/main_window.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/manage_interfaces_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/module_preferences_scroll_area.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/packet_comment_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/packet_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/packet_format_group_box.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/packet_format_stack.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/packet_list.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/packet_range_group_box.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/plot_action.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/preference_editor_frame.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/preferences_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/print_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/profile_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/progress_frame.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/proto_tree.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/protocol_hierarchy_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/protocol_preferences_menu.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/resolved_addresses_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/response_time_delay_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/rsa_keys_frame.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/search_frame.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/show_packet_bytes_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/simple_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/simple_statistics_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/keyboard_shortcuts_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/supported_protocols_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/tabnav_tree_widget.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/tap_parameter_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/tcp_stream_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/theme_debug_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/theme_designer_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/time_shift_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/traffic_table_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/uat_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/uat_frame.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/welcome_page.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/welcome_page_preferences_frame.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/wireshark_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/marker_dialog.cpp
)

if(WIRESHARK_CUSTOM_QT_SRCS)
	list(APPEND WIRESHARK_QT_SRC
		${CMAKE_SOURCE_DIR}/ui/qt/${WIRESHARK_CUSTOM_QT_SRCS}
	)
endif()

if(ENABLE_PCAP)
	list(APPEND WIRESHARK_QT_SRC
		${CMAKE_SOURCE_DIR}/ui/qt/capture_info_dialog.cpp
	)
	if(HAVE_PCAP_REMOTE)
		list(APPEND WIRESHARK_QT_SRC
			${CMAKE_SOURCE_DIR}/ui/qt/remote_capture_dialog.cpp
			${CMAKE_SOURCE_DIR}/ui/qt/remote_settings_dialog.cpp
		)
	endif()
endif()

if(LUA_FOUND)
	list(APPEND WIRESHARK_QT_SRC
		${WIRESHARK_LUA_DEBUGGER_SRCS}
		${CMAKE_SOURCE_DIR}/ui/qt/widgets/theme_lua_code_preview.cpp
	)
endif()

set (STRATOSHARK_QT_SRC
	stratoshark_application.cpp
	stratoshark_main.cpp
	stratoshark_main_window.cpp
	stratoshark_main_window_slots.cpp
	stratoshark_about_dialog.cpp
	stratoshark_capture_file_properties_dialog.cpp
	stratoshark_follow_stream_dialog.cpp
	stratoshark_io_graph_dialog.cpp
	stratoshark_main_status_bar.cpp
	stratoshark_plot_dialog.cpp
	stratoshark_profile_dialog.cpp
	stratoshark_search_frame.cpp
	${WIRESHARK_QT_SRC})

set(WIRESHARK_QT_TAP_SRC
	${CMAKE_SOURCE_DIR}/ui/qt/distribution_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/expert_info_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/funnel_statistics.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/graph.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/io_graph.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/io_graph_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/plot.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/plot_dialog.cpp
	${CMAKE_SOURCE_DIR}/ui/qt/stats_tree_dialog.cpp
	${WIRESHARK_CUSTOM_TAP_SRC}
)

set (STRATOSHARK_QT_TAP_SRC ${WIRESHARK_QT_TAP_SRC})

set(WIRESHARK_QT_FILES
	${WIRESHARK_QT_SRC}
	${WIRESHARK_QT_TAP_SRC}
)

set (STRATOSHARK_QT_FILES ${WIRESHARK_QT_FILES})

set(WIRESHARK_QT_UI
	${CMAKE_SOURCE_DIR}/ui/qt/about_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/address_editor_frame.ui
	${CMAKE_SOURCE_DIR}/ui/qt/capture_comment_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/capture_file_properties_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/capture_info_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/capture_options_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/capture_preferences_frame.ui
	${CMAKE_SOURCE_DIR}/ui/qt/coloring_rules_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/tagging_rules_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/column_editor_frame.ui
	${CMAKE_SOURCE_DIR}/ui/qt/column_preferences_frame.ui
	${CMAKE_SOURCE_DIR}/ui/qt/compiled_filter_output.ui
	${CMAKE_SOURCE_DIR}/ui/qt/conversation_hash_tables_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/decode_as_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/display_filter_expression_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/dissector_tables_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/distribution_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/enabled_protocols_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/expert_info_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/extcap_options_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/file_set_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/filter_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/filter_expression_frame.ui
	${CMAKE_SOURCE_DIR}/ui/qt/follow_stream_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/font_color_preferences_frame.ui
	${CMAKE_SOURCE_DIR}/ui/qt/font_preferences_frame.ui
	${CMAKE_SOURCE_DIR}/ui/qt/font_selection_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/funnel_string_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/funnel_text_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/import_text_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/interface_frame.ui
	${CMAKE_SOURCE_DIR}/ui/qt/interface_toolbar.ui
	${CMAKE_SOURCE_DIR}/ui/qt/keyboard_shortcuts_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/io_console_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/io_graph_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/layout_preferences_frame.ui
	${CMAKE_SOURCE_DIR}/ui/qt/main_window_preferences_frame.ui
	${CMAKE_SOURCE_DIR}/ui/qt/manage_interfaces_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/module_preferences_scroll_area.ui
	${CMAKE_SOURCE_DIR}/ui/qt/packet_comment_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/packet_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/packet_format_group_box.ui
	${CMAKE_SOURCE_DIR}/ui/qt/packet_format_carrays_group_box.ui
	${CMAKE_SOURCE_DIR}/ui/qt/packet_format_csv_group_box.ui
	${CMAKE_SOURCE_DIR}/ui/qt/packet_format_json_group_box.ui
	${CMAKE_SOURCE_DIR}/ui/qt/packet_range_group_box.ui
	${CMAKE_SOURCE_DIR}/ui/qt/plot_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/preference_editor_frame.ui
	${CMAKE_SOURCE_DIR}/ui/qt/preferences_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/print_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/profile_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/progress_frame.ui
	${CMAKE_SOURCE_DIR}/ui/qt/protocol_hierarchy_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/resolved_addresses_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/rsa_keys_frame.ui
	${CMAKE_SOURCE_DIR}/ui/qt/search_frame.ui
	${CMAKE_SOURCE_DIR}/ui/qt/in_packet_find_bar.ui
	# XXX Depends on RTP Stream Dialog
	# ${CMAKE_SOURCE_DIR}/ui/qt/sequence_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/show_packet_bytes_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/supported_protocols_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/tap_parameter_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/tcp_stream_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/theme_designer_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/theme_import_error_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/theme_name_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/time_shift_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/traffic_table_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/uat_dialog.ui
	${CMAKE_SOURCE_DIR}/ui/qt/uat_frame.ui
	${CMAKE_SOURCE_DIR}/ui/qt/welcome_page.ui
	${CMAKE_SOURCE_DIR}/ui/qt/welcome_page_preferences_frame.ui
)

set(WIRESHARK_QT_WIDGETS_UI
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/capture_card_widget.ui
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/font_selection_widget.ui
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/learn_card_widget.ui
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/theme_color_editor.ui
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/theme_welcome_preview.ui
	${CMAKE_SOURCE_DIR}/ui/qt/widgets/welcome_header_widget.ui
)

if(HAVE_PCAP_REMOTE)
	list(APPEND WIRESHARK_QT_UI
		${CMAKE_SOURCE_DIR}/ui/qt/remote_capture_dialog.ui
		${CMAKE_SOURCE_DIR}/ui/qt/remote_settings_dialog.ui
	)
endif()

if(LUA_FOUND)
	list(APPEND WIRESHARK_QT_UI ${WIRESHARK_LUA_DEBUGGER_UI})
endif()

set (STRATOSHARK_QT_UI
	stratoshark_main_window.ui
	${WIRESHARK_QT_UI}
	${WIRESHARK_QT_WIDGETS_UI}
)

set(WIRESHARK_QT_TS
	${CMAKE_SOURCE_DIR}/ui/qt/wireshark_de.ts
	${CMAKE_SOURCE_DIR}/ui/qt/wireshark_en.ts # lupdate -pluralonly
	${CMAKE_SOURCE_DIR}/ui/qt/wireshark_es.ts
	${CMAKE_SOURCE_DIR}/ui/qt/wireshark_fr.ts
	${CMAKE_SOURCE_DIR}/ui/qt/wireshark_it.ts
	${CMAKE_SOURCE_DIR}/ui/qt/wireshark_ja_JP.ts
	${CMAKE_SOURCE_DIR}/ui/qt/wireshark_pl.ts
	${CMAKE_SOURCE_DIR}/ui/qt/wireshark_ru.ts
	${CMAKE_SOURCE_DIR}/ui/qt/wireshark_sv.ts
	${CMAKE_SOURCE_DIR}/ui/qt/wireshark_tr_TR.ts
	${CMAKE_SOURCE_DIR}/ui/qt/wireshark_uk.ts
	${CMAKE_SOURCE_DIR}/ui/qt/wireshark_zh_CN.ts
)

set(STRATOSHARK_QT_TS
	stratoshark_en.ts
	${WIRESHARK_QT_TS}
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

qrc_register(NAME authors TARGET stratoshark PREFIX "/about")
qrc_add_file(NAME authors TARGET stratoshark FILE "${CMAKE_CURRENT_BINARY_DIR}/authors.csv" ALIAS "authors.csv"
             COMPRESS "zstd" GENERATED ON)
qrc_finalize(NAME authors TARGET stratoshark OUTPUT_VAR STRATOSHARK_AUTHORS_QRC)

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
	TARGET stratoshark
	PREFIX "/stylesheets"
)
qrc_add_files(
	NAME stylesheets
	TARGET stratoshark
	BASE_DIR "${CMAKE_SOURCE_DIR}/ui/stylesheets"
	FILES
	${CMAKE_SOURCE_DIR}/ui/stylesheets/application.qss
	${CMAKE_SOURCE_DIR}/ui/stylesheets/widgets/accordion-frame.qss
	${CMAKE_SOURCE_DIR}/ui/stylesheets/widgets/capture-card.qss
	${CMAKE_SOURCE_DIR}/ui/stylesheets/widgets/interface-toolbar-lineedit.qss
	${CMAKE_SOURCE_DIR}/ui/stylesheets/widgets/learn-card.qss
	${CMAKE_SOURCE_DIR}/ui/stylesheets/widgets/welcome-header.qss
)
qrc_finalize(NAME stylesheets TARGET stratoshark OUTPUT_VAR STRATOSHARK_STYLESHEETS_QRC)

# JSON data resources
qrc_register(NAME json_resource TARGET stratoshark PREFIX "/json")
qrc_add_file(NAME json_resource TARGET stratoshark FILE  "${CMAKE_SOURCE_DIR}/resources/json/slides.json" ALIAS "slides.json")
qrc_add_file(NAME json_resource TARGET stratoshark FILE  "${CMAKE_SOURCE_DIR}/resources/json/learn_card.json" ALIAS "learn_card.json")
if(CUSTOM_SLIDES_JSON AND EXISTS "${CUSTOM_SLIDES_JSON}")
    qrc_add_file(NAME json_resource TARGET stratoshark FILE  "${CUSTOM_SLIDES_JSON}" ALIAS "slides_custom.json")
endif()
qrc_add_glob(NAME json_resource TARGET stratoshark GLOB "${CMAKE_SOURCE_DIR}/resources/json/banners/*" ALIAS_PREFIX "banners/")
qrc_finalize(NAME json_resource TARGET stratoshark OUTPUT_VAR STRATOSHARK_JSON_QRC)

# Theme resources
qrc_register(NAME themes TARGET stratoshark PREFIX "/themes")
add_bundled_themes(TARGET stratoshark)
qrc_finalize(NAME themes TARGET stratoshark OUTPUT_VAR STRATOSHARK_THEMES_QRC)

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

if (NOT APPLE)
	set(SSICON_QRC ${CMAKE_SOURCE_DIR}/resources/ssicon.qrc)
endif()

qt_add_resources(STRATOSHARK_QT_QRC
	${CMAKE_SOURCE_DIR}/resources/about.qrc
	${CMAKE_SOURCE_DIR}/resources/languages/languages.qrc
	${SSICON_QRC}
	${CMAKE_SOURCE_DIR}/resources/theme_icons.qrc
	${STRATOSHARK_I18N_QRC}
	${STRATOSHARK_AUTHORS_QRC}
	${STRATOSHARK_JSON_QRC}
	${STRATOSHARK_STYLESHEETS_QRC}
	${STRATOSHARK_THEMES_QRC}
	OPTIONS ${CMAKE_AUTORCC_OPTIONS}
)

set_source_files_properties(
	${STRATOSHARK_QT_FILES}
	PROPERTIES
	COMPILE_FLAGS "${WERROR_COMMON_FLAGS}"
)

set_source_files_properties(
	stratoshark-tap-register.c
	PROPERTIES
	SKIP_AUTOGEN ON
)

add_definitions(${QT_DEFINITIONS})

register_tap_files(stratoshark-tap-register.c
	${STRATOSHARK_QT_TAP_SRC}
)

source_group("ui\\UIC Files" FILES ${STRATOSHARK_QT_UI})
source_group("ui\\qrc" FILES ${STRATOSHARK_QT_QRC})
source_group("ui\\Header" FILES ${STRATOSHARK_QT_HEADERS})
source_group("ui\\Widget Header" FILES ${STRATOSHARK_WIDGET_HEADERS})
source_group("ui\\Widget Source" FILES ${STRATOSHARK_WIDGET_SRCS})
source_group("ui\\Utils Headers Files" FILES ${STRATOSHARK_UTILS_HEADERS})
source_group("ui\\Utils Source" FILES ${STRATOSHARK_UTILS_SRCS})
source_group("ui\\Models Headers" FILES ${STRATOSHARK_MODEL_HEADERS})
source_group("ui\\Models Source" FILES ${STRATOSHARK_MODEL_SRCS})
source_group("ui\\Manager Headers" FILES ${STRATOSHARK_MANAGER_HEADERS})
source_group("ui\\Manager Source" FILES ${STRATOSHARK_MANAGER_SRCS})

add_library(ui_stratoshark OBJECT
	#Included so that Visual Studio can properly put header files in solution
	${STRATOSHARK_QT_HEADERS}
	${STRATOSHARK_WIDGET_HEADERS}
	${STRATOSHARK_3RD_PARTY_WIDGET_HEADERS}
	${STRATOSHARK_MANAGER_HEADERS}
	${STRATOSHARK_UTILS_HEADERS}
	${STRATOSHARK_MODEL_HEADERS}

	${STRATOSHARK_QT_SRC}
	${STRATOSHARK_WIDGET_SRCS}
	${STRATOSHARK_3RD_PARTY_WIDGET_SRCS}
	${STRATOSHARK_MANAGER_SRCS}
	${STRATOSHARK_UTILS_SRCS}
	${STRATOSHARK_MODEL_SRCS}

	# Generated translation markers for JSON data (lupdate only)
	${CMAKE_CURRENT_BINARY_DIR}/slide_tr_strings.cpp
	${CMAKE_CURRENT_BINARY_DIR}/learn_card_tr_strings.cpp

	# For AUTOUIC and AUTORCC.
	${STRATOSHARK_QT_UI}
	${STRATOSHARK_QT_QRC}

	${STRATOSHARK_QT_TAP_SRC}
	stratoshark-tap-register.c
)

target_link_libraries(ui_stratoshark
	PRIVATE
		GCrypt::GCrypt
		$<TARGET_NAME_IF_EXISTS:Minizipng::Minizipng>
		$<TARGET_NAME_IF_EXISTS:ZLIB::ZLIB>
		$<TARGET_NAME_IF_EXISTS:ZLIBNG::ZLIBNG>
)

target_include_directories(ui_stratoshark
	SYSTEM PRIVATE
		${MINIZIP_INCLUDE_DIRS}
		${PCAP_INCLUDE_DIRS}
		${SPEEXDSP_INCLUDE_DIRS}
		${WINSPARKLE_INCLUDE_DIRS}
	PRIVATE
		${CMAKE_CURRENT_BINARY_DIR}
		${CMAKE_CURRENT_SOURCE_DIR}
		${CMAKE_SOURCE_DIR}/ui/qt
		${CMAKE_SOURCE_DIR}/ui/qt/lua_debugger
)

target_link_libraries(ui_stratoshark PUBLIC
	Qt6::Concurrent
	Qt6::PrintSupport
	Qt6::Svg
	Qt6::Widgets
)
if(Qt6Multimedia_FOUND)
	target_link_libraries(ui_stratoshark PUBLIC Qt6::Multimedia)
endif()
if(Qt6DBus_FOUND)
	target_link_libraries(ui_stratoshark PUBLIC Qt6::DBus)
endif()

set_target_properties(ui_stratoshark PROPERTIES
	LINK_FLAGS "${WS_LINK_FLAGS}"
	AUTOMOC ON
	AUTOUIC ON
	# AUTORCC not needed with qt_add_resources
	#AUTORCC ON
)

qt_add_lrelease(ui_stratoshark
	TS_FILES ${STRATOSHARK_QT_TS}
	QM_FILES_OUTPUT_VARIABLE STRATOSHARK_QT_QM
	OPTIONS -silent
)

# Translation resource (i18n)
qt_add_resources(ui_stratoshark "i18n"
	PREFIX "/i18n"
	BASE "${CMAKE_CURRENT_BINARY_DIR}"
	FILES "${STRATOSHARK_QT_QM}"
)

if(MSVC)
	set_target_properties(ui_stratoshark PROPERTIES LINK_FLAGS_DEBUG "${WS_MSVC_DEBUG_LINK_FLAGS}")
	# https://bugreports.qt.io/browse/QTBUG-118993
	if(Qt${qtver}Widgets_VERSION VERSION_LESS "6.5.4")
	       target_compile_definitions(ui_stratoshark PUBLIC _SILENCE_STDEXT_ARR_ITERS_DEPRECATION_WARNING)
	endif()
endif()

CHECKAPI(
	NAME
		ui-qt-stratoshark
	SWITCHES
		--nocheck-shadow
	SOURCES
		# QCustomPlot (STRATOSHARK_3RD_PARTY_WIDGET_{HEADERS,SRCS}) uses
		# prohibited APIs.
		${STRATOSHARK_QT_HEADERS}
		${STRATOSHARK_WIDGET_HEADERS}
		${STRATOSHARK_MANAGER_HEADERS}
		${STRATOSHARK_UTILS_HEADERS}
		${STRATOSHARK_MODEL_HEADERS}

		${STRATOSHARK_QT_SRC}
		${STRATOSHARK_WIDGET_SRCS}
		${STRATOSHARK_MANAGER_SRCS}
		${STRATOSHARK_UTILS_SRCS}
		${STRATOSHARK_MODEL_SRCS}
		${STRATOSHARK_QT_TAP_SRC}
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
