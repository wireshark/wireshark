# CMakeLists.txt
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
#


if(UNIX)
	set(PLATFORM_CAPUTILS_SRC
		capture-pcap-util-unix.c
	)
endif()

if(WIN32)
	set(PLATFORM_CAPUTILS_SRC
		capture_win_ifnames.c
		capture-wpcap.c
	)
endif()

set(CAPUTILS_SRC
	${PLATFORM_CAPUTILS_SRC}
	capture-pcap-util.c
)

set_source_files_properties(
	${CAPUTILS_SRC}
	PROPERTIES
	COMPILE_FLAGS "${WERROR_COMMON_FLAGS}"
)

set(caputils_targets caputils)
add_library(caputils STATIC ${CAPUTILS_SRC})
target_link_libraries(caputils PRIVATE wsutil)

if(WIN32)
	add_library(caputils_static_wsutil STATIC ${CAPUTILS_SRC})
	target_compile_definitions(caputils_static_wsutil PRIVATE ENABLE_STATIC)
	target_link_libraries(caputils_static_wsutil PRIVATE wsutil_static)
	list(APPEND caputils_targets caputils_static_wsutil)
endif()

foreach(_caputils_target IN LISTS caputils_targets)
	target_link_libraries(${_caputils_target}
		PUBLIC
			$<$<BOOL:${PCAP_FOUND}>:pcap::pcap>
		PRIVATE
			${WIN_IPHLPAPI_LIBRARY}
	)
	if(WIN32 AND HAVE_LIBPCAP)
		# For capture-wpcap.c
		target_link_libraries(${_caputils_target}
			PRIVATE
				$<TARGET_NAME_IF_EXISTS:GLib2::GModule>
		)
	endif()
endforeach()

set_target_properties(${caputils_targets} PROPERTIES FOLDER "Libs")

set(CAPCHILD_SRC
	capture_ifinfo.c
	capture_sync.c
	sync_pipe_read.c
	sync_pipe_write.c
)

set_source_files_properties(
	${CAPCHILD_SRC}
	PROPERTIES
	COMPILE_FLAGS "${WERROR_COMMON_FLAGS}"
)

file(GLOB CAPCHILD_HEADERS capture_session.h sync_pipe.h)

add_library(capchild STATIC
	${CAPCHILD_SRC}
)

target_link_libraries(capchild
	PRIVATE
		wsutil
		$<$<BOOL:${PCAP_FOUND}>:pcap::pcap>
)

set_target_properties(capchild PROPERTIES
	LINK_FLAGS "${WS_LINK_FLAGS}"
	FOLDER "Libs")
if(MSVC)
	set_target_properties(capchild PROPERTIES LINK_FLAGS_DEBUG "${WS_MSVC_DEBUG_LINK_FLAGS}")
endif()

add_library(iface_monitor STATIC
	iface_monitor.c
	ws80211_utils.c
)

target_link_libraries(iface_monitor
	PRIVATE
		${NL_LIBRARIES}
)

target_include_directories(iface_monitor SYSTEM
	PRIVATE
		${NL_INCLUDE_DIRS}
)

CHECKAPI(
	NAME
	  caputils-base
	SWITCHES
	SOURCES
	  ${CAPUTILS_SRC}
)
CHECKAPI(
	NAME
	  caputils-todo
	SWITCHES
	  -M
	SOURCES
	  ${CAPUTILS_SRC}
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
