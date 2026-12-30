# CMakeLists.txt
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
if(DEFINED ENV{FORCE_CMAKE_NINJA_NON_VERBOSE})
	#
	# Forcibly unset CMAKE_VERBOSE_MAKEFILE,
	# to make *CERTAIN* that we don't do
	# anything verbose here!
	#
	unset(CMAKE_VERBOSE_MAKEFILE CACHE)
endif()

# https://doc.qt.io/qt-6/cmake-supported-cmake-versions.html
cmake_minimum_required(VERSION 3.22)
if(POLICY CMP0135)
	cmake_policy(SET CMP0135 NEW)
endif()
# Select the MSVC debug information format with
# CMAKE_MSVC_DEBUG_INFORMATION_FORMAT, which ENABLE_CCACHE uses. The
# default is still /Zi.
if(POLICY CMP0141)
	cmake_policy(SET CMP0141 NEW)
endif()

if(WIN32 AND NOT DEFINED ENV{MSYSTEM})
	set(_project_name Wireshark)
	set(STRATOSHARK_NAME Stratoshark)
else()
	set(_project_name wireshark)
	set(STRATOSHARK_NAME stratoshark)
endif()

project(${_project_name} C CXX)
string(TOLOWER "${PROJECT_NAME}" PROJECT_NAME_LOWER)

#
# Make sure the C and C++ compilers support C17 and C++17, and recommend
# using GCC or Clang if they don't.
#
if(NOT "c_std_17" IN_LIST CMAKE_C_COMPILE_FEATURES)
	message(FATAL_ERROR "The C compiler you're using does not support C17, but Wireshark and Stratoshark require it; use GCC or Clang.")
endif()
if(NOT "cxx_std_17" IN_LIST CMAKE_CXX_COMPILE_FEATURES)
	message(FATAL_ERROR "The C++ compiler you're using does not support C++17, but Wireshark and Stratoshark require it; use GCC or Clang.")
endif()

#
# SunOS 5.x (the SVR4-based version, i.e. the one people usually call
# "Solaris")) is annoying. (We don't support previous versions.)
#
# The Sun/Oracle compilers default to building 32-bit *even when running
# on 64-bit platforms*; you have to provide an explicit flag to force a
# 64-bit build. (This might be a backwards-compatibility thing.)
#
# Fortunately for us, 1) we require C17 support and 2) the Sun/Oracle
# compilers don't offer C17 support, so we can't use them, and don't
# have to worry about them.
#
# CMake, however, doesn't seem to understand Solaris's multi-architecture
# file pathname structure. It's different from the structures used on
# Linux distributions; it appears that the /usr/lib directory contains
# stuff for 32-bit targets, and that there's a /usr/lib/${isa} directory
# for the equivalent stuff for 64-bit targets.
#
# This means that, if you're doing a 64-bit build, find_package() will
# look in /usr/lib/cmake rather than /usr/lib/${isa}/cmake, and the
# FindPkgConfig functions/macros will look in /usr/lib/pkgconfig rather
# than /usr/lib/${isa}/pkgconfig. This means that, if you don't have
# 32-bit versions of various packages installed, those packages won't
# be found, and if you *do* have 32-bit version installed, they will be
# found and used for a 64-bit build.
#
# Both of those will produce hard-to-diagnose failures.
#
# So, if we're doing a 64-bit build on SunOS 5.x, we use "isainfo -n" to
# get the ${isa} value, and set CMAKE_LIBRARY_ARCHITECTURE to that value
# to force CMake to look in the right places.
#
# Furthermore, for at least for some packages (D-Bus an GLib), there are
# separate include files for 32-bit and 64-bit builds (I guess using
# "unsigned long long" as a 64-bit integer type on a 64-bit build is
# like crossing the beams or something), and there are two separate
# .pc files, so if we're doing a 32-bit build we should make sure we look
# in /usr/lib/pkgconfig for .pc files and if we're doing a 64-bit build
# we should make sure we look in /usr/lib/amd64/pkgconfig for .pc files.
#
if(CMAKE_SYSTEM_NAME STREQUAL "SunOS" AND CMAKE_SYSTEM_VERSION MATCHES "5[.][0-9.]*")
	if(CMAKE_SIZEOF_VOID_P EQUAL 8)
		#
		# 64-bit build. Get the ISA, and set
		# CMAKE_LIBRARY_ARCHITECTURE to it.
		#
		execute_process(
		    COMMAND "isainfo" "-n"
		    OUTPUT_VARIABLE CMAKE_LIBRARY_ARCHITECTURE
		    RESULT_VARIABLE status
		    OUTPUT_STRIP_TRAILING_WHITESPACE)
		if(status)
			#
			# isainfo -n failed; give up.
			#
			message(FATAL_ERROR "isainfo -n failed, so we can't determine the target architecture")
		endif()

		#
		# If /usr/lib/pkgconfig appears in the path, prepend
		# /usr/lib/${CMAKE_LIBRARY_ARCHITECTURE}/pkgconfig to it;
		# otherwise, put /usr/lib/${CMAKE_LIBRARY_ARCHITECTURE}
		# at the end.
		#
		# Note: string(REPLACE) does not appear to support using
		# ENV{...} as an argument, so we set a variable and then
		# use set() to set the environment variable.
		#
		if((NOT DEFINED ENV{PKG_CONFIG_PATH}) OR "$ENV{PKG_CONFIG_PATH}" EQUAL "")
			#
			# Not set, or empty.  Set it to
			# /usr/lib/${CMAKE_LIBRARY_ARCHITECTURE}/pkgconfig.
			#
			set(fixed_path "/usr/lib/${CMAKE_LIBRARY_ARCHITECTURE}/pkgconfig")
		elseif("$ENV{PKG_CONFIG_PATH}" MATCHES "/usr/lib/pkgconfig")
			#
			# It contains /usr/lib/pkgconfig.  Prepend
			# /usr/lib/${CMAKE_LIBRARY_ARCHITECTURE}/pkgconfig
			# to /usr/lib/pkgconfig.
			#
			string(REPLACE "/usr/lib/pkgconfig"
			    "/usr/lib/${CMAKE_LIBRARY_ARCHITECTURE}/pkgconfig:/usr/lib/pkgconfig"
			    fixed_path "$ENV{PKG_CONFIG_PATH}")
		else()
			#
			# Not empty, but doesn't contain /usr/lib/pkgconfig.
			# Append /usr/lib/${CMAKE_LIBRARY_ARCHITECTURE}/pkgconfig
			# to it.
			#
			set(fixed_path "$ENV{PKG_CONFIG_PATH}:/usr/lib/${CMAKE_LIBRARY_ARCHITECTURE}/pkgconfig")
		endif()
		set(ENV{PKG_CONFIG_PATH} "${fixed_path}")
	endif()
endif()

if(WIN32)
	set(_msystem False)
	set(_repository False)
	if(DEFINED ENV{MSYSTEM})
		set(_msystem $ENV{MSYSTEM})
		message(STATUS "Using MSYS2 with MSYSTEM=${_msystem}")
		if(CMAKE_INSTALL_PREFIX_INITIALIZED_TO_DEFAULT)
			set(CMAKE_INSTALL_PREFIX "$ENV{MINGW_PREFIX}" CACHE PATH "Default install directory inside the MSYS2 POSIX emulation runtime" FORCE)
			message(STATUS "Using install prefix ${CMAKE_INSTALL_PREFIX}")
		endif()
	elseif(MSVC)
		set(_repository True)
		message(STATUS "Using 3rd party repository")
	else()
		# Neither own package repository nor MSYS2 repository.
	endif()
	set(USE_MSYSTEM ${_msystem} CACHE INTERNAL "Use MSYS2 subsystem")
	set(HAVE_MSYSTEM ${USE_MSYSTEM}) # For config.h
	set(USE_REPOSITORY ${_repository} CACHE INTERNAL "Use Wireshark 3rd Party Repository")
endif()

# Updated by tools/make-version.py
set(PROJECT_MAJOR_VERSION 5)
set(PROJECT_MINOR_VERSION 1)
set(PROJECT_PATCH_VERSION 0)
set(PROJECT_BUILD_VERSION 0)
set(PROJECT_VERSION_EXTENSION "")

if(DEFINED ENV{WIRESHARK_VERSION_EXTRA})
	set(PROJECT_VERSION_EXTENSION "$ENV{WIRESHARK_VERSION_EXTRA}")
endif()

set(PROJECT_VERSION "${PROJECT_MAJOR_VERSION}.${PROJECT_MINOR_VERSION}.${PROJECT_PATCH_VERSION}${PROJECT_VERSION_EXTENSION}")

set(STRATOSHARK_MAJOR_VERSION 1)
set(STRATOSHARK_MINOR_VERSION 1)

set(STRATOSHARK_VERSION "${STRATOSHARK_MAJOR_VERSION}.${STRATOSHARK_MINOR_VERSION}.${PROJECT_PATCH_VERSION}${PROJECT_VERSION_EXTENSION}")

include( CMakeOptions.txt )

# We require minimum C17
set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)

# We require minimum C++17.
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
# Setting CMAKE_CXX_STANDARD is not sufficient with MSVC, see
#   https://gitlab.kitware.com/cmake/cmake/-/issues/18837
# Add it only to C++, to avoid confusing rc.exe
if(CMAKE_CXX_COMPILER_ID STREQUAL "MSVC" AND MSVC_VERSION GREATER_EQUAL 1913)
	add_compile_options("$<$<COMPILE_LANGUAGE:CXX>:/Zc:__cplusplus>")
endif()

message(STATUS "Generating build using CMake ${CMAKE_VERSION}")

if(USE_MSYSTEM)
	# Prevent FindPython3.cmake from using the Python path in the registry,
	# only use the $PATH environment variable (which is set up for MSYS2).
	set(Python3_FIND_REGISTRY NEVER)
endif()
find_package(Python3 3.11 REQUIRED)

# Strawberry is a web browser away from being its own operating system. Find
# Perl before finding anything else so that we can avoid building with any of
# of Strawberry's components. Adding Strawberry's "/c" subdirectory to
# CMAKE_IGNORE_PREFIX_PATH should help us avoid pulling in libraries such as
# zlib and executables such as xsltproc. CMake 3.29.1 and later ignores their
# pkg-config: https://gitlab.kitware.com/cmake/cmake/-/merge_requests/9375
find_package(Perl)
if(WIN32 AND PERL_EXECUTABLE)
	string(TOLOWER ${PERL_EXECUTABLE} lower_perl)
	if (${lower_perl} MATCHES "^.:/strawberry/")
		string(REGEX REPLACE "^(.:/[^/]+).*" "\\1" strawberry_prefix ${PERL_EXECUTABLE})
		# CMAKE_IGNORE_PREFIX_PATH must be an exact installation prefix.
		list(APPEND CMAKE_IGNORE_PREFIX_PATH "${strawberry_prefix}/c")
		message(STATUS "Added ${strawberry_prefix}/c to CMAKE_IGNORE_PREFIX_PATH")
		unset(lower_perl)
		unset(strawberry_prefix)
	endif()
endif()


# Set a default build type if none was specified
set(_default_build_type "RelWithDebInfo")
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
	set(CMAKE_BUILD_TYPE "${_default_build_type}" CACHE STRING "Choose the type of build." FORCE)
	# Set the possible values of build type for cmake-gui
	set_property(CACHE CMAKE_BUILD_TYPE PROPERTY STRINGS "Debug" "Release" "MinSizeRel" "RelWithDebInfo")
endif()

# Multi-config generators (Visual Studio, Ninja Multi-Config, Xcode) put the
# build output in a per-configuration subdirectory, e.g. run/Debug, which
# build-time paths refer to as $<CONFIG>.
get_property(GENERATOR_IS_MULTI_CONFIG GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)

# Build type is ignored by multi-config generators.
if (NOT CMAKE_CONFIGURATION_TYPES)
	message(STATUS "Using \"${CMAKE_GENERATOR}\" generator and build type \"${CMAKE_BUILD_TYPE}\"")
else()
	message(STATUS "Using \"${CMAKE_GENERATOR}\" generator (multi-config)")
endif()

#Where to find local cmake scripts
set(WS_CMAKE_MODULE_PATH ${CMAKE_SOURCE_DIR}/cmake/modules)
set(CMAKE_MODULE_PATH ${WS_CMAKE_MODULE_PATH})

# CMake >= 3.9.0 supports LTO/IPO.
if (ENABLE_LTO)
	include(CheckIPOSupported)
	check_ipo_supported(RESULT lto_supported OUTPUT lto_output)
	if(lto_supported)
		set(CMAKE_INTERPROCEDURAL_OPTIMIZATION_RELEASE TRUE)
		message(STATUS "LTO/IPO is enabled for Release configuration")
	else()
		message(STATUS "LTO/IPO requested but it is not supported by the compiler: ${lto_output}")
	endif()
else()
	message(STATUS "LTO/IPO is not enabled")
endif()

# If our target platform is enforced by our generator, set
# WIRESHARK_TARGET_PLATFORM accordingly. Otherwise use
# %WIRESHARK_TARGET_PLATFORM%.

if(WIN32)
	if(DEFINED ENV{WIRESHARK_TARGET_PLATFORM})
		string(TOLOWER $ENV{WIRESHARK_TARGET_PLATFORM} _target_platform)
		set(WIRESHARK_TARGET_PLATFORM ${_target_platform})
	elseif(USE_MSYSTEM MATCHES "MINGW64|CLANG64|UCRT64")
		# https://www.msys2.org/docs/environments
		#    MSYS2 comes with different environments/subsystems and
		#    the first thing you have to decide is which one to use.
		#    The differences among the environments are mainly environment
		#    variables, default compilers/linkers, architecture,
		#    system libraries used etc. If you are unsure, go with UCRT64.
		set(WIRESHARK_TARGET_PLATFORM x64)
	elseif(USE_MSYSTEM)
		if($ENV{MSYSTEM_CARCH} MATCHES "x86_64")
			set(WIRESHARK_TARGET_PLATFORM x64)
		elseif($ENV{MSYSTEM_CARCH} MATCHES "i686")
			set(WIRESHARK_TARGET_PLATFORM win32)
		elseif($ENV{MSYSTEM_CARCH} MATCHES "aarch64")
			set(WIRESHARK_TARGET_PLATFORM "arm64")
		else()
			set(WIRESHARK_TARGET_PLATFORM "$ENV{MSYSTEM_CARCH}")
		endif()
	elseif($ENV{Platform} MATCHES arm64 OR CMAKE_GENERATOR_PLATFORM MATCHES arm64)
		set(WIRESHARK_TARGET_PLATFORM arm64)
	elseif(CMAKE_CL_64 OR CMAKE_GENERATOR MATCHES x64)
		set(WIRESHARK_TARGET_PLATFORM x64)
	else()
		message(WARNING "Assuming \"x64\" target platform")
		set(WIRESHARK_TARGET_PLATFORM x64)
	endif()

	if(WIRESHARK_TARGET_PLATFORM MATCHES "win32")
		message(FATAL_ERROR "Deprecated target platform ${WIRESHARK_TARGET_PLATFORM}. See https://gitlab.com/wireshark/wireshark/-/issues/17779 for details.")
	elseif(NOT (WIRESHARK_TARGET_PLATFORM MATCHES "x64" OR WIRESHARK_TARGET_PLATFORM MATCHES "arm64"))
		message(FATAL_ERROR "Invalid target platform: ${WIRESHARK_TARGET_PLATFORM}")
	endif()

	# Sanity check
	if(MSVC AND DEFINED ENV{PLATFORM})
		string(TOLOWER $ENV{PLATFORM} _vs_platform)
		if(
			(_vs_platform STREQUAL "x64" AND NOT WIRESHARK_TARGET_PLATFORM STREQUAL "x64")
			OR
			(_vs_platform STREQUAL "arm64" AND NOT WIRESHARK_TARGET_PLATFORM STREQUAL "arm64")
		)
			message(FATAL_ERROR "The PLATFORM environment variable (${_vs_platform})"
				" doesn't match the generator platform (${WIRESHARK_TARGET_PLATFORM})")
		endif()
	endif()

	message(STATUS
		"Building for ${WIRESHARK_TARGET_PLATFORM}"
	)

	if(NOT CMAKE_CROSSCOMPILING)
		find_package(PowerShell REQUIRED)
	endif()

	# Determine where the 3rd party libraries will be
	if(USE_REPOSITORY)
		if( DEFINED ENV{WIRESHARK_BASE_DIR} AND NOT WIRESHARK_BASE_DIR)
			set(WIRESHARK_BASE_DIR $ENV{WIRESHARK_BASE_DIR})
		endif()
		if(WIRESHARK_BASE_DIR)
			file( TO_CMAKE_PATH "${WIRESHARK_BASE_DIR}" _ws_base_dir )
			set( _PROJECT_LIB_DIR "${_ws_base_dir}/wireshark-${WIRESHARK_TARGET_PLATFORM}-libs" )
			unset(_ws_base_dir)
		elseif( DEFINED ENV{WIRESHARK_LIB_DIR} )
			message(DEPRECATION "Support for the WIRESHARK_LIB_DIR environment variable will be removed in the future. Use WIRESHARK_BASE_DIR instead.")
			file( TO_CMAKE_PATH "$ENV{WIRESHARK_LIB_DIR}" _PROJECT_LIB_DIR )
		else()
			# Don't know what to do
			message(FATAL_ERROR "Neither WIRESHARK_BASE_DIR or WIRESHARK_LIB_DIR are defined")
		endif()

		include(FetchArtifacts)

		set(EXTRA_INSTALLER_DIR ${_PROJECT_LIB_DIR})

		# XXX Add a dependency on ${_ws_lib_dir}/current_tag.txt?
	else()
		set(EXTRA_INSTALLER_DIR ${CMAKE_BINARY_DIR}/packaging/nsis)
	endif()

	include(FetchContent)

	set(LIBS_URL "https://dev-libs.wireshark.org/windows/packages")
	file(TO_CMAKE_PATH "${EXTRA_INSTALLER_DIR}" _file_download_dir)

	# Download Npcap required by the Windows installer.
	# We do this here and not in FetchArtifacts.cmake because this
	# is required by both the Visual Studio and MSYS2 builds.
	set(NPCAP_VERSION "1.89")
	set(NPCAP_SHA256 "8aed85e900d783d1308506e919587d3e540451947af8a82f2d04f819e44305cc")
	set(NPCAP_FILENAME "npcap-${NPCAP_VERSION}.exe")
	set(NPCAP_URL "${LIBS_URL}/Npcap/${NPCAP_FILENAME}")
	FetchContent_Declare(Npcap
		URL ${NPCAP_URL}
		DOWNLOAD_DIR ${_file_download_dir}
		URL_HASH SHA256=${NPCAP_SHA256}
		DOWNLOAD_NO_EXTRACT True
	)

	# Download USBPcap required by the Windows installer
	set(USBPCAP_VERSION "1.5.4.0")
	set(USBPCAP_SHA256 "87a7edf9bbbcf07b5f4373d9a192a6770d2ff3add7aa1e276e82e38582ccb622")
	set(USBPCAP_FILENAME "USBPcapSetup-${USBPCAP_VERSION}.exe")
	set(USBPCAP_URL "${LIBS_URL}/USBPcap/${USBPCAP_FILENAME}")
	FetchContent_Declare(USBPcap
		URL ${USBPCAP_URL}
		DOWNLOAD_DIR ${_file_download_dir}
		URL_HASH SHA256=${USBPCAP_SHA256}
		DOWNLOAD_NO_EXTRACT True
	)
endif(WIN32)

if(APPLE AND WIRESHARK_BASE_DIR)
	include(FetchArtifacts)
else()
	set(OSX_APP_LIBPREFIX "/usr/local")
endif()

include(UseCustomIncludes)
ADD_CUSTOM_CMAKE_INCLUDE()

# Ensure that all executables and libraries end up in the same directory. Actual
# files might end up in a configuration subdirectory, e.g. run/Debug or
# run/Release. We try to set DATAFILE_DIR to actual location below.
if(NOT ARCHIVE_OUTPUT_PATH)
	set(ARCHIVE_OUTPUT_PATH ${CMAKE_BINARY_DIR}/run CACHE INTERNAL
		   "Single output directory for building all archives.")
endif()
if(NOT EXECUTABLE_OUTPUT_PATH)
	set(EXECUTABLE_OUTPUT_PATH ${CMAKE_BINARY_DIR}/run CACHE INTERNAL
		   "Single output directory for building all executables.")
endif()
if(NOT LIBRARY_OUTPUT_PATH)
	set(LIBRARY_OUTPUT_PATH ${CMAKE_BINARY_DIR}/run CACHE INTERNAL
		   "Single output directory for building all libraries.")
endif()

#
# The release mode (CMAKE_BUILD_TYPE=release) defines NDEBUG for
# the Unix Makefile generator.
#

# Defines CMAKE_INSTALL_BINDIR, CMAKE_INSTALL_DATADIR, etc ...
if(WIN32 AND NOT USE_MSYSTEM)
	# Override some values on Windows, to match the existing
	# convention of installing everything to a single root folder.
	set(CMAKE_INSTALL_BINDIR ".")
	set(CMAKE_INSTALL_LIBDIR ".")
	set(CMAKE_INSTALL_INCLUDEDIR "include")
	set(CMAKE_INSTALL_DATADIR ".")
	set(CMAKE_INSTALL_DOCDIR ".")
elseif(CMAKE_SYSTEM_NAME MATCHES "Haiku")
	# By default INSTALL_DATADIR is set to INSTALL_DATAROOTDIR, set the
	# proper value here.
	set(CMAKE_INSTALL_DATADIR "data/${PROJECT_NAME}"
		CACHE PATH "Read-only architecture-independent data"
	)
endif()
include(GNUInstallDirs)

# Always install headers to a package-specific subdirectory,
# ${CMAKE_INSTALL_INCLUDEDIR}/${PROJECT_NAME_LOWER}. This is good namespacing
# practice and avoids polluting the include directory when the prefix is
# shared with other packages (e.g. /usr or /usr/local). It is unnecessary
# when the prefix belongs to this package alone (e.g. /opt/wireshark or
# C:\Program Files\Wireshark), but detecting that or adding an option for it
# would complicate the build, and a fixed path is simpler for consumers
# such as WiresharkConfig.cmake.
set(PROJECT_INSTALL_INCLUDEDIR "${CMAKE_INSTALL_INCLUDEDIR}/${PROJECT_NAME_LOWER}")

# Make sure our executables can load our libraries if we install into
# a non-default directory on Unix-like systems other than macOS.
# https://gitlab.kitware.com/cmake/community/wikis/doc/cmake/RPATH-handling
set(LIBRARY_INSTALL_RPATH "${CMAKE_INSTALL_RPATH}")
set(EXECUTABLE_INSTALL_RPATH "${CMAKE_INSTALL_RPATH}")
set(EXTCAP_INSTALL_RPATH "${CMAKE_INSTALL_RPATH}")
if(NOT (WIN32 OR APPLE OR USE_STATIC))
	# Try to set a RPATH for installed binaries if the library directory is
	# not already included in the default search list.
	list(FIND CMAKE_C_IMPLICIT_LINK_DIRECTORIES "${CMAKE_INSTALL_FULL_LIBDIR}" IS_SYSTEM_DIR)
	if(IS_SYSTEM_DIR EQUAL -1)
		# Some systems support $ORIGIN in RPATH to enable relocatable
		# binaries. In other cases, only absolute paths can be used.
		# https://www.lekensteyn.nl/rpath.html
		#
		# Also note that some systems (notably those using GNU libc)
		# silently ignore $ORIGIN in RPATH for binaries that are
		# setuid root or use privileged capabilities.
		#
		if(CMAKE_SYSTEM_NAME MATCHES "^(Linux|SunOS|FreeBSD)$")
			set(_enable_rpath_origin TRUE)
		else()
			set(_enable_rpath_origin FALSE)
		endif()

		# Provide a knob to optionally force absolute rpaths,
		# to support old/buggy systems and as a user preference
		# for hardening.
		# XXX Should this be a CMake option?
		set(ENABLE_RPATH_ORIGIN ${_enable_rpath_origin} CACHE BOOL
			"Use $ORIGIN with INSTALL_RPATH")
		mark_as_advanced(ENABLE_RPATH_ORIGIN)

		if(ENABLE_RPATH_ORIGIN)
			set(LIBRARY_INSTALL_RPATH     "$ORIGIN")
			set(EXECUTABLE_INSTALL_RPATH  "$ORIGIN/../${CMAKE_INSTALL_LIBDIR}")
			set(EXTCAP_INSTALL_RPATH      "$ORIGIN/../../../${CMAKE_INSTALL_LIBDIR}")
		else()
			set(LIBRARY_INSTALL_RPATH     "${CMAKE_INSTALL_FULL_LIBDIR}")
			set(EXECUTABLE_INSTALL_RPATH  "${CMAKE_INSTALL_FULL_LIBDIR}")
			set(EXTCAP_INSTALL_RPATH      "${CMAKE_INSTALL_FULL_LIBDIR}")
		endif()
		# Include non-standard external libraries by default in RPATH.
		if(NOT DEFINED CMAKE_INSTALL_RPATH_USE_LINK_PATH)
			set(CMAKE_INSTALL_RPATH_USE_LINK_PATH TRUE)
		endif()
	endif()
endif()

# Preprocessor definitions common to all compilers
# Do not put any add_[compile_]definitions calls before this,
# as this overrides the existing values.
# These only depend on values from CMakeOptions.txt and CMAKE_BUILD_TYPE,
# which have been handled above.
set_property(DIRECTORY
	PROPERTY COMPILE_DEFINITIONS
		"G_DISABLE_DEPRECATED"
		"G_DISABLE_SINGLE_INCLUDES"
		$<$<OR:$<BOOL:${ENABLE_DEBUG}>,$<CONFIG:Debug>>:WS_DEBUG>
		$<$<OR:$<AND:$<BOOL:${ENABLE_DEBUG}>,$<BOOL:${ENABLE_DEBUG_UTF_8}>>,$<CONFIG:Debug>>:WS_DEBUG_UTF_8>
		$<$<BOOL:${ENABLE_ASSERT}>:ENABLE_ASSERT>
		$<$<NOT:$<BOOL:${BUILD_SHARED_LIBS}>>:ENABLE_STATIC>
)

# Ensure that executables in the build directory always have the same RPATH.
# This ensures relocatable binaries and reproducible builds (invariant of the
# build directory location). (Requires CMake 3.14)
set(CMAKE_BUILD_RPATH_USE_ORIGIN ON)

if(MSVC)
    # Linking with wsetargv.obj enables "wildcard expansion" of
    # command-line arguments.
    set(WILDCARD_OBJ wsetargv.obj)
endif()

include(CheckSymbolExists)

#
# Large file support on UN*X, a/k/a LFS.
#
# On Windows, we require _fseeki64() and _ftelli64().  Visual
# Studio has had supported them since Visual Studio 2005/MSVCR80,
# and we require newer versions, so we know we have them.
#
if(NOT MSVC)
	include(FindLFS)
	if(LFS_FOUND)
		#
		# Add the required #defines.
		#
		add_definitions(${LFS_DEFINITIONS})
	endif()

	#
	# Check for fseeko as well.
	#
	include(FindFseeko)
	if(FSEEKO_FOUND)
		set(HAVE_FSEEKO ON)

		#
		# Add the required #defines.
		#
		add_definitions(${FSEEKO_DEFINITIONS})
	endif()
	#
	# Check for 64-bit time_t if asked for. We don't support 32-bit
	# Windows at all so we don't call this outside this path.
	#
	if(ENABLE_Y2038)
		include(FindTime64)
		if(TIME64_FOUND)
			# Add the required #defines.
			#
			add_definitions(${TIME64_DEFINITIONS})
		else()
			message(FATAL_ERROR "Y2038/POSIX.1-2024 compliant time_t not found")
		endif()
	endif()
endif()

# Banner shown at top right of Qt welcome screen.
if(DEFINED ENV{WIRESHARK_VERSION_FLAVOR})
	set(VERSION_FLAVOR "$ENV{WIRESHARK_VERSION_FLAVOR}")
else()
	set(VERSION_FLAVOR "Development Build")
endif()

# Used in .rc files and manifests
set(MANIFEST_PROCESSOR_ARCHITECTURE ${WIRESHARK_TARGET_PLATFORM})
if (MANIFEST_PROCESSOR_ARCHITECTURE MATCHES "x64")
	set(MANIFEST_PROCESSOR_ARCHITECTURE "amd64")
endif()
set(RC_VERSION ${PROJECT_MAJOR_VERSION},${PROJECT_MINOR_VERSION},${PROJECT_PATCH_VERSION},${PROJECT_BUILD_VERSION})
set(STRATOSHARK_RC_VERSION ${STRATOSHARK_MAJOR_VERSION},${STRATOSHARK_MINOR_VERSION},${PROJECT_PATCH_VERSION},${PROJECT_BUILD_VERSION})

message(STATUS "V: ${PROJECT_VERSION}, MaV: ${PROJECT_MAJOR_VERSION}, MiV: ${PROJECT_MINOR_VERSION}, PL: ${PROJECT_PATCH_VERSION}, EV: ${PROJECT_VERSION_EXTENSION}.")

include(UseLemon)
include(UseMakePluginReg)
include(UseMakeTaps)
include(UseExecutableResources)
include(UseAsn2Wrs)
include(UseJsonTranslations)
include(QrcBuilder)
include(AddThemes)

# The following snippet has been taken from
# https://github.com/USESystemEngineeringBV/cmake-eclipse-helper/wiki/HowToWorkaroundIndexer
# The eclipse indexer otherwise assumes __cplusplus=199711L which will lead to broken
# lookup tables for the epan libraries
# Check if CXX flags have been set to c++11 -> Setup Eclipse Indexer correctly!
# Also setup the project slightly different
if(CMAKE_EXTRA_GENERATOR MATCHES "Eclipse CDT4")
	SET(CXX_ENABLED 0)
	LIST(LENGTH CMAKE_EXTRA_GENERATOR_CXX_SYSTEM_DEFINED_MACROS LIST_LEN)
	if(LIST_LEN GREATER 0)
		SET(CXX_ENABLED 1)
	endif()
	SET(C_ENABLED 0)
	LIST(LENGTH CMAKE_EXTRA_GENERATOR_C_SYSTEM_DEFINED_MACROS LIST_LEN)
	if(LIST_LEN GREATER 0)
		SET(C_ENABLED 1)
	endif()
	if(C_ENABLED EQUAL 1 AND CXX_ENABLED EQUAL 1)
		# Combined project (C and CXX). This will confuse the indexer. For that reason
		# we unsert set the __cplusplus variable for the indexer
		list(FIND CMAKE_EXTRA_GENERATOR_CXX_SYSTEM_DEFINED_MACROS "__cplusplus" GEN_MACRO_INDEX)
		if(GEN_MACRO_INDEX GREATER -1)
			list(REMOVE_AT CMAKE_EXTRA_GENERATOR_CXX_SYSTEM_DEFINED_MACROS ${GEN_MACRO_INDEX})
			list(REMOVE_AT CMAKE_EXTRA_GENERATOR_CXX_SYSTEM_DEFINED_MACROS ${GEN_MACRO_INDEX})
		endif()
		SET(CMAKE_EXTRA_GENERATOR_CXX_SYSTEM_DEFINED_MACROS ${CMAKE_EXTRA_GENERATOR_CXX_SYSTEM_DEFINED_MACROS} CACHE INTERNAL "")
	elseif((CXX_ENABLED EQUAL 1) AND (CMAKE_CXX_FLAGS MATCHES ".*-std=c\\+\\+11.*"))
		#add_definitions (-D__cplusplus=201103L)
		# CMAKE_EXTRA_GENERATOR_CXX_SYSTEM_DEFINED_MACROS
		list(FIND CMAKE_EXTRA_GENERATOR_CXX_SYSTEM_DEFINED_MACROS "199711L" GEN_MACRO_INDEX)
		if(GEN_MACRO_INDEX GREATER -1)
			list(REMOVE_AT CMAKE_EXTRA_GENERATOR_CXX_SYSTEM_DEFINED_MACROS ${GEN_MACRO_INDEX})
			list(INSERT CMAKE_EXTRA_GENERATOR_CXX_SYSTEM_DEFINED_MACROS ${GEN_MACRO_INDEX} "201103L")
			SET(CMAKE_EXTRA_GENERATOR_CXX_SYSTEM_DEFINED_MACROS ${CMAKE_EXTRA_GENERATOR_CXX_SYSTEM_DEFINED_MACROS} CACHE INTERNAL "")
		endif()
	endif()
endif()

include_directories(
	${CMAKE_BINARY_DIR}
	${CMAKE_SOURCE_DIR}
	${CMAKE_SOURCE_DIR}/include
)

if( DUMPCAP_INSTALL_OPTION STREQUAL "suid" )
	set( DUMPCAP_SETUID "SETUID" )
else()
	set( DUMPCAP_SETUID )
endif()
if( NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" AND
	DUMPCAP_INSTALL_OPTION STREQUAL "capabilities" )
	message( WARNING "Capabilities are only supported on Linux" )
	set( DUMPCAP_INSTALL_OPTION )
endif()

set(OSS_FUZZ OFF CACHE BOOL "Whether building for oss-fuzz")
mark_as_advanced(OSS_FUZZ)
if(OSS_FUZZ)
	if(ENABLE_FUZZER)
		# In oss-fuzz mode, the fuzzing engine can be afl or libFuzzer.
		message(FATAL_ERROR "Cannot force libFuzzer when using oss-fuzz")
	endif()
	# Must not depend on external dependencies so statically link all libs.
	set(USE_STATIC ON)
	set(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION ON)
endif()

if(USE_STATIC)
	set(CMAKE_FIND_LIBRARY_SUFFIXES ".a")
endif()

#
# Linking can consume a lot of memory, especially when built with ASAN and
# static libraries (like oss-fuzz) or Debug mode. With Ninja, the number of
# parallel linker processes is constrained by job parallelism (-j), but this can
# be reduced further by setting "job pools" to a lower number.
#
if(CMAKE_MAKE_PROGRAM MATCHES "ninja" AND OSS_FUZZ)
	# Assume oss-fuzz linker jobs do not require more than 8G per task
	set(per_job_memory_mb 8000)
	cmake_host_system_information(RESULT total_memory_mb QUERY TOTAL_PHYSICAL_MEMORY)
	math(EXPR parallel_link_jobs "${total_memory_mb} / ${per_job_memory_mb}")
	if(parallel_link_jobs LESS 1)
		set(parallel_link_jobs 1)
	endif()
	set_property(GLOBAL APPEND PROPERTY JOB_POOLS link_job_pool=${parallel_link_jobs})
	set(CMAKE_JOB_POOL_LINK link_job_pool)
	message(STATUS "Ninja job pool size: ${parallel_link_jobs}")
endif()

# Always enable position-independent code when compiling, even for
# executables, so you can build position-independent executables.
# -pie is added below for non-MSVC, but requires objects to be built with
# -fPIC/-fPIE (so set CMAKE_POSITION_INDEPENDENT_CODE to enable that).
# wsutil-objs also needs this for the dynamic wsutil library.
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

if(WIN32)
	# XXX Add MIN_WINDOWS_VERSION similar to MIN_MACOS_VERSION
	# set(MIN_WINDOWS_VERSION ???)
	#
	# NOTE: Because of the way Qt moc is including "config.h" (not as the
	# first header) this *MUST* be defined on the command line to precede
	# every included header and not trigger symbol redefinition errors.
	#
	add_definitions(
		-DWIN32_LEAN_AND_MEAN
		#
		# Use Unicode in Windows runtime functions.
		#
		-DUNICODE
		-D_UNICODE
		#
		# NOMINMAX keeps windows.h from defining "min" and "max" via windef.h.
		# This avoids conflicts with the C++ standard library.
		#
		-DNOMINMAX
	)
endif()

if(MINGW)
	add_definitions(
		#
		# Enable POSIX APIs. This will switch stdio to ANSI C functions and
		# enable C99 conformant vsnprintf() among other things.
		#
		-D_POSIX
	)
	list(APPEND CMAKE_REQUIRED_DEFINITIONS -D_POSIX)
endif()

if( CMAKE_C_COMPILER_ID MATCHES "MSVC")
	if (MSVC_VERSION LESS "1928")
		message(FATAL_ERROR "Microsoft Visual Studio 2019 version 16.8 or later is required")
	endif()
	if (MSVC_VERSION GREATER_EQUAL "2000")
		message(FATAL_ERROR "You are using an unsupported version of MSVC")
	endif()

	add_definitions(
		/D_CRT_SECURE_NO_DEPRECATE
		# -DPSAPI_VERSION=1                 Programs that must run on earlier versions of Windows as well as Windows 7 and later
		#                                   versions should always call this function as GetProcessMemoryInfo. To ensure correct
		#                                   resolution of symbols, add Psapi.lib to the TARGETLIBS macro and compile the program
		#                                   with -DPSAPI_VERSION=1.To use run-time dynamic linking, load Psapi.dll.
		#                                   https://docs.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-getprocessmemoryinfo
		# -D_ALLOW_KEYWORD_MACROS           For VS2012 onwards the, C++ STL does not permit macro redefinitions of keywords
		#                                   (see https://docs.microsoft.com/en-us/previous-versions/visualstudio/visual-studio-2012/bb531344(v=vs.110))
		#                                   This definition prevents the complaint about the redefinition of inline by WinPCap
		#                                   in pcap-stdinc.h when compiling C++ files, e.g. the Qt UI
		/DPSAPI_VERSION=1
		/D_ALLOW_KEYWORD_MACROS
		# Disable deprecation of POSIX function names.
		# https://stackoverflow.com/questions/37845163/what-is-the-purpose-of-microsofts-underscore-c-functions
		/D_CRT_NONSTDC_NO_WARNINGS
	)

	if(NOT WIRESHARK_TARGET_PLATFORM STREQUAL "x64")
		add_definitions("/D_BIND_TO_CURRENT_CRT_VERSION=1")
	endif()

	set(LOCAL_CFLAGS
		/W3

		# Some of our code requires object files with
		# a 32-bit index to the section table instead of 16-bit.
		# This makes the .obj files slightly larger (~2%) and makes
		# it so that Microsoft linkers prior to MSVC 2005 can't read
		# the files, but those are too old anyway.
		/bigobj
	)
	# Compile the sources of each target in parallel. Other generators,
	# e.g. Ninja, already run a compiler for each source, and ccache
	# can't cache a compile with more than one source.
	if(CMAKE_GENERATOR MATCHES "^Visual Studio")
		list(APPEND LOCAL_CFLAGS /MP)
	endif()

	set(WS_LINK_FLAGS "/LARGEADDRESSAWARE /MANIFEST:NO /RELEASE")

	# To do: Add /external:... See https://devblogs.microsoft.com/cppblog/broken-warnings-theory/
	#
	# /diagnostics:caret                Place a caret under compilation issues similar to
	#                                   Clang and gcc.
	# /Zo                               Enhanced debugging of optimised code
	# /utf-8                            Set Source and Executable character sets to UTF-8
	#                                   VS2015(MSVC14): On by default when /Zi or /Z7 used.
	# /guard:cf                         Control Flow Guard (compile and link).
	#                                   See https://docs.microsoft.com/en-us/windows/win32/secbp/control-flow-guard
	#                                   Note: This requires CMake 3.9.0 or newer.
	#                                   https://gitlab.kitware.com/cmake/cmake/commit/f973d49ab9d4c59b93f6dac812a94bb130200836
	# /Qspectre                         Speculative execution attack mitigation
	#                                   See https://devblogs.microsoft.com/cppblog/spectre-mitigations-in-msvc/
	list(APPEND LOCAL_CFLAGS /diagnostics:caret /Zo /utf-8 /guard:cf)
	set(WS_LINK_FLAGS "${WS_LINK_FLAGS} /STACK:0x800000")
	# Link every target with Control Flow Guard, including those that don't
	# use WS_LINK_FLAGS, such as the test programs. CFG turns off incremental
	# linking, so say so to avoid warning LNK4075.
	add_link_options(/guard:cf /INCREMENTAL:NO)
	# /Qspectre depends on the optional "Microsoft.VisualStudio.Component...Spectre" components,
	# so we need to test for its availability.
	set(WIRESHARK_COMMON_FLAGS /Qspectre)

	if(ENABLE_CODE_ANALYSIS)
		# We should probably add a code_analysis.props file and use it to set
		# CAExcludePath, otherwise we trigger on Qt's headers:
		# https://stackoverflow.com/questions/59669026/how-to-add-property-to-affect-code-analysis-in-cmake
		# https://gitlab.kitware.com/cmake/cmake/-/issues/19682
		# For now, we set CAExcludePath=C:\Qt;%include% in the Visual Studio
		# Code Analys builder's environment.
		list(APPEND LOCAL_CFLAGS
			/analyze:WX-
			/analyze:log:format:sarif
			)
	endif()

	# Additional compiler warnings to be treated as "Level 3"
	# when compiling Wireshark sources. (Selected from "level 4" warnings).
	## 4295: array is too small to include a terminating null character
	## 4100: unreferenced formal parameter
	## 4189: local variable is initialized but not referenced
	## 4706: assignment used as a condition
	# Disable warnings about use of flexible array members:
	## 4200: nonstandard extension used : zero-sized array in struct/union
	list(APPEND LOCAL_CFLAGS /w34295 /w34100 /w34189 /w34706 /wd4200)

	# MSVC 14.28 + C11 enables C5105, but older Windows SDKs aren't completely compatible.
	# Windows SDK 10.0.17763.0 generates syntax errors with C11 enabled.
	# The variable CMAKE_VS_WINDOWS_TARGET_PLATFORM_VERSION does not work with the Ninja generator. Presumably it requires a VS generator.
	if (CMAKE_GENERATOR MATCHES "Visual Studio")
		if (CMAKE_VS_WINDOWS_TARGET_PLATFORM_VERSION VERSION_LESS 10.0.18362.0)
			message(FATAL_ERROR "Windows SDK ${CMAKE_VS_WINDOWS_TARGET_PLATFORM_VERSION} doesn't support C11. Please make sure you're using 10.0.20348.0 or later.")
		endif()
		# Windows SDK 10.0.18362.0 to 10.0.19041.685 generate warning C5105 with C11 enabled.
		if(CMAKE_VS_WINDOWS_TARGET_PLATFORM_VERSION VERSION_LESS 10.0.20348.0)
			message(WARNING "Windows SDK ${CMAKE_VS_WINDOWS_TARGET_PLATFORM_VERSION} doesn't support C11. Please make sure you're using 10.0.20348.0 or later.")
			## 5105: macro expansion producing 'defined' has undefined behavior
			list(APPEND LOCAL_CFLAGS /wd5105)
		endif()
	endif()

	# We've matched these to specific compiler versions using the
	# checks above. There's no need to pass them to check_c_compiler_flag
	# or check_cxx_compiler_flag, which can be slow.
	string(REPLACE ";" " " _flags "${LOCAL_CFLAGS}")
	set(CMAKE_C_FLAGS "${_flags} ${CMAKE_C_FLAGS}")
	set(CMAKE_CXX_FLAGS "${_flags} ${CMAKE_CXX_FLAGS}")

else() # ! MSVC
	if(APPLE)
		# MIN_MACOS_VERSION is used to set LSMinimumSystemVersion
		# in Info.plist, so start with something low.
		set(MIN_MACOS_VERSION 10.13)
		if(CMAKE_OSX_DEPLOYMENT_TARGET)
			if(CMAKE_OSX_DEPLOYMENT_TARGET VERSION_LESS MIN_MACOS_VERSION)
				message(FATAL_ERROR "We don't support building for macOS < ${MIN_MACOS_VERSION}")
			endif()
			set(MIN_MACOS_VERSION ${CMAKE_OSX_DEPLOYMENT_TARGET})
		endif()
		find_program(ACTOOL_EXECUTABLE actool)
		execute_process(
			COMMAND ${ACTOOL_EXECUTABLE} --version
			COMMAND xmllint --xpath "//dict/key[text()=\"short-bundle-version\"]/following-sibling::string/text()" -
			OUTPUT_VARIABLE _actool_version
		)
		if(_actool_version VERSION_GREATER_EQUAL "26.0")
			set(HAVE_LIQUID_GLASS_ICONS True)
		endif()
		unset(_actool_version)
	endif()

	#
	# NOTE: Adding new warnings is a policy decision that can have far-reaching
	# implications for the project and each developers workflow. Modern
	# C compilers are on a race to add new warnings, not always sensibly.
	# They are opt-in so take a moment to fully consider the implications
	# of enabling the latest shiny new warning.
	# If in doubt ask on the Wireshark developer list (recommended).
	#
	list(APPEND WIRESHARK_COMMON_FLAGS
		#
		### Flags common to C and C++ ###
		#
		# -O<X> and -g get set by the CMAKE_BUILD_TYPE
		-Wall
		-Wextra
		-Wformat
		-Wformat=2
		-Wtrampolines			# Enable warnings about trampolines that require executable stacks
		-Wbidi-chars=any
		-Wpointer-arith
		-Wformat-security
		-fexcess-precision=fast	# GCC-only
		-Wvla
		-Wattributes
		-Wpragmas		# Clang-only
		-Wheader-guard		# Clang-only
		-Wcomma			# Clang-only
		-Wshorten-64-to-32	# Clang-only
		-Wredundant-decls
		-Wunreachable-code	# Clang-only
		-Wdocumentation		# Clang-only
		-Wlogical-op		# GCC-only
		-Wextra-semi		# Clang C and C++. GCC >= 8.0 has for C++ but not C.
		-Wmissing-variable-declarations # Clang C and C++. GCC >= 14 has for C but not C++

		# Run-time protections mechanisms
		-fstrict-flex-arrays=3			# Consider a trailing array in a struct as a flexible array if declared as []
		-fstack-clash-protection		# Increased reliability of stack overflow detection
		-fcf-protection=full		# Enable control flow protection to counter Return Oriented Programming (ROP) and Jump Oriented Programming (JOP) attacks on many x86 architectures
		-mbranch-protection=standard	# Enable branch protection to counter Return Oriented Programming (ROP) and Jump Oriented Programming (JOP) attacks on AArch64
		-D_GLIBCXX_ASSERTIONS				# Precondition checks for C++ standard library calls. Can impact performance.
		-fstack-protector-strong			# Stack smashing protector
		-fno-delete-null-pointer-checks		# Force retention of null pointer checks
		# The above used to fail on macOS El Capitan clang (see below in PEDANTIC) Does it work now?
		-fno-strict-aliasing			# Do not assume strict aliasing
		-ftrivial-auto-var-init			# Perform trivial auto variable initialization
		# XXX - The above does not perform trivial auto variable initialization.
		# To do so, it would need to be -ftrivial-auto-var-init=zero (or =pattern)
		# Are there any cases where we don't want to initialize stack vars?
		# (The truly large buffers are mostly heap-allocated.)
		-fexceptions					# Enable exception propagation to harden multi-threaded C code

		#
		# Disable errors unconditionally for some static analysis warnings
		# that are dormant at lower optimizations levels or active only in
		# bleeding edge versions of a compiler and possibly also
		# prone to false positives and compiler bugs. This is
		# a big nuisance because the warning is dormant and a low
		# priority target for action. That is very disruptive
		# with -Werror enabled (the default on the master branch).
		#
		#-Wno-error=stringop-overflow=
		#
		# XXX Now that we have a CI job with Release build type (using
		# -O3 optimization level) the dormancy issue should be ameliorated
		# so comment out these exceptions to re-evaluate the impact.
		#-Wno-error=maybe-uninitialized
		#-Wno-error=alloc-size-larger-than=
		#
		# Updating external dependencies can introduce new deprecations.
		# Also fixing new internal deprecations takes time.
		# We want to be able to build with -Werror in that case. New
		# code should not introduce new deprecations in any case.
		#
		#-Wno-error=deprecated-declarations
	)

	if (CMAKE_C_COMPILER_ID MATCHES "Clang")
		# Avoid "argument unused during compilation" warnings for
		# -fstack-clash-protection and -mbranch-protection=standard
		list(APPEND WIRESHARK_COMMON_FLAGS -Qunused-arguments)
	endif()

	# Set _FORTIFY_SOURCE to the highest level we can. Since we prepend our
	# options, allowing users to override our options, check to see if
	# -D_FORTIFY_SOURCE is already set to avoid a redefinition warning.
	#
	# _FORTIFY_SOURCE requires optimization to work; it also (still)
	# conflicts with ASan, TSan, and MSan, in that it will prevent the
	# sanitizers from finding errors:
	# https://github.com/google/sanitizers/issues/247
	# https://github.com/google/sanitizers/wiki/AddressSanitizer#faq
	# https://sourceware.org/bugzilla/show_bug.cgi?id=20422
	# (We don't support MSan because it requires compiling everything
	# except for the C standard library with MSan, which includes
	# the C++ standard library and Qt. Valgrind is easier, if slower.)
	#
	# Note the distribution might use a GCC spec file or Clang configuration
	# file, which takes place before our options, so we have to undefine it
	# first too.
	if(NOT "${CMAKE_C_FLAGS}" MATCHES "-D_FORTIFY_SOURCE" AND NOT ENABLE_ASAN AND NOT ENABLE_TSAN)
		if((CMAKE_C_COMPILER_ID STREQUAL "GNU" AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL "12.0") OR
		   (CMAKE_C_COMPILER_ID MATCHES "Clang" AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL "9.0"))
			# On some gcc < 12.0, test_compiler_flag will report that
			# -D_FORTIFY_SOURCE=3 is valid, but actually trying to compile
			# with it will give a warning that it has the same effect as
			# -D_FORTIFY_SOURCE=2
			set(_fortify_source_level 3)
		elseif(CMAKE_C_COMPILER_ID STREQUAL "GNU" OR CMAKE_C_COMPILER_ID MATCHES "Clang")
			set(_fortify_source_level 2)
		endif()
		if(_fortify_source_level)
			# Fortify sources with compile- and run-time checks for unsafe
			# libc usage and buffer overflows. This requires -O1 or higher,
			# and the Debug configuration has no optimization. Leave it out
			# of Debug with a generator expression, as CMAKE_BUILD_TYPE is
			# not set with multi-config generators.
			# For dist like Ubuntu, -U_FORTIFY_SOURCE must be input before
			# -D_FORTIFY_SOURCE.
			set(_fortify_source_condition "$<AND:$<COMPILE_LANGUAGE:C,CXX>,$<NOT:$<CONFIG:Debug>>>")
			add_compile_options(
				"$<${_fortify_source_condition}:-U_FORTIFY_SOURCE>"
				"$<${_fortify_source_condition}:-D_FORTIFY_SOURCE=${_fortify_source_level}>"
			)
		endif()
	endif()

	# test_compiler_flag doesn't seem to test that a flag is supported on
	# a cross-compiled target, only for the native architecture. (Thus
	# conversely it does work to verify that -mbranch-protection=standard
	# doesn't work on x64 when compiling natively.)
	# TODO: Check that this approach works.
	#if(NOT CMAKE_CROSSCOMPILING)
	#	list(APPEND WIRESHARK_COMMON_FLAGS
	#	-fhardened					# Enable pre-determined set of hardening options in GCC. Currently, -fhardened is only supported on GNU/Linux targets
	#	)
	#endif()

	if(NOT ENABLE_UBSAN)
		#
		# -fno-strict-overflow (since 2017 and gcc7) implies -fwrapv
		# and defines signed overflow as 2's complement wrapping, i.e.
		# not UB. The compiler generally feels free to assume that UB
		# won't occur and to optimize around it, so this prevents some
		# optimizations, but untrusted packet data is not always dealt
		# with in a way that prevents UB (it should be.)
		#
		# That keeps UBSan from warning about it (clang UBSan can warn
		# but only if given extra flags, and only since 20.1.) At least
		# some signed overflow is a bug, so warn about it if compiling
		# with UBSan.
		list(APPEND WIRESHARK_COMMON_FLAGS
			-fno-strict-overflow
		)
	endif()

	if((NOT ENABLE_ASAN) AND (NOT ENABLE_TSAN) AND (NOT ENABLE_UBSAN) AND (NOT DISABLE_FRAME_LARGER_THAN_WARNING))
		#
		# Only do this if none of ASan, TSan, and UBSan are
		# enabled; the instrumentation they add increases
		# the stack usage - we only care about stack
		# usage in normal operation.
		#
		list(APPEND WIRESHARK_COMMON_FLAGS
			-Wstack-usage=32768
		)
	endif()

	list(APPEND WIRESHARK_C_ONLY_FLAGS
		#
		### Flags for C only ###
		#
		#
		# XXX - some versions of GCC, including the one in at
		# least some Xcode versions that come with Mac OS X
		# 10.5, complain about variables in function and
		# function pointer *declarations* shadowing other
		# variables.  The autoconf script checked for that; we
		# don't.
		-Wshadow
		-Wold-style-definition
		-Wstrict-prototypes
		-Wincompatible-pointer-types
		-Wint-conversion
	)

	#
	# The universal zero initializer (in C: struct s x = { 0 };) for
	# structures with multiple members is perfectly legal, but some older
	# compilers warn about it. Silence those older compilers.
	#
	if((CMAKE_C_COMPILER_ID STREQUAL "GNU" AND CMAKE_C_COMPILER_VERSION VERSION_LESS "5.1") OR
	   (CMAKE_C_COMPILER_ID STREQUAL "Clang" AND CMAKE_C_COMPILER_VERSION VERSION_LESS "6.0") OR
	   (CMAKE_C_COMPILER_ID STREQUAL "AppleClang" AND CMAKE_C_COMPILER_VERSION VERSION_LESS "12.0"))
		if(NOT CMAKE_C_COMPILER_ID STREQUAL "GNU" OR CMAKE_C_COMPILER_VERSION VERSION_LESS "5.0")
			list(APPEND WIRESHARK_C_ONLY_FLAGS -Wno-missing-field-initializers)
		endif()
		# Silence warnings for initialization of nested structs like
		# struct { struct { int a, b; } s; int c; } v = { 0 };
		list(APPEND WIRESHARK_C_ONLY_FLAGS -Wno-missing-braces)
	endif()

	list(APPEND WIRESHARK_CXX_ONLY_FLAGS
		#
		### Flags for C++ only ###
		#
		-Wsuggest-override  # Warn when an overriding virtual function is missing 'override'
	)

	#
	# Not all warnings are the same. They fall on a spectrum from "critical"
	# to "pedantic nonsense". These are warnings that realistically are worth
	# fixing eventually.
	# TODO https://gitlab.com/wireshark/wireshark/-/issues/19995
	#
	if(ENABLE_TODO_WARNINGS)
		list(APPEND WIRESHARK_COMMON_FLAGS
			#
			# All the registration functions block these for now.
			#
			-Wmissing-prototypes
			-Wmissing-declarations

			-Wconversion
			-Wsign-conversion
			#
			# A bunch of "that might not work on SPARC" code blocks
			# this one for now; some of it is code that *will* work
			# on SPARC, such as casts of "struct sockaddr *" to
			# "struct sockaddr_in *", which are required by some
			# APIs such as getifaddrs().
			#
			-Wcast-align
		)
	else()
		list(APPEND WIRESHARK_COMMON_FLAGS
			#
			# Converting from g_printf() and g_snprintf() to stdio.h turns
			# up many of these warnings. They will have to be handled later.
			# It can be a lot of work to fix properly and none of them
			# seem to flag very interesting issues.
			#
			-Wno-format-nonliteral	# Enabled with -Wformat=2
		)
	endif()

	#
	# These are not enabled by default, because the warnings they
	# produce are very hard or impossible to eliminate.
	#
	if(ENABLE_PEDANTIC_COMPILER_WARNINGS)
		list(APPEND WIRESHARK_COMMON_FLAGS
			# The following are for C and C++
			-Wpedantic
			-Wno-overlength-strings
			-Wno-long-long
			#
			# As we use variadic macros, we don't want warnings
			# about them, even with -Wpedantic.
			#
			-Wno-variadic-macros
			#
			# Various code blocks this one.
			#
			-Woverflow
			-fstrict-overflow -Wstrict-overflow=4
			#
			# Due to various places where APIs we don't control
			# require us to cast away constness, we can probably
			# never enable this one with -Werror.
			#
			-Wcast-qual
			#
			# Doesn't warn of interesting issues. Usually the
			# duplicated branches are protocol constants that
			# happen to be equal and are relevant for documentation
			# and readability and are trivially optimized by the
			# compiler.
			#
			-Wduplicated-branches		# GCC-only
			#
			# No longer supported by El Capitan clang on C++
			# XXX - is this one of those where CMake's check
			# doesn't fail, so it won't reject this?
			#
			-fno-delete-null-pointer-checks
		)

		#
		# Some loops are safe, but it's hard to convince the compiler of
		# that. Always disable the warning on GCC 7 due to a bug that
		# cause lots of false positives.
		# https://gcc.gnu.org/bugzilla/show_bug.cgi?id=81408
		#
		if(CMAKE_C_COMPILER_ID STREQUAL "GNU" AND NOT CMAKE_C_COMPILER_VERSION MATCHES "^7\\.")
			list(APPEND WIRESHARK_COMMON_FLAGS -Wunsafe-loop-optimizations)
		endif()

		list(APPEND WIRESHARK_C_ONLY_FLAGS
			# The following are C only, not C++
			#
			# Due to various places where APIs we don't control
			# require us to cast away constness, we can probably
			# never enable this one with -Werror.
			#
			-Wbad-function-cast
		)

		list(APPEND WIRESHARK_CXX_ONLY_FLAGS
		)
	endif()

	if(ENABLE_COMPILER_COLOR_DIAGNOSTICS)
		if(CMAKE_C_COMPILER_ID MATCHES "Clang")
			set(WIRESHARK_COMMON_FLAGS ${WIRESHARK_COMMON_FLAGS}
				-fcolor-diagnostics
			)
		elseif(CMAKE_C_COMPILER_ID MATCHES "GNU")
			set(WIRESHARK_COMMON_FLAGS ${WIRESHARK_COMMON_FLAGS}
				-fdiagnostics-color=always
			)
		endif()
	endif()

	set(WIRESHARK_LD_FLAGS
		# See also CheckCLinkerFlag.cmake
		-Wl,--as-needed
		-Wl,--stack,8388608 # For Windows, e.g. MSYS2/mingw
		# -flto
		# -fwhopr
		# -fwhole-program
	)
endif() # ! MSVC

# Counterhack to work around some cache magic in CHECK_C_SOURCE_COMPILES
include(CheckCCompilerFlag)
include(CheckCXXCompilerFlag)


function(test_compiler_flag _lang _this_flag _valid_flags_var)
	string(MAKE_C_IDENTIFIER "${_lang}${_this_flag}_VALID" _flag_var)
	set(_test_flags "${${_valid_flags_var}} ${_this_flag}")
	if(_lang STREQUAL "C")
		check_c_compiler_flag("${_test_flags}" ${_flag_var})
	elseif(_lang STREQUAL "CXX")
		check_cxx_compiler_flag("${_test_flags}" ${_flag_var})
	else()
		message(FATAL_ERROR "Language must be C or CXX")
	endif()
	if (${_flag_var})
		set(${_valid_flags_var} "${_test_flags}" PARENT_SCOPE)
	endif()
endfunction()

foreach(THIS_FLAG ${WIRESHARK_COMMON_FLAGS} ${WIRESHARK_C_ONLY_FLAGS})
	test_compiler_flag(C ${THIS_FLAG} ADDED_CMAKE_C_FLAGS)
endforeach()
set(CMAKE_C_FLAGS "${ADDED_CMAKE_C_FLAGS} ${CMAKE_C_FLAGS}")

foreach(THIS_FLAG ${WIRESHARK_COMMON_FLAGS} ${WIRESHARK_CXX_ONLY_FLAGS})
	test_compiler_flag(CXX ${THIS_FLAG} ADDED_CMAKE_CXX_FLAGS)
endforeach()
set(CMAKE_CXX_FLAGS "${ADDED_CMAKE_CXX_FLAGS} ${CMAKE_CXX_FLAGS}")

# Strips the source and build directory prefix from the __FILE__ macro to ensure
# reproducible builds. Supported since GCC 8, Clang support is pending.
if(CMAKE_C_COMPILER_ID MATCHES "GNU" OR CMAKE_C_COMPILER_ID MATCHES "Clang")
	# If the build dir is within the source dir, CMake will use something
	# like ../epan/dfilter/semcheck.c. Map these relative paths in addition
	# to CMAKE_BINARY_DIR since compile_commands.json uses absolute paths.
	file(RELATIVE_PATH _relative_source_dir "${CMAKE_BINARY_DIR}" "${CMAKE_SOURCE_DIR}")
	string(REGEX REPLACE "/$" "" _relative_source_dir "${_relative_source_dir}")

	check_c_compiler_flag(-fmacro-prefix-map=old=new C_fmacro_prefix_map_old_new_VALID)
	check_cxx_compiler_flag(-fmacro-prefix-map=old=new CXX_fmacro_prefix_map_old_new_VALID)
	foreach(_lang C CXX)
		if(${_lang}_fmacro_prefix_map_old_new_VALID)
			set(_flags CMAKE_${_lang}_FLAGS)
			set(${_flags} "${${_flags}} -fmacro-prefix-map=\"${CMAKE_SOURCE_DIR}/\"=")
			set(${_flags} "${${_flags}} -fmacro-prefix-map=\"${CMAKE_BINARY_DIR}/\"=")
			if(_relative_source_dir MATCHES "\\.\\.$")
				set(${_flags} "${${_flags}} -fmacro-prefix-map=\"${_relative_source_dir}/\"=")
			endif()
		endif()
	endforeach()
endif()

include(CMakePushCheckState)

if(ENABLE_ASAN)
	# Available since MSVC 2019 version 16.9 (https://gitlab.com/wireshark/wireshark/-/merge_requests/14912 for more details)
	cmake_push_check_state()
	set(ASAN_FLAG "-fsanitize=address")
	set(CMAKE_REQUIRED_FLAGS ${ASAN_FLAG})
	if(MSVC)
		message(NOTICE "ENABLE_ASAN was requested. Checking if ASAN is supported requires SPECTRE-mitigation to be disabled globally impacting all build types.")
		message(NOTICE "If ASAN is supported, then it is re-enabled selectively depending on the build types.")
		set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} /Qspectre-")
		set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} /Qspectre-")
	endif()
	check_c_compiler_flag(${ASAN_FLAG} C__fsanitize_address_VALID)
	check_cxx_compiler_flag(${ASAN_FLAG} CXX__fsanitize_address_VALID)
	cmake_pop_check_state()
	if(NOT C__fsanitize_address_VALID OR NOT CXX__fsanitize_address_VALID)
		message(FATAL_ERROR "ENABLE_ASAN was requested, but not supported!")
	endif()
	if(MSVC)
		message(NOTICE "ASAN is supported.")
		if(ENABLE_ASAN_WITH_SPECTRE)
			message(NOTICE "ENABLE_ASAN_WITH_SPECTRE was requested.")
			message(NOTICE "For Debug and RelWithDebInfo, SPECTRE-mitigation has been re-enabled and ASAN has been enabled too.")
			add_compile_options("$<$<CONFIG:Debug>:/Qspectre>" "$<$<CONFIG:Debug>:${ASAN_FLAG}>")
			add_compile_options("$<$<CONFIG:RelWithDebInfo>:/Qspectre>" "$<$<CONFIG:RelWithDebInfo>:${ASAN_FLAG}>")
			set(CPU ${WIRESHARK_TARGET_PLATFORM})
			if (${CPU} MATCHES "win32")
				set(CPU x86)
			endif()
			add_link_options("$<$<CONFIG:Debug>:/libpath:$ENV{VCToolsInstallDir}lib\\spectre\\${CPU}>" "$<$<CONFIG:Debug>:/libpath:$ENV{VCToolsInstallDir}lib\\${CPU}>")
			add_link_options("$<$<CONFIG:RelWithDebInfo>:/libpath:$ENV{VCToolsInstallDir}lib\\spectre\\${CPU}>" "$<$<CONFIG:RelWithDebInfo>:/libpath:$ENV{VCToolsInstallDir}lib\\${CPU}>")
		else()
			message(NOTICE "ENABLE_ASAN_WITH_SPECTRE was not requested")
			message(NOTICE "For Debug and RelWithDebInfo, SPECTRE-mitigation stays disabled and ASAN has been enabled.")
			add_compile_options("$<$<CONFIG:Debug>:${ASAN_FLAG}>")
			add_compile_options("$<$<CONFIG:RelWithDebInfo>:${ASAN_FLAG}>")
		endif()
		message(NOTICE "For Release and MinSizeRel, SPECTRE-mitigation has been re-enabled and ASAN has been skipped.")
		add_compile_options("$<$<CONFIG:Release>:/Qspectre>")
		add_compile_options("$<$<CONFIG:MinSizeRel>:/Qspectre>")
	else()
		add_compile_options(${ASAN_FLAG})
	endif()
	if(MSVC)
		# The Microsoft LINK linker doesn't recognize or need the
		# ASAN flag, and will give a LNK4044 warning.
	else()
		# Clang/gcc need the flag added to the linker
		# add_link_options since CMake 3.13 (our minimum)
		add_link_options(${ASAN_FLAG})
	endif()
endif()

if(MSVC)
	if(NOT ENABLE_ASAN AND ENABLE_ASAN_WITH_SPECTRE)
		message(FATAL_ERROR "ENABLE_ASAN_WITH_SPECTRE was requested, but without ENABLE_ASAN!")
	endif()
endif()

if(ENABLE_TSAN)
	# Available since Clang >= 3.2 and GCC >= 4.8
	cmake_push_check_state()
	set(CMAKE_REQUIRED_LIBRARIES "-fsanitize=thread")
	check_c_compiler_flag(-fsanitize=thread C__fsanitize_thread_VALID)
	check_cxx_compiler_flag(-fsanitize=thread CXX__fsanitize_thread_VALID)
	cmake_pop_check_state()
	if(NOT C__fsanitize_thread_VALID OR NOT CXX__fsanitize_thread_VALID)
		message(FATAL_ERROR "ENABLE_TSAN was requested, but not supported!")
	endif()
	set(CMAKE_C_FLAGS "-fsanitize=thread ${CMAKE_C_FLAGS}")
	set(CMAKE_CXX_FLAGS "-fsanitize=thread ${CMAKE_CXX_FLAGS}")
	set(WS_LINK_FLAGS "-fsanitize=thread ${WS_LINK_FLAGS}")
endif()

if(ENABLE_UBSAN)
	# Available since Clang >= 3.3 and GCC >= 4.9
	cmake_push_check_state()
	set(CMAKE_REQUIRED_LIBRARIES "-fsanitize=undefined")
	check_c_compiler_flag(-fsanitize=undefined C__fsanitize_undefined_VALID)
	check_cxx_compiler_flag(-fsanitize=undefined CXX__fsanitize_undefined_VALID)
	cmake_pop_check_state()
	if(NOT C__fsanitize_undefined_VALID OR NOT CXX__fsanitize_undefined_VALID)
		message(FATAL_ERROR "ENABLE_UBSAN was requested, but not supported!")
	endif()
	set(CMAKE_C_FLAGS "-fsanitize=undefined ${CMAKE_C_FLAGS}")
	set(CMAKE_CXX_FLAGS "-fsanitize=undefined ${CMAKE_CXX_FLAGS}")
endif()

if(ENABLE_LSAN)
	# Available since Clang >= 3.4 and GCC >= 4.9
	cmake_push_check_state()
	set(CMAKE_REQUIRED_LIBRARIES "-fsanitize=leak")
	check_c_compiler_flag(-fsanitize=leak C__fsanitize_leak_VALID)
	check_cxx_compiler_flag(-fsanitize=leak CXX__fsanitize_leak_VALID)
	cmake_pop_check_state()
	if(NOT C__fsanitize_leak_VALID OR NOT CXX__fsanitize_leak_VALID)
		message(FATAL_ERROR "ENABLE_LSAN was requested, but not supported!")
	endif()
	set(CMAKE_C_FLAGS "-fsanitize=leak ${CMAKE_C_FLAGS}")
	set(CMAKE_CXX_FLAGS "-fsanitize=leak ${CMAKE_CXX_FLAGS}")
endif()

if(ENABLE_FUZZER)
	# Available since Clang >= 6
	# Will enable coverage flags which can be used by the fuzzshark target.
	cmake_push_check_state()
	set(CMAKE_REQUIRED_LIBRARIES "-fsanitize=fuzzer-no-link")
	check_c_compiler_flag(-fsanitize=fuzzer C__fsanitize_fuzzer_no_link_VALID)
	check_cxx_compiler_flag(-fsanitize=fuzzer CXX__fsanitize_fuzzer_no_link_VALID)
	cmake_pop_check_state()
	if(NOT C__fsanitize_fuzzer_no_link_VALID OR NOT CXX__fsanitize_fuzzer_no_link_VALID)
		message(FATAL_ERROR "ENABLE_FUZZER was requested, but not supported!")
	endif()
	set(CMAKE_C_FLAGS "-fsanitize=fuzzer-no-link ${CMAKE_C_FLAGS}")
	set(CMAKE_CXX_FLAGS "-fsanitize=fuzzer-no-link ${CMAKE_CXX_FLAGS}")
	set(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION ON)
endif()

if(NOT MSVC)
	# Disable sanitizers for build-time tools, e.g. lemon
	check_c_compiler_flag(-fno-sanitize=all C__fno_sanitize_all_VALID)
	if(C__fno_sanitize_all_VALID)
		set(NO_SANITIZE_CFLAGS "-fno-sanitize=all")
		set(NO_SANITIZE_LDFLAGS "-fno-sanitize=all")
	endif()
endif()

if(MSVC)
	if(ENABLE_VLD)
		include(FindVLD)
		if(NOT VLD_FOUND)
			message(FATAL_ERROR "ENABLE_VLD was requested, but not found!")
		endif()
		message(STATUS "Enabling Visual Leak Detector in Debug configuration")
		set(WS_MSVC_DEBUG_LINK_FLAGS ${VLD_LINK_FLAGS})
	endif()
endif()

set(WERROR_COMMON_FLAGS "")
if(ENABLE_WERROR)
	if(CMAKE_C_COMPILER_ID MATCHES "MSVC")
		set(WERROR_COMMON_FLAGS "/WX")
	else()
		#
		# If a warning has been enabled by -Wall or -W,
		# and have specified -Werror, there appears to be
		# no way, in Apple's llvm-gcc, to prevent that
		# particular warning from giving an error - not
		# with a pragma, not with -Wno-{warning}, and not
		# with -Wno-error={warning}.
		#
		# Therefore, with that compiler, we just disable
		# -Werror.
		#
		if ((NOT APPLE) OR CMAKE_C_COMPILER_ID MATCHES "Clang")
			check_c_compiler_flag(-Werror WERROR)
			if (WERROR)
				set(WERROR_COMMON_FLAGS "-Werror")
			endif()
		endif()
	endif()
endif()

#
# Try to have the compiler default to hiding symbols, so that only
# symbols explicitly exported with WS_DLL_PUBLIC will be visible
# outside (shared) libraries; that way, more UN*X builds will catch
# failures to export symbols, rather than having that fail only on
# Windows.
#
# We don't need that with MSVC, as that's the default.
#
if( NOT CMAKE_C_COMPILER_ID MATCHES "MSVC")
	#
	# Try the GCC-and-compatible -fvisibility-hidden first.
	#
	check_c_compiler_flag(-fvisibility=hidden FVHIDDEN)
	if(FVHIDDEN)
		set(CMAKE_C_FLAGS "-fvisibility=hidden ${CMAKE_C_FLAGS}")
	else()
		#
		# OK, try the Sun^WOracle C -xldscope=hidden
		#
		check_c_compiler_flag(-xldscope=hidden XLDSCOPEHIDDEN)
		if(XLDSCOPEHIDDEN)
			set(CMAKE_C_FLAGS "-xldscope=hidden ${CMAKE_C_FLAGS}")
		else()
			#
			# Anything else?
			# If there is anything else, we might want to
			# make a list of options to try, and try them
			# in a loop.
			#
			message(WARNING "Hiding shared library symbols is not supported by the compiler."
				" All shared library symbols will be exported.")
		endif()
	endif()
endif()

include(CheckCLinkerFlag)

if(NOT CMAKE_C_COMPILER_ID MATCHES "MSVC" AND NOT OSS_FUZZ)
	#
	# The -pie linker option produces a position-independent executable.
	# Some Linux distributions have this enabled by default in the compiler,
	# so setting it here will be superfluous though.
	#
	# Note that linking with static libraries that are not position
	# independent may fail, the user can set CMAKE_EXE_LINKER_FLAGS=-no-pie
	# as a workaround.
	#
	if(CMAKE_VERSION VERSION_LESS "3.14")
		check_c_linker_flag(-pie LINK_pie_VALID)
		if(LINK_pie_VALID)
			set(CMAKE_EXE_LINKER_FLAGS "-pie ${CMAKE_EXE_LINKER_FLAGS}")
		endif()
	else()
		include(CheckPIESupported)
		check_pie_supported()
	endif()
endif()

foreach(THIS_FLAG ${WIRESHARK_LD_FLAGS})
	string(MAKE_C_IDENTIFIER "LINK${THIS_FLAG}_VALID" _flag_var)
	check_c_linker_flag(${THIS_FLAG} ${_flag_var})
	if (${_flag_var})
		set(WS_LINK_FLAGS "${WS_LINK_FLAGS} ${THIS_FLAG}")
	endif()
endforeach()
message(STATUS "Linker flags: ${WS_LINK_FLAGS}")

if(APPLE AND EXISTS /usr/local/opt/gettext)
	# GLib on macOS requires libintl. Homebrew installs gettext (and
	# libintl) in /usr/local/opt/gettext
	include_directories(SYSTEM /usr/local/opt/gettext/include)
	link_directories(/usr/local/opt/gettext/lib)
endif()

# Resets cache variables if the <PackageName>_LIBRARY has become invalid.
# Call it before a find_package(<PackageName> ...) invocation that uses
# find_library(<PackageName>_LIBRARY ...).
#
# Usage: reset_find_package(<PackageName> [<extra variables to clear>])
function(reset_find_package _package_name)
	# All of our _LIBRARY cache variables are uppercase even though for
	# some the package name passed to FindPackage is mixed case
	string(TOUPPER "${_package_name}" _package_name)
	set(variables
		# find_library / find_package
		${_package_name}_LIBRARY
		${_package_name}_LIBRARY_DEBUG
		${_package_name}_LIBRARY_RELEASE
		${_package_name}_INCLUDE_DIR
		# mark_as_advanced
		${_package_name}_LIBRARIES
		${_package_name}_INCLUDE_DIRS
		# Others
		${_package_name}_DLL_DIR
		${_package_name}_DLL_DIR_DEBUG
		${_package_name}_DLL_DIR_RELEASE
		${_package_name}_DLLS
		${_package_name}_DLLS_DEBUG
		${_package_name}_DLLS_RELEASE
		${_package_name}_DLL
		${_package_name}_DLL_DEBUG
		${_package_name}_PDB
		${_package_name}_PDB_DEBUG
		${ARGN}
	)
	# FindWSLibrary doesn't create _LIBRARY as a cache variable because
	# it stores both the release and debug libraries in separate cache
	# variables
	if(${_package_name}_LIBRARY)
		if (EXISTS ${${_package_name}_LIBRARY})
			# Cache entry is valid
			return()
		endif()
	elseif(${_package_name}_LIBRARY_RELEASE)
		if (EXISTS ${${_package_name}_LIBRARY_RELEASE})
			# Cache entry is valid
			return()
		endif()
	else()
		# Cache variables are missing
		return()
	endif()
	message(STATUS "Package ${_package_name} has changed, clearing cache.")
	foreach(_var IN LISTS variables)
		unset(${_var} CACHE)
	endforeach()
endfunction()

# ws_find_package(<PackageName>
#             <CMakeOptions.txt boolean variable>
#             <cmakeconfig.h.in macro definition>
#             [remaining find_package() arguments])
macro(ws_find_package _package_name _enable_package _package_cmakedefine)
	if(${_enable_package})
		# Clear outdated cache variables if not already.
		reset_find_package(${_package_name})
		find_package(${_package_name} ${ARGN})
		if(${_package_name}_FOUND)
			set(${_package_cmakedefine} 1)
		endif()
	endif()
endmacro()

# The minimum package list
find_package(Git)
reset_find_package(GLIB2 GLIB2_MAIN_INCLUDE_DIR GLIB2_INTERNAL_INCLUDE_DIR)
find_package(GLIB2 "2.54.0" REQUIRED)
include_directories(SYSTEM ${GLIB2_INCLUDE_DIRS})
reset_find_package(GMODULE2)
find_package(GMODULE2)
reset_find_package(GTHREAD2)
find_package(GTHREAD2 REQUIRED)
reset_find_package(GCRYPT GCRYPT_ERROR_LIBRARY)
find_package(GCRYPT "1.8.0" REQUIRED)
# C Asynchronous resolver
reset_find_package(CARES)
find_package(CARES "1.13.0" REQUIRED)
if (CARES_VERSION VERSION_GREATER_EQUAL "1.28.0")
	# Suppress deprecation warnings.
	add_compile_definitions(CARES_NO_DEPRECATED)
endif ()
find_package(LEX REQUIRED)
reset_find_package(PCRE2 PCRE2_DEBUG_LIBRARY)
find_package(PCRE2 REQUIRED)
reset_find_package(LibXml2)
find_package(LibXml2 "2.9.7" REQUIRED)

if (NOT WIN32)
	find_package(Gettext)
	find_package(M REQUIRED)
endif()

if(BUILD_sshdump OR BUILD_ciscodump OR BUILD_wifidump OR BUILD_sshdig)
	set(ENABLE_LIBSSH ON)
else()
	set(ENABLE_LIBSSH OFF)
endif()
ws_find_package(LIBSSH ENABLE_LIBSSH HAVE_LIBSSH "0.8.5")

ws_find_package(PCAP ENABLE_PCAP HAVE_LIBPCAP)
ws_find_package(Systemd BUILD_sdjournal HAVE_SYSTEMD)

# The SpeexDSP resampler is required iff building sharkd, or building
# Wireshark or Stratoshark with Qt Multimedia
if(BUILD_sharkd)
	reset_find_package(SPEEXDSP)
	find_package(SpeexDSP REQUIRED)
elseif(BUILD_wireshark OR BUILD_stratoshark)
	reset_find_package(SPEEXDSP)
	find_package(SpeexDSP)
endif()

# Build one of the Qt GUIs?
if(BUILD_wireshark OR BUILD_stratoshark)
	# We don't use any QVulkan* classes, so tell Qt's CMake modules not to look for Vulkan.
	set(CMAKE_DISABLE_FIND_PACKAGE_WrapVulkanHeaders ON)
	if(MINGW AND CMAKE_CROSSCOMPILING)
		# Qt's deployment support looks for the host qtpaths wrapper in the
		# target sysroot, but Fedora's MinGW packages move it elsewhere, so
		# Qt warns that it can't find it:
		# https://bugzilla.redhat.com/show_bug.cgi?id=2590217
		# We don't use Qt's deployment API (our own scripts generate the
		# NSIS manifests), so the warning doesn't matter.
		set(QT_NO_QTPATHS_DEPLOYMENT_WARNING ON)
	endif()
	set(qtver 6)
	if(DEFINED ENV{WIRESHARK_QT6_PREFIX_PATH})
		list(APPEND CMAKE_PREFIX_PATH $ENV{WIRESHARK_QT6_PREFIX_PATH})
	endif()

	find_package(Qt6 6.2 REQUIRED
		COMPONENTS
			Core
			Concurrent
			Gui
			LinguistTools
			Network
			PrintSupport
			Svg
			Widgets
		OPTIONAL_COMPONENTS
			DBus
	)

	if (SPEEXDSP_FOUND)
		find_package(Qt6 ${Qt6_VERSION} REQUIRED OPTIONAL_COMPONENTS Multimedia)
	endif()

	if (WIN32 AND Qt6Widgets_VERSION VERSION_LESS 6.5.3)
		message(WARNING "Qt 6.5.3 or later is required.")
	endif()
	if (APPLE AND Qt6Widgets_VERSION VERSION_LESS 6.5.3)
		message(WARNING "Qt 6.5.3 or later is required.")
	endif()

	set(QT_FOUND ON)
	if(ENABLE_SOFTWARE_UPDATE)
		if(WIN32)
			ws_find_package(WinSparkle ENABLE_SOFTWARE_UPDATE HAVE_SOFTWARE_UPDATE 0.8)
		endif()
		if(APPLE)
			ws_find_package(Sparkle ENABLE_SOFTWARE_UPDATE HAVE_SOFTWARE_UPDATE 2)
		endif()
		# PackageKit is queried over D-Bus, no library needed
		if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND Qt6DBus_FOUND)
			set(HAVE_SOFTWARE_UPDATE 1)
		endif()
	endif()
	if(NOT DEFINED MOC_OPTIONS)
		# Squelch moc verbose "nothing to do" output
		set(MOC_OPTIONS -nn)
	endif()
endif()

# MaxMind DB address resolution
reset_find_package(MAXMINDDB)
ws_find_package(MaxMindDB BUILD_mmdbresolve HAVE_MAXMINDDB)

# SMI SNMP
reset_find_package(SMI SMI_SHARE_DIR)
ws_find_package(SMI ENABLE_SMI HAVE_LIBSMI)

# Support for TLS decryption using RSA private keys.
ws_find_package(GNUTLS ENABLE_GNUTLS HAVE_LIBGNUTLS "3.5.8")

# Kerberos
ws_find_package(KERBEROS ENABLE_KERBEROS HAVE_KERBEROS)

# xxhash
ws_find_package(XXHASH ENABLE_XXHASH HAVE_XXHASH)

# Zlib-ng compression
ws_find_package(ZLIBNG ENABLE_ZLIBNG HAVE_ZLIBNG)

#if(NOT ZLIBNG_FOUND)
    # Zlib compression
    ws_find_package(ZLIB ENABLE_ZLIB HAVE_ZLIB)
#endif()

# zstd compression. Find it before minizip-ng, which has its own copy of
# the zstd DLL in our Windows vcpkg bundle.
ws_find_package(ZSTD ENABLE_ZSTD HAVE_ZSTD "1.0.0")

# Minizip-ng compression
ws_find_package(Minizipng ENABLE_MINIZIPNG HAVE_MINIZIPNG)

if(NOT MINIZIPNG_FOUND)
  # Minizip compression
  ws_find_package(Minizip ENABLE_MINIZIP HAVE_MINIZIP)
endif()

# Brotli compression
ws_find_package(BROTLI ENABLE_BROTLI HAVE_BROTLI)

# LZ4 compression
ws_find_package(LZ4 ENABLE_LZ4 HAVE_LZ4 "1.8.0")

# Snappy compression
ws_find_package(SNAPPY ENABLE_SNAPPY HAVE_SNAPPY)

# Enhanced HTTP/2 dissection
ws_find_package(NGHTTP2 ENABLE_NGHTTP2 HAVE_NGHTTP2 "1.11.0")

# Enhanced HTTP/3 dissection
ws_find_package(NGHTTP3 ENABLE_NGHTTP3 HAVE_NGHTTP3)

# Embedded Lua interpreter
if(FETCH_lua)
	# Download and build lua
	include(${CMAKE_SOURCE_DIR}/cmake/external/lua54/Lua54.cmake)
else()
	ws_find_package(Lua ENABLE_LUA HAVE_LUA "5.3")
endif()

ws_find_package(NL ENABLE_NETLINK HAVE_LIBNL)

ws_find_package(SBC ENABLE_SBC HAVE_SBC)

# SpanDSP codec
ws_find_package(SPANDSP ENABLE_SPANDSP HAVE_SPANDSP)

ws_find_package(BCG729 ENABLE_BCG729 HAVE_BCG729)

ws_find_package(AMRNB ENABLE_AMRNB HAVE_AMRNB)

ws_find_package(AMRWB ENABLE_AMRWB HAVE_AMRWB)

ws_find_package(ILBC ENABLE_ILBC HAVE_ILBC)

ws_find_package(OPUS ENABLE_OPUS HAVE_OPUS)

if (BUILD_stratoshark)
	# libsinsp+libscap, required for falco-events
	ws_find_package(Sinsp ENABLE_SINSP HAVE_SINSP "0.17.1")
	if (NOT SINSP_FOUND)
		message(FATAL_ERROR "libsinsp is required when BUILD_stratoshark is enabled")
	endif()
endif()

# Capabilities to run dumpcap as non-root user.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
	ws_find_package(CAP ENABLE_CAP HAVE_LIBCAP)
	find_package(SETCAP)
endif()

ws_find_package(CpuInfo ENABLE_CPUINFO HAVE_CPUINFO)

find_package( Asciidoctor 2.0 )
find_package( XSLTPROC )

find_package(DOXYGEN)

# Generate the distribution tarball.
add_custom_target(dist
	COMMAND ${CMAKE_BINARY_DIR}/packaging/source/git-export-release.sh -d "${CMAKE_BINARY_DIR}"
	WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
)

if(GNUTLS_FOUND)
	# Calculating public keys from PKCS #11 private keys requires GnuTLS
	# 3.4.0 or greater.
	#
	if (ENABLE_PKCS11)
		# Check that the support is present in case GnuTLS was compiled
		# --without-p11-kit as macos-setup.sh did until December 2020.
		cmake_push_check_state()
		if(WIN32 AND NOT MINGW)
			set(CMAKE_REQUIRED_DEFINITIONS -Dssize_t=int)
		endif()
		set(CMAKE_REQUIRED_INCLUDES ${GNUTLS_INCLUDE_DIRS})
		set(CMAKE_REQUIRED_LIBRARIES ${GNUTLS_LIBRARIES})
		check_symbol_exists(gnutls_pkcs11_obj_list_import_url4 gnutls/pkcs11.h HAVE_GNUTLS_PKCS11)
		cmake_pop_check_state()
	endif (ENABLE_PKCS11)
endif()

if (QT_FOUND)
	# CMake uses qmake to find Qt4. It relies on Qt's CMake modules
	# to find Qt >= 5. This means that we can't assume that the qmake
	# in our PATH is the correct one. We can fetch qmake's location
	# from Qt6::qmake, which is defined in Qt6CoreConfigExtras.cmake.
	get_target_property(QT_QMAKE_EXECUTABLE Qt${qtver}::qmake IMPORTED_LOCATION)
	get_filename_component(_qt_bin_path "${QT_QMAKE_EXECUTABLE}" DIRECTORY)
	set(QT_BIN_PATH "${_qt_bin_path}" CACHE INTERNAL
		"Path to qmake, macdeployqt, windeployqt, and other Qt utilities."
	)
	# Use qmake to find windeployqt and macdeployqt. Ideally one of
	# the modules in ${QTDIR}/lib/cmake would do this for us.
	if(WIN32)
		if (USE_MSYSTEM)
			set(_windeployqt_name "windeployqt-qt6")
		else()
			set(_windeployqt_name "windeployqt")
		endif()
		find_program(QT_WINDEPLOYQT_EXECUTABLE ${_windeployqt_name}
			HINTS "${QT_BIN_PATH}"
			DOC "Path to the windeployqt utility."
		)
		# As of Qt 6.5.0, the official Qt "MSVC 2019 ARM64 (TP)" libraries don't ship
		# with native Arm64 executables. Instead, you get x64 executables installed in
		# msvc2019_x64. Look for the path to "qmake.bat", which has to be passed to
		# windeployqt so that it can install the proper DLLs.
		# https://bugreports.qt.io/browse/QTBUG-100070
		set(QT_WINDEPLOYQT_EXTRA_ARGS)
		find_program(_qt_qmake_bat qmake.bat
			HINTS ENV CMAKE_PREFIX_PATH
			PATH_SUFFIXES bin
			DOC "Path to qmake.bat."
		)
		if(_qt_qmake_bat)
			set (QT_WINDEPLOYQT_EXTRA_ARGS "--qmake \"${_qt_qmake_bat}\"")
		endif()

		# Qt plugins not to deploy, as windeployqt --exclude-plugins names.
		set(WIRESHARK_QT_EXCLUDE_PLUGINS)
		if(NOT DEPLOY_QT_FFMPEG_PLUGIN)
			list(APPEND WIRESHARK_QT_EXCLUDE_PLUGINS ffmpegmediaplugin)
		endif()
		# Arguments for windeployqt and windeployqt-to-nsis.py, and for
		# windeployqt-to-nsis.ps1 and windeployqt-to-wix.ps1.
		set(WIRESHARK_WINDEPLOYQT_EXCLUDE_ARGS)
		set(WIRESHARK_WINDEPLOYQT_PS1_EXCLUDE_ARGS)
		if(WIRESHARK_QT_EXCLUDE_PLUGINS)
			string(JOIN "," _exclude_plugins ${WIRESHARK_QT_EXCLUDE_PLUGINS})
			set(WIRESHARK_WINDEPLOYQT_EXCLUDE_ARGS --exclude-plugins ${_exclude_plugins})
			set(WIRESHARK_WINDEPLOYQT_PS1_EXCLUDE_ARGS -ExcludePlugins ${_exclude_plugins})
		endif()
	elseif(APPLE)
		find_program(QT_MACDEPLOYQT_EXECUTABLE macdeployqt
			HINTS "${QT_BIN_PATH}"
			DOC "Path to the macdeployqt utility."
		)
		find_program(DMGBUILD_EXECUTABLE dmgbuild
			DOC "Path to the dmgbuild utility"
		)
		# https://doc.qt.io/archives/qt-6.0/supported-platforms.html
		# https://doc.qt.io/qt-6.5/supported-platforms.html
		# https://doc.qt.io/qt-6.8/supported-platforms.html
		# https://doc-snapshots.qt.io/qt6-6.10/supported-platforms.html
		# https://doc-snapshots.qt.io/qt6-6.12/supported-platforms.html
		# https://doc-snapshots.qt.io/qt6-dev/supported-platforms.html
		if(Qt${qtver}Widgets_VERSION VERSION_GREATER_EQUAL "6.12.0" AND MIN_MACOS_VERSION VERSION_LESS "14.4")
			set(MIN_MACOS_VERSION 14.4)
		elseif(Qt${qtver}Widgets_VERSION VERSION_GREATER_EQUAL "6.10.0" AND MIN_MACOS_VERSION VERSION_LESS "13.0")
			set(MIN_MACOS_VERSION 13.0)
		elseif(Qt${qtver}Widgets_VERSION VERSION_GREATER_EQUAL "6.8.0" AND MIN_MACOS_VERSION VERSION_LESS "12.0")
			set(MIN_MACOS_VERSION 12.0)
		elseif(Qt${qtver}Widgets_VERSION VERSION_GREATER_EQUAL "6.5.0" AND MIN_MACOS_VERSION VERSION_LESS "11.0")
			set(MIN_MACOS_VERSION 11.0)
		elseif(Qt${qtver}Widgets_VERSION VERSION_GREATER_EQUAL "6.0.0" AND MIN_MACOS_VERSION VERSION_LESS "10.14")
			set(MIN_MACOS_VERSION 10.14)
		endif()
		if(CMAKE_OSX_DEPLOYMENT_TARGET AND CMAKE_OSX_DEPLOYMENT_TARGET VERSION_LESS MIN_MACOS_VERSION)
			message(FATAL_ERROR "Qt version ${Qt${qtver}Widgets_VERSION} requires CMAKE_OSX_DEPLOYMENT_TARGET (${CMAKE_OSX_DEPLOYMENT_TARGET}) >= ${MIN_MACOS_VERSION}")
		endif()
	endif()

	# Qt requires MSVC /permissive- option since 6.3 release
	if(CMAKE_CXX_COMPILER_ID STREQUAL "MSVC" AND Qt${qtver}Widgets_VERSION VERSION_GREATER_EQUAL "6.3.0")
		add_compile_options("/permissive-")
	endif()
endif()

if(ENABLE_CHECKHF_CONFLICT)
	set(ENABLE_CHECK_FILTER 1)
endif()

#
# Platform-specific additional libraries.
#
if(WIN32)
	set(WIN_COMCTL32_LIBRARY comctl32.lib)
	set(WIN_IPHLPAPI_LIBRARY iphlpapi.lib)
	set(WIN_PSAPI_LIBRARY    psapi.lib)
	set(WIN_VERSION_LIBRARY  version.lib)
	set(SOCKET_LIBRARY       ws2_32.lib)
elseif(CMAKE_SYSTEM_NAME MATCHES "Haiku")
	#
	# Haiku. We need libnetwork.
	#
	set(SOCKET_LIBRARY       network)
endif()

if(APPLE)
	#
	# We assume that APPLE means macOS so that we have the macOS
	# frameworks.
	#
	set(HAVE_MACOS_FRAMEWORKS 1)
	FIND_LIBRARY (APPLE_APPLICATION_SERVICES_LIBRARY ApplicationServices)
	FIND_LIBRARY (APPLE_APPKIT_LIBRARY AppKit)
	FIND_LIBRARY (APPLE_CORE_FOUNDATION_LIBRARY CoreFoundation)
	FIND_LIBRARY (APPLE_SYSTEM_CONFIGURATION_LIBRARY SystemConfiguration)

	message(STATUS "Building for Mac OS X/OS X/macOS ${MIN_MACOS_VERSION} using SDK ${CMAKE_OSX_SYSROOT}")
endif()

include(ConfigureChecks.cmake)

# Global properties
set_property(GLOBAL PROPERTY USE_FOLDERS ON)

if(ENABLE_CCACHE)
	# https://ccache.dev/platform-compiler-language-support.html
	if(NOT (CMAKE_COMPILER_IS_GNUCC OR CMAKE_C_COMPILER_ID MATCHES "Clang" OR MSVC))
		message(WARNING "Ccache is enabled, but your compiler is ${CMAKE_C_COMPILER_ID}."
		" We wish you the best of luck.")
	endif()
	if(CMAKE_GENERATOR MATCHES "^Visual Studio")
		message(WARNING "Ccache is enabled, but the ${CMAKE_GENERATOR} generator"
		" doesn't support compiler launchers. Use Ninja instead.")
	endif()
	find_program(CCACHE_EXECUTABLE ccache)
	if(CCACHE_EXECUTABLE)
		set(CMAKE_C_COMPILER_LAUNCHER "${CCACHE_EXECUTABLE}")
		set(CMAKE_CXX_COMPILER_LAUNCHER "${CCACHE_EXECUTABLE}")
		if(MSVC)
			# Ccache can cache MSVC compiles only if the debug
			# information is in each object file (/Z7) instead
			# of a PDB file shared by the target's objects (/Zi).
			# The linker still writes the target's PDB file.
			if(POLICY CMP0141)
				set(CMAKE_MSVC_DEBUG_INFORMATION_FORMAT "$<$<CONFIG:Debug,RelWithDebInfo>:Embedded>")
			else()
				message(WARNING "Ccache can't cache MSVC compiles that use /Zi."
				" Use CMake 3.25 or later, which can select /Z7 instead.")
			endif()
		else()
			set(CMAKE_C_LINKER_LAUNCHER "${CCACHE_EXECUTABLE}")
			set(CMAKE_CXX_LINKER_LAUNCHER "${CCACHE_EXECUTABLE}")
		endif()
	endif()
endif()

# The top level checkAPI target, add before subdirectory calls so it's available to all
add_custom_target(checkAPI)
set_target_properties(checkAPI
	PROPERTIES
		FOLDER "Auxiliary"
		EXCLUDE_FROM_ALL True
		EXCLUDE_FROM_DEFAULT_BUILD True
)

include( UseCheckAPI )

# Target platform locations
# UN*X in general, including macOS if not building an app bundle:
# $DESTDIR/lib/wireshark/extcap
# Windows: $DESTDIR/extcap
# macOS app bundle: Wireshark.app/Contents/Resources/share/wireshark/extcap
# If you change the nesting level be sure to check also the INSTALL_RPATH
# target property.
if(WIN32 AND NOT USE_MSYSTEM)
	if (ENABLE_SEPARATE_PROJECT_NAME)
		set(EXTCAP_INSTALL_LIBDIR "extcap/${PROJECT_NAME}" CACHE INTERNAL "The Wireshark extcap dir")
		if (BUILD_stratoshark)
			set(STRATOSHARK_EXTCAP_INSTALL_LIBDIR "extcap/${STRATOSHARK_NAME}" CACHE INTERNAL "The Stratoshark extcap dir")
		endif()
	else()
		set(EXTCAP_INSTALL_LIBDIR "extcap" CACHE INTERNAL "The Wireshark extcap dir")
		if (BUILD_stratoshark)
			set(STRATOSHARK_EXTCAP_INSTALL_LIBDIR "extcap" CACHE INTERNAL "The Stratoshark extcap dir")
		endif()
	endif()
else()
	if (ENABLE_SEPARATE_PROJECT_NAME)
		set(EXTCAP_INSTALL_LIBDIR "${CMAKE_INSTALL_LIBEXECDIR}/${PROJECT_NAME}/extcap" CACHE INTERNAL "The Wireshark extcap dir")
		if (BUILD_stratoshark)
			set(STRATOSHARK_EXTCAP_INSTALL_LIBDIR "${CMAKE_INSTALL_LIBEXECDIR}/${STRATOSHARK_NAME}/extcap" CACHE INTERNAL "The Stratoshark extcap dir")
		endif()
	else()
		set(EXTCAP_INSTALL_LIBDIR "${CMAKE_INSTALL_LIBEXECDIR}/extcap" CACHE INTERNAL "The Wireshark extcap dir")
		if (BUILD_stratoshark)
			set(STRATOSHARK_EXTCAP_INSTALL_LIBDIR "${CMAKE_INSTALL_LIBEXECDIR}/extcap" CACHE INTERNAL "The Stratoshark extcap dir")
		endif()
	endif()
endif()

if(APPLE)
	#
	# As https://developer.apple.com/library/archive/technotes/tn2206/_index.html
	# says,
	#
	# "Note that a location where code is expected to reside cannot generally
	# contain directories full of nested code, because those directories tend
	# to be interpreted as bundles. So this occasional practice is not
	# recommended and not officially supported. If you do do this, do not use
	# periods in the directory names. The code signing machinery interprets
	# directories with periods in their names as code bundles and will reject
	# them if they don't conform to the expected code bundle layout."
	#
	set(PLUGIN_PATH_ID "${PROJECT_MAJOR_VERSION}-${PROJECT_MINOR_VERSION}")
else()
	set(PLUGIN_PATH_ID "${PROJECT_MAJOR_VERSION}.${PROJECT_MINOR_VERSION}")
endif()

# Directory where plugins and Lua dissectors can be found.
if(WIN32 AND NOT USE_MSYSTEM)
	set(PLUGIN_INSTALL_LIBDIR "plugins" CACHE INTERNAL "The plugin dir")
else()
	if (ENABLE_SEPARATE_PROJECT_NAME)
		set(PLUGIN_INSTALL_LIBDIR "${CMAKE_INSTALL_LIBDIR}/${PROJECT_NAME}/plugins" CACHE INTERNAL "The plugin dir")
	else()
		set(PLUGIN_INSTALL_LIBDIR "${CMAKE_INSTALL_LIBDIR}/plugins" CACHE INTERNAL "The plugin dir")
	endif()
endif()
set(PLUGIN_INSTALL_FULL_LIBDIR "${CMAKE_INSTALL_PREFIX}/${PLUGIN_INSTALL_LIBDIR}")
set(PLUGIN_INSTALL_VERSION_LIBDIR "${PLUGIN_INSTALL_LIBDIR}/${PLUGIN_PATH_ID}")
set(WIRESHARK_PLUGIN_VERSION_DIR "plugins/wireshark/${PLUGIN_PATH_ID}")
set(STRATOSHARK_PLUGIN_VERSION_DIR "plugins/stratoshark/${PLUGIN_PATH_ID}")

add_subdirectory( capture )
add_subdirectory( epan )
add_subdirectory( extcap )
add_subdirectory( randpkt_core )
if(NOT LEMON_EXECUTABLE)
	add_subdirectory( tools/lemon )
endif()
if(PCAP_FOUND)
	add_subdirectory( tools/radiotap-gen )
endif()
add_subdirectory( ui )
add_subdirectory( wiretap )
add_subdirectory( writecap )

# Location of our data files. This should be set to a value that allows
# running from the build directory on Windows, on macOS when building an
# application bundle, and on UNIX in general if
# WIRESHARK_RUN_FROM_BUILD_DIRECTORY is set.
if(ENABLE_APPLICATION_BUNDLE)
	if(NOT GENERATOR_IS_MULTI_CONFIG)
		set(_datafile_dir "${CMAKE_BINARY_DIR}/run/Wireshark.app/Contents/Resources/share/wireshark")
	else()
		# Xcode
		set(_datafile_dir "${CMAKE_BINARY_DIR}/run/$<CONFIG>/Wireshark.app/Contents/Resources/share/wireshark")
	endif()
elseif(GENERATOR_IS_MULTI_CONFIG)
	# Visual Studio, Ninja Multi-Config, Xcode, etc.
	set(_datafile_dir "${CMAKE_BINARY_DIR}/run/$<CONFIG>")
else()
	# Makefile, Ninja, etc.
	set(_datafile_dir "${CMAKE_BINARY_DIR}/run")
endif()

# XXX We should probably drop this and use {WIRE,STRATO}SHARK_DATAFILE_DIR instead.
set(DATAFILE_DIR ${_datafile_dir} CACHE INTERNAL "Build time data file location.")

# Application-specific data files (coloring rules, profiles, protocol
# dictionaries, etc.). Wireshark and Stratoshark share DATAFILE_DIR on
# Windows and UN*X, so each application gets its own share/<app> subdirectory
# there. This matches the layout of the macOS application bundles.
# XXX This must match get_datafile_dir() in wsutil/filesystem.c.
if(ENABLE_APPLICATION_BUNDLE)
	if(NOT GENERATOR_IS_MULTI_CONFIG)
		set(_bundle_run_dir "${CMAKE_BINARY_DIR}/run")
	else()
		# Xcode
		set(_bundle_run_dir "${CMAKE_BINARY_DIR}/run/$<CONFIG>")
	endif()
	set(_wireshark_datafile_dir "${_bundle_run_dir}/Wireshark.app/Contents/Resources/share/wireshark")
	set(_stratoshark_datafile_dir "${_bundle_run_dir}/Stratoshark.app/Contents/Resources/share/stratoshark")
else()
	set(_wireshark_datafile_dir "${DATAFILE_DIR}/share/wireshark")
	set(_stratoshark_datafile_dir "${DATAFILE_DIR}/share/stratoshark")
endif()
set(WIRESHARK_DATAFILE_DIR ${_wireshark_datafile_dir} CACHE INTERNAL "Build time Wireshark-specific data file location.")
set(STRATOSHARK_DATAFILE_DIR ${_stratoshark_datafile_dir} CACHE INTERNAL "Build time Stratoshark-specific data file location.")

# wsutil must be added after DATAFILE_DIR is set such that filesystem.c can
# learn about the directory location.
add_subdirectory( wsutil )

# doc/ must be added after DATAFILE_DIR is set so that the guides can be
# copied there for running from the build directory
add_subdirectory( doc )

if(BUILD_wireshark AND QT_FOUND)
	set(CMAKE_FOLDER "UI")
	add_subdirectory( ui/qt )
	unset(CMAKE_FOLDER)
	add_subdirectory( ui/plugins )
elseif(BUILD_wireshark)
	message(WARNING "Building Wireshark requested but Qt 6.2 or later not found.")
endif()

if(BUILD_stratoshark AND QT_FOUND)
	if(NOT BUILD_wireshark)
		add_subdirectory( ui/plugins )
	endif()
	set(CMAKE_FOLDER "UI")
	add_subdirectory( ui/stratoshark )
	unset(CMAKE_FOLDER)
endif()

# Location of our plugins. {WIRESHARK,STRATOSHARK}_PLUGIN_DIR should allow
# running from the build directory similar to DATAFILE_DIR above.
# XXX - Do we need to set this is ENABLE_PLUGINS is OFF?

# Target platform locations
# UN*X in general, including macOS if not building an app bundle:
# $DESTDIR/lib/wireshark/plugins/$VERSION
# Windows: $DESTDIR/wireshark/plugins/$VERSION
# macOS app bundle: Wireshark.app/Contents/PlugIns/wireshark
if(ENABLE_APPLICATION_BUNDLE)
	if(NOT GENERATOR_IS_MULTI_CONFIG)
		set(_wireshark_plugin_dir "${CMAKE_BINARY_DIR}/run/Wireshark.app/Contents/PlugIns/wireshark/${PLUGIN_PATH_ID}")
		set(_stratoshark_plugin_dir "${CMAKE_BINARY_DIR}/run/Stratoshark.app/Contents/PlugIns/stratoshark/${PLUGIN_PATH_ID}")
	else()
		# Xcode
		set(_wireshark_plugin_dir "${CMAKE_BINARY_DIR}/run/$<CONFIG>/Wireshark.app/Contents/PlugIns/wireshark/${PLUGIN_PATH_ID}")
		set(_stratoshark_plugin_dir "${CMAKE_BINARY_DIR}/run/$<CONFIG>/Stratoshark.app/Contents/PlugIns/stratoshark/${PLUGIN_PATH_ID}")
	endif()
elseif(MSVC AND GENERATOR_IS_MULTI_CONFIG)
	set(_wireshark_plugin_dir "${CMAKE_BINARY_DIR}/run/$<CONFIG>/${WIRESHARK_PLUGIN_VERSION_DIR}")
	set(_stratoshark_plugin_dir "${CMAKE_BINARY_DIR}/run/$<CONFIG>/${STRATOSHARK_PLUGIN_VERSION_DIR}")
else()
	set(_wireshark_plugin_dir "${DATAFILE_DIR}/${WIRESHARK_PLUGIN_VERSION_DIR}")
	set(_stratoshark_plugin_dir "${DATAFILE_DIR}/${STRATOSHARK_PLUGIN_VERSION_DIR}")
endif()
set (WIRESHARK_PLUGIN_DIR ${_wireshark_plugin_dir} CACHE INTERNAL "Build time plugin location.")
set (STRATOSHARK_PLUGIN_DIR ${_stratoshark_plugin_dir} CACHE INTERNAL "Build time Stratoshark plugin location.")

if(ENABLE_PLUGINS)
	set(HAVE_PLUGINS 1)
	add_subdirectory(plugins)
endif()

if(VCSVERSION_OVERRIDE)
	# Allow distributors to override detection of the Git tag and version.
	string(CONFIGURE "#define VCSVERSION \"@VCSVERSION_OVERRIDE@\"\n"
		_version_h_contents ESCAPE_QUOTES)
	file(WRITE "${CMAKE_BINARY_DIR}/vcs_version.h" "${_version_h_contents}")
	message(STATUS "VCSVERSION_OVERRIDE: ${VCSVERSION_OVERRIDE}")
else()
	add_custom_target(vcs_version
		BYPRODUCTS vcs_version.h
		COMMAND ${Python3_EXECUTABLE}
			${CMAKE_SOURCE_DIR}/tools/make-version.py
			${CMAKE_SOURCE_DIR}
	)
	set_target_properties(vcs_version PROPERTIES FOLDER "Auxiliary")
endif()

set( configure_input "Built with CMake ${CMAKE_VERSION}" )
configure_file(${CMAKE_SOURCE_DIR}/cmakeconfig.h.in ${CMAKE_BINARY_DIR}/config.h)

configure_file(${CMAKE_SOURCE_DIR}/ws_version.h.in ${CMAKE_BINARY_DIR}/ws_version.h)

# Doxygen variables
file(GLOB TOP_LEVEL_SOURCE_LIST *.c *.cpp *.h)
string (REPLACE ";" " " DOXYGEN_TOP_LEVEL_SOURCES "${TOP_LEVEL_SOURCE_LIST}")
set(DOXYGEN_INPUT_DIRECTORY ${CMAKE_SOURCE_DIR})
set(DOXYGEN_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})

set(CFG_OUT_FILES
	doxygen.cfg
	packaging/macosx/osx-app.sh
	packaging/macosx/osx-dmg.sh
	packaging/macosx/wireshark-app.dmgbuild
	packaging/macosx/wireshark-dsym.dmgbuild
	packaging/macosx/WiresharkInfo.plist
	packaging/source/git-export-release.sh
	resources/dumpcap.rc
	resources/libwireshark.rc
	resources/libwiretap.rc
	resources/libwsutil.rc
	resources/wireshark.exe.manifest
	resources/wireshark.pc
	resources/wireshark.rc
)

if(BUILD_stratoshark)
	list(APPEND CFG_OUT_FILES
		packaging/macosx/StratosharkInfo.plist
		packaging/macosx/stratoshark-app.dmgbuild
		packaging/macosx/stratoshark-dsym.dmgbuild
		resources/stratoshark.exe.manifest
	)
endif()

foreach( _cfg_file ${CFG_OUT_FILES} )
	configure_file( ${CMAKE_SOURCE_DIR}/${_cfg_file}.in ${CMAKE_BINARY_DIR}/${_cfg_file} @ONLY )
endforeach()

include(FeatureSummary)
set_package_properties(CAP PROPERTIES
	DESCRIPTION "The Libcap package implements the user-space interfaces to the POSIX 1003.1e capabilities available in Linux kernels"
	URL "https://sites.google.com/site/fullycapable/"
	PURPOSE "Allow packet captures without running as root"
)
set_package_properties(SBC PROPERTIES
	DESCRIPTION "Bluetooth low-complexity, subband codec (SBC) decoder"
	URL "https://git.kernel.org/pub/scm/bluetooth/sbc.git"
	PURPOSE "Support for playing SBC codec in RTP player"
)
set_package_properties(SPANDSP PROPERTIES
	DESCRIPTION "a library of many DSP functions for telephony"
	URL "https://www.soft-switch.org"
	PURPOSE "Support for G.722 and G.726 codecs in RTP player"
)
set_package_properties(BCG729 PROPERTIES
	DESCRIPTION "G.729 decoder"
	URL "https://www.linphone.org/technical-corner/bcg729"
	PURPOSE "Support for G.729 codec in RTP player"
)
set_package_properties(AMRNB PROPERTIES
	DESCRIPTION "AMRNB decoder"
	URL "https://sourceforge.net/p/opencore-amr"
	PURPOSE "Support for AMRNB codec in RTP player"
)
set_package_properties(AMRWB PROPERTIES
	DESCRIPTION "AMRWB decoder"
	URL "https://sourceforge.net/p/opencore-amr"
	PURPOSE "Support for AMRWB codec in RTP player"
)
set_package_properties(ILBC PROPERTIES
	DESCRIPTION "iLBC decoder"
	URL "https://github.com/TimothyGu/libilbc"
	PURPOSE "Support for iLBC codec in RTP player"
)
set_package_properties(OPUS PROPERTIES
	DESCRIPTION "opus decoder"
	URL "https://opus-codec.org/"
	PURPOSE "Support for opus codec in RTP player"
)
set_package_properties(LIBXML2 PROPERTIES
	DESCRIPTION "XML parsing library"
	URL "http://xmlsoft.org/"
	PURPOSE "Read XML configuration files in EPL dissector"
)
set_package_properties(LIBSSH PROPERTIES
	DESCRIPTION "Library for implementing SSH clients"
	URL "https://www.libssh.org/"
	PURPOSE "extcap remote SSH interfaces (sshdump, ciscodump, wifidump, sshdig)"
)
set_package_properties(LZ4 PROPERTIES
	DESCRIPTION "LZ4 is a fast lossless compression algorithm"
	URL "http://www.lz4.org"
	PURPOSE "LZ4 decompression in CQL and Kafka dissectors, read compressed capture files"
)
set_package_properties(SNAPPY PROPERTIES
	DESCRIPTION "A fast compressor/decompressor from Google"
	URL "https://google.github.io/snappy/"
	PURPOSE "Snappy decompression in Couchbase, CQL, Kafka and Mongo dissectors"
)
set_package_properties(ZSTD PROPERTIES
	DESCRIPTION "A compressor/decompressor from Facebook providing better compression than Snappy at a cost of speed"
	URL "https://facebook.github.io/zstd/"
	PURPOSE "Zstd decompression in Kafka dissector, read compressed capture files"
)
set_package_properties(NGHTTP2 PROPERTIES
	DESCRIPTION "HTTP/2 C library and tools"
	URL "https://nghttp2.org"
	PURPOSE "Header decompression in HTTP2"
)
set_package_properties(NGHTTP3 PROPERTIES
	DESCRIPTION "HTTP/3 C library and tools"
	URL "https://nghttp2.org"
	PURPOSE "Header decompression in HTTP3"
)
set_package_properties(CARES PROPERTIES
	DESCRIPTION "Library for asynchronous DNS requests"
	URL "https://c-ares.org/"
	PURPOSE "DNS name resolution for captures"
)
set_package_properties(Systemd PROPERTIES
	URL "https://freedesktop.org/wiki/Software/systemd/"
	DESCRIPTION "System and Service Manager (libraries)"
	PURPOSE "Support for systemd journal extcap interface (sdjournal)"
)
set_package_properties(NL PROPERTIES
	URL "https://www.infradead.org/~tgr/libnl/"
	DESCRIPTION "Libraries for using the Netlink protocol on Linux"
	PURPOSE "Support for managing wireless 802.11 interfaces"
)
set_package_properties(MaxMindDB PROPERTIES
	URL "https://github.com/maxmind/libmaxminddb"
	DESCRIPTION "C library for the MaxMind DB file format"
	PURPOSE "Support for GeoIP lookup"
)
set_package_properties(SpeexDSP PROPERTIES
	URL "https://www.speex.org/"
	DESCRIPTION "SpeexDSP is a patent-free, Open Source/Free Software DSP library"
	PURPOSE "RTP audio resampling"
)
set_package_properties(Minizip PROPERTIES
	URL "https://github.com/madler/zlib"
	DESCRIPTION "Mini zip and unzip based on zlib"
	PURPOSE "Support for profiles import/export"
)
set_package_properties(Minizipng PROPERTIES
	URL "https://github.com/zlib-ng/minizip-ng"
	DESCRIPTION "A fork of the minizip library - Mini zip and unzip based on zlib"
	PURPOSE "Support for profiles import/export"
)
set_package_properties(SMI PROPERTIES
	URL "https://www.ibr.cs.tu-bs.de/projects/libsmi/"
	DESCRIPTION "Library to access SMI management information"
	PURPOSE "Support MIB and PIB parsing and OID resolution"
)
set_package_properties(PCRE2 PROPERTIES
	URL "https://www.pcre.org"
	DESCRIPTION "Regular expression pattern matching using the same syntax and semantics as Perl 5"
	PURPOSE "Support for regular expressions"
)
set_package_properties(Sinsp PROPERTIES
	DESCRIPTION "libsinsp and libscap"
	URL "https://github.com/falcosecurity/libs/"
	PURPOSE "Support for Falco plugins"
)
set_package_properties(XXHASH PROPERTIES
	URL "https://github.com/Cyan4973/xxHash/"
	DESCRIPTION "Extremely fast hash algorithm"
	PURPOSE "Fast hashing"
)
set_package_properties(Lua PROPERTIES
	DESCRIPTION "Lua is a powerful, efficient, lightweight, embeddable scripting language"
	URL "https://www.lua.org/"
	PURPOSE "Lua allows writing dissectors and other extensions without a C/C++ compiler"
)
set_package_properties(CpuInfo PROPERTIES
	DESCRIPTION "CPU INFOrmation library"
	URL "https://github.com/pytorch/cpuinfo/"
	PURPOSE "Detect information about host CPU, e.g., for performance optimization"
)

string(TOUPPER "${CMAKE_BUILD_TYPE}" _build_type)
message(STATUS "C-Flags: ${CMAKE_C_FLAGS} ${CMAKE_C_FLAGS_${_build_type}}")
message(STATUS "CXX-Flags: ${CMAKE_CXX_FLAGS} ${CMAKE_CXX_FLAGS_${_build_type}}")
if(WERROR_COMMON_FLAGS)
	message(STATUS "Warnings as errors enabled: ${WERROR_COMMON_FLAGS}")
else()
	message(STATUS "Warnings as errors disabled")
endif()

feature_summary(WHAT ALL)

# Should this be part of libui?
if(WIN32)
	set(PLATFORM_UI_SRC
		ui/win32/file_dlg_win32.cpp
	)
elseif(APPLE)
	set(PLATFORM_UI_SRC
		ui/macosx/cocoa_bridge.mm
	)
	if (SPARKLE_FOUND)
		list(APPEND PLATFORM_UI_SRC ui/macosx/sparkle_bridge.mm)
	endif()
endif()

set(TSHARK_TAP_SRC
	${CMAKE_SOURCE_DIR}/ui/cli/tap-credentials.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-camelsrt.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-diameter-avp.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-dis.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-expert.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-exportobject.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-endpoints.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-flow.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-follow.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-funnel.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-gsm_astat.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-hosts.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-httpstat.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-icmpstat.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-icmpv6stat.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-imsi.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-iostat.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-iousers.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-macltestat.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-mkastat.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-oran.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-protocolinfo.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-protohierstat.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-rlcltestat.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-rpcprogs.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-rtd.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-rtp.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-rtspstat.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-sctpchunkstat.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-simple_stattable.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-sipstat.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-smbsids.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-srt.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-stats_tree.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-sv.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-voip.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-wspstat.c
	${CUSTOM_TSHARK_TAP_SRC}

)

set(TSHARK_COMMON_SRC
	${CMAKE_SOURCE_DIR}/ui/cli/cli_common.c
)

set(STRATO_TAP_SRC
	${CMAKE_SOURCE_DIR}/ui/cli/tap-endpoints.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-exportobject.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-funnel.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-iousers.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-rtd.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-simple_stattable.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-stats_tree.c
	${CMAKE_SOURCE_DIR}/ui/cli/tap-srt.c
	${CUSTOM_STRATO_TAP_SRC}
)

set(STRATO_COMMON_SRC
	${CMAKE_SOURCE_DIR}/ui/cli/cli_common.c
)

# Copied into ${DATAFILE_DIR} at build time and ${CMAKE_INSTALL_DATADIR}/wireshark
# at install time.
set(INSTALL_DIRS
	resources/protocols/diameter
	resources/protocols/dtds
	resources/protocols/json
	resources/protocols/netflow
	resources/protocols/qualcomm
	resources/protocols/radius
	resources/protocols/tpncp
	resources/protocols/trdp
	resources/protocols/wimaxasncp
	resources/protocols/protobuf
)
if (GLOBAL_PROFILE_DATA_DIR)
	list(APPEND INSTALL_DIRS ${GLOBAL_PROFILE_DATA_DIR})
else()
	list(APPEND INSTALL_DIRS resources/share/wireshark/profiles)
endif()

# Copied into ${DATAFILE_DIR} at build time and ${CMAKE_INSTALL_DATADIR}/wireshark
# at install time.
set(INSTALL_FILES
	resources/share/wireshark/cfilters
	resources/share/wireshark/coloring_rules.jsonc
	resources/share/wireshark/dmacros
	resources/share/wireshark/dfilters
	resources/share/wireshark/ipmap.html
	resources/share/wireshark/smi_modules
	wka
)

set(DOC_FILES
	resources/share/doc/wireshark/pdml2html.xsl
	doc/README.xml-output
	doc/ws.css
)

if (BUILD_stratoshark)
	set(STRATOSHARK_INSTALL_DIRS)

	if (STRATOSHARK_GLOBAL_PROFILE_DATA_DIR)
		list(APPEND STRATOSHARK_INSTALL_DIRS ${STRATOSHARK_GLOBAL_PROFILE_DATA_DIR})
	else()
		list(APPEND STRATOSHARK_INSTALL_DIRS resources/share/stratoshark/profiles)
	endif()

	set(STRATOSHARK_INSTALL_FILES
		doc/ws.css
		resources/share/stratoshark/coloring_rules.jsonc
		resources/share/stratoshark/dfilter_buttons
	)
endif()

if (ASCIIDOCTOR_FOUND)
	list(APPEND DOC_FILES
		${CMAKE_BINARY_DIR}/doc/man_pages/capinfos.html
		${CMAKE_BINARY_DIR}/doc/man_pages/captype.html
		${CMAKE_BINARY_DIR}/doc/man_pages/dumpcap.html
		${CMAKE_BINARY_DIR}/doc/man_pages/editcap.html
		${CMAKE_BINARY_DIR}/doc/man_pages/extcap.html
		${CMAKE_BINARY_DIR}/doc/man_pages/mergecap.html
		${CMAKE_BINARY_DIR}/doc/man_pages/randpkt.html
		${CMAKE_BINARY_DIR}/doc/man_pages/rawshark.html
		${CMAKE_BINARY_DIR}/doc/man_pages/reordercap.html
		${CMAKE_BINARY_DIR}/doc/man_pages/sharkd.html
		${CMAKE_BINARY_DIR}/doc/man_pages/text2pcap.html
		${CMAKE_BINARY_DIR}/doc/man_pages/tshark.html
		${CMAKE_BINARY_DIR}/doc/man_pages/wireshark.html
		${CMAKE_BINARY_DIR}/doc/man_pages/wireshark-filter.html
		"${CMAKE_BINARY_DIR}/doc/Wireshark Release Notes.html"
	)

	#
	# Install the HTML manual page for a program only when that program is
	# built (matching doc/CMakeLists.txt); the pages are always generated.
	#
	if(BUILD_stratoshark)
		list(APPEND DOC_FILES
			${CMAKE_BINARY_DIR}/doc/man_pages/stratoshark.html
			"${CMAKE_BINARY_DIR}/doc/Stratoshark Release Notes.html"
		)
	endif()
	if(BUILD_strato)
		list(APPEND DOC_FILES ${CMAKE_BINARY_DIR}/doc/man_pages/strato.html)
	endif()
	if(BUILD_androiddump)
		list(APPEND DOC_FILES ${CMAKE_BINARY_DIR}/doc/man_pages/androiddump.html)
	endif()
	if(BUILD_ciscodump AND LIBSSH_FOUND)
		list(APPEND DOC_FILES ${CMAKE_BINARY_DIR}/doc/man_pages/ciscodump.html)
	endif()
	if(BUILD_etwdump AND WIN32)
		list(APPEND DOC_FILES ${CMAKE_BINARY_DIR}/doc/man_pages/etwdump.html)
	endif()
	if(BUILD_randpktdump)
		list(APPEND DOC_FILES ${CMAKE_BINARY_DIR}/doc/man_pages/randpktdump.html)
	endif()
	if(BUILD_sshdig AND LIBSSH_FOUND)
		list(APPEND DOC_FILES ${CMAKE_BINARY_DIR}/doc/man_pages/sshdig.html)
	endif()
	if(BUILD_sshdump AND LIBSSH_FOUND)
		list(APPEND DOC_FILES ${CMAKE_BINARY_DIR}/doc/man_pages/sshdump.html)
	endif()
	if(BUILD_udpdump)
		list(APPEND DOC_FILES ${CMAKE_BINARY_DIR}/doc/man_pages/udpdump.html)
	endif()
	if(BUILD_wifidump AND LIBSSH_FOUND)
		list(APPEND DOC_FILES ${CMAKE_BINARY_DIR}/doc/man_pages/wifidump.html)
	endif()
	if(MAXMINDDB_FOUND)
		list(APPEND DOC_FILES ${CMAKE_BINARY_DIR}/doc/man_pages/mmdbresolve.html)
	endif()

	if (BUILD_corbaidl2wrs)
		list(APPEND DOC_FILES ${CMAKE_BINARY_DIR}/doc/man_pages/idl2wrs.html)
	endif()
	if (BUILD_xxx2deb)
		list(APPEND DOC_FILES
			${CMAKE_BINARY_DIR}/doc/man_pages/asn2deb.html
			${CMAKE_BINARY_DIR}/doc/man_pages/idl2deb.html
		)
	endif()
	if (BUILD_falcodump AND SINSP_FOUND)
		list(APPEND DOC_FILES
			${CMAKE_BINARY_DIR}/doc/man_pages/falcodump.html
		)
	endif()
	if (BUILD_dumpcalls AND SINSP_FOUND)
		list(APPEND DOC_FILES
			${CMAKE_BINARY_DIR}/doc/man_pages/dumpcalls.html
		)
	endif()
endif()

if(NOT WIN32)
	# We do this for Windows further down in the copy_data_files target.
	list(APPEND DOC_FILES COPYING)
endif()

if(USE_REPOSITORY)
	set(_dll_output_dir "$<TARGET_FILE_DIR:wsutil>")
	add_custom_target(copy_cli_dlls)
	set_target_properties(copy_cli_dlls PROPERTIES FOLDER "Copy Tasks")
	add_custom_command(TARGET copy_cli_dlls PRE_BUILD
		COMMAND ${CMAKE_COMMAND} -E make_directory "${_dll_output_dir}"
	)

	if (MSVC AND VLD_FOUND)
		add_custom_command(TARGET copy_cli_dlls PRE_BUILD
			COMMAND ${CMAKE_COMMAND} -E "$<IF:$<CONFIG:Debug>,copy_if_different,true>"
			"${VLD_FILES}"
			"${_dll_output_dir}"
			COMMAND_EXPAND_LISTS
		)
	endif()

	# Transitive dependencies for Falco plugins. Rust plugins will at least
	# need libunwind.
	if (SINSP_FOUND AND FALCO_PLUGIN_DIR AND FALCO_PLUGIN_DLLS)
		list(TRANSFORM FALCO_PLUGIN_DLLS PREPEND "${FALCO_PLUGIN_DIR}/" OUTPUT_VARIABLE _falco_plugin_dlls)
		ws_add_runtime_dlls(${_falco_plugin_dlls} ONLY_FOR stratoshark)
	endif()

	# Third party DLLs, registered by our Find modules using
	# ws_add_runtime_dlls(), and their PDBs.
	get_property(_runtime_dll_targets GLOBAL PROPERTY WS_RUNTIME_DLL_TARGETS)
	if (_runtime_dll_targets)
		list(TRANSFORM _runtime_dll_targets REPLACE ".+" "$<TARGET_FILE:\\0>" OUTPUT_VARIABLE _runtime_dlls)
		set(_runtime_dll_list "${CMAKE_BINARY_DIR}/runtime-dlls-$<CONFIG>.txt")
		file(GENERATE OUTPUT "${_runtime_dll_list}"
			CONTENT "$<JOIN:${_runtime_dlls},\n>\n"
		)
		add_custom_command(TARGET copy_cli_dlls PRE_BUILD
			COMMAND ${CMAKE_COMMAND}
				-D "RUNTIME_DLL_LIST=${_runtime_dll_list}"
				-D "DESTINATION=${_dll_output_dir}"
				-P ${CMAKE_SOURCE_DIR}/cmake/modules/CopyRuntimeDLLs.cmake
			VERBATIM
		)
		install(IMPORTED_RUNTIME_ARTIFACTS ${_runtime_dll_targets}
			RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
		)
	endif()

	add_dependencies(epan copy_cli_dlls)

	# We have a lot of choices for creating zip archives:
	# - 7z, WinZip, etc., which require a separate download+install.
	# - "CMake -E tar cz", which creates a tar file.
	# - CPack, which requires a CPack configuration.
	# - PowerShell via PSCX or System.IO.Compression.FileSystem.
	# - Python via zipfile.
	# For now, just look for 7z. It's installed on the Windows builders,
	# which might be the only systems that use this target.
	find_program(ZIP_EXECUTABLE 7z
		PATH "$ENV{PROGRAMFILES}/7-Zip" "$ENV{PROGRAMW6432}/7-Zip"
		DOC "Path to the 7z utility."
	)
	if(ZIP_EXECUTABLE)
		add_custom_target(pdb_zip_package COMMENT "This packages .PDBs but will not create them.")
		set_target_properties(pdb_zip_package PROPERTIES FOLDER "Packaging")
		set(_pdb_zip "${CMAKE_BINARY_DIR}/Wireshark-pdb-${PROJECT_VERSION}-${WIRESHARK_TARGET_PLATFORM}.zip")
		file(TO_NATIVE_PATH "${_pdb_zip}" _pdb_zip_win)
		add_custom_command(TARGET pdb_zip_package POST_BUILD
			COMMAND ${CMAKE_COMMAND} -E remove -f "${_pdb_zip}"
			COMMAND ${ZIP_EXECUTABLE} a -tzip -mmt=on "${_pdb_zip_win}"
				-bb0 -bd
				-r *.pdb *.lib
			WORKING_DIRECTORY "${_dll_output_dir}"
		)
	endif()
endif()

if(WIN32 AND SMI_FOUND)
	# The NSIS and WiX installers package the SMI modules copied below
	# if SMI_DIR, the base SMI directory, is set.
	get_filename_component(SMI_DIR "${SMI_SHARE_DIR}" DIRECTORY)

	# Copy and install the directories of SMI modules (MIBs, PIBs and YANG
	# modules) that we use, including their subdirectories, such as
	# mibs/iana and mibs/ietf. This is the same layout as in the NSIS
	# installer. We search the snmp directory recursively for modules.
	# Do this for MSYS2 as well: someone installing from an NSIS package
	# probably won't have the libraries in the same paths as the builder,
	# and its libsmi was built with a default path that a native Windows
	# program can't use even if installed into the MSYS2 runtime.
	# XXX - For the same reason, we might want to install the modules on
	# macOS if ENABLE_APPLICATION_BUNDLE is true.
	add_custom_target(copy_smi_modules)
	set_target_properties(copy_smi_modules PROPERTIES FOLDER "Copy Tasks")
	# Install them in the data file directory, which is the program
	# directory on Windows and <prefix>/share/wireshark in the MSYS2
	# runtime.
	if (ENABLE_SEPARATE_PROJECT_NAME)
		cmake_path(SET _snmp_install_dir NORMALIZE "${CMAKE_INSTALL_DATADIR}/${PROJECT_NAME}/snmp")
	else()
		cmake_path(SET _snmp_install_dir NORMALIZE "${CMAKE_INSTALL_DATADIR}/snmp")
	endif()
	foreach(_mib_dir mibs pibs yang)
		# Skip directories without modules: MSYS2's libsmi has only
		# empty subdirectories in pibs. The installers package what is
		# copied here.
		file(GLOB_RECURSE _smi_module_files LIST_DIRECTORIES false
			"${SMI_SHARE_DIR}/${_mib_dir}/*"
		)
		if(_smi_module_files)
			add_custom_command(TARGET copy_smi_modules PRE_BUILD
				COMMAND ${CMAKE_COMMAND} -E copy_directory
					"${SMI_SHARE_DIR}/${_mib_dir}"
					"$<TARGET_FILE_DIR:wsutil>/snmp/${_mib_dir}"
			)
			install(DIRECTORY "${SMI_SHARE_DIR}/${_mib_dir}"
				DESTINATION "${_snmp_install_dir}"
			)
		endif()
	endforeach()
	add_dependencies(epan copy_smi_modules)
endif()

# List of extra dependencies for the "copy_data_files" target
set(copy_data_files_depends)

if(WIN32)
	foreach(_install_as_txt_file COPYING README.md)
		# On Windows, install some files with a .txt extension so that they're
		# double-clickable.
		string(REGEX REPLACE ".md$" "" _no_md_file ${_install_as_txt_file})
		set(_output_file "${DATAFILE_DIR}/${_no_md_file}.txt")
		add_custom_command(OUTPUT ${_output_file}
			COMMAND ${CMAKE_COMMAND} -E copy_if_different
				${CMAKE_SOURCE_DIR}/${_install_as_txt_file}
				${_output_file}
			DEPENDS
				${CMAKE_SOURCE_DIR}/${_install_as_txt_file}
		)
		list(APPEND copy_data_files_depends "${_output_file}")
	endforeach()
endif()

# Application data files need to go in each application's data directory. Documentation
# is looked up relative to the program directory when running from the build directory
# (see get_docfile_path()), so it stays in DATAFILE_DIR.
foreach(_install_file ${INSTALL_FILES})
	get_filename_component(_install_file_src "${_install_file}" ABSOLUTE)
	get_filename_component(_install_basename "${_install_file}" NAME)
	set(_output_file "${WIRESHARK_DATAFILE_DIR}/${_install_basename}")
	add_custom_command(OUTPUT "${_output_file}"
		COMMAND ${CMAKE_COMMAND} -E copy_if_different
			"${_install_file_src}"
			"${_output_file}"
		DEPENDS
			docs
			"${_install_file}"
	)
	list(APPEND copy_data_files_depends "${_output_file}")
endforeach()

foreach(_install_file ${DOC_FILES})
	get_filename_component(_install_file_src "${_install_file}" ABSOLUTE)
	get_filename_component(_install_basename "${_install_file}" NAME)
	set(_output_file "${DATAFILE_DIR}/${_install_basename}")
	add_custom_command(OUTPUT "${_output_file}"
		COMMAND ${CMAKE_COMMAND} -E copy_if_different
			"${_install_file_src}"
			"${_output_file}"
		DEPENDS
			docs
			"${_install_file}"
	)
	list(APPEND copy_data_files_depends "${_output_file}")
endforeach()

if (BUILD_stratoshark)
	if (ENABLE_APPLICATION_BUNDLE)
		# The documentation lives in the bundle's share directory.
		set(_stratoshark_install_files ${STRATOSHARK_INSTALL_FILES} ${DOC_FILES})
	else()
		# DOC_FILES are shared via DATAFILE_DIR. Stratoshark also needs
		# the data files that its installers pick up in addition to
		# STRATOSHARK_INSTALL_FILES.
		set(_stratoshark_install_files ${STRATOSHARK_INSTALL_FILES}
			resources/share/wireshark/ipmap.html
			resources/share/wireshark/smi_modules
			wka
		)
	endif()
	foreach(_install_file ${_stratoshark_install_files})
		get_filename_component(_install_file_src "${_install_file}" ABSOLUTE)
		get_filename_component(_install_basename "${_install_file}" NAME)
		set(_output_file "${STRATOSHARK_DATAFILE_DIR}/${_install_basename}")
		add_custom_command(OUTPUT "${_output_file}"
			COMMAND ${CMAKE_COMMAND} -E copy_if_different
				"${_install_file_src}"
				"${_output_file}"
			DEPENDS
				docs
				"${_install_file}"
		)
		list(APPEND copy_data_files_depends "${_output_file}")
	endforeach()
endif()

set(_protocol_data_dir ${CMAKE_SOURCE_DIR}/resources/protocols)

# Copy the protocol data files (dictionaries, DTDs, etc.) to the given data
# directory.
function(COPY_PROTOCOL_DATA_FILES _dest)
	set(_protocol_depends)
	# Glob patterns relative to the source directory that should be copied to
	# ${_dest} (including directory prefixes)
	# TODO shouldn't this use full (relative) paths instead of glob patterns?
	set(DATA_FILES_SRC
		${_protocol_data_dir}/netflow/*.csv
		${_protocol_data_dir}/tpncp/tpncp.dat
		${_protocol_data_dir}/trdp/iec_61375-2-3.xml
		${_protocol_data_dir}/wimaxasncp/*.dtd
		${_protocol_data_dir}/wimaxasncp/*.xml
	)

	# Copy all paths from the source tree to the data directory. Directories are
	# automatically created if missing as the filename is given.
	file(GLOB _data_files RELATIVE ${_protocol_data_dir} ${DATA_FILES_SRC})
	foreach(_data_file ${_data_files})
		add_custom_command(OUTPUT "${_dest}/${_data_file}"
			COMMAND ${CMAKE_COMMAND} -E copy_if_different
				${_protocol_data_dir}/${_data_file}
				${_dest}/${_data_file}
			DEPENDS
				${_protocol_data_dir}/${_data_file}
		)
		list(APPEND _protocol_depends ${_dest}/${_data_file})
	endforeach()

	file(GLOB _dtds_src_files RELATIVE ${_protocol_data_dir} ${_protocol_data_dir}/dtds/*.dtd)

	set (_dtds_data_files)
	set (_dtds_dep_files)
	foreach(_data_file ${_dtds_src_files})
		list(APPEND _dtds_data_files ${_dest}/${_data_file})
		list(APPEND _dtds_dep_files ${_protocol_data_dir}/${_data_file})
	endforeach()

	add_custom_command(
		OUTPUT ${_dtds_data_files}
		COMMAND ${CMAKE_COMMAND} -E make_directory ${_dest}/dtds
		COMMAND ${CMAKE_COMMAND} -E copy_if_different
			${_dtds_src_files}
			${_dest}/dtds
		VERBATIM
		DEPENDS ${_dtds_dep_files}
		WORKING_DIRECTORY ${_protocol_data_dir}
	)

	file(GLOB _diameter_src_files RELATIVE ${_protocol_data_dir}
		${_protocol_data_dir}/diameter/*.dtd
		${_protocol_data_dir}/diameter/*.ent
		${_protocol_data_dir}/diameter/*.xml
	)

	set (_diameter_data_files)
	set (_diameter_dep_files)
	foreach(_data_file ${_diameter_src_files})
		list(APPEND _diameter_data_files ${_dest}/${_data_file})
		list(APPEND _diameter_dep_files ${_protocol_data_dir}/${_data_file})
	endforeach()

	add_custom_command(
		OUTPUT ${_diameter_data_files}
		COMMAND ${CMAKE_COMMAND} -E make_directory ${_dest}/diameter
		COMMAND ${CMAKE_COMMAND} -E copy_if_different
			${_diameter_src_files}
			${_dest}/diameter
		VERBATIM
		DEPENDS ${_diameter_dep_files}
		WORKING_DIRECTORY ${_protocol_data_dir}
	)

	# Any newly added dictionary.* file also requires include entries in the
	# dictionary file. Whenever that file is updated, we assume that new
	# files have been added, and that cmake needs to re-run.
	set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
		${_protocol_data_dir}/radius/dictionary
	)
	file(GLOB _radius_src_files RELATIVE ${_protocol_data_dir}
		${_protocol_data_dir}/radius/README.radius_dictionary
		${_protocol_data_dir}/radius/custom.includes
		${_protocol_data_dir}/radius/dictionary
		${_protocol_data_dir}/radius/dictionary.*
	)

	set (_radius_data_files)
	set (_radius_dep_files)
	foreach(_data_file ${_radius_src_files})
		list(APPEND _radius_data_files ${_dest}/${_data_file})
		list(APPEND _radius_dep_files ${_protocol_data_dir}/${_data_file})
	endforeach()

	add_custom_command(
		OUTPUT ${_radius_data_files}
		COMMAND ${CMAKE_COMMAND} -E make_directory ${_dest}/radius
		COMMAND ${CMAKE_COMMAND} -E copy_if_different
			${_radius_src_files}
			${_dest}/radius
		VERBATIM
		DEPENDS ${_radius_dep_files}
		WORKING_DIRECTORY ${_protocol_data_dir}
	)

	file(GLOB _json_dict_src_files RELATIVE ${_protocol_data_dir}
		${_protocol_data_dir}/json/*.xml
		${_protocol_data_dir}/json/*.txt
	)

	set (_json_dict_data_files)
	set (_json_dict_dep_files)
	foreach(_data_file ${_json_dict_src_files})
		list(APPEND _json_dict_data_files ${_dest}/${_data_file})
		list(APPEND _json_dict_dep_files ${_protocol_data_dir}/${_data_file})
	endforeach()

	add_custom_command(
		OUTPUT ${_json_dict_data_files}
		COMMAND ${CMAKE_COMMAND} -E make_directory ${_dest}/json
		COMMAND ${CMAKE_COMMAND} -E copy_if_different
			${_json_dict_src_files}
			${_dest}/json
		VERBATIM
		DEPENDS ${_json_dict_dep_files}
		WORKING_DIRECTORY ${_protocol_data_dir}
	)

	file(GLOB _protobuf_src_files RELATIVE ${_protocol_data_dir}
		${_protocol_data_dir}/protobuf/*.proto
	)
	set (_protobuf_data_files)
	set (_protobuf_dep_files)
	foreach(_data_file ${_protobuf_src_files})
		list(APPEND _protobuf_data_files ${_dest}/${_data_file})
		list(APPEND _protobuf_dep_files ${_protocol_data_dir}/${_data_file})
	endforeach()

	add_custom_command(
		OUTPUT ${_protobuf_data_files}
		COMMAND ${CMAKE_COMMAND} -E make_directory ${_dest}/protobuf
		COMMAND ${CMAKE_COMMAND} -E copy_if_different
			${_protobuf_src_files}
			${_dest}/protobuf
		VERBATIM
		DEPENDS ${_protobuf_dep_files}
		WORKING_DIRECTORY ${_protocol_data_dir}
	)

	file(GLOB _qualcomm_src_files RELATIVE ${_protocol_data_dir}
		${_protocol_data_dir}/qualcomm/*.dtd
		${_protocol_data_dir}/qualcomm/*.xml
	)

	set (_qualcomm_data_files)
	set (_qualcomm_dep_files)
	foreach(_data_file ${_qualcomm_src_files})
		list(APPEND _qualcomm_data_files ${_dest}/${_data_file})
		list(APPEND _qualcomm_dep_files ${_protocol_data_dir}/${_data_file})
	endforeach()

	add_custom_command(
		OUTPUT ${_qualcomm_data_files}
		COMMAND ${CMAKE_COMMAND} -E make_directory ${_dest}/qualcomm
		COMMAND ${CMAKE_COMMAND} -E copy_if_different
			${_qualcomm_src_files}
			${_dest}/qualcomm
		VERBATIM
		DEPENDS ${_qualcomm_dep_files}
		WORKING_DIRECTORY ${_protocol_data_dir}
	)

	list(APPEND _protocol_depends
		${_dtds_data_files}
		${_diameter_data_files}
		${_qualcomm_data_files}
		${_radius_data_files}
		${_json_dict_data_files}
		${_protobuf_data_files}
	)
	set(copy_data_files_depends ${copy_data_files_depends} ${_protocol_depends} PARENT_SCOPE)
endfunction()

COPY_PROTOCOL_DATA_FILES(${WIRESHARK_DATAFILE_DIR})
if (BUILD_stratoshark AND NOT ENABLE_APPLICATION_BUNDLE)
	COPY_PROTOCOL_DATA_FILES(${STRATOSHARK_DATAFILE_DIR})
endif()

if (GLOBAL_PROFILE_DATA_DIR)
	set(_profiles_src_dir ${GLOBAL_PROFILE_DATA_DIR})
else()
	set(_profiles_src_dir ${CMAKE_SOURCE_DIR}/resources/share/wireshark/profiles)
endif()
	file(GLOB WIRESHARK_PROFILE_FILES RELATIVE ${_profiles_src_dir} ${_profiles_src_dir}/*/*)
set (_profiles_data_files)
foreach(_data_file ${WIRESHARK_PROFILE_FILES})
	list(APPEND _profiles_data_files "${WIRESHARK_DATAFILE_DIR}/profiles/${_data_file}")
endforeach()

add_custom_command(
	OUTPUT ${_profiles_data_files}
	COMMAND ${CMAKE_COMMAND} -E copy_directory
		"${_profiles_src_dir}" "${WIRESHARK_DATAFILE_DIR}/profiles"
)


if (BUILD_stratoshark)
	if (STRATOSHARK_GLOBAL_PROFILE_DATA_DIR)
		set(_profiles_src_dir ${STRATOSHARK_GLOBAL_PROFILE_DATA_DIR})
	else()
		set(_profiles_src_dir ${CMAKE_SOURCE_DIR}/resources/share/stratoshark/profiles)
	endif()
	file(GLOB STRATOSHARK_PROFILE_FILES RELATIVE ${_profiles_src_dir} ${_profiles_src_dir}/*/*)
endif()

set (_stratoshark_profiles_data_files)
if (BUILD_stratoshark)
	foreach(_data_file ${STRATOSHARK_PROFILE_FILES})
		list(APPEND _stratoshark_profiles_data_files "${STRATOSHARK_DATAFILE_DIR}/profiles/${_data_file}")
	endforeach()
	add_custom_command(
		OUTPUT ${_stratoshark_profiles_data_files}
		COMMAND ${CMAKE_COMMAND} -E copy_directory
			"${_profiles_src_dir}" "${STRATOSHARK_DATAFILE_DIR}/profiles"
	)
endif()

list(APPEND copy_data_files_depends
	${_profiles_data_files}
	${_stratoshark_profiles_data_files}
)

# Copy files including ${INSTALL_FILES} and ${INSTALL_DIRS} to ${DATAFILE_DIR}
add_custom_target(copy_data_files ALL DEPENDS ${copy_data_files_depends} )
set_target_properties(copy_data_files PROPERTIES FOLDER "Copy Tasks")

# sources common for executables that support interacting with extcap
# interfaces.
#
# XXX - Should these be put into a shared library? extcap.c uses functions
# from libwireshark (prefs) so if these were moved into a shared library it
# would have to be libwireshark or a library that depends on libwireshark.
# (Note that the files to implement a extcap interface in extcap/ depend
# on libwsutil and libwiretap, but not libwireshark.)
set(EXTCAP_SUPPORT_SRC
	extcap.c
	extcap_parser.c
)
add_library(extcap_support OBJECT ${EXTCAP_SUPPORT_SRC})
target_compile_options(extcap_support PRIVATE ${WERROR_COMMON_FLAGS})

add_library(wireshark_flavor-obj OBJECT app/wireshark_flavor.c)
target_compile_options(wireshark_flavor-obj PRIVATE "${WERROR_COMMON_FLAGS}")
if(NOT VCSVERSION_OVERRIDE)
	add_dependencies(wireshark_flavor-obj vcs_version)
endif()

add_library(stratoshark_flavor-obj OBJECT app/stratoshark_flavor.c)
target_compile_options(stratoshark_flavor-obj PRIVATE "${WERROR_COMMON_FLAGS}")
if(NOT VCSVERSION_OVERRIDE)
	add_dependencies(stratoshark_flavor-obj vcs_version)
endif()

if(BUILD_wireshark AND QT_FOUND)
	set(WIRESHARK_SRC
		file.c
		fileset.c
		${PLATFORM_UI_SRC}
	)
	set(wireshark_FILES
		$<TARGET_OBJECTS:extcap_support>
		${WIRESHARK_SRC}
		${PLATFORM_UI_RC_FILES}
	)
	set_executable_resources(wireshark "Wireshark" UNIQUE_RC)
endif()

if(BUILD_stratoshark AND QT_FOUND)
	set(STRATOSHARK_SRC
		file.c
		fileset.c
		${PLATFORM_UI_SRC}
	)
	set(stratoshark_FILES
		$<TARGET_OBJECTS:extcap_support>
		${STRATOSHARK_SRC}
		${PLATFORM_UI_RC_FILES}
	)
	set_executable_resources(stratoshark "Stratoshark" UNIQUE_RC)
endif()

if(ENABLE_APPLICATION_BUNDLE)
	#
	# Add -Wl,-single_module to the LDFLAGS used with shared
	# libraries, to fix some error that show up in some cases;
	# some Apple documentation recommends it for most shared
	# libraries.
	#
	set( CMAKE_SHARED_LINKER_FLAGS "-Wl,-single_module ${CMAKE_SHARED_LINKER_FLAGS}" )
	#
	# Add -Wl,-headerpad_max_install_names to the LDFLAGS, as
	# code-signing issues is running out of padding space.
	#
	# Add -Wl,-search_paths_first to make sure that if we search
	# directories A and B, in that order, for a given library, a
	# non-shared version in directory A, rather than a shared
	# version in directory B, is chosen (so we can use
	# --with-pcap=/usr/local to force all programs to be linked
	# with a static version installed in /usr/local/lib rather than
	# the system version in /usr/lib).
	#

	set(CMAKE_EXE_LINKER_FLAGS
	"-Wl,-headerpad_max_install_names -Wl,-search_paths_first ${CMAKE_EXE_LINKER_FLAGS}"
	)

	# Add files to the Wireshark application bundle
	# Wireshark.app/Contents
	if(NOT GENERATOR_IS_MULTI_CONFIG)
		# Not Xcode
		file(WRITE ${CMAKE_BINARY_DIR}/packaging/macosx/wireshark/PkgInfo "APPLWshk\n")
		set(WIRESHARK_BUNDLE_CONTENTS_FILES
			${CMAKE_BINARY_DIR}/packaging/macosx/wireshark/PkgInfo
		)
		set_source_files_properties(${WIRESHARK_BUNDLE_CONTENTS_FILES} PROPERTIES
			MACOSX_PACKAGE_LOCATION .
		)
	else()
		# Xcode seems to generate its own
		set(WIRESHARK_BUNDLE_CONTENTS_FILES)
	endif()

	if(HAVE_LIQUID_GLASS_ICONS)
		# Compile our Liquid Glass icons to an asset catalog
		# https://successfulsoftware.net/2025/09/26/updating-application-icons-for-macos-26-tahoe-and-liquid-glass/
		# https://www.hendrik-erz.de/post/supporting-liquid-glass-icons-in-apps-without-xcode
		#
		# You can verify the name(s) with
		# xcrun --sdk macosx assetutil --info resources/wireshark/Assets.car > /tmp/icon.json
		# jq '.[] | select(.AssetType="Icon Image") | .Name' < /tmp/icon.json
		#
		# On Xcode 15.2 on macOS 14.2.1 the command below returns 0, but does not generate Assets.car.
		# On Xcode 26.2 on macOS 15.7.3 the command below returns 0 and generates Assets.car along with a bunch of
		#   dyld[16760]: symbol '_kFigCaptionRegionDisplayAlign_Before' missing from root that overrides /System/Library/Frameworks/CoreMedia.framework/Versions/A/CoreMedia. Use of that symbol in /System/Library/PrivateFrameworks/AVFCore.framework/Versions/A/AVFCore is being set to 0xBAD4007.
		# warnings. The icon assets otherwise seem to work OK.
		# On Xcode 26.2 on macOS 26.2 the command below returns 0 and generates Assets.car with no warnings.
		add_custom_command(
			OUTPUT
				${CMAKE_BINARY_DIR}/resources/wireshark/Assets.car
				${CMAKE_BINARY_DIR}/resources/wireshark/Wireshark.icns
			COMMAND ${ACTOOL_EXECUTABLE}
				${CMAKE_SOURCE_DIR}/resources/icons/Wireshark.icon
				${CMAKE_SOURCE_DIR}/resources/icons/WiresharkCapture.icon
				--output-format human-readable-text
				--compile ${CMAKE_BINARY_DIR}/resources/wireshark
				--output-partial-info-plist ${CMAKE_BINARY_DIR}/resources/wireshark/icon_info.plist --notices --warnings --errors
				--app-icon Wireshark
				--alternate-app-icon WiresharkCapture
				--skip-app-store-deployment
				--development-region en
				--platform macosx
				--minimum-deployment-target ${MIN_MACOS_VERSION}
				--target-device mac
				--enable-on-demand-resources NO
				--print-contents
		)
		add_custom_target(generate-wireshark-assets-car
			DEPENDS
				${CMAKE_BINARY_DIR}/resources/wireshark/Assets.car
				${CMAKE_BINARY_DIR}/resources/wireshark/Wireshark.icns
		)

		add_custom_command(
			OUTPUT
				${CMAKE_BINARY_DIR}/resources/stratoshark/Assets.car
				${CMAKE_BINARY_DIR}/resources/stratoshark/Stratoshark.icns
			COMMAND ${ACTOOL_EXECUTABLE}
				${CMAKE_SOURCE_DIR}/resources/icons/Stratoshark.icon
				${CMAKE_SOURCE_DIR}/resources/icons/StratosharkCapture.icon
				--output-format human-readable-text
				--compile ${CMAKE_BINARY_DIR}/resources/stratoshark
				--output-partial-info-plist ${CMAKE_BINARY_DIR}/resources/stratoshark/icon_info.plist --notices --warnings --errors
				--app-icon Stratoshark
				--alternate-app-icon StratosharkCapture
				--skip-app-store-deployment
				--development-region en
				--platform macosx
				--minimum-deployment-target ${MIN_MACOS_VERSION}
				--target-device mac
				--enable-on-demand-resources NO
				--print-contents
		)
		add_custom_target(generate-stratoshark-assets-car
			DEPENDS
				${CMAKE_BINARY_DIR}/resources/stratoshark/Assets.car
				${CMAKE_BINARY_DIR}/resources/stratoshark/Stratoshark.icns
		)
	endif()

	# Wireshark.app/Contents/Resources
	set(WIRESHARK_BUNDLE_RESOURCE_FILES
		${CMAKE_SOURCE_DIR}/resources/icons/wireshark/Assets.car
		${CMAKE_SOURCE_DIR}/resources/icons/wireshark/Wireshark.icns
		${CMAKE_SOURCE_DIR}/resources/icons/wireshark/Wiresharkdoc.icns
	)

	set_source_files_properties(${WIRESHARK_BUNDLE_RESOURCE_FILES} PROPERTIES
		MACOSX_PACKAGE_LOCATION Resources
	)

	# Wireshark.app/Contents/Resources/share/man/man1
	set_source_files_properties(${WIRESHARK_BUNDLE_RESOURCE_SHARE_MAN1_FILES} PROPERTIES
		MACOSX_PACKAGE_LOCATION Resources/share/man/man1
		GENERATED 1
	)

	# Wireshark.app/Contents/Resources/share/man/man4
	set_source_files_properties(${WIRESHARK_BUNDLE_RESOURCE_SHARE_MAN4_FILES} PROPERTIES
		MACOSX_PACKAGE_LOCATION Resources/share/man/man4
		GENERATED 1
	)

	# INSTALL_FILES and INSTALL_DIRS are handled by copy_data_files

	set(EXTRA_WIRESHARK_BUNDLE_FILES
		${WIRESHARK_BUNDLE_CONTENTS_FILES}
		${WIRESHARK_BUNDLE_RESOURCE_FILES}
		${WIRESHARK_BUNDLE_RESOURCE_SHARE_MAN1_FILES}
		${WIRESHARK_BUNDLE_RESOURCE_SHARE_MAN4_FILES}
	)

	# Add files to the Stratoshark application bundle
	# Stratoshark.app/Contents
	if(NOT GENERATOR_IS_MULTI_CONFIG)
		# Not Xcode
		file(WRITE ${CMAKE_BINARY_DIR}/packaging/macosx/stratoshark/PkgInfo "APPLLgry\n")
		set(STRATOSHARK_BUNDLE_CONTENTS_FILES
			${CMAKE_BINARY_DIR}/packaging/macosx/stratoshark/PkgInfo
		)
		set_source_files_properties(${STRATOSHARK_BUNDLE_CONTENTS_FILES} PROPERTIES
			MACOSX_PACKAGE_LOCATION .
		)
	else()
		# Xcode seems to generate its own
		set(STRATOSHARK_BUNDLE_CONTENTS_FILES)
	endif()

	# Stratoshark.app/Contents/Resources
	set(STRATOSHARK_BUNDLE_RESOURCE_FILES
		${CMAKE_SOURCE_DIR}/resources/icons/stratoshark/Assets.car
		${CMAKE_SOURCE_DIR}/resources/icons/stratoshark/Stratoshark.icns
		${CMAKE_SOURCE_DIR}/resources/icons/wireshark/Wiresharkdoc.icns
	)
	set_source_files_properties(${STRATOSHARK_BUNDLE_RESOURCE_FILES} PROPERTIES
		MACOSX_PACKAGE_LOCATION Resources
	)

	# Stratoshark.app/Contents/Resources/share/man/man1
	set_source_files_properties(${STRATOSHARK_BUNDLE_RESOURCE_SHARE_MAN1_FILES} PROPERTIES
		MACOSX_PACKAGE_LOCATION Resources/share/man/man1
		GENERATED 1
	)

	# Stratoshark.app/Contents/Resources/share/man/man4
	set_source_files_properties(${STRATOSHARK_BUNDLE_RESOURCE_SHARE_MAN4_FILES} PROPERTIES
		MACOSX_PACKAGE_LOCATION Resources/share/man/man4
		GENERATED 1
	)

	# INSTALL_FILES and INSTALL_DIRS are handled by copy_data_files

	set(EXTRA_STRATOSHARK_BUNDLE_FILES
		${STRATOSHARK_BUNDLE_CONTENTS_FILES}
		${STRATOSHARK_BUNDLE_RESOURCE_FILES}
		${STRATOSHARK_BUNDLE_RESOURCE_SHARE_MAN1_FILES}
		${STRATOSHARK_BUNDLE_RESOURCE_SHARE_MAN4_FILES}
	)

else()
	set(EXTRA_WIRESHARK_BUNDLE_FILES)
	set(EXTRA_STRATOSHARK_BUNDLE_FILES)
endif()

function(add_qt_default_translations _target)
	# Qt provides translation catalogs for strings used in Qt modules.
	# https://doc.qt.io/qt-6/localization.html#available-catalogs
	# main_application.cpp loads these via QLibraryInfo::TranslationPath
	# On UN*X systems these will tend to be located in a shared directory,
	# e.g. /usr/share/qt6/translations, but on Windows the path will map
	# to a relative path ("translations") inside the app install directory.
	# windeployqt merges the translation catalogs for all modules found
	# and then deploys them to the application subdirectory. That doesn't
	# work on MinGW. (The same problem might happen on WSL builds.)
	#
	# This is essentially what windeployqt does. On Qt 6.5 and later,
	# qt_deploy_translations() is also similar, but that "can only be called
	# from a deployment script. It cannot be called directly by the project
	# during the configure stage."
	# https://doc.qt.io/qt-6/qt-deploy-translations.html
	# It might be possible to just call qt_deploy_translations from a
	# POST_BUILD custom command, though.

	get_target_property(QTPATHS_EXECUTABLE Qt6::qtpaths LOCATION)
	execute_process(
		COMMAND ${QTPATHS_EXECUTABLE} --query QT_INSTALL_TRANSLATIONS
		OUTPUT_VARIABLE QT_TRANSLATIONS_DIR
		OUTPUT_STRIP_TRAILING_WHITESPACE
	)

	file(GLOB QM_FILES "${QT_TRANSLATIONS_DIR}/qtbase_*.qm")
	set(DETECTED_LANGUAGES "")
	foreach(QM_FILE IN LISTS QM_FILES)
		cmake_path(GET QM_FILE STEM QM_STEM)
		string(SUBSTRING "${QM_STEM}" 7 -1 LANG_CODE)
		list(APPEND DETECTED_LANGUAGES "${LANG_CODE}")
	endforeach()
	message(DEBUG "Detected Languages: ${DETECTED_LANGUAGES}")
	set(GENERATED_QM_FILES "")

	foreach(LANG IN LISTS DETECTED_LANGUAGES)
		set(QM_FILE "${PROJECT_BINARY_DIR}/translations/qt_${LANG}.qm")
		set(TS_FILES "${QT_TRANSLATIONS_DIR}/qtbase_${LANG}.qm")
		set(MULTIMEDIA_TS "${QT_TRANSLATIONS_DIR}/qtmultimedia_${LANG}.qm")
		if(Qt6Multimedia_FOUND AND EXISTS "${MULTIMEDIA_TS}")
			list(APPEND TS_FILES "${MULTIMEDIA_TS}")
		endif()
		add_custom_command(
			OUTPUT ${QM_FILE}
			COMMAND $<TARGET_FILE:Qt6::lconvert> -o ${QM_FILE} ${TS_FILES}
			COMMENT "Generated QM for ${LANG}..."
			VERBATIM
		)

		list(APPEND GENERATED_QM_FILES ${QM_FILE})
	endforeach()

	add_custom_target(copy_qt_translations ALL DEPENDS ${GENERATED_QM_FILES})
	add_custom_command(TARGET copy_qt_translations
		POST_BUILD
		COMMAND ${CMAKE_COMMAND} -E make_directory $<TARGET_FILE_DIR:${_target}>/translations
		COMMAND ${CMAKE_COMMAND} -E copy_if_different ${GENERATED_QM_FILES} $<TARGET_FILE_DIR:${_target}>/translations
	)

	# On MinGW (both cross-compiling and not), QLibraryInfo::TranslationPath
	# resolves to the share directory (in some cases it seems to point to
	# the share directory as relative path inside the app directory, which
	# doesn't work even in the staging directory.) If we create an empty
	# qt.conf file like so and place it in the app subdirectory, then the
	# paths become the default and work.
	# https://doc.qt.io/qt-6/qt-conf.html
	# We could also place this in the resource system, but we (probably)
	# don't want to do that if we're installing into the MinGW POSIX-like
	# directory structure instead of making a NSIS installer.
	file(GENERATE
		OUTPUT "$<TARGET_FILE_DIR:${_target}>/qt.conf"
		CONTENT "[Paths]\n"
	)
endfunction()

if(BUILD_wireshark AND QT_FOUND)
	set(wireshark_LIBS
		ui
		qtui
		uiqt_plugin
		capchild
		caputils
		iface_monitor
		wiretap
		epan
		summary
		wireshark_flavor-obj
		${APPLE_APPLICATION_SERVICES_LIBRARY}
		${APPLE_APPKIT_LIBRARY}
		${APPLE_CORE_FOUNDATION_LIBRARY}
		${APPLE_SYSTEM_CONFIGURATION_LIBRARY}
		${SPARKLE_LIBRARIES}
		${SOCKET_LIBRARY}
		${WIN_VERSION_LIBRARY}
		${WINSPARKLE_LIBRARIES}
		$<$<BOOL:${WIN32}>:uxtheme.lib>
		$<$<BOOL:${WIN32}>:dwmapi.lib>
		${SPEEXDSP_LIBRARIES}
		$<TARGET_NAME_IF_EXISTS:ZLIB::ZLIB>
		$<TARGET_NAME_IF_EXISTS:ZLIBNG::ZLIBNG>
		${MINIZIP_LIBRARIES}
	)

	add_executable(wireshark WIN32 MACOSX_BUNDLE ${wireshark_FILES} ${EXTRA_WIRESHARK_BUNDLE_FILES})
	if(MSVC)
		set_property(DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} PROPERTY VS_STARTUP_PROJECT wireshark)
	endif()
	set(PROGLIST ${PROGLIST} wireshark)
	set_target_properties(wireshark PROPERTIES
		LINK_FLAGS "${WS_LINK_FLAGS}"
		FOLDER "Executables"
		INSTALL_RPATH "${EXECUTABLE_INSTALL_RPATH}"
		AUTOMOC ON
		AUTOUIC ON
		AUTORCC ON
	)
	if(MSVC)
		set_target_properties(wireshark PROPERTIES LINK_FLAGS_DEBUG "${WS_MSVC_DEBUG_LINK_FLAGS}")
	endif()
	if (USE_MSYSTEM)
		set_target_properties(wireshark PROPERTIES OUTPUT_NAME wireshark)
	elseif(ENABLE_APPLICATION_BUNDLE OR WIN32)
		set_target_properties(wireshark PROPERTIES OUTPUT_NAME Wireshark)
	endif()

	if(ENABLE_APPLICATION_BUNDLE)
		if(ASCIIDOCTOR_FOUND)
			# Make sure to generate files referenced by
			# WIRESHARK_BUNDLE_RESOURCE_SHARE_MAN1_FILES
			add_dependencies(wireshark manpages)
		endif()
		set_target_properties(
			wireshark PROPERTIES
				MACOSX_BUNDLE_INFO_PLIST ${CMAKE_BINARY_DIR}/packaging/macosx/WiresharkInfo.plist
				XCODE_ATTRIBUTE_PRODUCT_BUNDLE_IDENTIFIER "org.wireshark.Wireshark"
		)
		if(NOT GENERATOR_IS_MULTI_CONFIG)
			# Add a wrapper script which opens the bundle. This is more convenient
			# and lets Sparkle find our CFBundleIdentifier, but means that you have
			# to pass the full path to run/Wireshark.app/Contents/MacOS/Wireshark
			# to your debugger.
			# It is not created if using Xcode
			file(REMOVE ${CMAKE_BINARY_DIR}/run/wireshark)
			file(WRITE ${CMAKE_BINARY_DIR}/run/wireshark "#!/bin/sh\n")
			file(APPEND ${CMAKE_BINARY_DIR}/run/wireshark "# Generated by ${CMAKE_CURRENT_LIST_FILE}\n")
			file(APPEND ${CMAKE_BINARY_DIR}/run/wireshark "# Wrapper script which ensures that we're properly activated via Launch Services\n")
			file(APPEND ${CMAKE_BINARY_DIR}/run/wireshark "exec \"${CMAKE_BINARY_DIR}/run/Wireshark.app/Contents/MacOS/Wireshark\" \"\$\@\"\n")
			execute_process(COMMAND chmod a+x ${CMAKE_BINARY_DIR}/run/wireshark)
		endif()
	endif()

	target_link_libraries(wireshark ${wireshark_LIBS})
	target_include_directories(wireshark SYSTEM PRIVATE ${SPARKLE_INCLUDE_DIRS})

	install(
		TARGETS wireshark
		RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
		BUNDLE DESTINATION ${CMAKE_INSTALL_BINDIR}
	)

	if(QT_WINDEPLOYQT_EXECUTABLE)
		add_custom_target(copy_qt_dlls ALL)
		set_target_properties(copy_qt_dlls PROPERTIES FOLDER "Copy Tasks")
		# Will we ever need to use --debug? Windeployqt seems to
		# be smart enough to copy debug DLLs when needed.
		if (USE_MSYSTEM AND Qt${qtver}Widgets_VERSION VERSION_EQUAL 6.5.0)
			# windeployqt released with Qt 6.5.0 is broken.
			# https://bugreports.qt.io/browse/QTBUG-112204
			message(WARNING "Qt Deploy Tool 6.5.0 is broken, please upgrade to a later version.")
			# lconvert will fail
		endif()
		add_custom_command(TARGET copy_qt_dlls
			POST_BUILD
			COMMAND set "PATH=${QT_BIN_PATH};%PATH%"
			COMMAND "${QT_WINDEPLOYQT_EXECUTABLE}"
				${QT_WINDEPLOYQT_EXTRA_ARGS}
				--no-compiler-runtime
				${WIRESHARK_WINDEPLOYQT_EXCLUDE_ARGS}
				--verbose 0
				$<$<BOOL:${MSVC}>:--pdb>
				"$<TARGET_FILE:wireshark>"
		)
		add_dependencies(copy_qt_dlls wireshark)

		install(CODE "execute_process(COMMAND
			\"${QT_WINDEPLOYQT_EXECUTABLE}\"
			--no-compiler-runtime
			${WIRESHARK_WINDEPLOYQT_EXCLUDE_ARGS}
			\"\${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_BINDIR}/Wireshark.exe\")"
		)

	endif(QT_WINDEPLOYQT_EXECUTABLE)

	if(MINGW)
		add_qt_default_translations(wireshark)
	endif()
endif()

if(BUILD_stratoshark AND QT_FOUND)
	set(stratoshark_LIBS
		ui
		ui_stratoshark
		uiqt_plugin
		capchild
		caputils
		iface_monitor
		wiretap
		epan
		summary
		stratoshark_flavor-obj
		${APPLE_APPLICATION_SERVICES_LIBRARY}
		${APPLE_APPKIT_LIBRARY}
		${APPLE_CORE_FOUNDATION_LIBRARY}
		${APPLE_SYSTEM_CONFIGURATION_LIBRARY}
		${SPARKLE_LIBRARIES}
		${SOCKET_LIBRARY}
		${WIN_VERSION_LIBRARY}
		${WINSPARKLE_LIBRARIES}
		$<$<BOOL:${WIN32}>:uxtheme.lib>
		$<$<BOOL:${WIN32}>:dwmapi.lib>
		${SPEEXDSP_LIBRARIES}
		$<TARGET_NAME_IF_EXISTS:ZLIB::ZLIB>
		$<TARGET_NAME_IF_EXISTS:ZLIBNG::ZLIBNG>
		${MINIZIP_LIBRARIES}
	)

	add_executable(stratoshark WIN32 MACOSX_BUNDLE ${stratoshark_FILES} ${EXTRA_STRATOSHARK_BUNDLE_FILES})
	if(WIN32 AND NOT BUILD_wireshark)
		set_property(DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} PROPERTY VS_STARTUP_PROJECT stratoshark)
	endif()
	set(PROGLIST ${PROGLIST} stratoshark)
	set_target_properties(stratoshark PROPERTIES
		LINK_FLAGS "${WS_LINK_FLAGS}"
		FOLDER "Executables"
		INSTALL_RPATH "${EXECUTABLE_INSTALL_RPATH}"
		AUTOMOC ON
		AUTOUIC ON
		AUTORCC ON
	)
	if(MSVC)
		set_target_properties(stratoshark PROPERTIES LINK_FLAGS_DEBUG "${WS_MSVC_DEBUG_LINK_FLAGS}")
	endif()
	if(ENABLE_APPLICATION_BUNDLE OR WIN32)
		set_target_properties(stratoshark PROPERTIES OUTPUT_NAME Stratoshark)
	endif()

	if(ENABLE_APPLICATION_BUNDLE)
		if(ASCIIDOCTOR_FOUND)
			# Make sure to generate files referenced by
			# STRATOSHARK_BUNDLE_RESOURCE_SHARE_MAN1_FILES
			add_dependencies(stratoshark manpages)
		endif()
		set_target_properties(
			stratoshark PROPERTIES
				MACOSX_BUNDLE_INFO_PLIST ${CMAKE_BINARY_DIR}/packaging/macosx/StratosharkInfo.plist
				XCODE_ATTRIBUTE_PRODUCT_BUNDLE_IDENTIFIER "org.wireshark.Stratoshark"
		)
		if(NOT GENERATOR_IS_MULTI_CONFIG)
			# Add a wrapper script which opens the bundle. This is more convenient
			# and lets Sparkle find our CFBundleIdentifier, but means that you have
			# to pass the full path to run/Wireshark.app/Contents/MacOS/Stratoshark
			# to your debugger.
			# It is not created if using Xcode
			file(REMOVE ${CMAKE_BINARY_DIR}/run/stratoshark)
			file(WRITE ${CMAKE_BINARY_DIR}/run/stratoshark "#!/bin/sh\n")
			file(APPEND ${CMAKE_BINARY_DIR}/run/stratoshark "# Generated by ${CMAKE_CURRENT_LIST_FILE}\n")
			file(APPEND ${CMAKE_BINARY_DIR}/run/stratoshark "# Wrapper script which ensures that we're properly activated via Launch Services\n")
			file(APPEND ${CMAKE_BINARY_DIR}/run/stratoshark "exec \"${CMAKE_BINARY_DIR}/run/Stratoshark.app/Contents/MacOS/Stratoshark\" \"\$\@\"\n")
			execute_process(COMMAND chmod a+x ${CMAKE_BINARY_DIR}/run/stratoshark)
		endif()
	endif()

	target_link_libraries(stratoshark ${stratoshark_LIBS})
	target_include_directories(stratoshark SYSTEM PRIVATE ${SPARKLE_INCLUDE_DIRS})

	install(
		TARGETS stratoshark
		RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
		BUNDLE DESTINATION ${CMAKE_INSTALL_BINDIR}
	)

	# The build can fail if the copy_stratoshark_qt_dlls target is run at
	# the same time as the copy_qt_dlls target, so just assume that
	# copy_qt_dlls will provide everything we need for now.
	if(QT_WINDEPLOYQT_EXECUTABLE AND NOT BUILD_wireshark)
		add_custom_target(copy_stratoshark_qt_dlls ALL)
		set_target_properties(copy_stratoshark_qt_dlls PROPERTIES FOLDER "Copy Tasks")
		# Will we ever need to use --debug? Windeployqt seems to
		# be smart enough to copy debug DLLs when needed.
		add_custom_command(TARGET copy_stratoshark_qt_dlls
			POST_BUILD
			COMMAND set "PATH=${QT_BIN_PATH};%PATH%"
			COMMAND "${QT_WINDEPLOYQT_EXECUTABLE}"
				--no-compiler-runtime
				${WIRESHARK_WINDEPLOYQT_EXCLUDE_ARGS}
				--verbose 0
				$<$<BOOL:${MSVC}>:--pdb>
				"$<TARGET_FILE:stratoshark>"
		)
		add_dependencies(copy_stratoshark_qt_dlls stratoshark)

		install(CODE "execute_process(COMMAND
			\"${QT_WINDEPLOYQT_EXECUTABLE}\"
			--no-compiler-runtime
			${WIRESHARK_WINDEPLOYQT_EXCLUDE_ARGS}
			\"\${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_BINDIR}/Stratoshark.exe\")"
		)

	endif(QT_WINDEPLOYQT_EXECUTABLE AND NOT BUILD_wireshark)

	if(MINGW)
		if(NOT BUILD_wireshark)
			add_qt_default_translations(stratoshark)
		endif()
	endif()
endif()

if (BUILD_stratoshark AND FALCO_PLUGIN_DIR AND FALCO_PLUGINS)
	# FALCO_PLUGINS can contain names of files in FALCO_PLUGIN_DIR, or
	# absolute paths, as documented and as FindSinsp finds them on Windows.
	# Leave out FALCO_PLUGIN_DLLS, which plugins depend on but which aren't
	# plugins themselves: falco-events tries to load every DLL that we copy.
	set (_falco_plugins)
	foreach(_plugin ${FALCO_PLUGINS})
		get_filename_component(_plugin_name "${_plugin}" NAME)
		if(_plugin_name IN_LIST FALCO_PLUGIN_DLLS)
			continue()
		endif()
		if(IS_ABSOLUTE "${_plugin}")
			list(APPEND _falco_plugins "${_plugin}")
		else()
			list(APPEND _falco_plugins "${FALCO_PLUGIN_DIR}/${_plugin}")
		endif()
	endforeach()
	unset(_plugin_name)
	add_custom_target(copy_falco_plugins)
	add_custom_command(TARGET copy_falco_plugins POST_BUILD
		# XXX Falco plugins should probably be installed in a path that reflects
		# the Falco version or its plugin API version.
		COMMAND ${CMAKE_COMMAND} -E make_directory ${STRATOSHARK_PLUGIN_DIR}/../falco
		COMMAND ${CMAKE_COMMAND} -E copy_if_different ${_falco_plugins} ${STRATOSHARK_PLUGIN_DIR}/../falco
		VERBATIM
	)
	add_dependencies(stratoshark copy_falco_plugins)
	unset(_falco_plugins)
endif()

# Common properties for CLI executables
function(set_extra_executable_properties _executable _folder)
	set_target_properties(${_executable} PROPERTIES
		LINK_FLAGS "${WILDCARD_OBJ} ${WS_LINK_FLAGS}"
		FOLDER ${_folder}
		INSTALL_RPATH "${EXECUTABLE_INSTALL_RPATH}"
	)
	if(MSVC)
		set_target_properties(${_executable} PROPERTIES LINK_FLAGS_DEBUG "${WS_MSVC_DEBUG_LINK_FLAGS}")
	endif()

	set(PROGLIST ${PROGLIST} ${_executable} PARENT_SCOPE)

	if(ENABLE_APPLICATION_BUNDLE)
		set(bundle_name "Wireshark.app")
		if (_executable MATCHES "strato")
			set(bundle_name "Stratoshark.app")
		endif()
		if(GENERATOR_IS_MULTI_CONFIG)
			# Xcode
			set_target_properties(${_executable} PROPERTIES
				RUNTIME_OUTPUT_DIRECTORY run/$<CONFIG>/${bundle_name}/Contents/MacOS
			)
		else ()
			set_target_properties(${_executable} PROPERTIES
				RUNTIME_OUTPUT_DIRECTORY run/${bundle_name}/Contents/MacOS
			)
			# Create a convenience link from run/<name> to its respective
			# target in the application bundle.
			add_custom_target(${_executable}-symlink
				COMMAND ln -s -f
					${bundle_name}/Contents/MacOS/${_executable}
					${CMAKE_BINARY_DIR}/run/${_executable}
			)
			add_dependencies(${_executable} ${_executable}-symlink)
		endif()
	endif()
endfunction()

register_tap_files(tshark-tap-register.c
	${TSHARK_TAP_SRC}
)

add_library(tap-objs OBJECT ${TSHARK_TAP_SRC})
target_compile_options(tap-objs PRIVATE "${WERROR_COMMON_FLAGS}")

if(BUILD_tshark)
	set(tshark_LIBS
		ui
		capchild
		caputils
		wiretap
		epan
		iface_monitor
		wsutil
		tap-objs
		wireshark_flavor-obj
		${APPLE_CORE_FOUNDATION_LIBRARY}
		${APPLE_SYSTEM_CONFIGURATION_LIBRARY}
		${SOCKET_LIBRARY}
	)
	set(tshark_FILES
		$<TARGET_OBJECTS:extcap_support>
		tshark-tap-register.c
		tshark.c
		${TSHARK_COMMON_SRC}
	)

	set_executable_resources(tshark "TShark" UNIQUE_RC)
	add_executable(tshark ${tshark_FILES})
	set_extra_executable_properties(tshark "Executables")
	target_link_libraries(tshark ${tshark_LIBS})
	install(TARGETS tshark RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

if(BUILD_strato)
	set(strato_LIBS
		capchild
		ui
		caputils
		wiretap
		epan
		iface_monitor
		wsutil
		stratoshark_flavor-obj
		${APPLE_CORE_FOUNDATION_LIBRARY}
		${APPLE_SYSTEM_CONFIGURATION_LIBRARY}
		${SOCKET_LIBRARY}
	)
	set(strato_FILES
		$<TARGET_OBJECTS:extcap_support>
		strato.c
		${STRATO_TAP_SRC}
		${STRATO_COMMON_SRC}
		strato-tap-register.c
	)

	set_executable_resources(strato "Strato" UNIQUE_RC)
	add_executable(strato ${strato_FILES})
	set_extra_executable_properties(strato "Executables")
	target_link_libraries(strato ${strato_LIBS})
	install(TARGETS strato RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

	register_tap_files(strato-tap-register.c ${STRATO_TAP_SRC})
endif()

if(BUILD_tfshark)
	set(tfshark_LIBS
		m
		ui
		wiretap
		epan
		tap-objs
		wireshark_flavor-obj
		${APPLE_CORE_FOUNDATION_LIBRARY}
		${APPLE_SYSTEM_CONFIGURATION_LIBRARY}
	)
	set(tfshark_FILES
		tfshark.c
	)
	set_executable_resources(tfshark "TFShark")
	add_executable(tfshark ${tfshark_FILES})
	set_extra_executable_properties(tfshark "Executables")
	target_link_libraries(tfshark ${tfshark_LIBS})
	install(TARGETS tfshark RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

if(BUILD_rawshark AND PCAP_FOUND)
	set(rawshark_LIBS
		caputils
		ui
		wiretap
		epan
		wireshark_flavor-obj
		${APPLE_CORE_FOUNDATION_LIBRARY}
		${APPLE_SYSTEM_CONFIGURATION_LIBRARY}
		${SOCKET_LIBRARY}
	)
	set(rawshark_FILES
		rawshark.c
	)
	set_executable_resources(rawshark "Rawshark")
	add_executable(rawshark ${rawshark_FILES})
	set_extra_executable_properties(rawshark "Executables")
	target_link_libraries(rawshark ${rawshark_LIBS})
	install(TARGETS rawshark RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

if(BUILD_sharkd)
	set(sharkd_LIBS
		ui
		wiretap
		epan
		tap-objs
		wireshark_flavor-obj
		${APPLE_CORE_FOUNDATION_LIBRARY}
		${APPLE_SYSTEM_CONFIGURATION_LIBRARY}
		${SOCKET_LIBRARY}
		${SPEEXDSP_LIBRARIES}
		GCrypt::GCrypt
	)
	set(sharkd_FILES
		ui/cli/simple_dialog.c
		sharkd.c
		sharkd_daemon.c
		sharkd_session.c
	)
	set_executable_resources(sharkd "SharkD")
	add_executable(sharkd ${sharkd_FILES})
	set_extra_executable_properties(sharkd "Executables")
	target_link_libraries(sharkd ${sharkd_LIBS})
	target_include_directories(sharkd SYSTEM PUBLIC ${SPEEXDSP_INCLUDE_DIRS})

	install(TARGETS sharkd RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

if(BUILD_dftest)
	set(dftest_LIBS
		ui
		wiretap
		epan
		wireshark_flavor-obj
	)
	set(dftest_FILES
		dftest.c
	)
	set_executable_resources(dftest "Dftest")
	add_executable(dftest ${dftest_FILES})
	set_extra_executable_properties(dftest "Tests")
	target_link_libraries(dftest ${dftest_LIBS})

	install(TARGETS dftest RUNTIME
		DESTINATION ${CMAKE_INSTALL_BINDIR}
		COMPONENT "Development"
		EXCLUDE_FROM_ALL
	)
endif()

if(BUILD_randpkt)
	set(randpkt_LIBS
		randpkt_core
		ui
		wiretap
		wsutil
		wireshark_flavor-obj
	)
	set(randpkt_FILES
		randpkt.c
	)
	set_executable_resources(randpkt "Randpkt"
		COPYRIGHT_INFO "Copyright (C) 1999 by Gilbert Ramirez <gram@alumni.rice.edu>")
	add_executable(randpkt ${randpkt_FILES})
	set_extra_executable_properties(randpkt "Executables")
	target_link_libraries(randpkt ${randpkt_LIBS})
	install(TARGETS randpkt RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

if(BUILD_fuzzshark OR ENABLE_FUZZER OR OSS_FUZZ)
	add_subdirectory(fuzz)
endif()

if(BUILD_text2pcap)
	set(text2pcap_LIBS
		wiretap
		wsutil
		ui
		epan
		wireshark_flavor-obj
		$<TARGET_NAME_IF_EXISTS:ZLIB::ZLIB>
		$<TARGET_NAME_IF_EXISTS:ZLIBNG::ZLIBNG>
	)
	set(text2pcap_FILES
		text2pcap.c
	)
	set_executable_resources(text2pcap "Text2pcap"
		COPYRIGHT_INFO "2001 Ashok Narayanan <ashokn@cisco.com>")
	add_executable(text2pcap ${text2pcap_FILES})
	set_extra_executable_properties(text2pcap "Executables")
	target_link_libraries(text2pcap ${text2pcap_LIBS})
	install(TARGETS text2pcap RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

if(BUILD_mergecap)
	set(mergecap_LIBS
		ui
		wiretap
		wireshark_flavor-obj
		$<TARGET_NAME_IF_EXISTS:ZLIB::ZLIB>
		$<TARGET_NAME_IF_EXISTS:ZLIBNG::ZLIBNG>
		${CMAKE_DL_LIBS}
	)
	set(mergecap_FILES
		mergecap.c
	)
	set_executable_resources(mergecap "Mergecap")
	add_executable(mergecap ${mergecap_FILES})
	set_extra_executable_properties(mergecap "Executables")
	target_link_libraries(mergecap ${mergecap_LIBS})
	install(TARGETS mergecap RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

if(BUILD_reordercap)
	set(reordercap_LIBS
		ui
		wiretap
		wireshark_flavor-obj
		$<TARGET_NAME_IF_EXISTS:ZLIB::ZLIB>
		$<TARGET_NAME_IF_EXISTS:ZLIBNG::ZLIBNG>
		${CMAKE_DL_LIBS}
	)
	set(reordercap_FILES
		reordercap.c
	)
	set_executable_resources(reordercap "Reordercap")
	add_executable(reordercap ${reordercap_FILES})
	set_extra_executable_properties(reordercap "Executables")
	target_link_libraries(reordercap ${reordercap_LIBS})
	install(TARGETS reordercap RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

if(BUILD_capinfos)
	set(capinfos_LIBS
		ui
		wiretap
		wsutil
		wireshark_flavor-obj
		$<TARGET_NAME_IF_EXISTS:ZLIB::ZLIB>
		$<TARGET_NAME_IF_EXISTS:ZLIBNG::ZLIBNG>
		GCrypt::GCrypt
		${CMAKE_DL_LIBS}
	)
	set(capinfos_FILES
		capinfos.c
	)
	set_executable_resources(capinfos "Capinfos")
	add_executable(capinfos ${capinfos_FILES})
	set_extra_executable_properties(capinfos "Executables")
	target_link_libraries(capinfos ${capinfos_LIBS})
	install(TARGETS capinfos RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

if(BUILD_captype)
	set(captype_LIBS
		ui
		wiretap
		wsutil
		wireshark_flavor-obj
		$<TARGET_NAME_IF_EXISTS:ZLIB::ZLIB>
		$<TARGET_NAME_IF_EXISTS:ZLIBNG::ZLIBNG>
		${CMAKE_DL_LIBS}
	)
	set(captype_FILES
		captype.c
	)
	set_executable_resources(captype "Captype")
	add_executable(captype ${captype_FILES})
	set_extra_executable_properties(captype "Executables")
	target_link_libraries(captype ${captype_LIBS})
	install(TARGETS captype RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

if(BUILD_editcap)
	set(editcap_LIBS
		ui
		wiretap
		wireshark_flavor-obj
		$<TARGET_NAME_IF_EXISTS:ZLIB::ZLIB>
		$<TARGET_NAME_IF_EXISTS:ZLIBNG::ZLIBNG>
		GCrypt::GCrypt
		${CMAKE_DL_LIBS}
	)
	set(editcap_FILES
		editcap.c
	)
	set_executable_resources(editcap "Editcap")
	add_executable(editcap ${editcap_FILES})
	set_extra_executable_properties(editcap "Executables")
	target_link_libraries(editcap ${editcap_LIBS})
	install(TARGETS editcap RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

if(BUILD_dumpcap AND PCAP_FOUND)
	set(dumpcap_LIBS
		writecap
		wsutil_static
		pcap::pcap
		${CAP_LIBRARIES}
		${NL_LIBRARIES}
		${APPLE_CORE_FOUNDATION_LIBRARY}
		${APPLE_SYSTEM_CONFIGURATION_LIBRARY}
		${SOCKET_LIBRARY}
	)
	if(WIN32)
		list(APPEND dumpcap_LIBS caputils_static_wsutil)
	else()
		list(APPEND dumpcap_LIBS caputils)
	endif()
	#
	# We don't link with libiface_monitor or libui because those
	# are built to be linked against libwsutil as a shared library,
	# and dumpcap is deliberately not linked against any of
	# Wireshark's shared libraries, to reduce the amount of code
	# it uses, and linking against the non-shared libiface_monitor
	# or libui libraries will fail on Windows.
	#
	# Instead, we just include source files for the relevant code
	# to be built as part of dumpcap, so that they're built with
	# ENABLE_STATIC defined, and will be able to be built with
	# the static version of libwsutil.
	#
	set(dumpcap_FILES
		dumpcap.c
		ringbuffer.c
		capture/capture_process_info.c
		capture/iface_monitor.c
		capture/sync_pipe_write.c
		capture/ws80211_utils.c
		ui/capture_opts.c
	)
	set_executable_resources(dumpcap "Dumpcap" UNIQUE_RC)
	add_executable(dumpcap ${dumpcap_FILES})
	set_extra_executable_properties(dumpcap "Executables")
	if(NOT VCSVERSION_OVERRIDE)
		add_dependencies(dumpcap vcs_version)
	endif()
	target_link_libraries(dumpcap ${dumpcap_LIBS})
	target_include_directories(dumpcap SYSTEM PRIVATE ${NL_INCLUDE_DIRS})
	target_compile_definitions(dumpcap PRIVATE ENABLE_STATIC)
	install(TARGETS dumpcap
			RUNTIME	DESTINATION ${CMAKE_INSTALL_BINDIR}
			PERMISSIONS ${DUMPCAP_SETUID}
				OWNER_READ OWNER_WRITE OWNER_EXECUTE
				GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE
	)
	if(ENABLE_DUMPCAP_GROUP)
		install(CODE "execute_process(COMMAND chgrp ${DUMPCAP_INSTALL_GROUP} ${CMAKE_INSTALL_FULL_BINDIR}/dumpcap)")
		install(CODE "execute_process(COMMAND chmod o-x ${CMAKE_INSTALL_FULL_BINDIR}/dumpcap)")
	endif()
	if(DUMPCAP_INSTALL_OPTION STREQUAL "capabilities")
		install( CODE "execute_process(
			COMMAND
				${SETCAP_EXECUTABLE}
				cap_net_raw,cap_net_admin+ep
				${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_BINDIR}/dumpcap${CMAKE_EXECUTABLE_SUFFIX}
			RESULT_VARIABLE
				_SETCAP_RESULT
			)
			if( _SETCAP_RESULT )
				message( WARNING \"setcap failed (${_SETCAP_RESULT}).\")
			endif()"
		)
	endif()
	if(BUILD_stratoshark AND ENABLE_APPLICATION_BUNDLE)
		add_custom_command(TARGET dumpcap POST_BUILD
			COMMAND ${CMAKE_COMMAND} -E copy_if_different
				$<TARGET_FILE:dumpcap> run/Stratoshark.app/Contents/MacOS/dumpcap
		)
	endif()
elseif(BUILD_dumpcap AND ENABLE_PCAP)
	message(WARNING "Dumpcap was requested but libpcap dependency is not available. "
		"Wireshark will be built without packet capture capability.")
endif()

# We have two idl2wrs utilities: this and the CORBA version in tools.
# We probably shouldn't do that.
if(BUILD_dcerpcidl2wrs)
	set(idl2wrs_LIBS
		wsutil
	)
	set(idl2wrs_FILES
		epan/dissectors/dcerpc/idl2wrs.c
	)

	add_executable(idl2wrs ${idl2wrs_FILES})
	set_target_properties(idl2wrs PROPERTIES FOLDER "Executables")
	set_extra_executable_properties(idl2wrs "Executables")
	target_link_libraries(idl2wrs ${idl2wrs_LIBS})
	install(TARGETS idl2wrs RUNTIME
		DESTINATION ${CMAKE_INSTALL_BINDIR}
		COMPONENT "Development"
		EXCLUDE_FROM_ALL
	)
endif()

if(WIN32)
	find_package( MSVC_REDIST )

	# Must come after executable targets are defined.
	# The Stratoshark NSIS installer wraps the Stratoshark MSI, so look for
	# WiX first.
	find_package( WiX )
	find_package( NSIS )

	if(MAKENSIS_EXECUTABLE)
		add_subdirectory( packaging/nsis EXCLUDE_FROM_ALL )
		ADD_NSIS_PACKAGE_TARGETS()
	endif()

	if(WIX_EXECUTABLE)
		add_subdirectory( packaging/wix EXCLUDE_FROM_ALL )
		ADD_WIX_PACKAGE_TARGET()
	endif()

	find_package( PortableApps )
	if(PORTABLEAPPS_LAUNCHER_GENERATOR_EXECUTABLE AND PORTABLEAPPS_INSTALLER_EXECUTABLE)
		add_subdirectory( packaging/portableapps EXCLUDE_FROM_ALL )
		ADD_PORTABLEAPPS_PACKAGE_TARGET()
	endif()
endif()

if (MAXMINDDB_FOUND)
	set(mmdbresolve_LIBS
		# Note: libmaxminddb is not GPL-2 compatible.
		MaxMindDB::MaxMindDB
		# Needed for CMake-built libmaxminddb.lib <= 1.43.
		${SOCKET_LIBRARY}
	)
	set(mmdbresolve_FILES
		mmdbresolve.c
	)
	set_executable_resources(mmdbresolve "Mmdbresolve")
	add_executable(mmdbresolve ${mmdbresolve_FILES})
	set_extra_executable_properties(mmdbresolve "Executables")
	if(NOT VCSVERSION_OVERRIDE)
		add_dependencies(mmdbresolve vcs_version)
	endif()
	target_link_libraries(mmdbresolve ${mmdbresolve_LIBS})
	install(TARGETS mmdbresolve RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
	if(BUILD_stratoshark AND ENABLE_APPLICATION_BUNDLE)
		add_custom_command(TARGET mmdbresolve POST_BUILD
			COMMAND ${CMAKE_COMMAND} -E copy_if_different
				$<TARGET_FILE:mmdbresolve> run/Stratoshark.app/Contents/MacOS/mmdbresolve
		)
	endif()
endif()

if(ENABLE_APPLICATION_BUNDLE AND ASCIIDOCTOR_FOUND AND (BUILD_wireshark OR BUILD_stratoshark))
	set(_wireshark_foundation_donate "packaging/macosx/Donate to the Wireshark Foundation.html")
	ASCIIDOCTOR2HTML("packaging/macosx/Donate_to_the_Wireshark_Foundation.adoc"
		OUTPUT ${_wireshark_foundation_donate}
		CONVERT_UNDERSCORES
	)
endif()

if(ENABLE_APPLICATION_BUNDLE AND BUILD_wireshark)
	file(MAKE_DIRECTORY "${CMAKE_BINARY_DIR}/run/Wireshark.app/Contents/Resources/Extras")

	# --preserve-xattr is undocumented but ensures that we install
	# a signed ChmodBPF script.
	set (_chmodbpf_version 1.2)
	set (install_chmodbpf_component_pkg "${CMAKE_BINARY_DIR}/install.ChmodBPF.pkg")
	add_custom_command(OUTPUT "${install_chmodbpf_component_pkg}"
		COMMAND find
			"${CMAKE_SOURCE_DIR}/packaging/macosx/ChmodBPF/root"
			-type d
			-exec chmod 755 "{}" +
		COMMAND chmod 644
			"${CMAKE_SOURCE_DIR}/packaging/macosx/ChmodBPF/root/Library/LaunchDaemons/org.wireshark.ChmodBPF.plist"
		COMMAND chmod 755
			"${CMAKE_SOURCE_DIR}/packaging/macosx/ChmodBPF/root/Library/Application Support/Wireshark/ChmodBPF/ChmodBPF"
		COMMAND "${CMAKE_SOURCE_DIR}/packaging/macosx/osx-extras.sh"
		COMMAND pkgbuild
			--identifier org.wireshark.ChmodBPF.pkg
			--version ${_chmodbpf_version}
			--preserve-xattr
			--root "${CMAKE_SOURCE_DIR}/packaging/macosx/ChmodBPF/root"
			--scripts "${CMAKE_SOURCE_DIR}/packaging/macosx/ChmodBPF/install-scripts"
			${install_chmodbpf_component_pkg}
		DEPENDS
			"${CMAKE_SOURCE_DIR}/packaging/macosx/ChmodBPF/root/Library/Application Support/Wireshark/ChmodBPF/ChmodBPF"
			"${CMAKE_SOURCE_DIR}/packaging/macosx/ChmodBPF/root/Library/LaunchDaemons/org.wireshark.ChmodBPF.plist"
			"${CMAKE_SOURCE_DIR}/packaging/macosx/ChmodBPF/install-scripts/postinstall"
	)
	set (install_chmodbpf_pkg "${CMAKE_BINARY_DIR}/run/Wireshark.app/Contents/Resources/Extras/Install ChmodBPF.pkg")
	add_custom_command(OUTPUT "${install_chmodbpf_pkg}"
		COMMAND productbuild
			--identifier org.wireshark.install.ChmodBPF.product
			--version ${_chmodbpf_version}
			--distribution "${CMAKE_SOURCE_DIR}/packaging/macosx/ChmodBPF/install-distribution.xml"
			--package-path "${CMAKE_BINARY_DIR}"
			${install_chmodbpf_pkg}
		DEPENDS
			"${CMAKE_SOURCE_DIR}/packaging/macosx/ChmodBPF/install-distribution.xml"
			${install_chmodbpf_component_pkg}
	)

	set (uninstall_chmodbpf_component_pkg "${CMAKE_BINARY_DIR}/uninstall.ChmodBPF.pkg")
	add_custom_command(OUTPUT "${uninstall_chmodbpf_component_pkg}"
		COMMAND pkgbuild
			--identifier org.wireshark.uninstall.ChmodBPF.pkg
			--version ${_chmodbpf_version}
			--nopayload
			--scripts "${CMAKE_SOURCE_DIR}/packaging/macosx/ChmodBPF/uninstall-scripts"
			${uninstall_chmodbpf_component_pkg}
		DEPENDS
			"${CMAKE_SOURCE_DIR}/packaging/macosx/ChmodBPF/uninstall-scripts/postinstall"
	)
	set (uninstall_chmodbpf_pkg "${CMAKE_BINARY_DIR}/run/Wireshark.app/Contents/Resources/Extras/Uninstall ChmodBPF.pkg")
	add_custom_command(OUTPUT "${uninstall_chmodbpf_pkg}"
		COMMAND productbuild
			--identifier org.wireshark.uninstall.ChmodBPF.product
			--version ${_chmodbpf_version}
			--distribution "${CMAKE_SOURCE_DIR}/packaging/macosx/ChmodBPF/uninstall-distribution.xml"
			--package-path "${CMAKE_BINARY_DIR}"
			${uninstall_chmodbpf_pkg}
		DEPENDS
			"${CMAKE_SOURCE_DIR}/packaging/macosx/ChmodBPF/uninstall-distribution.xml"
			${uninstall_chmodbpf_component_pkg}
	)

	add_custom_target(chmodbpf DEPENDS ${install_chmodbpf_pkg} ${uninstall_chmodbpf_pkg})

	set (_path_helper_version 1.1)
	set (install_path_helper_component_pkg "${CMAKE_BINARY_DIR}/install.path_helper.pkg")
	add_custom_command(OUTPUT "${install_path_helper_component_pkg}"
		COMMAND find
			"${CMAKE_SOURCE_DIR}/packaging/macosx/path_helper/root"
			-type d
			-exec chmod 755 "{}" +
		COMMAND find
			"${CMAKE_SOURCE_DIR}/packaging/macosx/path_helper/root"
			-type f
			-exec chmod 644 "{}" +
		COMMAND pkgbuild
			--identifier org.wireshark.path_helper.pkg
			--version ${_path_helper_version}
			--root "${CMAKE_SOURCE_DIR}/packaging/macosx/path_helper/root/etc"
			--install-location /private/etc
			${install_path_helper_component_pkg}
		DEPENDS
			"${CMAKE_SOURCE_DIR}/packaging/macosx/path_helper/root/etc/paths.d/Wireshark"
			"${CMAKE_SOURCE_DIR}/packaging/macosx/path_helper/root/etc/manpaths.d/Wireshark"
	)
	set (install_path_helper_pkg "${CMAKE_BINARY_DIR}/run/Wireshark.app/Contents/Resources/Extras/Add Wireshark to the system path.pkg")
	add_custom_command(OUTPUT "${install_path_helper_pkg}"
		COMMAND productbuild
			--identifier org.wireshark.install.path_helper.product
			--version ${_path_helper_version}
			--distribution "${CMAKE_SOURCE_DIR}/packaging/macosx/path_helper/install-distribution.xml"
			--package-path "${CMAKE_BINARY_DIR}"
			${install_path_helper_pkg}
		DEPENDS
			"${CMAKE_SOURCE_DIR}/packaging/macosx/path_helper/install-distribution.xml"
			${install_path_helper_component_pkg}
	)

	set (uninstall_path_helper_component_pkg "${CMAKE_BINARY_DIR}/uninstall.path_helper.pkg")
	add_custom_command(OUTPUT "${uninstall_path_helper_component_pkg}"
		COMMAND pkgbuild
			--identifier org.wireshark.uninstall.path_helper.pkg
			--version ${_path_helper_version}
			--nopayload
			--scripts "${CMAKE_SOURCE_DIR}/packaging/macosx/path_helper/uninstall-scripts"
			${uninstall_path_helper_component_pkg}
		DEPENDS
			"${CMAKE_SOURCE_DIR}/packaging/macosx/path_helper/uninstall-scripts/postinstall"
	)
	set (uninstall_path_helper_pkg "${CMAKE_BINARY_DIR}/run/Wireshark.app/Contents/Resources/Extras/Remove Wireshark from the system path.pkg")
	add_custom_command(OUTPUT "${uninstall_path_helper_pkg}"
		COMMAND productbuild
			--identifier org.wireshark.uninstall.path_helper.product
			--version ${_path_helper_version}
			--distribution "${CMAKE_SOURCE_DIR}/packaging/macosx/path_helper/uninstall-distribution.xml"
			--package-path "${CMAKE_BINARY_DIR}"
			${uninstall_path_helper_pkg}
		DEPENDS
			${CMAKE_SOURCE_DIR}/packaging/macosx/path_helper/uninstall-distribution.xml
			${uninstall_path_helper_component_pkg}
	)

	add_custom_target(path_helper DEPENDS ${install_path_helper_pkg} ${uninstall_path_helper_pkg})

	add_custom_target(wireshark_app_bundle)
	set_target_properties(wireshark_app_bundle PROPERTIES FOLDER "Copy Tasks")
	add_custom_command(TARGET wireshark_app_bundle
		POST_BUILD
		COMMAND "${CMAKE_BINARY_DIR}/packaging/macosx/osx-app.sh"
		WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/run"
	)
	add_dependencies(wireshark_app_bundle ${PROGLIST} chmodbpf path_helper)

	add_custom_target(wireshark_dmg_prep DEPENDS wireshark_app_bundle)

	if (ASCIIDOCTOR_FOUND)
		set(_wireshark_read_me_first "packaging/macosx/wireshark/Read me first.html")
		ASCIIDOCTOR2HTML("packaging/macosx/Wireshark_read_me_first.adoc"
			OUTPUT ${_wireshark_read_me_first}
			CONVERT_UNDERSCORES
		)

		set(_wireshark_dsym_installation "packaging/macosx/wireshark/Debugging symbols installation.html")
		ASCIIDOCTOR2HTML("packaging/macosx/Wireshark_dsym_installation.adoc"
			OUTPUT ${_wireshark_dsym_installation}
			CONVERT_UNDERSCORES
		)

		add_custom_target(wireshark_dmg_readmes DEPENDS ${_wireshark_read_me_first} ${_wireshark_foundation_donate} ${_wireshark_dsym_installation})
		add_dependencies(wireshark_dmg_prep wireshark_dmg_readmes)
	endif()

	ADD_CUSTOM_TARGET( wireshark_dmg
		COMMAND bash -x ${CMAKE_BINARY_DIR}/packaging/macosx/osx-dmg.sh
		# Unlike wireshark_nsis_prep + wireshark_nsis, we can add a direct
		# dependency here.
		DEPENDS wireshark_dmg_prep
		# We create Wireshark.app in "run". Do our work there.
		WORKING_DIRECTORY ${CMAKE_BINARY_DIR}/run
	)

endif()

if(ENABLE_APPLICATION_BUNDLE AND BUILD_stratoshark)
	add_custom_target(stratoshark_app_bundle)
	set_target_properties(stratoshark_app_bundle PROPERTIES FOLDER "Copy Tasks")
	add_custom_command(TARGET stratoshark_app_bundle
		POST_BUILD
		COMMAND "${CMAKE_BINARY_DIR}/packaging/macosx/osx-app.sh" --bundle Stratoshark.app
		WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/run"
	)

	add_custom_target(stratoshark_dmg_prep DEPENDS stratoshark_app_bundle)

	if (ASCIIDOCTOR_FOUND)
		set(_stratoshark_read_me_first "packaging/macosx/stratoshark/Read me first.html")
		ASCIIDOCTOR2HTML("packaging/macosx/Stratoshark_read_me_first.adoc"
			OUTPUT ${_stratoshark_read_me_first}
			CONVERT_UNDERSCORES
		)

		set(_stratoshark_dsym_installation "packaging/macosx/stratoshark/Debugging symbols installation.html")
		ASCIIDOCTOR2HTML("packaging/macosx/Stratoshark_dsym_installation.adoc"
			OUTPUT ${_stratoshark_dsym_installation}
			CONVERT_UNDERSCORES
		)

		add_custom_target(stratoshark_dmg_readmes DEPENDS ${_stratoshark_read_me_first} ${_wireshark_foundation_donate} ${_stratoshark_dsym_installation})
		add_dependencies(stratoshark_dmg_prep stratoshark_dmg_readmes)
	endif()

	ADD_CUSTOM_TARGET( stratoshark_dmg
		COMMAND bash -x ${CMAKE_BINARY_DIR}/packaging/macosx/osx-dmg.sh --app-name Stratoshark
		# Unlike wireshark_nsis_prep + wireshark_nsis, we can add a direct
		# dependency here.
		DEPENDS stratoshark_dmg_prep
		# We create Wireshark.app in "run". Do our work there.
		WORKING_DIRECTORY ${CMAKE_BINARY_DIR}/run
	)

endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
	find_program(RPMBUILD_EXECUTABLE rpmbuild)
	find_program(GIT_EXECUTABLE git)
	# Should we add appimaged's monitored directories
	# as HINTS?
	# https://github.com/AppImage/appimaged
	find_program(LINUXDEPLOY_EXECUTABLE NAMES linuxdeploy-x86_64.AppImage linuxdeploy)
	find_program(_linuxdeploy_plugin_qt NAMES linuxdeploy-plugin-qt-x86_64.AppImage linuxdeploy-plugin-qt)
	find_program(APPIMAGETOOL_EXECUTABLE NAMES appimagetool-x86_64.AppImage
 appimagetool)
endif()


string(REPLACE "-" "_" RPM_VERSION "${PROJECT_VERSION}")
string(REPLACE "-" "_" STRATOSHARK_RPM_VERSION "${STRATOSHARK_VERSION}")
configure_file(packaging/rpm/wireshark.spec.in ${CMAKE_BINARY_DIR}/packaging/rpm/SPECS/wireshark.spec)
if(RPMBUILD_EXECUTABLE)
	foreach(_rpm_dir BUILD RPMS SOURCES SPECS SRPMS)
		file(MAKE_DIRECTORY "${CMAKE_BINARY_DIR}/packaging/rpm/${_rpm_dir}")
	endforeach()

	set(_rpmbuild_with_args)
	#
	# This is ugly.
	#
	# At least some versions of rpmbuild define the cmake_build
	# macro to run "cmake --build" with the "--verbose" option,
	# with no obvious way to easily override that, so, if you
	# are doing a build with lots of source files, and with
	# lots of compiler options (for example, a log of -W flags),
	# you can get a lot of output from rpmbuild.
	#
	# Wireshark is a program with lots of source files and
	# lots of compiler options.
	#
	# GitLab's shared builders have a limit of 4MB on logs
	# from build jobs.
	#
	# Wireshark uses the shared builders, and can produce
	# more than 4MB with the Fedora RPM build; this causes
	# the builds to fail.
	#
	# Forcibly overriding the cmake_build macro with a
	# version that lacks the --version file should
	# prevent ninja from being run with the -v flag,
	# so that it prints the compact output rather
	# than the raw command.
	#
	# We don't do that by default; if the build has the
	# FORCE_CMAKE_NINJA_QUIET environment variable set,
	# it will add it.
	#
	if(DEFINED ENV{FORCE_CMAKE_NINJA_NON_VERBOSE})
		#
		# Get the output of a pipeline running
		# "rpmbuild --showrc", to find the settings
		# of all macros, piped to an awk script
		# to extract the value of the cmake_build
		# macro.
		#
		execute_process(
			COMMAND rpmbuild --showrc
			COMMAND awk "/: cmake_build/ { getline; print \$0; exit }"
			OUTPUT_VARIABLE CMAKE_BUILD_VALUE
			OUTPUT_STRIP_TRAILING_WHITESPACE)
		if (CMAKE_BUILD_VALUE MATCHES ".*--verbose.*")
			#
			# OK, the setting contains "--verbose".
			# Rip it out.
			#
			string(REPLACE "--verbose" ""
				NON_VERBOSE_CMAKE_BUILD_VALUE
				${CMAKE_BUILD_VALUE})
			list(APPEND _rpmbuild_with_args --define "cmake_build ${NON_VERBOSE_CMAKE_BUILD_VALUE}")
		endif()
	else()
		if(CMAKE_VERBOSE_MAKEFILE)
			list(APPEND _rpmbuild_with_args -v)
		endif()
	endif()
	if(CMAKE_C_COMPILER_ID STREQUAL "Clang")
		list(APPEND _rpmbuild_with_args --with toolchain_clang)
	endif()
	if(CMAKE_GENERATOR STREQUAL "Ninja")
		list(APPEND _rpmbuild_with_args --with ninja)
	endif()
	if(CCACHE_EXECUTABLE)
		list(APPEND _rpmbuild_with_args --with ccache)
	endif()
	if(QT_FOUND AND (BUILD_wireshark OR BUILD_stratoshark))
		list(APPEND _rpmbuild_with_args --with qt6)
	else()
		list(APPEND _rpmbuild_with_args --without qt6)
	endif()
	# SINSP is only found when BUILD_stratoshark is enabled
	if(SINSP_FOUND)
		list(APPEND _rpmbuild_with_args --with stratoshark)

		if(BUILD_falcodump)
			list(APPEND _rpmbuild_with_args --with falcodump)
		endif()
		if(BUILD_dumpcalls)
			list(APPEND _rpmbuild_with_args --with dumpcalls)
		endif()
	endif()
	if (MAXMINDDB_FOUND)
		list(APPEND _rpmbuild_with_args --with mmdbresolve)
	endif()
	if (LUA_FOUND)
		list(APPEND _rpmbuild_with_args --with lua)
	endif()
	if (LZ4_FOUND AND SNAPPY_FOUND)
		list(APPEND _rpmbuild_with_args --with lz4_and_snappy)
	endif()
	if (SPANDSP_FOUND)
		list(APPEND _rpmbuild_with_args --with spandsp)
	endif()
	if (BCG729_FOUND)
		list(APPEND _rpmbuild_with_args --with bcg729)
	endif()
	if (AMRNB_FOUND)
		list(APPEND _rpmbuild_with_args --with amrnb)
	endif()
	if (AMRWB_FOUND)
		list(APPEND _rpmbuild_with_args --with amrwb)
	endif()
	if (ILBC_FOUND)
		list(APPEND _rpmbuild_with_args --with ilbc)
	endif()
	if (OPUS_FOUND)
		list(APPEND _rpmbuild_with_args --with opus)
	endif()
	if (NGHTTP2_FOUND)
		list(APPEND _rpmbuild_with_args --with nghttp2)
	endif()
	if (NGHTTP3_FOUND)
		list(APPEND _rpmbuild_with_args --with nghttp3)
	endif()
	if (SYSTEMD_FOUND)
		list(APPEND _rpmbuild_with_args --with sdjournal)
	endif()
	if (BROTLI_FOUND)
		list(APPEND _rpmbuild_with_args --with brotli)
	endif()
	if (ZSTD_FOUND)
		list(APPEND _rpmbuild_with_args --with zstd)
	endif()
	if (LIBSSH_FOUND)
		list(APPEND _rpmbuild_with_args --with libssh)
	endif()
	if(ASCIIDOCTOR_FOUND AND XSLTPROC_EXECUTABLE)
		list(APPEND _rpmbuild_with_args --with guides)
	endif()
	if (CPUINFO_FOUND)
		list(APPEND _rpmbuild_with_args --with cpuinfo)
	endif()

	execute_process(
		COMMAND ${Python3_EXECUTABLE}
			${CMAKE_SOURCE_DIR}/tools/make-version.py
			${CMAKE_SOURCE_DIR}
	)

	add_custom_target(copy-dist
		COMMAND cp ${CMAKE_BINARY_DIR}/wireshark*tar* ${CMAKE_BINARY_DIR}/packaging/rpm/SOURCES/
		DEPENDS dist
	)
	add_custom_target(wireshark_rpm
		COMMAND ${RPMBUILD_EXECUTABLE}
			--define "_topdir ${CMAKE_BINARY_DIR}/packaging/rpm"
			--define "_prefix ${CMAKE_INSTALL_PREFIX}"
			${_rpmbuild_with_args}
			-ba SPECS/wireshark.spec
		DEPENDS copy-dist
		WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/packaging/rpm"
		COMMENT "Create an RPM package from the current git commit."
	)
endif()

if(BUILD_wireshark AND QT_FOUND AND LINUXDEPLOY_EXECUTABLE AND _linuxdeploy_plugin_qt AND APPIMAGETOOL_EXECUTABLE)
	configure_file(packaging/appimage/Wireshark-AppRun.in ${CMAKE_BINARY_DIR}/packaging/appimage/Wireshark-AppRun @ONLY)
	# Require production builds (/usr + Release).
	if (CMAKE_BUILD_TYPE STREQUAL "Release" AND CMAKE_INSTALL_PREFIX STREQUAL "/usr" )
		add_custom_target(wireshark_appimage_prerequisites)
		add_dependencies(wireshark_appimage_prerequisites ${PROGLIST})
	else()
		add_custom_target(wireshark_appimage_prerequisites
			COMMAND echo "CMAKE_BUILD_TYPE isn't Release or CMAKE_INSTALL_PREFIX isn't /usr."
			COMMAND false
		)
	endif()
	set (_wireshark_ai_appdir ${CMAKE_BINARY_DIR}/packaging/appimage/wireshark.appdir)
	add_custom_target(wireshark_appimage_appdir
		COMMAND ${CMAKE_COMMAND} -E make_directory ${_wireshark_ai_appdir}
		COMMAND env DESTDIR=${_wireshark_ai_appdir}
			${CMAKE_COMMAND} --build . --target install
		DEPENDS wireshark_appimage_prerequisites
	)
	set(_wireshark_appimage_exe_args)
	foreach(_prog ${PROGLIST})
		# XXX This needs to be more robust.
		if (${_prog} STREQUAL "dftest" OR ${_prog} STREQUAL "stratoshark")
			continue()
		endif()
		list(APPEND _wireshark_appimage_exe_args --executable=${_wireshark_ai_appdir}/usr/bin/${_prog})
	endforeach()
	# It looks like linuxdeploy can't handle executables in nonstandard
	# locations, so use it to prep our staging directory here and use
	# appimagetool to to build the appimage.
	add_custom_target(wireshark_appimage_prep
		COMMAND env LD_LIBRARY_PATH=${_wireshark_ai_appdir}/${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_LIBDIR} ${LINUXDEPLOY_EXECUTABLE}
			--appdir=${_wireshark_ai_appdir}
			${_wireshark_appimage_exe_args}
			--desktop-file=${_wireshark_ai_appdir}/usr/share/applications/org.wireshark.Wireshark.desktop
			--icon-file=${CMAKE_SOURCE_DIR}/resources/icons/wsicon256.png
			--custom-apprun=${CMAKE_BINARY_DIR}/packaging/appimage/Wireshark-AppRun
			--plugin=qt
		DEPENDS wireshark_appimage_appdir
	)
	add_custom_target(wireshark_appimage
		COMMAND env VERSION=${PROJECT_VERSION} ${APPIMAGETOOL_EXECUTABLE} ${_wireshark_ai_appdir}
		DEPENDS wireshark_appimage_prep
	)
endif()

if(BUILD_stratoshark AND QT_FOUND AND LINUXDEPLOY_EXECUTABLE AND _linuxdeploy_plugin_qt AND APPIMAGETOOL_EXECUTABLE)
	configure_file(packaging/appimage/Stratoshark-AppRun.in ${CMAKE_BINARY_DIR}/packaging/appimage/Stratoshark-AppRun @ONLY)
	# Require production builds (/usr + Release).
	if (CMAKE_BUILD_TYPE STREQUAL "Release" AND CMAKE_INSTALL_PREFIX STREQUAL "/usr" )
		add_custom_target(stratoshark_appimage_prerequisites)
		add_dependencies(stratoshark_appimage_prerequisites ${PROGLIST})
	else()
		add_custom_target(stratoshark_appimage_prerequisites
			COMMAND echo "CMAKE_BUILD_TYPE isn't Release or CMAKE_INSTALL_PREFIX isn't /usr."
			COMMAND false
		)
	endif()
	set (_stratoshark_ai_appdir ${CMAKE_BINARY_DIR}/packaging/appimage/stratoshark.appdir)
	add_custom_target(stratoshark_appimage_appdir
		COMMAND ${CMAKE_COMMAND} -E make_directory ${_stratoshark_ai_appdir}
		COMMAND env DESTDIR=${_stratoshark_ai_appdir}
			${CMAKE_COMMAND} --build . --target install
		DEPENDS stratoshark_appimage_prerequisites
	)
	set(_stratoshark_appimage_exe_args)
	foreach(_prog ${PROGLIST})
		# XXX This needs to be more robust.
		if (${_prog} STREQUAL "dftest" OR ${_prog} STREQUAL "stratoshark")
			continue()
		endif()
		list(APPEND _stratoshark_appimage_exe_args --executable=${_stratoshark_ai_appdir}/usr/bin/${_prog})
	endforeach()
	# It looks like linuxdeploy can't handle executables in nonstandard
	# locations, so use it to prep our staging directory here and use
	# appimagetool to to build the appimage.
	add_custom_target(stratoshark_appimage_prep
		COMMAND env LD_LIBRARY_PATH=${_stratoshark_ai_appdir}/${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_LIBDIR} ${LINUXDEPLOY_EXECUTABLE}
			--appdir=${_stratoshark_ai_appdir}
			${_stratoshark_appimage_exe_args}
			--desktop-file=${_stratoshark_ai_appdir}/usr/share/applications/org.wireshark.Stratoshark.desktop
			--icon-file=${CMAKE_SOURCE_DIR}/resources/icons/ssicon256.png
			--custom-apprun=${CMAKE_BINARY_DIR}/packaging/appimage/Stratoshark-AppRun
			--plugin=qt
		DEPENDS stratoshark_appimage_appdir
	)
	add_custom_target(stratoshark_appimage
		COMMAND env VERSION=${STRATOSHARK_VERSION} ${APPIMAGETOOL_EXECUTABLE} ${_stratoshark_ai_appdir}
		DEPENDS stratoshark_appimage_prep
	)
endif()

set(CLEAN_C_FILES
	${dumpcap_FILES}
	${wireshark_FILES}
	${stratoshark_FILES}
	${tshark_FILES}
	${tfshark_FILES}
	${rawshark_FILES}
	${dftest_FILES}
	${randpkt_FILES}
	${randpktdump_FILES}
	${etwdump_FILES}
	${falcodump_FILES}
	${dumpcalls_FILES}
	${udpdump_FILES}
	${text2pcap_FILES}
	${mergecap_FILES}
	${capinfos_FILES}
	${captype_FILES}
	${editcap_FILES}
	${idl2wrs_FILES}
	${mmdbresolve_FILES}
	${sharkd_FILES}
)

if(CLEAN_C_FILES)
	# Make sure we don't pass /WX to rc.exe. Rc doesn't have a /WX flag,
	# but it does have /W (warn about invalid code pages) and /X (ignore
	# the INCLUDE environment variable).
	# This should apparently be handled for us via CMAKE_RC_FLAG_REGEX
	# in CMakeRCInformation.cmake but that doesn't appear to work.
	if(WIN32)
		list(FILTER CLEAN_C_FILES EXCLUDE REGEX ".*\\.rc")
	endif()

	# XXX This also contains object files ($<TARGET_OBJECTS:...>), is that an issue?
	# It doesn't cause it to fail, but it doesn't set the flags on
	# those objects' source files, either.
	# https://discourse.cmake.org/t/set-source-file-properties-and-generator-expressions-to-support-partial-linking-executables/9932/3
	set_source_files_properties(
		${CLEAN_C_FILES}
		PROPERTIES
		COMPILE_FLAGS "${WERROR_COMMON_FLAGS}"
	)
endif()

if (ENABLE_SEPARATE_PROJECT_NAME)
    # CMake 3.31 and later warn, if normalization changes a path (CMP0177).
    # As we want to normalize without the warning, we do it explicitly.
    cmake_path(SET TMP_DST_PATH NORMALIZE "${CMAKE_INSTALL_DATADIR}/${PROJECT_NAME}")
else()
    set(TMP_DST_PATH "${CMAKE_INSTALL_DATADIR}")
endif()
install(
	FILES
		${INSTALL_FILES}
	PERMISSIONS
		OWNER_WRITE OWNER_READ
		GROUP_READ
		WORLD_READ
	DESTINATION
		${TMP_DST_PATH}
)

if (BUILD_stratoshark)
	cmake_path(SET TMP_DST_PATH NORMALIZE "${CMAKE_INSTALL_DATADIR}/${STRATOSHARK_NAME}")
	install(
		FILES
			${STRATOSHARK_INSTALL_FILES}
		PERMISSIONS
			OWNER_WRITE OWNER_READ
			GROUP_READ
			WORLD_READ
		DESTINATION
			${TMP_DST_PATH}
	)
endif()

install(
	FILES
		${DOC_FILES}
	DESTINATION
		${CMAKE_INSTALL_DOCDIR}
)

if(ASCIIDOCTOR_FOUND AND XSLTPROC_EXECUTABLE)
	install(
		DIRECTORY "${CMAKE_BINARY_DIR}/doc/wsug_html_chunked"
		DESTINATION "${CMAKE_INSTALL_DOCDIR}"
		COMPONENT "UserGuide"
		EXCLUDE_FROM_ALL
	)
	install(
		DIRECTORY "${CMAKE_BINARY_DIR}/doc/wsdg_html_chunked"
		DESTINATION "${CMAKE_INSTALL_DOCDIR}"
		COMPONENT "DeveloperGuide"
		EXCLUDE_FROM_ALL
	)
endif()

set(SHARK_PUBLIC_HEADERS
	${CMAKE_BINARY_DIR}/ws_version.h
)

install(FILES ${SHARK_PUBLIC_HEADERS}
	DESTINATION ${PROJECT_INSTALL_INCLUDEDIR}
	COMPONENT "Development"
	EXCLUDE_FROM_ALL
)

install(DIRECTORY include/
	DESTINATION ${PROJECT_INSTALL_INCLUDEDIR}
	COMPONENT "Development"
	EXCLUDE_FROM_ALL
)

# Install icons and other desktop files for Freedesktop.org-compliant desktops.
if(BUILD_wireshark AND QT_FOUND AND NOT APPLE AND (NOT WIN32 OR USE_MSYSTEM))
	install(FILES resources/freedesktop/org.wireshark.Wireshark-mime.xml
		DESTINATION "${CMAKE_INSTALL_DATAROOTDIR}/mime/packages"
		RENAME org.wireshark.Wireshark.xml
	)
	install(FILES resources/freedesktop/org.wireshark.Wireshark.metainfo.xml
		DESTINATION "${CMAKE_INSTALL_DATAROOTDIR}/metainfo"
	)
	if(BUILD_wireshark AND QT_FOUND)
		install(FILES resources/freedesktop/org.wireshark.Wireshark.desktop
			DESTINATION "${CMAKE_INSTALL_DATAROOTDIR}/applications")
	endif()
	foreach(size 16 24 32 48 64 256)
		install(FILES resources/icons/wsicon${size}.png
			DESTINATION "${CMAKE_INSTALL_DATAROOTDIR}/icons/hicolor/${size}x${size}/apps"
			RENAME org.wireshark.Wireshark.png)
		install(FILES resources/icons/WiresharkDoc-${size}.png
			DESTINATION "${CMAKE_INSTALL_DATAROOTDIR}/icons/hicolor/${size}x${size}/mimetypes"
			RENAME org.wireshark.Wireshark-mimetype.png)
	endforeach()
endif()

if(BUILD_stratoshark AND QT_FOUND AND NOT APPLE AND (NOT WIN32 OR USE_MSYSTEM))
	install(FILES resources/freedesktop/org.wireshark.Stratoshark-mime.xml
		DESTINATION "${CMAKE_INSTALL_DATAROOTDIR}/mime/packages"
		RENAME org.wireshark.Stratoshark.xml
	)
	install(FILES resources/freedesktop/org.wireshark.Stratoshark.metainfo.xml
		DESTINATION "${CMAKE_INSTALL_DATAROOTDIR}/metainfo"
	)
	if(BUILD_wireshark AND QT_FOUND)
		install(FILES resources/freedesktop/org.wireshark.Stratoshark.desktop
			DESTINATION "${CMAKE_INSTALL_DATAROOTDIR}/applications")
	endif()
	foreach(size 16 32 48 256)
		install(FILES resources/icons/ssicon${size}.png
			DESTINATION "${CMAKE_INSTALL_DATAROOTDIR}/icons/hicolor/${size}x${size}/apps"
			RENAME org.wireshark.Stratoshark.png)
		install(FILES resources/icons/WiresharkDoc-${size}.png
			DESTINATION "${CMAKE_INSTALL_DATAROOTDIR}/icons/hicolor/${size}x${size}/mimetypes"
			RENAME org.wireshark.Stratoshark-mimetype.png)
	endforeach()
endif()

cmake_path(SET TMP_DST_PATH NORMALIZE "${CMAKE_INSTALL_LIBDIR}/pkgconfig")
install(FILES "${CMAKE_BINARY_DIR}/resources/wireshark.pc"
	DESTINATION ${TMP_DST_PATH}
	COMPONENT "Development"
	EXCLUDE_FROM_ALL
)

if (ENABLE_SEPARATE_PROJECT_NAME)
    # CMake 3.31 and later warn, if normalization changes a path (CMP0177).
    # As we want to normalize without the warning, we do it explicitly.
    cmake_path(SET TMP_DST_PATH NORMALIZE "${CMAKE_INSTALL_DATADIR}/${PROJECT_NAME}")
else()
    set(TMP_DST_PATH "${CMAKE_INSTALL_DATADIR}")
endif()
install(
	DIRECTORY
		${INSTALL_DIRS}
	DESTINATION
		${TMP_DST_PATH}
	FILE_PERMISSIONS
		OWNER_WRITE OWNER_READ
		GROUP_READ
		WORLD_READ
	DIRECTORY_PERMISSIONS
		OWNER_EXECUTE OWNER_WRITE OWNER_READ
		GROUP_EXECUTE GROUP_READ
		WORLD_EXECUTE WORLD_READ
	PATTERN ".git" EXCLUDE
	PATTERN ".svn" EXCLUDE
	PATTERN "Makefile.*" EXCLUDE
	PATTERN ".editorconfig" EXCLUDE
)


if (BUILD_stratoshark)
	cmake_path(SET TMP_DST_PATH NORMALIZE "${CMAKE_INSTALL_DATADIR}/${STRATOSHARK_NAME}")
	install(
		DIRECTORY
			${STRATOSHARK_INSTALL_DIRS}
		DESTINATION
			${TMP_DST_PATH}
		FILE_PERMISSIONS
			OWNER_WRITE OWNER_READ
			GROUP_READ
			WORLD_READ
		DIRECTORY_PERMISSIONS
			OWNER_EXECUTE OWNER_WRITE OWNER_READ
			GROUP_EXECUTE GROUP_READ
			WORLD_EXECUTE WORLD_READ
		PATTERN ".git" EXCLUDE
		PATTERN ".svn" EXCLUDE
		PATTERN "Makefile.*" EXCLUDE
	)
endif()

if(WIN32 AND NOT USE_MSYSTEM)
	# Note: CMake export mechanism misbehaves with a '.' in the
	# path (incorrect relative path computation).
	set(WIRESHARK_INSTALL_CMAKEDIR "cmake")
else()
	if (ENABLE_SEPARATE_PROJECT_NAME)
		set(WIRESHARK_INSTALL_CMAKEDIR "${CMAKE_INSTALL_LIBDIR}/cmake/${PROJECT_NAME}")
	else()
		set(WIRESHARK_INSTALL_CMAKEDIR "${CMAKE_INSTALL_LIBDIR}/cmake")
	endif()
endif()

include(CMakePackageConfigHelpers)

configure_package_config_file(WiresharkConfig.cmake.in
	${CMAKE_BINARY_DIR}/WiresharkConfig.cmake
	INSTALL_DESTINATION ${WIRESHARK_INSTALL_CMAKEDIR}
	PATH_VARS
		CMAKE_INSTALL_LIBDIR
		PROJECT_INSTALL_INCLUDEDIR
		PLUGIN_INSTALL_VERSION_LIBDIR
		EXTCAP_INSTALL_LIBDIR
)

write_basic_package_version_file(
	${CMAKE_BINARY_DIR}/WiresharkConfigVersion.cmake
	COMPATIBILITY AnyNewerVersion
)

install(
	FILES
		${CMAKE_BINARY_DIR}/WiresharkConfig.cmake
		${CMAKE_BINARY_DIR}/WiresharkConfigVersion.cmake
	DESTINATION
		${WIRESHARK_INSTALL_CMAKEDIR}
	COMPONENT
		"Development"
	EXCLUDE_FROM_ALL
)

install(EXPORT WiresharkTargets
	DESTINATION ${WIRESHARK_INSTALL_CMAKEDIR}
	COMPONENT "Development"
	EXCLUDE_FROM_ALL
)

# WiresharkConfig.cmake uses these to create the GLib2:: and GCrypt::
# targets that WiresharkTargets.cmake links to.
install(
	FILES
		${CMAKE_SOURCE_DIR}/cmake/modules/FindGCRYPT.cmake
		${CMAKE_SOURCE_DIR}/cmake/modules/FindGLIB2.cmake
		${CMAKE_SOURCE_DIR}/cmake/modules/FindWSLibrary.cmake
		${CMAKE_SOURCE_DIR}/cmake/modules/FindWSWinLibs.cmake
	DESTINATION
		${WIRESHARK_INSTALL_CMAKEDIR}/modules
	COMPONENT
		"Development"
	EXCLUDE_FROM_ALL
)

# This isn't strictly needed but it makes working around debhelper's
# cleverness a lot easier.
add_custom_target(install-headers
	COMMAND ${CMAKE_COMMAND} -DCOMPONENT=Development -P cmake_install.cmake
)

if (DOXYGEN_EXECUTABLE)
	# API reference
	# We don't have a good way of tracking dependencies, so we simply
	# recreate the whole thing from scratch each time.
	add_custom_target(wsar_html
		COMMAND ${CMAKE_COMMAND} -E remove_directory wsar_html
		COMMAND ${DOXYGEN_EXECUTABLE} doxygen.cfg
	)

	if(WIN32 AND NOT USE_MSYSTEM)
		add_custom_target(wsar_html_perms DEPENDS wsar_html)
	else()
		add_custom_target(wsar_html_perms
			COMMAND find wsar_html
				-type d
				-exec chmod 755 "{}" +
			COMMAND find wsar_html
				-type f
				-exec chmod 644 "{}" +
			DEPENDS wsar_html)
	endif()

	add_custom_target(wsar_html_zip
		COMMAND ${CMAKE_COMMAND} -E tar "cfv" "wsar_html.zip" --format=zip wsar_html
		DEPENDS wsar_html_perms
	)
	set_target_properties(wsar_html wsar_html_perms wsar_html_zip PROPERTIES
		FOLDER "Documentation"
		EXCLUDE_FROM_DEFAULT_BUILD True
	)
endif(DOXYGEN_EXECUTABLE)

add_custom_target(test-programs
	DEPENDS exntest
		fifo_string_cache_test
		oids_test
		reassemble_test
		tvbtest
		wmem_test
		wscbor_test
		wscbor_enc_test
		test_epan
		test_wsutil
		test_wiretap
	COMMENT "Building unit test programs and wrapper"
)
set_target_properties(test-programs PROPERTIES
	FOLDER "Tests"
	EXCLUDE_FROM_DEFAULT_BUILD True
)

# Built only when the Qt UI is (ui/qt is added above).
if(TARGET qt_zoom_scaling_test)
	add_dependencies(test-programs qt_zoom_scaling_test)
endif()

# Add target to enable capturing from the build directory. Requires Linux capabilities
# and running with sudo.
if(TARGET dumpcap AND SETCAP_EXECUTABLE)
	add_custom_target(test-capture
		COMMAND ${SETCAP_EXECUTABLE} cap_net_raw,cap_net_admin+ep $<TARGET_FILE:dumpcap>
	)
endif()

add_custom_target(test
	COMMAND ${CMAKE_COMMAND} -E env PYTHONIOENCODING=UTF-8
		${Python3_EXECUTABLE} -m pytest
		${TEST_EXTRA_ARGS}
	WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
	DEPENDS test-programs
	USES_TERMINAL
)

# Make it possible to run pytest without passing the full path as argument.
if(NOT CMAKE_SOURCE_DIR STREQUAL CMAKE_BINARY_DIR)
	file(READ "${CMAKE_CURRENT_SOURCE_DIR}/pytest.ini" pytest_ini)
	string(REGEX REPLACE "\naddopts = ([^\n]+)"
		"\naddopts = ${CMAKE_CURRENT_SOURCE_DIR}/test \\1"
		pytest_ini "${pytest_ini}")
	file(WRITE "${CMAKE_BINARY_DIR}/pytest.ini" "${pytest_ini}")
endif()

if (GIT_EXECUTABLE)
	# Update AUTHORS file with entries from git shortlog
	add_custom_target(
		gen-authors
		COMMAND ${Python3_EXECUTABLE} tools/generate_authors.py AUTHORS
		WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
	)
else (GIT_EXECUTABLE)
	add_custom_target( gen-authors COMMAND ${CMAKE_COMMAND} -E echo "Git not found." )
endif (GIT_EXECUTABLE)
set_target_properties(gen-authors PROPERTIES FOLDER "Documentation")

if(WIN32 AND NOT USE_MSYSTEM)
	file (TO_NATIVE_PATH "${CMAKE_SOURCE_DIR}/tools/Get-HardenFlags.ps1" _win_harden_flags)
	add_custom_target(hardening-check
		COMMAND ${POWERSHELL_COMMAND} "${_win_harden_flags}" "${_dll_output_dir_win}"
		DEPENDS ${PROGLIST}
		COMMENT "Checking binaries for security features"
	)
	set_target_properties(hardening-check PROPERTIES FOLDER "Tests")
else()
	find_program(HARDENING_CHECK_EXECUTABLE hardening-check
		DOC "Path to the hardening-check utility."
	)
	if(HARDENING_CHECK_EXECUTABLE)
		foreach(_prog ${PROGLIST})
			get_target_property(_prog_dir ${_prog} RUNTIME_OUTPUT_DIRECTORY)
			if(NOT _prog_dir)
				set(_prog_dir "${CMAKE_BINARY_DIR}/run")
			endif()
			set(_prog_paths ${_prog_paths} "${_prog_dir}/${_prog}")
		endforeach()
		add_custom_target(hardening-check
			COMMAND ${HARDENING_CHECK_EXECUTABLE} ${_prog_paths}
			DEPENDS ${PROGLIST}
			COMMENT "Checking binaries for security features"
		)
	endif()
endif()

CHECKAPI(
	NAME
	  main
	SWITCHES
	SOURCES
	  ${WIRESHARK_SRC}
	  ${TSHARK_TAP_SRC}
	  ${EXTCAP_SUPPORT_SRC}
)

find_program(SHELLCHECK_EXECUTABLE shellcheck
	DOC "Path to the shellcheck utility."
)
if(SHELLCHECK_EXECUTABLE)
	add_custom_target(shellcheck)
	set_target_properties(shellcheck PROPERTIES FOLDER "Tests")
	# --external-sources requires 0.4.0 or later.
	# ChmodBPF uses "shellcheck shell=bash". Not sure which version
	# added support for that.
	add_custom_command(TARGET shellcheck POST_BUILD
		COMMAND shellcheck --external-sources
			packaging/appimage/Stratoshark-AppRun.in
			packaging/appimage/Wireshark-AppRun.in
			"packaging/macosx/ChmodBPF/root/Library/Application Support/Wireshark/ChmodBPF/ChmodBPF"
			packaging/macosx/osx-app.sh.in
			packaging/macosx/osx-dmg.sh.in
			packaging/source/git-export-release.sh.in
			tools/os_setup/arch-setup.sh
			tools/os_setup/bsd-setup.sh
			tools/os_setup/debian-setup.sh
			tools/fuzz-test.sh
			tools/gen-bugnote
			tools/os_setup/haiku-setup.sh
			tools/os_setup/macos-setup-brew.sh
			tools/os_setup/mingw-rpm-setup.sh
			tools/os_setup/msys2-setup.sh
			tools/pre-commit
			tools/randpkt-test.sh
			tools/release-update-debian-soversions.sh
			tools/os_setup/rpm-setup.sh
			tools/test-captures.sh
			tools/update-tx
			tools/valgrind-wireshark.sh
		WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
	)
	# Check the setup scripts that require something other than bash.
	add_custom_command(TARGET shellcheck POST_BUILD
		COMMAND shellcheck --shell=dash --external-sources
			tools/os_setup/alpine-setup.sh
		WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
	)
endif()

# uninstall target
configure_file(
	"${CMAKE_CURRENT_SOURCE_DIR}/cmake_uninstall.cmake.in"
	"${CMAKE_CURRENT_BINARY_DIR}/cmake_uninstall.cmake"
	IMMEDIATE @ONLY)

add_custom_target(uninstall
	COMMAND ${CMAKE_COMMAND} -P ${CMAKE_CURRENT_BINARY_DIR}/cmake_uninstall.cmake)

# Break on programmer errors when debugging in Visual Studio
if(MSVC)
	get_property(_targets DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} PROPERTY BUILDSYSTEM_TARGETS)
	foreach(_target ${_targets})
		set_target_properties(${_target} PROPERTIES VS_DEBUGGER_ENVIRONMENT "G_DEBUG=fatal-criticals")
	endforeach()
endif()

# -----------------------------------------------------------------------------
# Packaging (CPack)
# -----------------------------------------------------------------------------
include(ConfigCPack.cmake)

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
