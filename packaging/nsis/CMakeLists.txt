# CMakeLists.txt
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
#

# We should use CPack to generate the NSIS package. Even better,
# we should use CPack to create a .msi using WiX.

set(WIRESHARK_NSIS_GENERATED_FILES
	${CMAKE_CURRENT_BINARY_DIR}/wireshark-config.nsh
	${CMAKE_CURRENT_BINARY_DIR}/wireshark-manifest.nsh
	${CMAKE_CURRENT_BINARY_DIR}/wireshark-profile-manifest.nsh
)
if(NOT SKIP_NSIS_QT_DLLS)
	list(APPEND WIRESHARK_NSIS_GENERATED_FILES ${CMAKE_CURRENT_BINARY_DIR}/wireshark-qt-manifest.nsh)
endif()
if(MINGW)
	list(APPEND WIRESHARK_NSIS_GENERATED_FILES ${CMAKE_CURRENT_BINARY_DIR}/wireshark-dll-manifest.nsh)
endif()
set(WIRESHARK_NSIS_GENERATED_FILES ${WIRESHARK_NSIS_GENERATED_FILES} PARENT_SCOPE)

set(WIRESHARK_NSIS_FILES
	${CMAKE_CURRENT_SOURCE_DIR}/wireshark.nsi
	${CMAKE_CURRENT_SOURCE_DIR}/wireshark-common.nsh
	${CMAKE_CURRENT_SOURCE_DIR}/servicelib.nsh
	${CMAKE_CURRENT_SOURCE_DIR}/NpcapPage.ini
	${CMAKE_CURRENT_SOURCE_DIR}/USBPcapPage.ini
	${WIRESHARK_NSIS_GENERATED_FILES}
	PARENT_SCOPE
)

# The Stratoshark installer is a wrapper for the Stratoshark MSI package.
# See packaging/wix for the contents of the package.
set(STRATOSHARK_NSIS_GENERATED_FILES
	${CMAKE_CURRENT_BINARY_DIR}/stratoshark-config.nsh
)
set(STRATOSHARK_NSIS_GENERATED_FILES ${STRATOSHARK_NSIS_GENERATED_FILES} PARENT_SCOPE)

set(STRATOSHARK_NSIS_FILES
	${CMAKE_CURRENT_SOURCE_DIR}/stratoshark.nsi
	${STRATOSHARK_NSIS_GENERATED_FILES}
	PARENT_SCOPE
)

# Variables required for config.nsh
set(PROGRAM_NAME ${CMAKE_PROJECT_NAME})
file(TO_NATIVE_PATH "${CMAKE_SOURCE_DIR}" TOP_SRC_DIR)
# STAGING_DIR depends on the build configuration so we pass it
# on the command line below.
file(TO_NATIVE_PATH "${CMAKE_BINARY_DIR}/doc" DOC_DIR)
set (MMDBRESOLVE_EXE ${MAXMINDDB_FOUND})

# To do:
# - Sync the various version names between CMake and NSIS.
# - Set CMakeLists.txt version strings in tools/make-version.py
# - Add a VERSION_EXTRA cmake option
set (PRODUCT_VERSION ${PROJECT_MAJOR_VERSION}.${PROJECT_MINOR_VERSION}.${PROJECT_PATCH_VERSION}.${PROJECT_BUILD_VERSION})
set (STRATOSHARK_PRODUCT_VERSION ${STRATOSHARK_MAJOR_VERSION}.${STRATOSHARK_MINOR_VERSION}.${PROJECT_PATCH_VERSION}.${PROJECT_BUILD_VERSION})

if((BUILD_wireshark OR BUILD_stratoshark) AND QT_FOUND)
	set (QT_DIR "\${STAGING_DIR}")
endif()

# Look for the Visual C++ Redistributable packages in the following locations:
# - _PROJECT_LIB_DIR
# - _PROJECT_LIB_DIR/vcredist_MSVCxx
# - %VCINSTALLDIR%
# - %VCINSTALLDIR%/redist/1033 (<= Visual Studio 2015)
# - %VCINSTALLDIR%/Redist/MSVC/* (>= Visual Studio 2017)
# MSVC_VERSION (_MSC_VER) = Visual Studio Version / MSVC Toolset Version
# 1900 = VS2015 14.0        / 14.00
# 1910 = VS2017 15.1, 15.2  / 14.10
# 1911 = VS2017 15.3, 15.4  / 14.11
# 1912 = VS2017 15.5        / 14.12
# 1913 = VS2017 15.6        / 14.13
# 1914 = VS2017 15.7        / 14.14
if(MSVC_VERSION GREATER_EQUAL 1930)
	set(_ws_vcredist_subdir "vcredist_MSVC2022")
elseif(MSVC_VERSION GREATER_EQUAL 1920)
	set(_ws_vcredist_subdir "vcredist_MSVC2019")
	set(_msvs_version 15.0) # Doesn't appear to be set
elseif(MSVC_VERSION GREATER_EQUAL 1910)
	set(_ws_vcredist_subdir "vcredist_MSVC2017")
	set(_msvs_version 15.0)
elseif(MSVC_VERSION GREATER_EQUAL 1900)
	set(_ws_vcredist_subdir "vcredist_MSVC2015")
	set(_ms_vcredist_subdir "redist/1033")
	set(_msvs_version 14.0)
endif()

# Try to find the Redist folder in VCINSTALLDIR which is set by vcvarsall.bat.
# If it is not set, query it within the registry. VS2015 looks for the "VC7" key
# in two locations (four if you count HKCU instead of HKLM). However, VS2017
# does not use "VC7" (it sets a directory relative to vsdevcmd_start.bat). As
# both versions do set "VS7", use that instead.
find_path(VCINSTALLDIR Redist PATHS
	"$ENV{VCINSTALLDIR}"
	"[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\VisualStudio\\SxS\\VS7;${_msvs_version}]\\VC"
	"[HKEY_LOCAL_MACHINE\\SOFTWARE\\WOW6432Node\\Microsoft\\VisualStudio\\SxS\\VS7;${_msvs_version}]\\VC"
	NO_DEFAULT_PATH
)
file(TO_NATIVE_PATH "${VCINSTALLDIR}" VCINSTALLDIR_NATIVE)
message(STATUS "Using VCINSTALLDIR: ${VCINSTALLDIR_NATIVE}")

# Visual Studio Community 2017 version 15.7.5 uses VCRT 14.14.26405, but an
# earlier version used 14.10.25008. Let's just glob for the right value.
if(MSVC_VERSION GREATER_EQUAL 1910 AND VCINSTALLDIR)
	file(GLOB _ms_vcredist_subdir RELATIVE "${VCINSTALLDIR}"
		"${VCINSTALLDIR}/Redist/MSVC/14.*.*")
endif()

find_program(_vcredist
	NAMES
		"vc_redist.${WIRESHARK_TARGET_PLATFORM}.exe" # Visual Studio 2022 and later
		"vcredist_${WIRESHARK_TARGET_PLATFORM}.exe" # Visual Studio 2019 and earlier
	PATHS "${_PROJECT_LIB_DIR}" $ENV{VCToolsRedistDir} "${VCINSTALLDIR}"
	PATH_SUFFIXES ${_ws_vcredist_subdir} ${_ms_vcredist_subdir}
	NO_DEFAULT_PATH
)
if(_vcredist)
	file(TO_NATIVE_PATH "${_vcredist}" _vcredist)
	message(STATUS "Using ${_vcredist} for the NSIS installer.")
	get_filename_component(VCREDIST_DIR ${_vcredist} DIRECTORY)
	get_filename_component(VCREDIST_EXE ${_vcredist} NAME)
endif()

# Get the NSIS File commands for the third party DLLs that an application
# needs, from the DLLs registered with ws_add_runtime_dlls().
function(get_nsis_runtime_dll_files out_var application)
	ws_get_runtime_dll_names(_common _release _debug FOR ${application})
	set(_files)
	foreach(_dll IN LISTS _common)
		string(APPEND _files "File \"\${STAGING_DIR}\\${_dll}\"\n")
	endforeach()
	if(_release OR _debug)
		string(APPEND _files "!ifdef BUNDLE_DEBUG_DLLS\n")
		foreach(_dll IN LISTS _debug)
			string(APPEND _files "File \"\${STAGING_DIR}\\${_dll}\"\n")
		endforeach()
		string(APPEND _files "!else\n")
		foreach(_dll IN LISTS _release)
			string(APPEND _files "File \"\${STAGING_DIR}\\${_dll}\"\n")
		endforeach()
		string(APPEND _files "!endif\n")
	endif()
	set(${out_var} "${_files}" PARENT_SCOPE)
endfunction()

if (BUILD_wireshark)
	# Ideally we would generate this at compile time using a separate cmake
	# module, e.g. cmake/modules/configure_nsis_file.cmake. However we would
	# have to figure out a clean way to pass in the variables above.
	file(READ "${CMAKE_CURRENT_SOURCE_DIR}/wireshark-config.nsh.in" _config_nsh_contents)
	string(CONFIGURE "${_config_nsh_contents}" _config_nsh_contents)
	string(REPLACE "#define" "!define" _config_nsh_contents "${_config_nsh_contents}")
	string(REPLACE "#undef" "!undef" _config_nsh_contents "${_config_nsh_contents}")
	file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/wireshark-config.nsh" "${_config_nsh_contents}")

	# wireshark-manifest.nsh. Can be created at configure time.
	set(_all_manifest "${CMAKE_CURRENT_BINARY_DIR}/wireshark-manifest.nsh")
	set(_all_manifest_contents "# Files required for all sections. Generated by CMake.\n")
	if(USE_REPOSITORY)
		get_nsis_runtime_dll_files(_dll_files wireshark)
		string(APPEND _all_manifest_contents "${_dll_files}")
	else()
		# MinGW-w64, either MSYS2 or cross-compiling. The third-party DLLs
		# are found at build time from the import tables of our binaries
		# by mingw-dlls-to-nsis.py (see ADD_NSIS_PACKAGE_TARGETS below).
		if(USE_MSYSTEM)
			set(MINGW_DLL_DIR "$ENV{MINGW_PREFIX}/bin" PARENT_SCOPE)
		else()
			set(MINGW_SYSROOT "/usr/x86_64-w64-mingw32/sys-root/mingw" CACHE FILEPATH "Path to MinGW system root")
			set(MINGW_DLL_DIR "${MINGW_SYSROOT}/bin" PARENT_SCOPE)
		endif()
		# See the qt.conf comment in the top-level CMakeLists.txt.
		string(APPEND _all_manifest_contents
			"File \"\${STAGING_DIR}\\qt.conf\"\n"
			"!include wireshark-dll-manifest.nsh\n"
		)
	endif()
	file(WRITE "${_all_manifest}" "${_all_manifest_contents}")

	# wireshark-profile-manifest.nsh.
	set(_profile_manifest_contents "# Profile files. Generated by CMake.\n")
	set(_outdir "Oops. This should not be here.")
	foreach(_profile_file ${WIRESHARK_PROFILE_FILES})
		if(${_profile_file} MATCHES "^([^/]+)/.+")
			if (NOT ${_outdir} STREQUAL ${CMAKE_MATCH_1})
				set(_outdir "${CMAKE_MATCH_1}")
				# file and cmake_path use the format of the
				# build system, not target system, so using
				# NATIVE_PATH won't work when cross-compiling.
				# The OutPath is parsed by the installing
				# system.
				set(_profile_manifest_contents "${_profile_manifest_contents}SetOutPath '\$INSTDIR\\profiles\\${_outdir}'\n")
			endif()
			# Using a UN*X style path still works when finding the
			# source file to add when cross-compiling, because that
			# is done on the build system. file(TO_NATIVE_PATH ...)
			# adds an escaping backslash before a space on MinGW,
			# which won't work, but cmake_path(NATIVE_PATH ...)
			# doesn't, so use the latter.
			if (GLOBAL_PROFILE_DATA_DIR)
				cmake_path(CONVERT "${GLOBAL_PROFILE_DATA_DIR}/${_profile_file}" TO_NATIVE_PATH_LIST _native_profile_file)
			else()
				cmake_path(CONVERT "${TOP_SRC_DIR}/resources/share/wireshark/profiles/${_profile_file}" TO_NATIVE_PATH_LIST _native_profile_file)
			endif()
			set(_profile_manifest_contents "${_profile_manifest_contents}File \"${_native_profile_file}\"\n")
		endif()
	endforeach()
	file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/wireshark-profile-manifest.nsh" "${_profile_manifest_contents}")

endif()

if (BUILD_stratoshark)
	# Ideally we would generate this at compile time using a separate cmake
	# module, e.g. cmake/modules/configure_nsis_file.cmake. However we would
	# have to figure out a clean way to pass in the variables above.
	file(READ "${CMAKE_CURRENT_SOURCE_DIR}/stratoshark-config.nsh.in" _config_nsh_contents)
	string(CONFIGURE "${_config_nsh_contents}" _config_nsh_contents)
	string(REPLACE "#define" "!define" _config_nsh_contents "${_config_nsh_contents}")
	string(REPLACE "#undef" "!undef" _config_nsh_contents "${_config_nsh_contents}")
	file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/stratoshark-config.nsh" "${_config_nsh_contents}")
endif()

file(TO_NATIVE_PATH "${DATAFILE_DIR}" _staging_dir)
file(TO_NATIVE_PATH "${WIRESHARK_DATAFILE_DIR}" _wireshark_datafile_dir)
file(TO_NATIVE_PATH "${CMAKE_BINARY_DIR}/packaging/wix/${STRATOSHARK_NAME}-${STRATOSHARK_VERSION}-${WIRESHARK_TARGET_PLATFORM}.msi" _stratoshark_msi_file)
file(TO_NATIVE_PATH "${CMAKE_CURRENT_BINARY_DIR}" _outfile_dir)
file(TO_NATIVE_PATH "${CMAKE_CURRENT_BINARY_DIR}" _nsis_include_dir)

# Variables we can't set via config.nsh.
set(_nsis_options
	-DSTAGING_DIR=${_staging_dir}
	-DWIRESHARK_STAGING_DATAFILE_DIR=${_wireshark_datafile_dir}
	-DOUTFILE_DIR=${_outfile_dir}
	-DNSIS_INCLUDE_DIR=${_nsis_include_dir}
	-V2
)
set(NSIS_OPTIONS ${_nsis_options} PARENT_SCOPE)

# The Stratoshark installer also needs the location of the Stratoshark MSI.
set(STRATOSHARK_NSIS_OPTIONS
	${_nsis_options}
	-DSTRATOSHARK_MSI_FILE=${_stratoshark_msi_file}
	PARENT_SCOPE
)

macro( ADD_NSIS_PACKAGE_TARGETS )
	set (_nsis_source_dir ${CMAKE_SOURCE_DIR}/packaging/nsis )
	set (_nsis_binary_dir ${CMAKE_BINARY_DIR}/packaging/nsis )
	#
	# XXX - if we're not building Wireshark, we can't build the
	# manifest below.  On the other hand, if we're not building
	# Wireshark, we have no need to include Qt in the installer,
	# so it's not clear we need this manifest.
	#
	# This should probably be fixed, so that people can produce
	# command-line-only installer packages.
	if(BUILD_wireshark)
		if(MINGW)
			# wireshark-dll-manifest.nsh, and the DLLs that only Qt needs
			# at the end of wireshark-qt-manifest.nsh. mingw-dlls-to-nsis.py
			# appends to wireshark-qt-manifest.nsh, so both files must be
			# created by the same command.
			set(_mingw_dlls_command
				${Python3_EXECUTABLE} "${_nsis_source_dir}/mingw-dlls-to-nsis.py"
					--bindir "${MINGW_DLL_DIR}"
					--staging-dir "${DATAFILE_DIR}"
					$<$<NOT:$<BOOL:${SKIP_NSIS_QT_DLLS}>>:--qt-manifest=${_nsis_binary_dir}/wireshark-qt-manifest.nsh>
					$<$<BOOL:${CMAKE_CROSSCOMPILING}>:--import-lib-dir=${MINGW_SYSROOT}/lib>
					${_nsis_binary_dir}/wireshark-dll-manifest.nsh
			)
			set(_mingw_dlls_depends
				"${_nsis_source_dir}/mingw-dlls-to-nsis.py"
				$<TARGET_FILE:wireshark>
			)
			if(SKIP_NSIS_QT_DLLS)
				add_custom_command(OUTPUT ${_nsis_binary_dir}/wireshark-dll-manifest.nsh
					COMMAND ${_mingw_dlls_command}
					DEPENDS ${_mingw_dlls_depends}
				)
			endif()
		endif()

		# wireshark-qt-manifest.nsh. Created using Wireshark.exe.
		if(NOT SKIP_NSIS_QT_DLLS)
			if (USE_REPOSITORY)
				add_custom_command(OUTPUT ${_nsis_binary_dir}/wireshark-qt-manifest.nsh
					COMMAND set "PATH=${QT_BIN_PATH};%PATH%"
					COMMAND ${POWERSHELL_COMMAND} "${_nsis_source_dir}/windeployqt-to-nsis.ps1"
						-Executable $<TARGET_FILE:wireshark>
						-FilePath ${_nsis_binary_dir}/wireshark-qt-manifest.nsh
						${WIRESHARK_WINDEPLOYQT_PS1_EXCLUDE_ARGS}
						$<$<CONFIG:Debug>:-DebugConfig>
					DEPENDS
						"${_nsis_source_dir}/windeployqt-to-nsis.ps1"
						$<TARGET_FILE:wireshark>
				)
			elseif(HAVE_MSYSTEM)
				add_custom_command(OUTPUT
						${_nsis_binary_dir}/wireshark-qt-manifest.nsh
						${_nsis_binary_dir}/wireshark-dll-manifest.nsh
					COMMAND ${Python3_EXECUTABLE} "${_nsis_source_dir}/windeployqt-to-nsis.py"
						--executable $<TARGET_FILE:wireshark>
						${WIRESHARK_WINDEPLOYQT_EXCLUDE_ARGS}
						${_nsis_binary_dir}/wireshark-qt-manifest.nsh
						#$<$<CONFIG:Debug>:-DebugConfig>
					COMMAND ${_mingw_dlls_command}
					DEPENDS
						"${_nsis_source_dir}/windeployqt-to-nsis.py"
						${_mingw_dlls_depends}
				)
			elseif(MINGW AND CMAKE_CROSSCOMPILING)
				add_custom_command(OUTPUT
						${_nsis_binary_dir}/wireshark-qt-manifest.nsh
						${_nsis_binary_dir}/wireshark-dll-manifest.nsh
					COMMAND ${Python3_EXECUTABLE} "${_nsis_source_dir}/windeployqt-to-nsis.py"
						--sysroot "${MINGW_SYSROOT}"
						--plugins "${_nsis_source_dir}/mingw64-qt-plugins.txt"
						${WIRESHARK_WINDEPLOYQT_EXCLUDE_ARGS}
						${_nsis_binary_dir}/wireshark-qt-manifest.nsh
						#$<$<CONFIG:Debug>:-DebugConfig>
					COMMAND ${_mingw_dlls_command}
					DEPENDS
						"${_nsis_source_dir}/windeployqt-to-nsis.py"
						"${_nsis_source_dir}/mingw64-qt-plugins.txt"
						${_mingw_dlls_depends}
				)
			else()
				message(FATAL_ERROR "Unknown Qt deployment method")
			endif()
		endif()

		# Build NSIS package dependencies. We build the package in
		# two stages so that wireshark_nsis below doesn't trigger
		# any dependencies that might clobber any signed executables.
		add_custom_target(wireshark_nsis_prep
			DEPENDS
				${WIRESHARK_NSIS_FILES}
				copy_data_files
				user_guide_html
				release_notes_html
		)
		set_target_properties(wireshark_nsis_prep PROPERTIES
			FOLDER "Packaging"
			EXCLUDE_FROM_DEFAULT_BUILD True
		)

		# Make sure required blobs are available
		FetchContent_MakeAvailable(Npcap USBPcap)

		# Dump the installer into
		# ${CMAKE_CURRENT_SOURCE_DIR}/packaging/nsis
		# Note that executables and DLLs *must* be built separately
		add_custom_target(wireshark_nsis
			COMMAND ${MAKENSIS_EXECUTABLE} ${NSIS_OPTIONS}
				$<$<CONFIG:Debug>:-DBUNDLE_DEBUG_DLLS>
				$<$<BOOL:${MSVC}>:-DUSE_VCREDIST>
				wireshark.nsi
			WORKING_DIRECTORY ${_nsis_source_dir}
		)
		set_target_properties(wireshark_nsis PROPERTIES
			FOLDER "Packaging"
			EXCLUDE_FROM_DEFAULT_BUILD True
		)
	endif()

	# The Stratoshark installer wraps the Stratoshark MSI package, so we
	# need WiX.
	if(BUILD_stratoshark AND WIX_EXECUTABLE)
		# Build NSIS package dependencies. We build the package in
		# two stages so that stratoshark_nsis below doesn't trigger
		# any dependencies that might clobber any signed executables.
		add_custom_target(stratoshark_nsis_prep
			DEPENDS
				${STRATOSHARK_NSIS_FILES}
				copy_data_files
		)
		# These targets are defined in packaging/wix.
		add_dependencies(stratoshark_nsis_prep stratoshark_wix_prep)
		set_target_properties(stratoshark_nsis_prep PROPERTIES
			FOLDER "Packaging"
			EXCLUDE_FROM_DEFAULT_BUILD True
		)

		# Dump the installer into
		# ${CMAKE_CURRENT_SOURCE_DIR}/packaging/nsis
		# Note that executables, DLLs, and the Stratoshark MSI (the
		# stratoshark_wix target) *must* be built separately. We don't
		# depend on stratoshark_wix so that we don't clobber a signed MSI.
		add_custom_target(stratoshark_nsis
			COMMAND ${MAKENSIS_EXECUTABLE} ${STRATOSHARK_NSIS_OPTIONS}
				$<$<CONFIG:Debug>:-DBUNDLE_DEBUG_DLLS>
				stratoshark.nsi
			WORKING_DIRECTORY ${_nsis_source_dir}
		)
		set_target_properties(stratoshark_nsis PROPERTIES
			FOLDER "Packaging"
			EXCLUDE_FROM_DEFAULT_BUILD True
		)
	endif()
endmacro( ADD_NSIS_PACKAGE_TARGETS )

set(CLEAN_FILES
	${DATAFILE_DIR}/uninstall-wireshark.exe
	wireshark-${VERSION}-${WIRESHARK_TARGET_PLATFORM}.exe
	wireshark-config.nsh
	wireshark-manifest.nsh
	wireshark-profile-manifest.nsh
	wireshark-qt-manifest.nsh
	wireshark-dll-manifest.nsh
	stratoshark-${VERSION}-${WIRESHARK_TARGET_PLATFORM}.exe
	stratoshark-config.nsh
)
