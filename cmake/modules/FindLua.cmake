# Distributed under the OSI-approved BSD 3-Clause License.  See accompanying
# file LICENSE.rst or https://cmake.org/licensing for details.

#[=======================================================================[.rst:
FindLua
-------

Finds the Lua library:

.. code-block:: cmake

  find_package(Lua [<version>] [...])

Lua is a embeddable scripting language.

.. versionadded:: 3.18
  Support for Lua 5.4.

.. versionadded:: 4.3
  Support for Lua 5.5.

When working with Lua, its library headers are intended to be included in
project source code as:

.. code-block:: c

  #include <lua.h>

and not:

.. code-block:: c

  #include <lua/lua.h>

This is because, the location of Lua headers may differ across platforms and may
exist in locations other than ``lua/``.

Result Variables
^^^^^^^^^^^^^^^^

This module defines the following variables:

``Lua_FOUND``
  .. versionadded:: 3.3

  Boolean indicating whether (the requested version of) Lua was found.

``Lua_VERSION``
  .. versionadded:: 4.2

  The version of Lua found.

``Lua_VERSION_MAJOR``
  .. versionadded:: 4.2

  The major version of Lua found.

``Lua_VERSION_MINOR``
  .. versionadded:: 4.2

  The minor version of Lua found.

``Lua_VERSION_PATCH``
  .. versionadded:: 4.2

  The patch version of Lua found.

``LUA_LIBRARIES``
  Libraries needed to link against to use Lua.  This list includes both ``lua``
  and ``lualib`` libraries.

Cache Variables
^^^^^^^^^^^^^^^

The following cache variables may also be set:

``LUA_INCLUDE_DIR``
  The directory containing the Lua header files, such as ``lua.h``,
  ``lualib.h``, and ``lauxlib.h``, needed to use Lua.

Deprecated Variables
^^^^^^^^^^^^^^^^^^^^

The following variables are provided for backward compatibility:

``LUA_FOUND``
  .. deprecated:: 4.2
    Use ``Lua_FOUND``, which has the same value.

  Boolean indicating whether (the requested version of) Lua was found.

``LUA_VERSION_STRING``
  .. deprecated:: 4.2
    Superseded by the ``Lua_VERSION``.

  The version of Lua found.

``LUA_VERSION_MAJOR``
  .. deprecated:: 4.2
    Superseded by the ``Lua_VERSION_MAJOR``.

  The major version of Lua found.

``LUA_VERSION_MINOR``
  .. deprecated:: 4.2
    Superseded by the ``Lua_VERSION_MINOR``.

  The minor version of Lua found.

``LUA_VERSION_PATCH``
  .. deprecated:: 4.2
    Superseded by the ``Lua_VERSION_PATCH``.

  The patch version of Lua found.

Examples
^^^^^^^^

Finding the Lua library and creating an interface :ref:`imported target
<Imported Targets>` that encapsulates its usage requirements for linking to a
project target:

.. code-block:: cmake

  find_package(Lua)

  if(Lua_FOUND AND NOT TARGET Lua::Lua)
    add_library(Lua::Lua INTERFACE IMPORTED)
    set_target_properties(
      Lua::Lua
      PROPERTIES
        INTERFACE_INCLUDE_DIRECTORIES "${LUA_INCLUDE_DIR}"
        INTERFACE_LINK_LIBRARIES "${LUA_LIBRARIES}"
    )
  endif()

  target_link_libraries(project_target PRIVATE Lua::Lua)
#]=======================================================================]

cmake_policy(PUSH)  # Policies apply to functions at definition-time
if(POLICY CMP0140)
	cmake_policy(SET CMP0140 NEW)
endif()
if(POLICY CMP0159)
	cmake_policy(SET CMP0159 NEW)  # file(STRINGS) with REGEX updates CMAKE_MATCH_<n>
endif()

INCLUDE(FindWSWinLibs)
# The DLL and PDB variables used to be cache entries. Remove those so that
# they can't be used if the package isn't found.
foreach(_var LUA_DLL_DIR LUA_DLL LUA_PDB)
  unset(${_var} CACHE)
endforeach()
FindWSWinLibs("lua-5*" "LUA_HINTS")

unset(_lua_include_subdirs)
unset(_lua_library_names)
unset(_lua_append_versions)

# this is a function only to have all the variables inside go away automatically
function(_lua_get_versions)
    set(LUA_VERSIONS5 5.5 5.4 5.3 5.2 5.1 5.0)

    if (Lua_FIND_VERSION_EXACT)
        if (Lua_FIND_VERSION_COUNT GREATER 1)
            set(_lua_append_versions ${Lua_FIND_VERSION_MAJOR}.${Lua_FIND_VERSION_MINOR})
        endif ()
    elseif (Lua_FIND_VERSION)
        # once there is a different major version supported this should become a loop
        if (NOT Lua_FIND_VERSION_MAJOR GREATER 5)
            if (Lua_FIND_VERSION_COUNT EQUAL 1)
                set(_lua_append_versions ${LUA_VERSIONS5})
            else ()
                foreach (subver IN LISTS LUA_VERSIONS5)
                    if (NOT subver VERSION_LESS ${Lua_FIND_VERSION})
                        list(APPEND _lua_append_versions ${subver})
                    endif ()
                endforeach ()
                # New version -> Search for it (heuristic only! Defines in include might have changed)
                if (NOT _lua_append_versions)
                    set(_lua_append_versions ${Lua_FIND_VERSION_MAJOR}.${Lua_FIND_VERSION_MINOR})
                endif()
            endif ()
        endif ()
    else ()
        # once there is a different major version supported this should become a loop
        set(_lua_append_versions ${LUA_VERSIONS5})
    endif ()

    if (LUA_Debug)
        message(STATUS "Considering following Lua versions: ${_lua_append_versions}")
    endif()

    set(_lua_append_versions "${_lua_append_versions}" PARENT_SCOPE)
endfunction()

function(_lua_set_version_vars)
  set(_lua_include_subdirs_raw "lua")

  foreach (ver IN LISTS _lua_append_versions)
    string(REGEX MATCH "^([0-9]+)\\.([0-9]+)$" _ver "${ver}")
    list(APPEND _lua_include_subdirs_raw
        lua${CMAKE_MATCH_1}${CMAKE_MATCH_2}
        lua${CMAKE_MATCH_1}.${CMAKE_MATCH_2}
        lua-${CMAKE_MATCH_1}.${CMAKE_MATCH_2}
        )
  endforeach ()

  # Prepend "include/" to each path directly after the path
  set(_lua_include_subdirs "include")
  foreach (dir IN LISTS _lua_include_subdirs_raw)
    list(APPEND _lua_include_subdirs "${dir}" "include/${dir}")
  endforeach ()

  set(_lua_include_subdirs "${_lua_include_subdirs}" PARENT_SCOPE)
endfunction()

function(_lua_get_header_version)
  unset(Lua_VERSION PARENT_SCOPE)
  set(_hdr_file "${LUA_INCLUDE_DIR}/lua.h")

  if (NOT EXISTS "${_hdr_file}")
    return()
  endif ()

  # At least 5.[012] have different ways to express the version
  # so all of them need to be tested. Lua 5.2 defines LUA_VERSION
  # and LUA_RELEASE as joined by the C preprocessor, so avoid those.
  file(STRINGS "${_hdr_file}" lua_version_strings
       REGEX "^#define[ \t]+LUA_(RELEASE[ \t]+\"Lua [0-9]|VERSION([ \t]+\"Lua [0-9]|_[MR])).*")

  string(REGEX REPLACE ".*;#define[ \t]+LUA_VERSION_MAJOR(_N)?[ \t]+\"?([0-9])\"?[ \t]*;.*" "\\2" Lua_VERSION_MAJOR ";${lua_version_strings};")

  if (Lua_VERSION_MAJOR MATCHES "^[0-9]+$")
    string(REGEX REPLACE ".*;#define[ \t]+LUA_VERSION_MINOR(_N)?[ \t]+\"?([0-9])\"?[ \t]*;.*" "\\2" Lua_VERSION_MINOR ";${lua_version_strings};")
    string(REGEX REPLACE ".*;#define[ \t]+LUA_VERSION_RELEASE(_N)?[ \t]+\"?([0-9])\"?[ \t]*;.*" "\\2" Lua_VERSION_PATCH ";${lua_version_strings};")
    set(Lua_VERSION "${Lua_VERSION_MAJOR}.${Lua_VERSION_MINOR}.${Lua_VERSION_PATCH}")
  else ()
    string(REGEX REPLACE ".*;#define[ \t]+LUA_RELEASE[ \t]+\"Lua ([0-9.]+)\"[ \t]*;.*" "\\1" Lua_VERSION ";${lua_version_strings};")
    if (NOT Lua_VERSION MATCHES "^[0-9.]+$")
      string(REGEX REPLACE ".*;#define[ \t]+LUA_VERSION[ \t]+\"Lua ([0-9.]+)\"[ \t]*;.*" "\\1" Lua_VERSION ";${lua_version_strings};")
    endif ()
    string(REGEX REPLACE "^([0-9]+)\\.[0-9.]*$" "\\1" Lua_VERSION_MAJOR "${Lua_VERSION}")
    string(REGEX REPLACE "^[0-9]+\\.([0-9]+)[0-9.]*$" "\\1" Lua_VERSION_MINOR "${Lua_VERSION}")
    string(REGEX REPLACE "^[0-9]+\\.[0-9]+\\.([0-9]).*" "\\1" Lua_VERSION_PATCH "${Lua_VERSION}")
  endif ()
  foreach (ver IN LISTS _lua_append_versions)
    if (ver STREQUAL "${Lua_VERSION_MAJOR}.${Lua_VERSION_MINOR}")
      set(LUA_VERSION_STRING "${Lua_VERSION}")
      set(LUA_VERSION_MAJOR "${Lua_VERSION_MAJOR}")
      set(LUA_VERSION_MINOR "${Lua_VERSION_MINOR}")
      set(LUA_VERSION_PATCH "${Lua_VERSION_PATCH}")

      set(Lua_VERSION "${Lua_VERSION}" PARENT_SCOPE)
      set(Lua_VERSION_MAJOR "${Lua_VERSION_MAJOR}" PARENT_SCOPE)
      set(Lua_VERSION_MINOR "${Lua_VERSION_MINOR}" PARENT_SCOPE)
      set(Lua_VERSION_PATCH "${Lua_VERSION_PATCH}" PARENT_SCOPE)
      set(LUA_VERSION_STRING "${LUA_VERSION_STRING}" PARENT_SCOPE)
      set(LUA_VERSION_MAJOR "${LUA_VERSION_MAJOR}" PARENT_SCOPE)
      set(LUA_VERSION_MINOR "${LUA_VERSION_MINOR}" PARENT_SCOPE)
      set(LUA_VERSION_PATCH "${LUA_VERSION_PATCH}" PARENT_SCOPE)
      return()
    endif ()
  endforeach ()
endfunction()

function(_lua_find_header)
  _lua_set_version_vars()

  # Initialize as local variable
  set(CMAKE_IGNORE_PATH ${CMAKE_IGNORE_PATH})
  while (TRUE)
    # Find the next header to test. Check each possible subdir in order
    # This prefers e.g. higher versions as they are earlier in the list
    # It is also consistent with previous versions of FindLua
    foreach (subdir IN LISTS _lua_include_subdirs)
      find_path(LUA_INCLUDE_DIR lua.h
        HINTS ${LUA_HINTS} ENV LUA_DIR
        PATH_SUFFIXES ${subdir}
        )
      if (LUA_INCLUDE_DIR)
        break()
      endif()
    endforeach()
    # Did not found header -> Fail
    if (NOT LUA_INCLUDE_DIR)
      return()
    endif()
    _lua_get_header_version()
    # Found accepted version -> Ok
    if (Lua_VERSION)
      if (LUA_Debug)
        message(STATUS "Found suitable version ${Lua_VERSION} in ${LUA_INCLUDE_DIR}/lua.h")
      endif()
      return()
    endif()
    # Found wrong version -> Ignore this path and retry
    if (LUA_Debug)
      message(STATUS "Ignoring unsuitable version in ${LUA_INCLUDE_DIR}")
    endif()
    list(APPEND CMAKE_IGNORE_PATH "${LUA_INCLUDE_DIR}")
    unset(LUA_INCLUDE_DIR CACHE)
    unset(LUA_INCLUDE_DIR)
    unset(LUA_INCLUDE_DIR PARENT_SCOPE)
  endwhile ()
endfunction()

_lua_get_versions()
_lua_find_header()
_lua_get_header_version()
unset(_lua_append_versions)

if (Lua_VERSION)
  set(_lua_library_names
    lua${Lua_VERSION_MAJOR}${Lua_VERSION_MINOR}
    lua${Lua_VERSION_MAJOR}.${Lua_VERSION_MINOR}
    lua-${Lua_VERSION_MAJOR}.${Lua_VERSION_MINOR}
    lua.${Lua_VERSION_MAJOR}.${Lua_VERSION_MINOR}
    )
endif ()

find_library(LUA_LIBRARY
  NAMES ${_lua_library_names} lua
  NAMES_PER_DIR
  HINTS
    ${LUA_HINTS}
    ENV LUA_DIR
  PATH_SUFFIXES lib ${_lua_library_names}
)
unset(_lua_library_names)

if (LUA_LIBRARY)
  # include the math library for Unixes other than macOS
  if (UNIX AND NOT APPLE AND NOT BEOS)
    find_library(LUA_MATH_LIBRARY m)
    mark_as_advanced(LUA_MATH_LIBRARY)
    set(LUA_LIBRARIES "${LUA_LIBRARY};${LUA_MATH_LIBRARY}")

    # include dl library for statically-linked Lua library
    get_filename_component(LUA_LIB_EXT ${LUA_LIBRARY} EXT)
    if(LUA_LIB_EXT STREQUAL CMAKE_STATIC_LIBRARY_SUFFIX)
      list(APPEND LUA_LIBRARIES ${CMAKE_DL_LIBS})
    endif()

  # For Windows and Mac, don't need to explicitly include the math library
  else ()
    set(LUA_LIBRARIES "${LUA_LIBRARY}")
  endif ()
endif ()

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(Lua
                                  REQUIRED_VARS LUA_LIBRARIES LUA_INCLUDE_DIR
                                  VERSION_VAR Lua_VERSION)

mark_as_advanced(LUA_INCLUDE_DIR LUA_LIBRARY)

cmake_policy(POP)

IF(Lua_FOUND)
  SET( LUA_INCLUDE_DIRS ${LUA_INCLUDE_DIR} )
  ws_reset_checks_on_change(Lua "${LUA_INCLUDE_DIR};${LUA_LIBRARIES}"
    LUA_INTEGER_SIZE HAVE_LUA_INTEGER_SIZE LUA_INTEGER_IS_64_BIT
    HAVE_TWO_ARGUMENT_LUA_RESETTHREAD)
  if(NOT DEFINED CACHE{LUA_INTEGER_SIZE})
    cmake_push_check_state()
    set(CMAKE_REQUIRED_INCLUDES ${LUA_INCLUDE_DIR})
    # check_type_size() runs several compiler invocations, which is slow
    # (particularly on Windows). Lua 5.3 and later use a 64-bit integer
    # unless built with LUA_32BITS, so first try a single compile-time
    # assertion for that case and only fall back to check_type_size()
    # if it fails.
    include(CheckCSourceCompiles)
    check_c_source_compiles("
#include <luaconf.h>
typedef char lua_integer_is_64_bit[sizeof(LUA_INTEGER) == 8 ? 1 : -1];
int main(void) { return 0; }
" LUA_INTEGER_IS_64_BIT)
    if(LUA_INTEGER_IS_64_BIT)
      set(LUA_INTEGER_SIZE 8 CACHE INTERNAL "Size of LUA_INTEGER")
    else()
      include(CheckTypeSize)
      set(CMAKE_EXTRA_INCLUDE_FILES "luaconf.h")
      check_type_size(LUA_INTEGER LUA_INTEGER_SIZE)
    endif()
    cmake_pop_check_state()
  endif()

  if (WIN32)
    # Support the non-vcpkg directory structure
    if (EXISTS "${LUA_HINTS}/bin" AND IS_DIRECTORY "${LUA_HINTS}/bin")
      set(LUA_DLL_DIR "${LUA_HINTS}/bin")
    else()
      set(LUA_DLL_DIR "${LUA_HINTS}")
    endif()
    file( GLOB _lua_dll RELATIVE "${LUA_DLL_DIR}"
      "${LUA_DLL_DIR}/lua*.dll"
    )
    set(LUA_DLL ${_lua_dll})
    file( GLOB _lua_pdb RELATIVE "${LUA_DLL_DIR}"
      "${LUA_DLL_DIR}/lua*.pdb"
    )
    set(LUA_PDB ${_lua_pdb})
    list(TRANSFORM LUA_DLL PREPEND "${LUA_DLL_DIR}/" OUTPUT_VARIABLE _lua_dlls)
    ws_add_runtime_dlls(${_lua_dlls})
  endif()
  if(LUA_DLL_DIR MATCHES ".*/lua-.*-unicode-.*")
    # Do we have Lua with Unicode for Windows patches?
    # https://github.com/Lekensteyn/lua-unicode
    # XXX Would be better if it was possible to
    # detect a Lua-unicode build from C and Lua code
    # but upstream rejected patches for that so we do
    # it here.
    set(HAVE_LUA_UNICODE True)
  endif()

  #
  # Lua 5.4.5 broke the Lua API by adding a second argument to
  # lua_resetthread().
  #
  # Fedora, and possibly other Linux distributions, compounded
  # that error by backporting a fix from 5.4.5 that iincluded
  # that API-breaking change, but didn't change LUA_VERSION_RELEASE_NUM,
  # so that checking for LUA_VERSION_RELEASE_NUM == 50404 isn't
  # sufficient to detect the broken version of the API.
  #
  # See the thread starting at
  #
  #   https://lists.wireshark.org/archives/wireshark-dev/202511/msg00031.html
  #
  # So we do it the hard way, by checking whether a program that
  # calls the one-argument version compiles.
  #
  # CMake doesn't appear to support "check whether this C source
  # compiles, but don't bother testing whether it links", which
  # is what we want here - all we care about is whether the
  # two-argument call to lua_resetthread() compiles or fails to
  # compile, not whether the routine is available in the library.
  # This test will fail if the link fails; we are testing with
  # a two-argument call, so that means that, if the link fails
  # for any reason (wrong required libraries, wrong required flags,
  # etc.), we'll treat Lua as having a one-argument lua_resetthread().
  #
  include(CheckCSourceCompiles)
  cmake_push_check_state()
  set(CMAKE_REQUIRED_INCLUDES ${LUA_INCLUDE_DIR})
  set(CMAKE_EXTRA_INCLUDE_FILES "luaconf.h")
  set(CMAKE_REQUIRED_LIBRARIES ${LUA_LIBRARIES})
  check_c_source_compiles(
  "
//
// Undo any definition of _FORTIFY_SOURCE, so that we don't get a
// complaint that we're compiling without optimization.
//
#undef _FORTIFY_SOURCE
#include <lua.h>

int
main(void)
{
    return lua_resetthread(NULL, NULL);
}
" HAVE_TWO_ARGUMENT_LUA_RESETTHREAD)
  cmake_pop_check_state()
ELSE(Lua_FOUND)
  SET( LUA_LIBRARIES )
  SET( LUA_INCLUDE_DIRS )
  SET( LUA_DLL_DIR )
  SET( LUA_DLL )
ENDIF(Lua_FOUND)
