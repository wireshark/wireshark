/*
 * wslua.h
 *
 * Wireshark's interface to the Lua Programming Language
 *
 * (c) 2006, Luis E. Garcia Ontanon <luis@ontanon.org>
 * (c) 2007, Tamas Regos <tamas.regos@ericsson.com>
 * (c) 2008, Balint Reczey <balint.reczey@ericsson.com>
 * (c) 2025, Bartis Csaba <bracsek@bracsek.eu>
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef _PACKET_LUA_H
#define _PACKET_LUA_H

#include <glib.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <lua.h>
#include <lualib.h>
#include <lauxlib.h>

#include <ws_log_defs.h>

#include <wiretap/wtap.h>

#include <wsutil/report_message.h>
#include <wsutil/nstime.h>
#include <wsutil/ws_assert.h>
#include <wsutil/wslog.h>

#include <epan/packet.h>
#include <epan/strutil.h>
#include <epan/to_str.h>
#include <epan/uat-int.h>
#include <epan/uat.h>
#include <epan/prefs.h>
#include <epan/prefs-int.h>
#include <epan/proto.h>
#include <epan/epan_dissect.h>
#include <epan/tap.h>
#include <epan/column-utils.h>
#include <wsutil/filesystem.h>
#include <wsutil/wsgcrypt.h>
#include <epan/funnel.h>
#include <epan/tvbparse.h>
#include <epan/epan.h>
#include <epan/expert.h>
#include <epan/exceptions.h>
#include <epan/show_exception.h>
#include <epan/conversation.h>

#include <epan/wslua/declare_wslua.h>

/** @file
 * @ingroup wslua_group
 */

#define WSLUA_INIT_ROUTINES "init_routines"
#define WSLUA_PREFS_CHANGED "prefs_changed"

#ifdef HAVE_LUA_UNICODE
    #define ABOUT_LUA_RELEASE LUA_RELEASE" (UfW patched)"
#else /* HAVE_LUA_UNICODE */
    #define ABOUT_LUA_RELEASE LUA_RELEASE
#endif /* HAVE_LUA_UNICODE */

/* type conversion macros - lua_Number is a double, so casting isn't kosher; and
   using Lua's already-available lua_tointeger() and luaL_checkinteger() might be
   different on different machines; so use these instead please!

   It can be important to choose the correct version of signed or unsigned
   conversion macros; don't assume that you can freely convert to the signed
   or unsigned integer of the same size later:

   On 32-bit Windows x86, Lua 5.2 and earlier must use lua_tounsigned() and
   luaL_checkunsigned() due to the use of float to integer inlined assembly.
   (#18367)
   On ARM, casting from a negative floating point number to an unsigned integer
   type doesn't perform wraparound conversion in the same way as casting from
   float to the same size signed integer then to unsigned does, unlike x86[-64].
   (Commit 15392c324d5eaefcaa298cdee09cd5b40b12e09c)

   On Lua 5.3 and later, numbers are stored as a kind of union between
   Lua_Number and Lua_Integer. On 5.2 and earlier. all numbers are stored
   as Lua_Number internally.

   Be careful about using the 64-bit functions, as they convert from double
   and lose precision at high values. See wslua_int64.c and the types there.
   TODO: Check if Lua_Integer is 64 bit on Lua 5.3 and later.
*/
#define wslua_toint(L,i)       (int)             ( lua_tointeger(L,i) )
#define wslua_toint32(L,i)     (int32_t)         ( lua_tointeger(L,i) )
#define wslua_toint64(L,i)     (int64_t)         ( lua_tonumber(L,i) )
#define wslua_touint64(L,i)    (uint64_t)        ( lua_tonumber(L,i) )

#define wslua_checkint(L,i)    (int)             ( luaL_checkinteger(L,i) )
#define wslua_checkint32(L,i)  (int32_t)         ( luaL_checkinteger(L,i) )
#define wslua_checkint64(L,i)  (int64_t)         ( luaL_checknumber(L,i) )
#define wslua_checkuint64(L,i) (uint64_t)        ( luaL_checknumber(L,i) )

#define wslua_optint(L,i,d)    (int)             ( luaL_optinteger(L,i,d) )
#define wslua_optint32(L,i,d)  (int32_t)         ( luaL_optinteger(L,i,d) )
#define wslua_optint64(L,i,d)  (int64_t)         ( luaL_optnumber(L,i,d) )
#define wslua_optuint64(L,i,d) (uint64_t)        ( luaL_optnumber(L,i,d) )

/**
 * On Lua 5.3 and later, the unsigned conversions may not be defined
 * (depending on a compatibility define), and they're just casts if they
 * are.
 */
#if LUA_VERSION_NUM < 503
#define wslua_touint(L,i)      (unsigned)        ( lua_tounsigned(L,i) )
#define wslua_touint32(L,i)    (uint32_t)        ( lua_tounsigned(L,i) )
#define wslua_checkuint(L,i)   (unsigned)        ( luaL_checkunsigned(L,i) )
#define wslua_checkuint32(L,i) (uint32_t)        ( luaL_checkunsigned(L,i) )
#define wslua_optuint(L,i,d)   (unsigned)        ( luaL_optunsigned(L,i,d) )
#define wslua_optuint32(L,i,d) (uint32_t)        ( luaL_optunsigned(L,i,d) )
#else
#define wslua_touint(L,i)      (unsigned)        ( lua_tointeger(L,i) )
#define wslua_touint32(L,i)    (uint32_t)        ( lua_tointeger(L,i) )
#define wslua_checkuint(L,i)   (unsigned)        ( luaL_checkinteger(L,i) )
#define wslua_checkuint32(L,i) (uint32_t)        ( luaL_checkinteger(L,i) )
#define wslua_optuint(L,i,d)   (unsigned)        ( luaL_optinteger(L,i,d) )
#define wslua_optuint32(L,i,d) (uint32_t)        ( luaL_optinteger(L,i,d) )
#endif

/**
 * @brief Wraps a tvbuff_t with expiry tracking for use in the Lua scripting environment.
 */
struct _wslua_tvb {
    tvbuff_t* ws_tvb;     /**< The underlying tvbuff exposed to Lua. */
    uint64_t  generation; /**< The wslua_packet_generation in which this was created; see WSLUA_EXPIRED(). */
};

/**
 * @brief Wraps a packet_info pointer with expiry tracking for use in the Lua scripting environment.
 */
struct _wslua_pinfo {
    packet_info* ws_pinfo;   /**< The underlying packet_info exposed to Lua. */
    uint64_t     generation; /**< The wslua_packet_generation in which this was created; see WSLUA_EXPIRED(). */
};


/**
 * @brief Represents a sub-range of a Lua tvbuff, defined by an offset and length within the parent tvb.
 */
struct _wslua_tvbrange {
    struct _wslua_tvb  tvb;    /**< The range's own wrapper of the parent tvbuff, private to this range. */
    unsigned           offset; /**< Byte offset within the parent tvbuff at which this range begins. */
    unsigned           len;    /**< Length in bytes of this range within the parent tvbuff. */
};

/**
 * @brief Wraps a funnel text window for use in the Lua scripting environment, tracking whether it is closed and its close callback state.
 */
struct _wslua_tw {
    funnel_text_window_t* ws_tw;        /**< The underlying funnel text window exposed to Lua, or NULL once it is closed. */
    bool                  closed;       /**< True if the text window has been closed and is no longer valid. */
    void*                 close_cb_data; /**< User-supplied data passed to the close callback when the window is closed. */
    char*                 title;        /**< Title string of the text window. */
};

/**
 * @brief Describes a protocol header field registered from a Lua dissector script.
 */
typedef struct _wslua_field_t {
    int         hfid;             /**< Header field ID assigned during registration; -1 until registered. */
    int         ett;              /**< ett index for the subtree associated with this field; -1 until registered. */
    char*       name;             /**< Full human-readable name of the field (e.g. "Source Port"). */
    char*       abbrev;           /**< Abbreviated dotted name used in display filters (e.g. "tcp.srcport"). */
    char*       blob;             /**< Optional description string shown in the field's tooltip. */
    enum ftenum type;             /**< Field type (FT_UINT32, FT_STRING, etc.) determining how the value is decoded. */
    unsigned    base;             /**< Display base (BASE_DEC, BASE_HEX, etc.) used when rendering the field value. */
    const void* vs;               /**< Optional value_string or range_string table for translating numeric values to labels. */
    int         valuestring_ref;  /**< Lua registry reference to the value string table, or LUA_NOREF if unused. */
    uint64_t    mask;             /**< Bitmask applied to extract this field's value from its parent field. */
} wslua_field_t;

/**
 * @brief Describes an expert info field registered from a Lua dissector script.
 */
typedef struct _wslua_expert_field_t {
    expert_field ids;        /**< Expert field handle pair (ei and hf indices) assigned during registration. */
    const char*  abbrev;     /**< Abbreviated dotted name identifying this expert item (e.g. "proto.expert.name"). */
    const char*  text;       /**< Default summary text describing the expert condition. */
    int          group;      /**< Expert group category (PI_CHECKSUM, PI_SEQUENCE, etc.). */
    int          severity;   /**< Severity level of the expert item (PI_CHAT, PI_NOTE, PI_WARN, PI_ERROR). */
} wslua_expert_field_t;

/**
 * @brief Represents a single Wireshark preference registered from a Lua dissector script.
 */
typedef struct _wslua_pref_t {
    char*        name;  /**< Internal name of the preference used for storage and lookup. */
    char*        label; /**< Human-readable label displayed in the preferences dialog. */
    char*        desc;  /**< Description of the preference shown as a tooltip or help text. */
    pref_type_e  type;  /**< Type of the preference (PREF_BOOL, PREF_UINT, PREF_STRING, etc.). */

    /** Current value of the preference, interpreted according to type. */
    union {
        bool     b; /**< Value for PREF_BOOL preferences. */
        unsigned u; /**< Value for PREF_UINT preferences. */
        char*    s; /**< Value for PREF_STRING preferences. */
        int      e; /**< Value for PREF_ENUM preferences (index into enumvals). */
        range_t* r; /**< Value for PREF_RANGE preferences. */
        void*    p; /**< Value for PREF_STATIC_TEXT or other opaque preferences. */
    } value;

    /** Display and metadata for the preference, interpreted according to type. */
    union {
        uint32_t max_value; /**< Maximum allowed value for PREF_UINT range preferences. */

        /** Metadata for PREF_ENUM preferences. */
        struct {
            const enum_val_t* enumvals;    /**< NULL-terminated array of name/value pairs for the enumeration. */
            bool              radio_buttons; /**< True to display as radio buttons; false to display as a combo box. */
        } enum_info;

        /** Metadata for PREF_UAT preferences. */
        struct {
            uat_field_t* uat_field_list; /**< Array of field descriptors defining the columns of the UAT. */
        } uat_field_list_info;

        char* default_s; /**< Default string value for PREF_STRING preferences. */
    } info;

    struct _wslua_pref_t*  next;  /**< Pointer to the next preference in this protocol's linked list of preferences. */
    struct _wslua_proto_t* proto; /**< Back-pointer to the Lua proto that owns this preference. */
    int                    ref;   /**< Lua registry reference used to deregister this preference when the proto is removed. */
} wslua_pref_t;

/**
 * @brief Represents a Wireshark protocol registered from a Lua dissector script.
 */
typedef struct _wslua_proto_t {
    char*             name;                  /**< Mixed-case protocol name used for display (e.g. "MyProto"). */
    char*             loname;                /**< Lowercase version of the protocol name used for filter abbreviations. */
    char*             desc;                  /**< Human-readable description of the protocol shown in the protocol list. */
    int               hfid;                  /**< Header field ID for the top-level protocol item added to the tree. */
    int               ett;                   /**< ett index for the protocol's top-level subtree. */
    wslua_pref_t      prefs;                 /**< Linked list of preferences registered by this protocol. */
    int               fields;                /**< Lua registry reference to the table of registered ProtoFields. */
    int               expert_info_table_ref; /**< Lua registry reference to the table of registered ProtoExperts. */
    expert_module_t*  expert_module;         /**< Expert info module registered for this protocol. */
    module_t*         prefs_module;          /**< Preferences module registered for this protocol. */
    dissector_handle_t handle;               /**< Dissector handle registered for this protocol. */
    GArray*           hfa;                   /**< Array of hf_register_info entries for bulk header field registration. */
    GArray*           etta;                  /**< Array of ett index pointers for bulk subtree registration. */
    GArray*           eia;                   /**< Array of ei_register_info entries for bulk expert info registration. */
    bool              is_postdissector;      /**< True if this protocol is registered as a post-dissector. */
    bool              expired;              /**< True if this protocol object has been deregistered and is no longer valid. */
} wslua_proto_t;

/**
 * @brief Associates a conversation with a Lua registry reference holding per-conversation dissector data.
 */
typedef struct _wslua_conv_data_t {
    conversation_t* conv;     /**< The conversation this data is associated with. */
    int             data_ref; /**< Lua registry reference to the dissector-supplied data table for this conversation. */
    uint64_t        state_generation; /**< The wslua_state_generation of the Lua state that holds data_ref. */
} wslua_conv_data_t;

/**
 * @brief Represents a Lua DissectorTable, which may back either a standard dissector_table_t or a heuristic dissector list.
 */
struct _wslua_distbl_t {
    dissector_table_t      table;     /**< The underlying dissector table, or NULL if this is a heuristic list. */
    heur_dissector_list_t  heur_list; /**< The underlying heuristic dissector list, or NULL if this is a standard table. */
    const char*            name;      /**< Internal name used to look up and register the dissector table. */
    const char*            ui_name;   /**< Human-readable name shown in the Decode As and heuristics dialogs. */
    bool                   created;   /**< True if this table was created by Lua and should be deregistered on cleanup. */
    bool                   expired;   /**< True if this table has been deregistered and is no longer valid. */
};

/**
 * @brief Wraps a single column within a column_info for access from the Lua scripting environment.
 */
struct _wslua_col_info {
    column_info* cinfo;      /**< The column_info this object references. */
    int          col;        /**< Zero-based index of the specific column within cinfo. */
    uint64_t     generation; /**< The wslua_packet_generation in which this was created; see WSLUA_EXPIRED(). */
};

/**
 * @brief Wraps a column_info for bulk column access from the Lua scripting environment.
 */
struct _wslua_cols {
    column_info* cinfo;      /**< The column_info providing access to all columns for the current packet. */
    uint64_t     generation; /**< The wslua_packet_generation in which this was created; see WSLUA_EXPIRED(). */
};

/**
 * @brief Wraps a GHashTable for use as a Lua private data table, tracking expiry.
 */
struct _wslua_private_table {
    GHashTable* table;      /**< The underlying hash table storing key-value pairs for the private data. */
    uint64_t    generation; /**< The wslua_packet_generation in which this was created; see WSLUA_EXPIRED(). */
};

/**
 * @brief Wraps a conversation_t, which is allocated in file scope, tracking expiry.
 */
struct _wslua_conversation {
    conversation_t* conv;       /**< The underlying conversation. */
    uint64_t        generation; /**< The wslua_file_generation in which this was created; see WSLUA_FILE_EXPIRED(). */
};

/**
 * @brief Wraps a proto_item and its associated proto_tree for manipulation from the Lua scripting environment.
 */
struct _wslua_treeitem {
    proto_item* item;       /**< The protocol tree item this object represents. */
    proto_tree* tree;       /**< The protocol subtree rooted at this item, used to add child items. */
    uint64_t    generation; /**< The wslua_packet_generation in which this was created; see WSLUA_EXPIRED(). */
};

/**
 * @brief Tracks a registered header field and its associated info for internal use by the Lua field registration system.
 */
struct _wslua_header_field_info {
    char*              name; /**< The abbreviated dotted name of the registered header field. */
    header_field_info* hfi;  /**< Pointer to the registered header_field_info for this field. */
};

/**
 * @brief Wraps a field_info for access from the Lua scripting environment, tracking validity.
 */
struct _wslua_field_info {
    field_info* ws_fi;      /**< The underlying field_info containing the matched field's value and position. */
    uint64_t    generation; /**< The wslua_packet_generation in which this was created; see WSLUA_EXPIRED(). */
};

/**
 * @brief Stores Lua function references to prevent garbage collection for functions used by tcp_dissect_pdus().
 */
struct _wslua_func_saver {
    lua_State* state;        /**< The Lua state in which the function references are registered. */
    int        get_len_ref;  /**< Lua registry reference to the function that returns the PDU length. */
    int        dissect_ref;  /**< Lua registry reference to the function that dissects the PDU. */
};

/**
 * @brief Callback type for extracting tap data from a C tap structure into a Lua state.
 * @param L    The Lua state into which the tap data should be pushed.
 * @param data Pointer to the tap-specific data structure to extract.
 */
typedef void (*tap_extractor_t)(lua_State* L, const void* data);

/**
 * @brief Represents a Lua tap listener, binding a tap name and filter to Lua callback functions.
 */
struct _wslua_tap {
    char*           name;       /**< Name of the tap this listener is registered on. */
    char*           filter;     /**< Optional display filter string restricting which packets trigger this tap. */
    tap_extractor_t extractor;  /**< Callback that extracts tap-specific data into the Lua state before invoking callbacks. */
    lua_State*      L;          /**< The Lua state in which the tap callback functions are registered. */
    int             packet_ref; /**< Lua registry reference to the per-packet callback function. */
    int             draw_ref;   /**< Lua registry reference to the draw/update callback function. */
    int             reset_ref;  /**< Lua registry reference to the reset callback function. */
    bool            all_fields; /**< True if all header fields should be made available during the tap callback. */
};

/**
 * @brief Wraps a wtap file handle or wtap_dumper for read/write access from the Lua scripting environment.
 *
 * During read operations, file is set and wdh is NULL.
 * During write operations, wdh is set and file is derived from it.
 */
struct _wslua_file {
    FILE_T       file;    /**< The wtap FILE_T handle used during read operations; invalid during write operations. */
    wtap_dumper* wdh;     /**< The wtap_dumper used during write operations; NULL during read operations. */
    uint64_t     generation; /**< The wslua_filehandler_generation in which this was created; see WSLUA_FILEHANDLER_EXPIRED(). */
};

/**
 * @brief Wraps capture file metadata for access from the Lua scripting environment.
 *
 * During read operations, wth is set and wdh is NULL.
 * During write operations, wdh is set and wth is NULL.
 */
struct _wslua_captureinfo {
    wtap*        wth;     /**< The wtap read handle providing access to capture file metadata; NULL during write operations. */
    wtap_dumper* wdh;     /**< The wtap_dumper providing access to output file metadata; NULL during read operations. */
    uint64_t     generation; /**< The wslua_filehandler_generation in which this was created; see WSLUA_FILEHANDLER_EXPIRED(). */
};

/**
 * @brief Wraps a wtap_rec for access from the Lua scripting environment, tracking validity.
 */
struct _wslua_rec {
    wtap_rec* rec;     /**< The mutable wtap record containing per-packet metadata for the current packet. */
    uint64_t  generation; /**< The wslua_filehandler_generation in which this was created; see WSLUA_FILEHANDLER_EXPIRED(). */
};

/**
 * @brief Wraps a read-only wtap_rec and its associated raw packet data for access from the Lua scripting environment.
 */
struct _wslua_const_rec {
    const wtap_rec*  rec;     /**< The read-only wtap record containing per-packet metadata. */
    const uint8_t*   pd;      /**< Pointer to the raw packet data bytes accompanying the record. */
    uint64_t         generation; /**< The wslua_filehandler_generation in which this was created; see WSLUA_FILEHANDLER_EXPIRED(). */
};

/**
 * @brief Describes a Lua-registered file format handler for reading and/or writing capture files.
 */
struct _wslua_filehandler {
    struct file_type_subtype_info finfo;             /**< File type metadata (description, extensions, etc.) registered with the wtap layer. */
    bool   is_reader;                                /**< True if this handler supports reading capture files. */
    bool   is_writer;                                /**< True if this handler supports writing capture files. */
    char*  internal_description;                     /**< Internal description string; redundant with finfo.description but retained for compatibility. */
    char*  type;                                     /**< Short type identifier string for this file format. */
    char*  extensions;                               /**< Comma-separated list of file extensions associated with this format. */
    lua_State* L;                                    /**< The Lua state in which the handler callbacks are registered. */
    int    read_open_ref;                            /**< Lua registry reference to the read-open callback, or LUA_NOREF. */
    int    read_ref;                                 /**< Lua registry reference to the sequential read callback, or LUA_NOREF. */
    int    seek_read_ref;                            /**< Lua registry reference to the seek-read callback, or LUA_NOREF. */
    int    read_close_ref;                           /**< Lua registry reference to the read-close callback, or LUA_NOREF. */
    int    seq_read_close_ref;                       /**< Lua registry reference to the sequential read-close callback, or LUA_NOREF. */
    int    can_write_encap_ref;                      /**< Lua registry reference to the can-write-encapsulation callback, or LUA_NOREF. */
    int    write_open_ref;                           /**< Lua registry reference to the write-open callback, or LUA_NOREF. */
    int    write_ref;                                /**< Lua registry reference to the per-record write callback, or LUA_NOREF. */
    int    write_close_ref;                          /**< Lua registry reference to the write-close callback, or LUA_NOREF. */
    int    file_type;                                /**< Numeric file type/subtype index assigned at registration time. */
    bool   registered;                               /**< True if this handler has been successfully registered with the wtap layer. */
    bool   removed;                                  /**< True if this handler was unregistered during a Lua plugin reload. */
};

/**
 * @brief Wraps a GDir iterator with extension filtering and path tracking for directory traversal from Lua.
 */
struct _wslua_dir {
    GDir* dir;  /**< The open GLib directory handle being iterated. */
    char* ext;  /**< Optional file extension filter (without leading dot); NULL to return all entries. */
    char* path; /**< The filesystem path of the directory being iterated. */
};

/**
 * @brief Wraps a GUI progress dialog for control from the Lua scripting environment.
 */
struct _wslua_progdlg {
    struct progdlg* pw;      /**< The underlying GUI progress dialog handle. */
    char*           title;   /**< Title string displayed in the progress dialog window. */
    char*           task;    /**< Description of the current task shown in the progress dialog. */
    bool            stopped; /**< True if the user has requested that the operation be stopped or cancelled. */
};

/**
 * @brief Maps a tap name to its Lua data extractor callback for use in the tappable protocol registry.
 */
typedef struct {
    const char*     name;      /**< Name of the tap as registered with the tap framework. */
    tap_extractor_t extractor; /**< Callback that extracts tap data into the Lua state for this tap type. */
} tappable_t;

/**
 * @brief Maps a field type name string to its ftenum identifier for use in Lua field type lookups.
 */
typedef struct {
    const char*  str; /**< String representation of the field type (e.g. "FT_UINT32"). */
    enum ftenum  id;  /**< The corresponding ftenum value for this field type. */
} wslua_ft_types_t;

/**
 * @brief Maps a conversation type name string to its conversation_type identifier for use in Lua conversation lookups.
 */
typedef struct {
    const char*       str; /**< String representation of the conversation type (e.g. "CT_UDP"). */
    conversation_type id;  /**< The corresponding conversation_type value for this conversation type. */
} wslua_conv_types_t;

typedef wslua_pref_t* Pref;
typedef wslua_pref_t* Prefs;
typedef struct _wslua_field_t* ProtoField;
typedef struct _wslua_expert_field_t* ProtoExpert;
typedef struct _wslua_proto_t* Proto;
typedef struct _wslua_distbl_t* DissectorTable;
typedef dissector_handle_t Dissector;
typedef GByteArray* ByteArray;
typedef gcry_cipher_hd_t* GcryptCipher;
typedef struct _wslua_tvb* Tvb;
typedef struct _wslua_tvbrange* TvbRange;
typedef struct _wslua_col_info* Column;
typedef struct _wslua_cols* Columns;
typedef struct _wslua_pinfo* Pinfo;
typedef struct _wslua_treeitem* TreeItem;
typedef address* Address;
typedef nstime_t* NSTime;
typedef int64_t Int64;
typedef uint64_t UInt64;
typedef struct _wslua_header_field_info* Field;
typedef struct _wslua_field_info* FieldInfo;
typedef struct _wslua_tap* Listener;
typedef struct _wslua_tw* TextWindow;
typedef struct _wslua_progdlg* ProgDlg;
typedef struct _wslua_file* File;
typedef struct _wslua_captureinfo* CaptureInfo;
typedef struct _wslua_captureinfo* CaptureInfoConst;
typedef struct _wslua_rec* FrameInfo;
typedef struct _wslua_const_rec* FrameInfoConst;
typedef struct _wslua_filehandler* FileHandler;
typedef wtap_dumper* Dumper;
typedef struct lua_pseudo_header* PseudoHeader;
typedef tvbparse_t* Parser;
typedef tvbparse_wanted_t* Rule;
typedef tvbparse_elem_t* Node;
typedef tvbparse_action_t* Shortcut;
typedef struct _wslua_dir* Dir;
typedef struct _wslua_private_table* PrivateTable;
typedef struct _wslua_conversation* Conversation;
typedef char* Struct;

/*
 * toXxx(L,idx) gets a Xxx from an index (Lua Error if fails)
 * checkXxx(L,idx) gets a Xxx from an index after calling check_code (No Lua Error if it fails)
 * pushXxx(L,xxx) pushes an Xxx into the stack
 * isXxx(L,idx) tests whether we have an Xxx at idx
 * shiftXxx(L,idx) removes and returns an Xxx from idx only if it has a type of Xxx, returns NULL otherwise
 * WSLUA_CLASS_DEFINE must be used with a trailing ';'
 * (a dummy typedef is used to be syntactically correct)
 */
#define WSLUA_CLASS_DEFINE(C,check_code) \
    WSLUA_CLASS_DEFINE_BASE(C,check_code,NULL)

#define WSLUA_CLASS_DEFINE_BASE(C,check_code,retval) \
    WSLUA_CLASS_DEFINE_BASE_PUSH(C,check_code,retval,)

/*
 * push_code is run in push##C after the new userdata is created,
 * with the pushed value in v.
 */
#define WSLUA_CLASS_DEFINE_BASE_PUSH(C,check_code,retval,push_code) \
C to##C(lua_State* L, int idx) { \
    C* v = (C*)lua_touserdata (L, idx); \
    if (!v) luaL_error(L, "bad argument %d (%s expected, got %s)", idx, #C, lua_typename(L, lua_type(L, idx))); \
    return v ? *v : retval; \
} \
C check##C(lua_State* L, int idx) { \
    C* p; \
    luaL_checktype(L,idx,LUA_TUSERDATA); \
    p = (C*)luaL_checkudata(L, idx, #C); \
    check_code; \
    return p ? *p : retval; \
} \
C* push##C(lua_State* L, C v) { \
    C* p; \
    luaL_checkstack(L,2,"Unable to grow stack\n"); \
    p = (C*)lua_newuserdata(L,sizeof(C)); *p = v; \
    luaL_getmetatable(L, #C); lua_setmetatable(L, -2); \
    push_code; \
    return p; \
}\
bool is##C(lua_State* L,int i) { \
    void *p; \
    if(!lua_isuserdata(L,i)) return false; \
    p = lua_touserdata(L, i); \
    lua_getfield(L, LUA_REGISTRYINDEX, #C); \
    if (p == NULL || !lua_getmetatable(L, i) || !lua_rawequal(L, -1, -2)) p=NULL; \
    lua_pop(L, 2); \
    return p ? true : false; \
} \
C shift##C(lua_State* L,int i) { \
    C* p; \
    if(!lua_isuserdata(L,i)) return retval; \
    p = (C*)lua_touserdata(L, i); \
    lua_getfield(L, LUA_REGISTRYINDEX, #C); \
    if (p == NULL || !lua_getmetatable(L, i) || !lua_rawequal(L, -1, -2)) p=NULL; \
    lua_pop(L, 2); \
    if (p) { lua_remove(L,i); return *p; }\
    else return retval;\
} \
typedef int dummy##C

/*
 * Classes whose objects are created per packet (Tvb, TvbRange, Pinfo,
 * TreeItem, etc.) are defined with WSLUA_CLASS_DEFINE_INLINE instead.
 * C is a pointer to a struct (or other object type), and that object is
 * stored in the full userdata itself instead of separately allocated.
 * Such classes have no __gc metamethod, so that the Lua garbage collector
 * can free them in a single cycle, and knows their size.
 *
 * Objects that refer to Wireshark structures which are only valid during
 * the dissection of a packet record the wslua_packet_generation in which
 * they were created and are expired once it changes, which is checked
 * with WSLUA_EXPIRED() before each access.
 *
 * toXxx and checkXxx return a pointer into the userdata, which is valid
 * only as long as the userdata is reachable, e.g. on the stack.
 * pushXxx(L,v) copies the object pointed to by v into a new userdata and
 * returns a pointer to the copy.
 * shiftXxx(L,i,buf) copies the object into buf before removing it from
 * the stack (after which it may be collected), and returns buf.
 *
 * WSLUA_CLASS_DEFINE_INLINE_BASE does not define pushXxx, so that a class
 * whose objects have variable size (such as Address) can define its own.
 */
#define WSLUA_CLASS_DEFINE_INLINE_BASE(C,check_code) \
C to##C(lua_State* L, int idx) { \
    C v = (C)lua_touserdata (L, idx); \
    if (!v) luaL_error(L, "bad argument %d (%s expected, got %s)", idx, #C, lua_typename(L, lua_type(L, idx))); \
    return v; \
} \
C check##C(lua_State* L, int idx) { \
    C p; \
    luaL_checktype(L,idx,LUA_TUSERDATA); \
    p = (C)luaL_checkudata(L, idx, #C); \
    check_code; \
    return p; \
} \
bool is##C(lua_State* L,int i) { \
    void *p; \
    if(!lua_isuserdata(L,i)) return false; \
    p = lua_touserdata(L, i); \
    lua_getfield(L, LUA_REGISTRYINDEX, #C); \
    if (p == NULL || !lua_getmetatable(L, i) || !lua_rawequal(L, -1, -2)) p=NULL; \
    lua_pop(L, 2); \
    return p ? true : false; \
} \
C shift##C(lua_State* L,int i,C buf) { \
    C p; \
    if(!lua_isuserdata(L,i)) return NULL; \
    p = (C)lua_touserdata(L, i); \
    lua_getfield(L, LUA_REGISTRYINDEX, #C); \
    if (p == NULL || !lua_getmetatable(L, i) || !lua_rawequal(L, -1, -2)) p=NULL; \
    lua_pop(L, 2); \
    if (p) { *buf = *p; lua_remove(L,i); return buf; }\
    else return NULL;\
} \
typedef int dummy##C

#define WSLUA_CLASS_DEFINE_INLINE(C,check_code) \
C push##C(lua_State* L, C v) { \
    C p; \
    luaL_checkstack(L,2,"Unable to grow stack\n"); \
    p = (C)lua_newuserdata(L,sizeof(*v)); *p = *v; \
    luaL_getmetatable(L, #C); lua_setmetatable(L, -2); \
    return p; \
}\
WSLUA_CLASS_DEFINE_INLINE_BASE(C,check_code)

/**
 * @brief Incremented whenever the Wireshark structures referred to by
 * per-packet Lua objects might be freed, expiring all such objects.
 */
extern uint64_t wslua_packet_generation;

/** True if a per-packet object was created before the last call to wslua_expire_packet_objects(). */
#define WSLUA_EXPIRED(obj) ((obj)->generation != wslua_packet_generation)

/**
 * @brief Expires all existing per-packet Lua objects (Tvb, TvbRange, Pinfo, etc.)
 *
 * Call this when the Wireshark structures they refer to (such as at the
 * end of the dissection of a packet) might no longer be valid.
 */
extern void wslua_expire_packet_objects(void);

/**
 * @brief Incremented whenever wmem_file_scope() is freed, expiring all
 * Lua objects (such as Conversation) that refer to file scoped memory.
 */
extern uint64_t wslua_file_generation;

/** True if an object referring to file scoped memory was created before wmem_file_scope() was last freed. */
#define WSLUA_FILE_EXPIRED(obj) ((obj)->generation != wslua_file_generation)

/**
 * @brief Incremented after each call of a Lua FileHandler routine, expiring
 * the File, CaptureInfo and FrameInfo objects that were passed to it.
 */
extern uint64_t wslua_filehandler_generation;

/** True if a File, CaptureInfo or FrameInfo object was passed to an earlier FileHandler routine call. */
#define WSLUA_FILEHANDLER_EXPIRED(obj) ((obj)->generation != wslua_filehandler_generation)

/**
 * @brief Incremented whenever a new Lua state is created (e.g., when Lua
 * plugins are reloaded), so that references into an earlier, closed state
 * held by Wireshark structures can be recognized and not used.
 */
extern uint64_t wslua_state_generation;

/**
 * @brief Reports memory allocated outside of Lua for a Lua object (such as
 * the contents of a ByteArray) to the garbage collector, which otherwise
 * only counts memory allocated by Lua.
 *
 * @param L The Lua state.
 * @param bytes The number of bytes allocated.
 */
extern void wslua_gc_report_external(lua_State* L, size_t bytes);

/**
 * @brief Defines a single attribute entry in a Lua class attribute dispatch table, binding a field name to its getter and setter.
 */
typedef struct _wslua_attribute_table {
    const char*   fieldname; /**< The name of the attribute as accessed from Lua (e.g. "len", "offset"). */
    lua_CFunction getfunc;   /**< C function invoked when the attribute is read from Lua; NULL if the attribute is write-only. */
    lua_CFunction setfunc;   /**< C function invoked when the attribute is assigned from Lua; NULL if the attribute is read-only. */
} wslua_attribute_table;

/**
 * @brief Registers attributes for a Lua table.
 *
 * This function registers getter and setter functions for fields in a Lua table.
 *
 * @param L The Lua state.
 * @param t A pointer to the attribute table containing field names and their corresponding getter and setter functions.
 * @param is_getter If true, registers only the getter functions; if false, registers both getter and setter functions.
 * @return An integer indicating success or failure of the registration process.
 */
extern int wslua_reg_attributes(lua_State *L, const wslua_attribute_table *t, bool is_getter);

#define WSLUA_TYPEOF_FIELD "__typeof"

#ifdef HAVE_LUA

/* temporary transition macro to reduce duplication in WSLUA_REGISTER_xxx. */
#define WSLUA_REGISTER_GC(C) \
    luaL_getmetatable(L, #C); \
     /* add the '__gc' metamethod with a C-function named Class__gc */ \
    /* this will force ALL wslua classes to have a Class__gc function defined, which is good */ \
    lua_pushcfunction(L, C ## __gc); \
    lua_setfield(L, -2, "__gc"); \
    /* pop the metatable */ \
    lua_pop(L, 1)

#define __WSLUA_REGISTER_META(C, ATTRS) { \
    const wslua_class C ## _class = { \
        .name               = #C, \
        .instance_meta      = C ## _meta, \
        .attrs              = ATTRS \
    }; \
    wslua_register_classinstance_meta(L, &C ## _class); \
}

#define WSLUA_REGISTER_META(C)  { __WSLUA_REGISTER_META(C, NULL) WSLUA_REGISTER_GC(C); }
#define WSLUA_REGISTER_META_WITH_ATTRS(C) \
    { __WSLUA_REGISTER_META(C, C ## _attributes) WSLUA_REGISTER_GC(C); }

#define __WSLUA_REGISTER_CLASS(C, ATTRS) { \
    const wslua_class C ## _class = { \
        .name               = #C, \
        .class_methods      = C ## _methods, \
        .class_meta         = C ## _meta, \
        .instance_methods   = C ## _methods, \
        .instance_meta      = C ## _meta, \
        .attrs              = ATTRS \
    }; \
    wslua_register_class(L, &C ## _class); \
}

#define WSLUA_REGISTER_CLASS(C)  { __WSLUA_REGISTER_CLASS(C, NULL) WSLUA_REGISTER_GC(C); }
#define WSLUA_REGISTER_CLASS_WITH_ATTRS(C) \
    { __WSLUA_REGISTER_CLASS(C, C ## _attributes) WSLUA_REGISTER_GC(C); }

/* For classes without a __gc metamethod, such as those defined with
 * WSLUA_CLASS_DEFINE_INLINE, and other classes whose objects need no
 * finalization and might be created frequently. (Objects whose metatable
 * has a __gc field take an extra garbage collection cycle to be freed.) */
#define WSLUA_REGISTER_META_NOGC(C)  __WSLUA_REGISTER_META(C, NULL)
#define WSLUA_REGISTER_META_WITH_ATTRS_NOGC(C) \
    __WSLUA_REGISTER_META(C, C ## _attributes)
#define WSLUA_REGISTER_CLASS_NOGC(C)  __WSLUA_REGISTER_CLASS(C, NULL)
#define WSLUA_REGISTER_CLASS_WITH_ATTRS_NOGC(C) \
    __WSLUA_REGISTER_CLASS(C, C ## _attributes)

#define WSLUA_INIT(L) \
    luaL_openlibs(L); \
    wslua_register_classes(L); \
    wslua_register_functions(L);

#endif

#define WSLUA_FUNCTION extern int
/* This is for functions intended only to be used in init.lua */
#define WSLUA_INTERNAL_FUNCTION extern int

#define WSLUA_REGISTER_FUNCTION(name)     { lua_pushcfunction(L, wslua_## name); lua_setglobal(L, #name); }

#define WSLUA_REGISTER extern int

#define WSLUA_METHOD static int
#define WSLUA_CONSTRUCTOR static int
#define WSLUA_ATTR_SET static int
#define WSLUA_ATTR_GET static int
#define WSLUA_METAMETHOD static int

#define WSLUA_METHODS static const luaL_Reg
#define WSLUA_META static const luaL_Reg
#define WSLUA_CLASS_FNREG(class,name) { #name, class##_##name }
#define WSLUA_CLASS_FNREG_ALIAS(class,aliasname,name) { #aliasname, class##_##name }
#define WSLUA_CLASS_MTREG(class,name) { "__" #name, class##__##name }

#define WSLUA_ATTRIBUTES static const wslua_attribute_table
/* following are useful macros for the rows in the array created by above */
#define WSLUA_ATTRIBUTE_RWREG(class,name) { #name, class##_get_##name, class##_set_##name }
#define WSLUA_ATTRIBUTE_ROREG(class,name) { #name, class##_get_##name, NULL }
#define WSLUA_ATTRIBUTE_WOREG(class,name) { #name, NULL, class##_set_##name }

/* Body of a __pairs metamethod that hands the generic-for protocol
 * a stateless iterator `C##_pairs_iter`. The iterator must accept
 * (self, prev_key_or_nil) and return the next (key, value) pair or a
 * single nil when done. Use inside a WSLUA_METAMETHOD body so the
 * caller retains control of any doc comments shown in the manual. */
#define WSLUA_STATELESS_PAIRS_BODY(C)                 \
    check##C(L, 1);                                   \
    lua_pushcfunction(L, C##_pairs_iter);             \
    lua_pushvalue(L, 1);                              \
    lua_pushnil(L);                                   \
    return 3

#define WSLUA_ATTRIBUTE_FUNC_SETTER(C,field) \
    static int C##_set_##field (lua_State* L) { \
        C obj = check##C (L,1); \
        if (! lua_isfunction(L,-1) ) \
            return luaL_error(L, "%s's attribute `%s' must be a function", #C , #field ); \
        if (obj->field##_ref != LUA_NOREF) \
            /* there was one registered before, remove it */ \
            luaL_unref(L, LUA_REGISTRYINDEX, obj->field##_ref); \
        obj->field##_ref = luaL_ref(L, LUA_REGISTRYINDEX); \
        return 0; \
    } \
    /* silly little trick so we can add a semicolon after this macro */ \
    typedef void __dummy##C##_set_##field

#define WSLUA_ATTRIBUTE_GET(C,name,block) \
    static int C##_get_##name (lua_State* L) { \
        C obj = check##C (L,1); \
        block \
        return 1; \
    } \
    /* silly little trick so we can add a semicolon after this macro */ \
    typedef void __dummy##C##_get_##name

#define WSLUA_ATTRIBUTE_NAMED_BOOLEAN_GETTER(C,name,member) \
    WSLUA_ATTRIBUTE_GET(C,name,{lua_pushboolean(L, obj->member );})

#define WSLUA_ATTRIBUTE_NAMED_INTEGER_GETTER(C,name,member) \
    WSLUA_ATTRIBUTE_GET(C,name,{lua_pushinteger(L,(lua_Integer)(obj->member));})

#define WSLUA_ATTRIBUTE_INTEGER_GETTER(C,member) \
    WSLUA_ATTRIBUTE_NAMED_INTEGER_GETTER(C,member,member)

#define WSLUA_ATTRIBUTE_BLOCK_NUMBER_GETTER(C,name,block) \
    WSLUA_ATTRIBUTE_GET(C,name,{lua_pushnumber(L,(lua_Number)(block));})

#define WSLUA_ATTRIBUTE_NAMED_STRING_GETTER(C,name,member) \
    WSLUA_ATTRIBUTE_GET(C,name, { \
        lua_pushstring(L,obj->member); /* this pushes nil if obj->member is null */ \
    })

#define WSLUA_ATTRIBUTE_STRING_GETTER(C,member) \
    WSLUA_ATTRIBUTE_NAMED_STRING_GETTER(C,member,member)

#define WSLUA_ATTRIBUTE_NAMED_OPT_BLOCK_STRING_GETTER(C,name,member,option) \
    WSLUA_ATTRIBUTE_GET(C,name, { \
        char* str;  \
        if ((obj->member) && (obj->member->len > 0)) { \
            if (wtap_block_get_string_option_value(g_array_index(obj->member, wtap_block_t, 0), option, &str) == WTAP_OPTTYPE_SUCCESS) { \
                lua_pushstring(L,str); \
            } \
        } \
    })

/*
 * XXX - we need to support Lua programs getting instances of a "multiple
 * allowed" option other than the first option.
 */
#define WSLUA_ATTRIBUTE_NAMED_OPT_BLOCK_NTH_STRING_GETTER(C,name,member,option) \
    WSLUA_ATTRIBUTE_GET(C,name, { \
        char* str;  \
        if ((obj->member) && (obj->member->len > 0)) { \
            if (wtap_block_get_nth_string_option_value(g_array_index(obj->member, wtap_block_t, 0), option, 0, &str) == WTAP_OPTTYPE_SUCCESS) { \
                lua_pushstring(L,str); \
            } \
        } \
    })

#define WSLUA_ATTRIBUTE_SET(C,name,block) \
    static int C##_set_##name (lua_State* L) { \
        C obj = check##C (L,1); \
        block; \
        return 0; \
    } \
    /* silly little trick so we can add a semicolon after this macro */ \
    typedef void __dummy##C##_set_##name

#define WSLUA_ATTRIBUTE_NAMED_BOOLEAN_SETTER(C,name,member) \
    WSLUA_ATTRIBUTE_SET(C,name, { \
        if (! lua_isboolean(L,-1) ) \
            return luaL_error(L, "%s's attribute `%s' must be a boolean", #C , #name ); \
        obj->member = lua_toboolean(L,-1); \
    })

/* to make this integral-safe, we treat it as int32 and then cast
   Note: This will truncate 64-bit integers (but then Lua itself only has doubles */
#define WSLUA_ATTRIBUTE_NAMED_INTEGER_SETTER(C,name,member,cast) \
    WSLUA_ATTRIBUTE_SET(C,name, { \
        if (! lua_isinteger(L,-1) ) \
            return luaL_error(L, "%s's attribute `%s' must be an integer", #C , #name ); \
        obj->member = (cast) wslua_toint32(L,-1); \
    })

#define WSLUA_ATTRIBUTE_INTEGER_SETTER(C,member,cast) \
    WSLUA_ATTRIBUTE_NAMED_INTEGER_SETTER(C,member,member,cast)

#define WSLUA_ATTRIBUTE_NAMED_STRING_SETTER(C,field,member,need_free) \
    static int C##_set_##field (lua_State* L) { \
        C obj = check##C (L,1); \
        char* s = NULL; \
        if (lua_isstring(L,-1) || lua_isnil(L,-1)) { \
            s = g_strdup(lua_tostring(L,-1)); \
        } else { \
            return luaL_error(L, "%s's attribute `%s' must be a string or nil", #C , #field ); \
        } \
        if (obj->member != NULL && need_free) \
            g_free((void*) obj->member); \
        obj->member = s; \
        return 0; \
    } \
    /* silly little trick so we can add a semicolon after this macro */ \
    typedef void __dummy##C##_set_##field

#define WSLUA_ATTRIBUTE_STRING_SETTER(C,field,need_free) \
    WSLUA_ATTRIBUTE_NAMED_STRING_SETTER(C,field,field,need_free)

#define WSLUA_ATTRIBUTE_NAMED_OPT_BLOCK_STRING_SETTER(C,field,member,option) \
    static int C##_set_##field (lua_State* L) { \
        C obj = check##C (L,1); \
        char* s = NULL; \
        if (lua_isstring(L,-1) || lua_isnil(L,-1)) { \
            s = g_strdup(lua_tostring(L,-1)); \
        } else { \
            return luaL_error(L, "%s's attribute `%s' must be a string or nil", #C , #field ); \
        } \
        if ((obj->member) && (obj->member->len > 0)) { \
            wtap_block_set_string_option_value(g_array_index(obj->member, wtap_block_t, 0), option, s, strlen(s)); \
        } \
        g_free(s); \
        return 0; \
    } \
    /* silly little trick so we can add a semicolon after this macro */ \
    typedef void __dummy##C##_set_##field

#define WSLUA_ATTRIBUTE_NAMED_OPT_BLOCK_NTH_STRING_SETTER(C,field,member,option) \
    static int C##_set_##field (lua_State* L) { \
        C obj = check##C (L,1); \
        char* s = NULL; \
        if (lua_isstring(L,-1) || lua_isnil(L,-1)) { \
            s = g_strdup(lua_tostring(L,-1)); \
        } else { \
            return luaL_error(L, "%s's attribute `%s' must be a string or nil", #C , #field ); \
        } \
        if ((obj->member) && (obj->member->len > 0)) { \
            wtap_block_set_nth_string_option_value(g_array_index(obj->member, wtap_block_t, 0), option, 0, s, strlen(s)); \
        } \
        g_free(s); \
        return 0; \
    } \
    /* silly little trick so we can add a semicolon after this macro */ \
    typedef void __dummy##C##_set_##field

#define WSLUA_ERROR(name,error) { luaL_error(L, "%s%s", #name ": ", error); }
#define WSLUA_ARG_ERROR(name,attr,error) { luaL_argerror(L,WSLUA_ARG_ ## name ## _ ## attr, #name  ": " error); }
#define WSLUA_OPTARG_ERROR(name,attr,error) { luaL_argerror(L,WSLUA_OPTARG_##name##_ ##attr, #name  ": " error); }

#define WSLUA_REG_GLOBAL_BOOL(L,n,v) { lua_pushboolean(L,v); lua_setglobal(L,n); }
#define WSLUA_REG_GLOBAL_STRING(L,n,v) { lua_pushstring(L,v); lua_setglobal(L,n); }
#define WSLUA_REG_GLOBAL_INTEGER(L,n,v) { lua_pushinteger(L,v); lua_setglobal(L,n); }

#define WSLUA_RETURN(i) return (i)

#define WSLUA_API extern

/* empty macro arguments trigger ISO C90 warnings, so do this */
#define NOP (void)p

#define FAIL_ON_NULL(s) if (! *p) luaL_argerror(L,idx,"null " s)

#define FAIL_ON_NULL_OR_EXPIRED(s) if (!*p) { \
        luaL_argerror(L,idx,"null " s); \
    } else if ((*p)->expired) { \
        luaL_argerror(L,idx,"expired " s); \
    }

/* For classes defined with WSLUA_CLASS_DEFINE_INLINE */
#define FAIL_ON_EXPIRED(s) if (WSLUA_EXPIRED(p)) luaL_argerror(L,idx,"expired " s)

/* For the File, CaptureInfo and FrameInfo classes */
#define FAIL_ON_FILEHANDLER_EXPIRED(s) if (WSLUA_FILEHANDLER_EXPIRED(p)) luaL_argerror(L,idx,"expired " s)

#define WSLUA_CLASS_DECLARE(C) \
extern C to##C(lua_State* L, int idx); \
extern C check##C(lua_State* L, int idx); \
extern C* push##C(lua_State* L, C v); \
extern int C##_register(lua_State* L); \
extern bool is##C(lua_State* L,int i); \
extern C shift##C(lua_State* L,int i)

#define WSLUA_CLASS_DECLARE_INLINE(C) \
extern C to##C(lua_State* L, int idx); \
extern C check##C(lua_State* L, int idx); \
extern C push##C(lua_State* L, C v); \
extern int C##_register(lua_State* L); \
extern bool is##C(lua_State* L,int i); \
extern C shift##C(lua_State* L,int i,C buf)


/* Throws a Wireshark exception, catchable via normal exceptions.h routines. */
#define THROW_LUA_ERROR(...) \
    THROW_FORMATTED(DissectorError, __VA_ARGS__)

/* Catches any Wireshark exceptions in code and convert it into a Lua error.
 * Normal restrictions for TRY/CATCH apply, in particular, do not return!
 *
 * This means do not call lua[L]_error() inside code, as that longjmps out
 * of the TRY block to the Lua pcall! Use THROW_LUA_ERROR, which is caught
 * and then converted into a Lua error.
 *
 * XXX: We CATCH_ALL here, although there's little point in catching
 * OutOfMemoryError here. (Is CATCH_BOUNDS_AND_DISSECTOR_ERRORS sufficient?)
 * There are some Exceptions that we catch and show but don't want to add
 * the Lua error malformed expert info to the tree: BoundsError,
 * FragmentBoundsError, and ScsiBoundsError (show_exception doesn't consider
 * those malformed). The traceback might (or might not) be useful for those.
 * Putting an extra malformed expert info in the tree in the cases that are
 * malformed seems not so bad, but we might want to reduce that. Perhaps
 * at least we could have a separate LuaError type and not call show_exception
 * for that (we still need to handle some Lua errors that don't use this in
 * dissector_error_handler.)
 */
#define WRAP_NON_LUA_EXCEPTIONS(code) \
{ \
    volatile bool has_error = false; \
    TRY { \
        code \
    } CATCH3(BoundsError, FragmentBoundsError, ScsiBoundsError) { \
        show_exception(lua_tvb, lua_pinfo, lua_tree->tree, EXCEPT_CODE, GET_MESSAGE); \
    } CATCH_ALL { \
        show_exception(lua_tvb, lua_pinfo, lua_tree->tree, EXCEPT_CODE, GET_MESSAGE); \
        lua_pushfstring(L, "%s: %s", __func__, GET_MESSAGE ? GET_MESSAGE : "Malformed packet"); \
        has_error = true; \
    } ENDTRY; \
    if (has_error) { lua_error(L); } \
}


extern packet_info* lua_pinfo;
extern TreeItem lua_tree;
extern tvbuff_t* lua_tvb;
extern bool lua_initialized;
extern int lua_dissectors_table_ref;
extern int lua_heur_dissectors_table_ref;
extern const char* lua_app_env_var_prefix;
extern GPtrArray* lua_outstanding_FuncSavers;

WSLUA_DECLARE_CLASSES()
WSLUA_DECLARE_FUNCTIONS()

/**
 * @brief Retrieves the Lua state associated with Wireshark.
 *
 * This function returns a pointer to the Lua state used by Wireshark for scripting and extensions.
 *
 * @return A pointer to the lua_State structure representing the Lua state.
 */
extern lua_State* wslua_state(void);


/* wslua_internals.c */
/**
 * @brief Type for defining new classes.
 *
 * A new class is defined as a Lua table type. Instances of this class are
 * created through pushXxx which sets the appropriate metatable.
 */
typedef struct _wslua_class {
    const char *name;                   /**< Class name that is exposed to Lua code. */
    const luaL_Reg *class_methods;      /**< Methods for the static class (optional) */
    const luaL_Reg *class_meta;         /**< Metatable for the static class (optional) */
    const luaL_Reg *instance_methods;   /**< Methods for class instances. (optional) */
    const luaL_Reg *instance_meta;      /**< Metatable for class instances (optional) */
    const wslua_attribute_table *attrs; /**< Table of getters/setters for attributes on class instances (optional). */
} wslua_class;

/**
 * @brief Registers a class instance meta table.
 *
 * This function registers a metatable for use by class instances in Lua. It sets up the metatable with methods and attributes defined in the provided class definition.
 *
 * @param L The Lua state.
 * @param cls_def Pointer to the class definition containing the meta and method information.
 */
void wslua_register_classinstance_meta(lua_State *L, const wslua_class *cls_def);

/**
 * @brief Registers a new Lua class in the global table.
 *
 * @param L The Lua state.
 * @param cls_def A pointer to the class definition structure.
 */
void wslua_register_class(lua_State *L, const wslua_class *cls_def);

/**
 * @brief Concatenates two objects to a string.
 *
 * This function attempts to convert the first and second arguments to strings using the __tostring metamethod,
 * and then concatenates them. If the metamethod is not available, it pushes the value as is.
 *
 * @param L The Lua state.
 * @return Number of values on the stack (1).
 */
extern int wslua__concat(lua_State* L);

/**
 * @brief Converts a Lua value to a boolean.
 *
 * This function checks if the given Lua value is a boolean or nil, and returns its boolean value.
 * If the value is a number, it converts 0 to false and any other number to true.
 * If the value is neither a boolean nor a number, it raises an error.
 *
 * @param L The Lua state.
 * @param n The index of the value on the stack.
 * @return The boolean value.
 */
extern bool wslua_toboolean(lua_State* L, int n);

/**
 * @brief Checks if a Lua value at a given index is a boolean.
 *
 * This function checks if the value at the specified index is a boolean or nil.
 *
 * @param L The Lua state.
 * @param n The index of the value to check.
 * @return bool True if the value is a boolean or nil, false otherwise.
 */
extern bool wslua_checkboolean(lua_State* L, int n);

/**
 * @brief Checks if a Lua value at a given index is a boolean and returns its value, or a default value if not.
 *
 * @param L The Lua state.
 * @param n The index of the value to check.
 * @param def The default value to return if the value is not a boolean.
 * @return The boolean value from the Lua stack, or the default value.
 */
extern bool wslua_optbool(lua_State* L, int n, bool def);

/**
 * @brief Converts a Lua value to an integer.
 *
 * @param L The Lua state.
 * @param n The index of the value on the stack.
 * @return The integer value.
 */
extern lua_Integer wslua_tointeger(lua_State* L, int n);

/**
 * @brief Retrieves an optional boolean or integer value from the Lua stack.
 *
 * @param L The Lua state.
 * @param n The index of the value on the stack.
 * @param def The default value if the value is not a boolean or integer.
 * @return The retrieved value, either from the stack or the default.
 */
extern int wslua_optboolint(lua_State* L, int n, int def);

/**
 * @brief Checks if the value at the given index is a Lua string and returns it.
 *
 * @param L The Lua state.
 * @param n The index of the value to check.
 * @param l A pointer to store the length of the string.
 * @return The checked Lua string, or throws an error if not a string.
 */
extern const char* wslua_checklstring_only(lua_State* L, int n, size_t *l);

/**
 * @brief Checks if a Lua value at a given index is a string.
 *
 * @param L The Lua state.
 * @param n The index of the value to check.
 * @return const char* The string value, or NULL if not a string.
 */
extern const char* wslua_checkstring_only(lua_State* L, int n);

/**
 * @brief Set functions in a Lua table.
 *
 * @param L The Lua state.
 * @param l Array of function definitions.
 * @param nup Number of upvalues to pass to each function.
 */
extern void wslua_setfuncs(lua_State *L, const luaL_Reg *l, int nup);

extern const char* wslua_typeof_unknown;

/**
 * @brief Return a human-readable type name for the Lua value at a stack index.
 *
 * @param L   The Lua state.
 * @param idx Stack index of the value to inspect.
 * @return A static or interned string naming the Lua type or wslua class
 *         of the value. The pointer is valid for the lifetime of the
 *         interpreter; do not free it.
 */
extern const char *wslua_typeof(lua_State *L, int idx);

/**
 * @brief Push a named field from a Lua table onto the stack.
 *
 * @param L    The Lua state.
 * @param idx  Stack index of the table to query.
 * @param name The string key to look up in the table.
 * @return true if the field was found and a non-nil value was pushed;
 *         false if the field is absent or nil (nothing is pushed in that
 *         case).
 */
extern bool wslua_get_table(lua_State *L, int idx, const char *name);

/**
 * @brief Push a named field from a Lua value's metatable or environment.
 *
 * @param L    The Lua state.
 * @param idx  Stack index of the object whose field should be fetched.
 * @param name The field name to retrieve.
 * @return true if a non-nil value was pushed onto the stack;
 *         false if the field is absent or nil.
 */
extern bool wslua_get_field(lua_State *L, int idx, const char *name);

/**
 * @brief C-side entry point for all Lua-based protocol dissectors.
 *
 * @param tvb   The packet data buffer.
 * @param pinfo Packet metadata and column information.
 * @param tree  The protocol tree root for this packet.
 * @param data  Optional opaque data passed from the parent dissector
 *              (may be NULL).
 * @return The number of bytes consumed, as returned by the Lua function,
 *         or 0 if the dissector declined the packet.
 */
extern int dissect_lua(tvbuff_t *tvb, packet_info *pinfo,
                       proto_tree *tree, void *data);

/**
 * @brief C-side entry point for all Lua-based heuristic dissectors.
 *
 * @param tvb   The packet data buffer.
 * @param pinfo Packet metadata and column information.
 * @param tree  The protocol tree root for this packet.
 * @param data  Optional opaque data passed from the parent dissector
 *              (may be NULL).
 * @return true if the Lua heuristic claimed the packet; false if the
 *         payload was not recognised and the framework should try the
 *         next heuristic.
 */
extern bool heur_dissect_lua(tvbuff_t *tvb, packet_info *pinfo,
                              proto_tree *tree, void *data);

/**
 * @brief Retrieves an expert field based on group and severity.
 *
 * @param group The group of the expert field.
 * @param severity The severity level of the expert field.
 * @return A pointer to the expert field if found, otherwise a pointer to an error field.
 */
extern expert_field* wslua_get_expert_field(const int group, const int severity);

/**
 * @brief Notify Lua scripts that preferences have changed.
 *
 * This function is called when Wireshark's preferences are modified, and it
 * notifies any registered Lua scripts about this change.
 */
extern void wslua_prefs_changed(void);

/**
 * @brief Registers the Lua protocol.
 *
 * This function registers the Lua protocol with Wireshark, allowing Lua scripts to define and use custom protocols.
 */
extern void proto_register_lua(void);

/**
 * @brief Registers all Lua taps.
 *
 * This function registers all Lua taps with Wireshark, enabling Lua scripts to create and use custom taps for packet analysis.
 *
 * @return A GString containing the names of all registered taps.
 */
extern GString* lua_register_all_taps(void);

/**
 * @brief Prime the dissector filter with a protocol tree.
 *
 * This function primes the dissector filter with the protocol tree from an epan_dissect_t structure.
 *
 * @param edt The epan_dissect_t structure containing the protocol tree to prime the filter with.
 */
extern void wslua_prime_dfilter(epan_dissect_t *edt);

/**
 * @brief Checks if there are any registered field extractors.
 *
 * @return true if there are registered field extractors, false otherwise.
 */
extern bool wslua_has_field_extractors(void);

/**
 * @brief Primes all fields in the protocol tree.
 *
 * This function primes all fields in the given protocol tree, preparing them for use in Lua scripts.
 *
 * @param tree The protocol tree to prime.
 */
extern void lua_prime_all_fields(proto_tree* tree);

/**
 * @brief Sets the fields wanted by every Lua postdissector.
 *
 * This lets the postdissectors' field extractors get their values
 * whenever a protocol tree is needed for them, including the first
 * pass of two-pass dissection.
 *
 * @param hfids The field ids of the registered field extractors.
 */
extern void wslua_set_postdissector_wanted_hfids(const GArray* hfids);

/**
 * @brief Commits protocol changes.
 *
 * This function commits any pending protocol changes made during the current Lua script execution.
 *
 * @param L The Lua state.
 * @return 0 on success, non-zero on failure.
 */
extern int Proto_commit(lua_State* L);

/**
 * @brief Clears outstanding function savers associated with a Lua state.
 *
 * @param L The Lua state to clear function savers for.
 */
extern void clear_outstanding_FuncSavers(lua_State* L);

/**
 * @brief Packs a 64-bit integer into a Lua string using the specified endianness.
 *
 * @param L The Lua state.
 * @param b The Lua buffer to add the packed data to.
 * @param idx The index of the integer on the Lua stack.
 * @param asLittleEndian Whether to pack in little-endian format.
 */
extern void Int64_pack(lua_State* L, luaL_Buffer *b, int idx, bool asLittleEndian);

/**
 * @brief Unpacks a 64-bit integer from a buffer with specified endianness and pushes it onto the Lua stack.
 *
 * @param L The Lua state.
 * @param buff The buffer containing the packed integer.
 * @param asLittleEndian Whether the integer is packed in little-endian format.
 * @return The number of values pushed onto the Lua stack (1).
 */
extern int Int64_unpack(lua_State* L, const char *buff, bool asLittleEndian);

/**
 * @brief Packs a 64-bit unsigned integer into a Lua string buffer with specified endianness.
 *
 * @param L The Lua state.
 * @param b The Lua buffer to pack the integer into.
 * @param idx The index of the integer in the Lua stack.
 * @param asLittleEndian Whether to pack the integer in little-endian format.
 */
extern void UInt64_pack(lua_State* L, luaL_Buffer *b, int idx, bool asLittleEndian);

/**
 * @brief Unpacks a 64-bit unsigned integer from a buffer with specified endianness and pushes it onto the Lua stack.
 *
 * @param L The Lua state.
 * @param buff The buffer containing the packed unsigned integer.
 * @param asLittleEndian Whether the unsigned integer is packed in little-endian format.
 * @return The number of values pushed onto the Lua stack (1).
 */
extern int UInt64_unpack(lua_State* L, const char *buff, bool asLittleEndian);

/**
 * @brief Retrieves a 64-bit unsigned integer from the Lua stack.
 *
 * This function checks the type of the value at the specified index on the Lua stack
 * and converts it to a uint64_t. It supports numbers, strings, and Int64 userdata types.
 *
 * @param L The Lua state.
 * @param i The index on the Lua stack where the value is located.
 * @return The 64-bit unsigned integer value.
 */
extern uint64_t getUInt64(lua_State *L, int i);

/**
 * @brief Pushes a tvbuff_t to the Lua stack as a Tvb object.
 *
 * @param L The Lua state.
 * @param tvb The tvbuff_t to push.
 * @return A pointer to the pushed Tvb object.
 */
extern Tvb push_Tvb(lua_State* L, tvbuff_t* tvb);

/**
 * @brief Pushes a TvbRange object onto the Lua stack.
 *
 * @param L The Lua state.
 * @param tvb The tvbuff_t object.
 * @param offset The offset within the tvbuff_t.
 * @param len The length of the range to push.
 * @return true If successful, false otherwise.
 */
extern bool push_TvbRange(lua_State* L, tvbuff_t* tvb, int offset, int len);

/**
 * @brief Pushes a packet information structure onto the Lua stack.
 *
 * @param L The Lua state.
 * @param p The Wireshark packet information structure.
 * @return A pointer to the pushed packet information structure.
 */
extern Pinfo push_Pinfo(lua_State* L, packet_info* p);

/**
 * @brief Pushes a Conversation onto the Lua stack.
 *
 * @param L The Lua state.
 * @param conv The conversation, which must be allocated in the current file scope.
 * @return A pointer to the pushed Conversation object.
 */
extern Conversation push_Conversation(lua_State* L, conversation_t* conv);

/**
 * @brief Retrieves the value of hf_wslua_text.
 *
 * @return The value of hf_wslua_text.
 */
extern int get_hf_wslua_text(void);

/**
 * @brief Pushes a TreeItem onto the Lua stack.
 *
 * @param L The Lua state.
 * @param tree The protocol tree associated with the item.
 * @param item The protocol item to push.
 * @return A pointer to the pushed TreeItem on the Lua stack.
 */
extern TreeItem push_TreeItem(lua_State *L, proto_tree *tree, proto_item *item);

/**
 * @brief Pushes a field information object onto the Lua stack.
 *
 * @param L The Lua state.
 * @param f The field information to push.
 * @return A pointer to the pushed field information.
 */
extern FieldInfo push_FieldInfo(lua_State *L, field_info* f);

/**
 * @brief Prints the stack of a Lua state with a given prefix.
 *
 * @param s The prefix string to prepend to each stack entry.
 * @param L The Lua state whose stack is to be printed.
 */
extern void wslua_print_stack(char* s, lua_State* L);

/**
 * @brief Initialize Wireshark Lua support.
 *
 * Registers a callback function and initializes various components for Wireshark Lua.
 *
 * @param cb Callback function to be registered.
 * @param client_data Data to be passed to the callback function.
 * @param app_env_var_prefix Prefix for application environment variables.
 */
extern void wslua_init(register_cb cb, void *client_data, const char* app_env_var_prefix);

/**
 * @brief Performs early cleanup of Lua resources.
 */
extern void wslua_early_cleanup(void);

/**
 * @brief Cleans up Lua resources.
 *
 * This function closes the Lua state if it exists and resets initialization flags.
 */
extern void wslua_cleanup(void);

/**
 * @brief Retrieves a tap extractor by name.
 *
 * @param name The name of the tap extractor to retrieve.
 * @return A pointer to the tap extractor, or NULL if not found.
 */
extern tap_extractor_t wslua_get_tap_extractor(const char* name);

/**
 * @brief Set tap enumerations in Lua.
 *
 * @param L The Lua state.
 * @return Number of values pushed to the stack.
 */
extern int wslua_set_tap_enums(lua_State* L);

extern ProtoField wslua_is_field_available(lua_State* L, const char* field_abbr);

 /**
  * @brief Retrieves the actual filename with normalized path separators.
  *
  * @param fname The original filename to process.
  * @return A new string containing the cleaned and normalized filename, or NULL if the file does not exist.
  */
extern char* wslua_get_actual_filename(const char* fname);

 /**
  * @brief Convert binary data to hexadecimal string.
  *
  * Converts a given binary data buffer into a hexadecimal string representation.
  *
  * @param L Lua state.
  * @param data Pointer to the binary data.
  * @param len Length of the binary data.
  * @param lowercase If true, use lowercase letters in the output; otherwise, use uppercase.
  * @param sep Separator between bytes in the output string.
  * @return Number of values pushed onto the Lua stack.
  */
extern int wslua_bin2hex(lua_State* L, const uint8_t* data, const unsigned len, const bool lowercase, const char* sep);

/**
 * @brief Convert hexadecimal string to binary data.
 *
 * @param L Lua state.
 * @param data Hexadecimal string to convert.
 * @param len Length of the hexadecimal string.
 * @param sep Separator between bytes (optional).
 * @return Number of bytes written to the buffer or -1 on error.
 */
extern int wslua_hex2bin(lua_State* L, const char* data, const unsigned len, const char* sep);

/**
 * @brief Open the Lua library for PCRE2 regular expressions.
 *
 * @param L The Lua state to register the library with.
 * @return The number of values pushed onto the stack.
 */
extern int luaopen_rex_pcre2(lua_State *L);

/**
 * @brief Get the current plugin version.
 *
 * @return The current plugin version as a string.
 */
extern const char* get_current_plugin_version(void);

/**
 * @brief Clear the current plugin version.
 */
extern void clear_current_plugin_version(void);

/**
 * @brief Deregisters all Lua-based heuristics dissectors.
 *
 * This function iterates through all registered heuristic dissectors and removes them from the system.
 *
 * @param L The Lua state.
 * @return 0 on success, non-zero on failure.
 */
extern int wslua_deregister_heur_dissectors(lua_State* L);

/**
 * @brief Deregisters all Lua-based protocol dissectors.
 *
 * This function iterates through all registered protocol dissectors and removes them from the system.
 *
 * @param L The Lua state.
 * @return 0 on success, non-zero on failure.
 */
extern int wslua_deregister_protocols(lua_State* L);

/**
 * @brief Deregisters all registered dissector tables.
 *
 * This function iterates through all registered dissector tables and deregisters them.
 *
 * @param L The Lua state.
 * @return 0 on success.
 */
extern int wslua_deregister_dissector_tables(lua_State* L);

/**
 * @brief Deregisters all registered listeners.
 *
 * This function iterates through all registered listeners and deregisters them.
 *
 * @param L The Lua state.
 * @return 0 on success.
 */
extern int wslua_deregister_listeners(lua_State* L);

/**
 * @brief Deregisters Lua fields.
 *
 * @param L The Lua state.
 * @return Number of values on the stack.
 */
extern int wslua_deregister_fields(lua_State* L);

/**
 * @brief Deregisters file handlers and menus in Wireshark's Lua environment.
 *
 * This function is responsible for cleaning up resources associated with file handlers and menus registered by Lua scripts.
 *
 * @param L The Lua state from which to deregister the file handlers.
 */
extern int wslua_deregister_filehandlers(lua_State* L);

/**
 * @brief Deregisters all menus registered by Wireshark Lua.
 *
 * This function is responsible for removing all menu items that were previously registered
 * by Wireshark's Lua scripting interface.
 */
extern void wslua_deregister_menus(void);

/**
 * @brief Closes all open TextWindows, running their close callbacks.
 *
 * @param L The Lua state.
 */
extern void wslua_close_text_windows(lua_State* L);

/**
 * @brief Initialize Wireshark Lua file types.
 *
 * This function initializes the Wireshark Lua file types by creating a table
 * indexed by strings, where each entry contains a name and a corresponding file type.
 *
 * @param L The Lua state to initialize.
 */
extern void wslua_init_wtap_filetypes(lua_State* L);

 /**
  * @brief Retrieves the enumeration of conversation types for Lua inspection.
  *
  * @return const wslua_conv_types_t* A pointer to the conversation type enumeration.
  */
extern const wslua_conv_types_t* wslua_inspect_convtype_enum(void);

#endif

/*
 * Editor modelines  -  https://www.wireshark.org/tools/modelines.html
 *
 * Local variables:
 * c-basic-offset: 4
 * tab-width: 8
 * indent-tabs-mode: nil
 * End:
 *
 * vi: set shiftwidth=4 tabstop=8 expandtab:
 * :indentSize=4:tabSize=8:noTabs=true:
 */
