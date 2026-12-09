/*
 * wslua_listener.c
 *
 * Wireshark's interface to the Lua Programming Language
 *
 *  Implementation of tap Listeners
 *
 * (c) 2006, Luis E. Garcia Ontanon <luis@ontanon.org>
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"
#define WS_LOG_DOMAIN LOG_DOMAIN_WSLUA

/* WSLUA_MODULE Listener Post-Dissection Packet Analysis */

#include "wslua.h"
#include "wslua_debugger.h"

WSLUA_CLASS_DEFINE(Listener,FAIL_ON_NULL("Listener"));
/*
    A `Listener` is called once for every packet that matches a certain filter or has a certain tap.
    It can read the tree, the packet's <<lua_class_Tvb,`Tvb`>> buffer as well as the tapped data, but it cannot add elements to the tree.
 */

static int tap_packet_cb_error_handler(lua_State* L) {
    const char* error =  lua_tostring(L,1);
    static char* last_error = NULL;
    static int repeated = 0;
    static int next = 2;
    char* where =  (lua_pinfo) ?
        wmem_strdup_printf(NULL, "Lua: on packet %i Error during execution of Listener packet callback",lua_pinfo->num) :
        wmem_strdup_printf(NULL, "Lua: Error during execution of Listener packet callback") ;

    if (wslua_debugger_capture_runtime_error(L, error)) {
        ws_warning("%s:\n%s",where,error);
        return 0;
    }

    /* show the error the 1st, 3rd, 5th, 9th, 17th, 33th... time it appears to avoid window flooding */
    /* XXX the last series of identical errors won't be shown (the user however gets at least one message) */

    if (! last_error) {
        report_failure("%s:\n%s",where,error);
        last_error = g_strdup(error);
        repeated = 0;
        next = 2;
        wmem_free(NULL, where);
        return 0;
    }

    if (g_str_equal(last_error,error) ) {
        repeated++;
        if ( repeated == next ) {
            report_failure("%s happened %i times:\n %s",where,repeated,error);
            next *= 2;
        }
    } else {
        report_failure("%s happened %i times:\n %s",where,repeated,last_error);
        g_free(last_error);
        last_error = g_strdup(error);
        repeated = 0;
        next = 2;
        report_failure("%s:\n %s",where,error);
    }

    wmem_free(NULL, where);
    return 0;
}


static tap_packet_status lua_tap_packet(void *tapdata, packet_info *pinfo, epan_dissect_t *edt, const void *data, tap_flags_t flags _U_) {
    Listener tap = (Listener)tapdata;
    tap_packet_status retval = TAP_PACKET_DONT_REDRAW;
    struct _wslua_treeitem lua_tree_tap = { 0 };
    int status;

    if (tap->packet_ref == LUA_NOREF) return TAP_PACKET_DONT_REDRAW; /* XXX - report error and return TAP_PACKET_FAILED? */

    lua_settop(tap->L,0);
    lua_pushcfunction(tap->L,tap_packet_cb_error_handler);
    lua_rawgeti(tap->L, LUA_REGISTRYINDEX, tap->packet_ref);

    push_Pinfo(tap->L, pinfo);
    push_Tvb(tap->L, edt->tvb);

    if (tap->extractor) {
        tap->extractor(tap->L,data);
    } else {
        lua_pushnil(tap->L);
    }

    lua_pinfo = pinfo;
    lua_tvb = edt->tvb;
    lua_tree_tap.tree = edt->tree;
    lua_tree_tap.generation = wslua_packet_generation;
    lua_tree = &lua_tree_tap;

    status = lua_pcall(tap->L, 3, 1, 1);
    if (status == LUA_OK) {
        /* XXX - treat 2 as TAP_PACKET_FAILED? */
        retval = luaL_optinteger(tap->L,-1,1) == 0 ? TAP_PACKET_DONT_REDRAW : TAP_PACKET_REDRAW;
    } else if (!wslua_debugger_after_pcall_failure(tap->L)) {
        switch (status) {
        case LUA_ERRRUN:
            /* XXX - TAP_PACKET_FAILED? */
            break;
        case LUA_ERRMEM:
            ws_warning("Memory alloc error while calling listener tap callback packet");
            /* XXX - TAP_PACKET_FAILED? */
            break;
        case LUA_ERRERR:
            ws_warning("Error while running the error handler function for listener tap callback");
            break;
        default:
            ws_assert_not_reached();
            break;
        }
    }

    wslua_expire_packet_objects();

    lua_pinfo = NULL;
    lua_tvb = NULL;
    lua_tree = NULL;

    return retval;
}

static int tap_reset_cb_error_handler(lua_State* L) {
    const char* error = lua_tostring(L,1);
    if (wslua_debugger_capture_runtime_error(L, error)) {
        ws_warning("Lua: Error during execution of Listener reset callback:\n %s",error);
    } else {
        report_failure("Lua: Error during execution of Listener reset callback:\n %s",error);
    }
    return 0;
}

static void lua_tap_reset(void *tapdata) {
    Listener tap = (Listener)tapdata;
    int status;

    if (tap->reset_ref == LUA_NOREF) return;

    lua_pushcfunction(tap->L,tap_reset_cb_error_handler);
    lua_rawgeti(tap->L, LUA_REGISTRYINDEX, tap->reset_ref);

    status = lua_pcall(tap->L, 0, 0, lua_gettop(tap->L)-1);
    if (status != LUA_OK && !wslua_debugger_after_pcall_failure(tap->L)) {
        switch (status) {
        case LUA_ERRRUN:
            ws_warning("Runtime error while calling a listener's init()");
            break;
        case LUA_ERRMEM:
            ws_warning("Memory alloc error while calling a listener's init()");
            break;
        case LUA_ERRERR:
            ws_warning("Error while running the error handler function for a listener's init()");
            break;
        default:
            ws_assert_not_reached();
            break;
        }
    }
}

static int tap_draw_cb_error_handler(lua_State* L) {
    const char* error = lua_tostring(L,1);
    if (wslua_debugger_capture_runtime_error(L, error)) {
        ws_warning("Lua: Error during execution of Listener draw callback:\n %s",error);
    } else {
        report_failure("Lua: Error during execution of Listener draw callback:\n %s",error);
    }
    return 0;
}

static void lua_tap_draw(void *tapdata) {
    Listener tap = (Listener)tapdata;
    const char* error;
    int status;

    if (tap->draw_ref == LUA_NOREF) return;

    /* The lua_tap_draw is called asynchronous and must not be called when debugger is paused. */
    if (wslua_debugger_is_paused())
        return;

    lua_pushcfunction(tap->L,tap_draw_cb_error_handler);
    lua_rawgeti(tap->L, LUA_REGISTRYINDEX, tap->draw_ref);

    status = lua_pcall(tap->L, 0, 0, lua_gettop(tap->L)-1);
    if (status != LUA_OK && !wslua_debugger_after_pcall_failure(tap->L)) {
        switch (status) {
        case LUA_ERRRUN:
            error = lua_tostring(tap->L,-1);
            ws_warning("Runtime error while calling a listener's draw(): %s",error);
            break;
        case LUA_ERRMEM:
            ws_warning("Memory alloc error while calling a listener's draw()");
            break;
        case LUA_ERRERR:
            ws_warning("Error while running the error handler function for a listener's draw()");
            break;
        default:
            ws_assert_not_reached();
            break;
        }
    }
}

/*
 * Registry reference to a table mapping each registered Listener, as light
 * userdata, to its userdata. This keeps the userdata of a registered Listener
 * from being collected, so the Listener is owned by its userdata alone and
 * freed by Listener__gc.
 */
static int listeners_table_ref = LUA_NOREF;

static bool is_registered_Listener(lua_State* L, Listener tap) {
    bool registered;

    lua_rawgeti(L, LUA_REGISTRYINDEX, listeners_table_ref);
    lua_pushlightuserdata(L, tap);
    registered = lua_rawget(L, -2) != LUA_TNIL;
    lua_pop(L, 2);

    return registered;
}

/* Called by the tap system when the tap is removed, also by tap_cleanup() at exit. */
static void lua_tap_finish(void *tapdata) {
    Listener tap = (Listener)tapdata;

    if (tap->all_fields) {
        epan_set_always_visible(false);
        tap->all_fields = false;
    }

    luaL_unref(tap->L, LUA_REGISTRYINDEX, tap->packet_ref);
    luaL_unref(tap->L, LUA_REGISTRYINDEX, tap->draw_ref);
    luaL_unref(tap->L, LUA_REGISTRYINDEX, tap->reset_ref);
    tap->packet_ref = LUA_NOREF;
    tap->draw_ref = LUA_NOREF;
    tap->reset_ref = LUA_NOREF;

    /* After this the userdata may be collected, which frees the Listener. */
    lua_rawgeti(tap->L, LUA_REGISTRYINDEX, listeners_table_ref);
    lua_pushlightuserdata(tap->L, tap);
    lua_pushnil(tap->L);
    lua_rawset(tap->L, -3);
    lua_pop(tap->L, 1);
}

WSLUA_CONSTRUCTOR Listener_new(lua_State* L) {
    /* Creates a new `Listener` tap object. */
#define WSLUA_OPTARG_Listener_new_TAP 1 /* The name of this tap. See <<lua_fn_Listener_list__,`Listener.list()`>> for a way to print valid listener names. */
#define WSLUA_OPTARG_Listener_new_FILTER 2 /*
    A display filter to apply to the tap.
    The `tap.packet` function will be called for each matching packet.
    The default is `nil`, which matches every packet.
    Example: "m2tp".
    */
#define WSLUA_OPTARG_Listener_new_ALLFIELDS 3 /*
    Whether to generate all fields.
    The default is `false`.
    Note: This impacts performance. */
#define WSLUA_OPTARG_Listener_new_LIMIT_TO_DISPLAY_FILTER 4 /*
    Whether to limit this listener to packets matching the main
    Wireshark display filter.
    The default is `false`.
    When enabled, changing the main display filter causes the tap
    to use the newly applied display filter and retap the capture.
    */

    const char* tap_type = luaL_optstring(L,WSLUA_OPTARG_Listener_new_TAP,"frame");
    const char* filter = luaL_optstring(L,WSLUA_OPTARG_Listener_new_FILTER,NULL);
    const bool all_fields = wslua_optbool(L, WSLUA_OPTARG_Listener_new_ALLFIELDS, false);
    const bool limit_to_display_filter = wslua_optbool(L,WSLUA_OPTARG_Listener_new_LIMIT_TO_DISPLAY_FILTER,false);

    Listener tap;
    GString* error;
    tap_flags_t tap_flags = TL_REQUIRES_PROTO_TREE;

    if (limit_to_display_filter) {
        tap_flags |= TL_LIMIT_TO_DISPLAY_FILTER;
    }

    tap = (Listener)g_malloc(sizeof(struct _wslua_tap));

    tap->name = g_strdup(tap_type);
    tap->filter = g_strdup(filter);
    tap->extractor = wslua_get_tap_extractor(tap_type);
    tap->L = L;
    tap->packet_ref = LUA_NOREF;
    tap->draw_ref = LUA_NOREF;
    tap->reset_ref = LUA_NOREF;
    tap->all_fields = all_fields;

    /* If registering the tap fails, Listener__gc frees the Listener. */
    pushListener(L,tap);

    /*
     * XXX - do all Lua taps require the protocol tree?  If not, it might
     * be useful to have a way to indicate whether any do.
     *
     * XXX - do any Lua taps require the columns?  If so, we either need
     * to request them for this tap, or do so if any Lua taps require them.
     */
    error = register_tap_listener(tap_type, tap, tap->filter, tap_flags, lua_tap_reset, lua_tap_packet, lua_tap_draw, lua_tap_finish);

    if (error) {
        /* WSLUA_ERROR(new_tap,"tap registration error"); */
        lua_pushfstring(L,"Error while registering tap:\n%s",error->str);
        g_string_free(error,TRUE);
        return luaL_error(L,lua_tostring(L,-1));
    }

    if (all_fields) {
        epan_set_always_visible(true);
    }

    lua_rawgeti(L, LUA_REGISTRYINDEX, listeners_table_ref);
    lua_pushlightuserdata(L, tap);
    lua_pushvalue(L, -3);
    lua_rawset(L, -3);
    lua_pop(L, 1);

    WSLUA_RETURN(1); /* The newly created Listener listener object */
}

/* Allow dissector key names to be sorted alphabetically */
static int
compare_dissector_key_name(const void *dissector_a, const void *dissector_b)
{
  return strcmp((const char*)dissector_a, (const char*)dissector_b);
}

WSLUA_CONSTRUCTOR Listener_list (lua_State *L) { /*
    Gets a Lua array table of all registered `Listener` tap names.

    Note: This is an expensive operation, and should only be used for troubleshooting.
    ===== Example

    [source,lua]
    ----
    -- Print a list of tap listeners to stdout.
    for _,tap_name in pairs(Listener.list()) do
            print(tap_name)
    end
    ----
    */
    GList* list = get_tap_names();
    GList* elist = NULL;
    int i = 1;

    if (!list) return luaL_error(L,"Cannot retrieve tap name list");

    list = g_list_sort(list, (GCompareFunc)compare_dissector_key_name);
    elist = g_list_first(list);

    lua_newtable(L);
    for (i=1; elist; i++, elist = g_list_next(elist)) {
        lua_pushstring(L,(const char *) elist->data);
        lua_rawseti(L,-2,i);
    }

    g_list_free(list);
    WSLUA_RETURN(1); /* The array table of registered tap names */
}

WSLUA_METHOD Listener_remove(lua_State* L) {
    /* Removes a tap `Listener`. */
    Listener tap = checkListener(L,1);

    if (is_registered_Listener(L, tap)) {
        remove_tap_listener(tap);
    }

    return 0;
}

WSLUA_METAMETHOD Listener__tostring(lua_State* L) {
    /* Returns a short label of the form
       `Listener: <tap_name> filter=<filter> tapinfo=<yes|no>`.
       Listeners without a display filter show `filter=none`, and
       the `tapinfo` flag reflects whether a per-packet tapinfo
       extractor is registered. */
    Listener tap = checkListener(L,1);

    lua_pushfstring(L, "Listener: %s filter=%s tapinfo=%s",
                    tap->name ? tap->name : "?",
                    tap->filter ? tap->filter : "none",
                    tap->extractor ? "yes" : "no");

    return 1;
}


/* WSLUA_ATTRIBUTE Listener_packet WO A function that will be called once every packet matches the
    `Listener` listener filter.

    When later called by Wireshark, the `packet` function will be given:
      1. A `Pinfo` object
      2. A `Tvb` object
      3. A `tapinfo` table

    [source,lua]
    ----
    function tap.packet(pinfo,tvb,tapinfo) ... end
    ----

    [NOTE]
    ====
    `tapinfo` is a table of info based on the `Listener` type, or nil.

    See _epan/wslua/taps_ for `tapinfo` structure definitions.
    ====
*/
WSLUA_ATTRIBUTE_FUNC_SETTER(Listener,packet);


/* WSLUA_ATTRIBUTE Listener_draw WO A function that will be called once every few seconds to redraw the GUI objects;
            in TShark this function is called only at the very end of the capture file.

    When later called by Wireshark, the `draw` function will not be given any arguments.

    [source,lua]
    ----
    function tap.draw() ... end
    ----
*/
WSLUA_ATTRIBUTE_FUNC_SETTER(Listener,draw);

/* WSLUA_ATTRIBUTE Listener_reset WO A function that will be called at the end of the capture run.

    When later called by Wireshark, the `reset` function will not be given any arguments.

    [source,lua]
    ----
    function tap.reset() ... end
    ----
*/
WSLUA_ATTRIBUTE_FUNC_SETTER(Listener,reset);


static int Listener__gc(lua_State* L) {
    Listener tap = toListener(L, 1);

    /* The tap is no longer registered, see listeners_table_ref. */
    g_free(tap->filter);
    g_free(tap->name);
    g_free(tap);

    return 0;
}

/* This table is ultimately registered as a sub-table of the class' metatable,
 * and if __index/__newindex is invoked then it calls the appropriate function
 * from this table for getting/setting the members.
 */
WSLUA_ATTRIBUTES Listener_attributes[] = {
    WSLUA_ATTRIBUTE_WOREG(Listener,packet),
    WSLUA_ATTRIBUTE_WOREG(Listener,draw),
    WSLUA_ATTRIBUTE_WOREG(Listener,reset),
    { NULL, NULL, NULL }
};

WSLUA_METHODS Listener_methods[] = {
    WSLUA_CLASS_FNREG(Listener,new),
    WSLUA_CLASS_FNREG(Listener,remove),
    WSLUA_CLASS_FNREG(Listener,list),
    { NULL, NULL }
};

WSLUA_META Listener_meta[] = {
    WSLUA_CLASS_MTREG(Listener,tostring),
    { NULL, NULL }
};

int Listener_register(lua_State* L) {
    wslua_set_tap_enums(L);

    lua_newtable(L);
    listeners_table_ref = luaL_ref(L, LUA_REGISTRYINDEX);

    WSLUA_REGISTER_CLASS_WITH_ATTRS(Listener);
    return 0;
}

int wslua_deregister_listeners(lua_State* L) {
    lua_rawgeti(L, LUA_REGISTRYINDEX, listeners_table_ref);
    lua_pushnil(L);
    while (lua_next(L, -2)) {
        /* lua_tap_finish() clears this field, which lua_next() allows. */
        remove_tap_listener(lua_touserdata(L, -2));
        lua_pop(L, 1);
    }
    lua_pop(L, 1);

    return 0;
}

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
