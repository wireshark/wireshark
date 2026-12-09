/* packet-tnc2.c
 * Routines for the TNC-2 monitor format of AX.25 frames
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/*
 * The TNC-2 monitor format writes an AX.25 UI frame as one line of text:
 *
 *     SOURCE>DEST,DIGI1,DIGI2*:payload
 *
 * APRS third-party traffic ("}", APRS101 chapter 17) carries a whole
 * frame in that format. This dissector reads it as:
 *
 *     addr-char = DIGIT / ALPHA
 *     ssid      = "0" / "1" [ %x30-35 ] / %x32-39 / 1*2ALPHA
 *     callsign  = 1*6addr-char [ "-" ssid ]
 *     path-elt  = callsign [ "*" ]
 *     payload   = *( %x1C-7F )
 *     frame     = callsign ">" callsign *8( "," path-elt ) ":"
 *                 [ payload ] [ CR ] [ LF ]
 *
 * It rebuilds the AX.25 UI command frame (AX.25 2.2, sections 3.12 and
 * 6.1.2), with PID 0xF0, shows it as a data source of its own and hands
 * it to the AX.25 dissector, flagged as third-party traffic (see
 * packet-ax25.h). An AX.25 address holds 6 upper case characters and a
 * 4-bit SSID, so lower case letters are converted to upper case, and an
 * SSID of letters becomes the low 4 bits of its first letter; both are
 * reported. tnc2.src, tnc2.dst and tnc2.via keep the addresses as written.
 */

#include "config.h"

#include <epan/packet.h>
#include <epan/expert.h>
#include <epan/proto_data.h>
#include "packet-ax25.h"

void proto_register_tnc2(void);
void proto_reg_handoff_tnc2(void);

static dissector_handle_t ax25_handle;

static int proto_tnc2;
static int proto_ax25;

static int hf_tnc2_src;
static int hf_tnc2_dst;
static int hf_tnc2_path;
static int hf_tnc2_via;
static int hf_tnc2_payload;

static int ett_tnc2;
static int ett_tnc2_path;

static expert_field ei_tnc2_lowercase;
static expert_field ei_tnc2_ssid_alias;
static expert_field ei_tnc2_malformed;

#define TNC2_CALL_LEN       6   /* characters in an AX.25 callsign */
#define TNC2_MAX_DIGIS      8   /* AX.25 2.2, section 3.12.5 */
#define TNC2_ADDR_LEN       7   /* octets of an AX.25 address */

/* SSID octet (AX.25 2.2, section 3.12.2, Figures 3.5 to 3.7) */
#define TNC2_SSID_CH        0x80    /* C bit, or H bit for a repeater */
#define TNC2_SSID_RR        0x60    /* reserved bits, set to one */
#define TNC2_SSID_EXT       0x01    /* last octet of the address field */

#define TNC2_CTRL_UI        0x03    /* UI, P/F bit clear */

/* An address as written in the TNC-2 text */
typedef struct {
    int     offset;             /* of the address in the tvb */
    int     len;                /* as written, without a "*" */
    char    call[TNC2_CALL_LEN];/* upper case, not NUL terminated */
    int     call_len;
    uint8_t ssid;
    bool    lowercase;          /* the callsign had lower case letters */
    bool    ssid_alias;         /* the SSID was written with letters */
    bool    repeated;           /* followed by "*" */
} tnc2_addr_t;

/*
 * Reads a callsign, with its SSID if any, at *pos. On error, returns
 * false with *pos at the offending octet and *err saying what's wrong.
 */
static bool
tnc2_parse_callsign(const uint8_t *p, int len, int *pos, tnc2_addr_t *a,
        const char **err)
{
    int i = *pos;
    uint8_t c;

    memset(a, 0, sizeof *a);
    a->offset = i;
    while (i < len && g_ascii_isalnum(p[i])) {
        if (a->call_len == TNC2_CALL_LEN) {
            *pos = i;
            *err = "callsign longer than 6 characters";
            return false;
        }
        if (g_ascii_islower(p[i]))
            a->lowercase = true;
        a->call[a->call_len++] = g_ascii_toupper(p[i]);
        i++;
    }
    if (a->call_len == 0) {
        *pos = i;
        *err = "callsign expected";
        return false;
    }

    if (i < len && p[i] == '-') {
        i++;
        c = i < len ? p[i] : 0;
        if (c == '1' && i + 1 < len && p[i + 1] >= '0' && p[i + 1] <= '5') {
            a->ssid = 10 + (p[i + 1] - '0');
            i += 2;
        } else if (g_ascii_isdigit(c)) {
            a->ssid = c - '0';
            i++;
        } else if (g_ascii_isalpha(c)) {
            /* Not an AX.25 SSID: alias it to the low 4 bits */
            a->ssid = c & 0x0f;
            a->ssid_alias = true;
            i++;
            if (i < len && g_ascii_isalpha(p[i]))
                i++;
        } else {
            *pos = i;
            *err = "SSID expected after \"-\"";
            return false;
        }
        if (i < len && g_ascii_isalnum(p[i])) {
            *pos = i;
            *err = "SSID neither 0 to 15 nor 1 or 2 letters";
            return false;
        }
    }
    a->len = i - a->offset;
    *pos = i;
    return true;
}

/* Writes an AX.25 address (AX.25 2.2, section 3.12.2) */
static void
tnc2_encode_addr(uint8_t *out, const tnc2_addr_t *a, bool ch_bit, bool last)
{
    int i;

    for (i = 0; i < TNC2_CALL_LEN; i++)
        out[i] = (uint8_t)((i < a->call_len ? a->call[i] : ' ') << 1);
    out[TNC2_CALL_LEN] = TNC2_SSID_RR | (uint8_t)(a->ssid << 1) |
        (ch_bit ? TNC2_SSID_CH : 0) | (last ? TNC2_SSID_EXT : 0);
}

static void
tnc2_add_addr(proto_tree *tree, int hf, tvbuff_t *tvb, packet_info *pinfo,
        const tnc2_addr_t *a)
{
    proto_item *ti;
    const char *written;

    /* A repeater's "*" is part of what was written */
    ti = proto_tree_add_item(tree, hf, tvb, a->offset, a->len + (a->repeated ? 1 : 0), ENC_ASCII);
    if (a->lowercase)
        expert_add_info_format(pinfo, ti, &ei_tnc2_lowercase,
                "Callsign has lower case letters, taken as %.*s",
                a->call_len, a->call);
    if (a->ssid_alias) {
        written = tvb_format_text(pinfo->pool, tvb, a->offset + a->call_len + 1,
                a->len - a->call_len - 1);
        expert_add_info_format(pinfo, ti, &ei_tnc2_ssid_alias,
                "SSID \"%s\" isn't an AX.25 SSID, taken as %u", written, a->ssid);
    }
}

/* The address as written, for the packet list */
static void
tnc2_set_address(address *dl, address *net, tvbuff_t *tvb, packet_info *pinfo,
        const tnc2_addr_t *a)
{
    char *str = (char *)tvb_get_string_enc(pinfo->pool, tvb, a->offset, a->len, ENC_ASCII);

    set_address(dl, AT_STRINGZ, a->len + 1, str);
    copy_address_shallow(net, dl);
}

static int
dissect_tnc2(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    proto_item *ti, *pi;
    proto_tree *tnc2_tree, *path_tree = NULL;
    tnc2_addr_t src, dst, via[TNC2_MAX_DIGIS];
    int nvia = 0, last_repeated = -1;
    int len = tvb_captured_length(tvb);
    const uint8_t *p = tvb_get_ptr(tvb, 0, len);
    int pos = 0, path_start, payload_start, payload_end, i;
    const char *err = NULL;
    uint8_t *frame;
    int frame_len, o;
    tvbuff_t *frame_tvb;

    ti = proto_tree_add_item(tree, proto_tnc2, tvb, 0, -1, ENC_NA);
    tnc2_tree = proto_item_add_subtree(ti, ett_tnc2);

    /* source ">" dest */
    if (!tnc2_parse_callsign(p, len, &pos, &src, &err))
        goto malformed;
    if (pos >= len || p[pos] != '>') {
        err = "\">\" expected after the source";
        goto malformed;
    }
    pos++;
    if (!tnc2_parse_callsign(p, len, &pos, &dst, &err))
        goto malformed;

    /* *8( "," path-elt ) */
    path_start = pos;
    while (pos < len && p[pos] == ',') {
        pos++;
        if (nvia == TNC2_MAX_DIGIS) {
            err = "more than 8 repeaters";
            goto malformed;
        }
        if (!tnc2_parse_callsign(p, len, &pos, &via[nvia], &err))
            goto malformed;
        if (pos < len && p[pos] == '*') {
            via[nvia].repeated = true;
            last_repeated = nvia;
            pos++;
        }
        nvia++;
    }

    /* ":" [ payload ] [ CR ] [ LF ] */
    if (pos >= len || p[pos] != ':') {
        err = nvia ? "\",\" or \":\" expected after a repeater" :
                     "\",\" or \":\" expected after the destination";
        goto malformed;
    }
    payload_start = pos + 1;
    payload_end = len;
    if (payload_end > payload_start && p[payload_end - 1] == '\n')
        payload_end--;
    if (payload_end > payload_start && p[payload_end - 1] == '\r')
        payload_end--;
    for (pos = payload_start; pos < payload_end; pos++) {
        if (p[pos] < 0x1c || p[pos] > 0x7f) {
            err = p[pos] < 0x1c ? "control character in the payload" :
                                  "octet above 0x7F in the payload";
            goto malformed;
        }
    }

    /* The text, as written */
    tnc2_add_addr(tnc2_tree, hf_tnc2_src, tvb, pinfo, &src);
    tnc2_add_addr(tnc2_tree, hf_tnc2_dst, tvb, pinfo, &dst);
    if (nvia) {
        pi = proto_tree_add_item(tnc2_tree, hf_tnc2_path, tvb, path_start + 1,
                payload_start - 1 - (path_start + 1), ENC_ASCII);
        path_tree = proto_item_add_subtree(pi, ett_tnc2_path);
    }
    for (i = 0; i < nvia; i++)
        tnc2_add_addr(path_tree, hf_tnc2_via, tvb, pinfo, &via[i]);
    proto_tree_add_item(tnc2_tree, hf_tnc2_payload, tvb, payload_start,
            payload_end - payload_start, ENC_NA);
    proto_item_append_text(ti, ", Src: %s, Dst: %s",
            tvb_format_text(pinfo->pool, tvb, src.offset, src.len),
            tvb_format_text(pinfo->pool, tvb, dst.offset, dst.len));

    tnc2_set_address(&pinfo->dl_src, &pinfo->src, tvb, pinfo, &src);
    tnc2_set_address(&pinfo->dl_dst, &pinfo->dst, tvb, pinfo, &dst);

    /*
     * The AX.25 UI command frame: C bit set in the destination and clear
     * in the source (section 6.1.2). A repeater marked "*" and those
     * before it have repeated the frame: H bit set (section 3.12.4).
     */
    frame_len = (2 + nvia) * TNC2_ADDR_LEN + 2 + (payload_end - payload_start);
    frame = (uint8_t *)wmem_alloc(pinfo->pool, frame_len);
    tnc2_encode_addr(frame, &dst, true, false);
    tnc2_encode_addr(frame + TNC2_ADDR_LEN, &src, false, nvia == 0);
    o = 2 * TNC2_ADDR_LEN;
    for (i = 0; i < nvia; i++, o += TNC2_ADDR_LEN)
        tnc2_encode_addr(frame + o, &via[i], i <= last_repeated, i == nvia - 1);
    frame[o++] = TNC2_CTRL_UI;
    frame[o++] = AX25_P_NO_L3;
    memcpy(frame + o, p + payload_start, payload_end - payload_start);

    frame_tvb = tvb_new_child_real_data(tvb, frame, frame_len, frame_len);
    add_new_data_source(pinfo, frame_tvb, "Third-party AX.25 frame");

    p_add_proto_data(pinfo->pool, pinfo, proto_ax25, AX25_PROTO_DATA_THIRD_PARTY,
            GUINT_TO_POINTER(1));
    call_dissector(ax25_handle, frame_tvb, pinfo, tree);
    return tvb_captured_length(tvb);

malformed:
    proto_tree_add_expert_format(tnc2_tree, pinfo, &ei_tnc2_malformed, tvb,
            pos, pos < len ? 1 : 0, "Not a TNC-2 frame: %s", err);
    return tvb_captured_length(tvb);
}

void
proto_register_tnc2(void)
{
    static hf_register_info hf[] = {
        { &hf_tnc2_src,
            { "Source", "tnc2.src",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Source address, as written", HFILL }
        },
        { &hf_tnc2_dst,
            { "Destination", "tnc2.dst",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Destination address, as written", HFILL }
        },
        { &hf_tnc2_path,
            { "Path", "tnc2.path",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Repeaters, as written", HFILL }
        },
        { &hf_tnc2_via,
            { "Via", "tnc2.via",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Repeater address, as written", HFILL }
        },
        { &hf_tnc2_payload,
            { "Payload", "tnc2.payload",
            FT_BYTES, BASE_NONE, NULL, 0x0,
            "Information field of the frame", HFILL }
        },
    };

    static int *ett[] = {
        &ett_tnc2,
        &ett_tnc2_path,
    };

    static ei_register_info ei[] = {
        { &ei_tnc2_lowercase,
            { "tnc2.callsign.lowercase", PI_PROTOCOL, PI_WARN,
            "Callsign has lower case letters", EXPFILL }
        },
        { &ei_tnc2_ssid_alias,
            { "tnc2.ssid.alias", PI_PROTOCOL, PI_WARN,
            "SSID isn't an AX.25 SSID", EXPFILL }
        },
        { &ei_tnc2_malformed,
            { "tnc2.malformed", PI_MALFORMED, PI_WARN,
            "Not a TNC-2 frame", EXPFILL }
        },
    };

    expert_module_t *expert_tnc2;

    proto_tnc2 = proto_register_protocol("TNC-2 Monitor Format", "TNC2", "tnc2");
    proto_register_field_array(proto_tnc2, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));
    expert_tnc2 = expert_register_protocol(proto_tnc2);
    expert_register_field_array(expert_tnc2, ei, array_length(ei));

    register_dissector("tnc2", dissect_tnc2, proto_tnc2);
}

void
proto_reg_handoff_tnc2(void)
{
    ax25_handle = find_dissector_add_dependency("ax25", proto_tnc2);
    proto_ax25 = dissector_handle_get_protocol_index(ax25_handle);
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
