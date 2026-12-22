/* packet-tsdisco.c
 * Routines for Tailscale Discovery Protocol (disco) dissection
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/*
 * Tailscale nodes use disco messages to find a direct path to each other,
 * either in UDP datagrams of their own or behind a Geneve header when a
 * UDP relay server is involved.
 *
 * https://github.com/tailscale/tailscale/blob/main/disco/disco.go
 * https://github.com/tailscale/tailscale/blob/main/net/packet/geneve.go
 *
 *   magic             6 bytes, "TS" followed by U+1F4AC
 *   sender disco key  32 bytes, NaCl public key
 *   nonce             24 bytes
 *   NaCl box          the rest
 *
 * The message type and body are inside the NaCl box, which can only be
 * opened with the disco private key of one of the two peers, so they are
 * not dissected here.
 */

#include "config.h"

#include <epan/packet.h>
#include <epan/expert.h>

#define TSDISCO_MAGIC_LEN       6
#define TSDISCO_KEY_LEN         32
#define TSDISCO_NONCE_LEN       24
#define TSDISCO_HEADER_LEN      (TSDISCO_MAGIC_LEN + TSDISCO_KEY_LEN + TSDISCO_NONCE_LEN)

/* A 16-byte Poly1305 tag, then at least the message type and version. */
#define TSDISCO_MIN_BOX_LEN     (16 + 2)

/* Geneve protocol type that Tailscale uses for disco messages. */
#define TSDISCO_GENEVE_PROTOCOL 0x7A11

void proto_register_tsdisco(void);
void proto_reg_handoff_tsdisco(void);

static dissector_handle_t tsdisco_handle;

static int proto_tsdisco;

static int hf_tsdisco_magic;
static int hf_tsdisco_sender_key;
static int hf_tsdisco_nonce;
static int hf_tsdisco_box;

static int ett_tsdisco;

static expert_field ei_tsdisco_box_too_short;

static const uint8_t tsdisco_magic[TSDISCO_MAGIC_LEN] = {
    'T', 'S', 0xf0, 0x9f, 0x92, 0xac
};

static bool
tsdisco_looks_like_disco(tvbuff_t *tvb)
{
    return tvb_reported_length(tvb) >= TSDISCO_HEADER_LEN &&
        tvb_memeql(tvb, 0, tsdisco_magic, TSDISCO_MAGIC_LEN) == 0;
}

static int
dissect_tsdisco(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    proto_item *ti;
    proto_tree *tsdisco_tree;
    unsigned    box_len;

    if (!tsdisco_looks_like_disco(tvb))
        return 0;

    box_len = tvb_reported_length(tvb) - TSDISCO_HEADER_LEN;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "Tailscale Disco");
    col_clear(pinfo->cinfo, COL_INFO);

    ti = proto_tree_add_item(tree, proto_tsdisco, tvb, 0, -1, ENC_NA);
    tsdisco_tree = proto_item_add_subtree(ti, ett_tsdisco);

    proto_tree_add_item(tsdisco_tree, hf_tsdisco_magic, tvb, 0, TSDISCO_MAGIC_LEN, ENC_UTF_8);
    proto_tree_add_item(tsdisco_tree, hf_tsdisco_sender_key, tvb, TSDISCO_MAGIC_LEN, TSDISCO_KEY_LEN, ENC_NA);
    col_add_fstr(pinfo->cinfo, COL_INFO, "Sender key %s..., %u bytes encrypted",
        tvb_bytes_to_str(pinfo->pool, tvb, TSDISCO_MAGIC_LEN, 8), box_len);
    proto_tree_add_item(tsdisco_tree, hf_tsdisco_nonce, tvb, TSDISCO_MAGIC_LEN + TSDISCO_KEY_LEN, TSDISCO_NONCE_LEN, ENC_NA);
    /* Flag a short box before adding it, as there might be nothing to add. */
    if (box_len < TSDISCO_MIN_BOX_LEN)
        expert_add_info(pinfo, ti, &ei_tsdisco_box_too_short);
    if (box_len > 0)
        proto_tree_add_item(tsdisco_tree, hf_tsdisco_box, tvb, TSDISCO_HEADER_LEN, -1, ENC_NA);

    return tvb_captured_length(tvb);
}

static bool
dissect_tsdisco_heur(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    return dissect_tsdisco(tvb, pinfo, tree, data) != 0;
}

void
proto_register_tsdisco(void)
{
    static hf_register_info hf[] = {
        { &hf_tsdisco_magic,
          { "Magic", "tsdisco.magic",
            FT_STRING, BASE_NONE, NULL, 0x0,
            NULL, HFILL }
        },
        { &hf_tsdisco_sender_key,
          { "Sender disco public key", "tsdisco.sender_key",
            FT_BYTES, BASE_NONE, NULL, 0x0,
            NULL, HFILL }
        },
        { &hf_tsdisco_nonce,
          { "Nonce", "tsdisco.nonce",
            FT_BYTES, BASE_NONE, NULL, 0x0,
            NULL, HFILL }
        },
        { &hf_tsdisco_box,
          { "Encrypted message", "tsdisco.box",
            FT_BYTES, BASE_NONE, NULL, 0x0,
            "NaCl box holding the message type, version and body", HFILL }
        }
    };

    static int *ett[] = {
        &ett_tsdisco
    };

    static ei_register_info ei[] = {
        { &ei_tsdisco_box_too_short,
          { "tsdisco.box.too_short", PI_MALFORMED, PI_ERROR,
            "Encrypted message is too short to hold a disco message", EXPFILL }
        }
    };

    expert_module_t *expert_tsdisco;

    proto_tsdisco = proto_register_protocol("Tailscale Discovery Protocol", "TS DISCO", "tsdisco");
    proto_register_field_array(proto_tsdisco, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));
    expert_tsdisco = expert_register_protocol(proto_tsdisco);
    expert_register_field_array(expert_tsdisco, ei, array_length(ei));

    tsdisco_handle = register_dissector("tsdisco", dissect_tsdisco, proto_tsdisco);
}

void
proto_reg_handoff_tsdisco(void)
{
    heur_dissector_add("udp", dissect_tsdisco_heur, "Tailscale Discovery over UDP",
        "tsdisco_udp", proto_tsdisco, HEURISTIC_ENABLE);
    /* The Geneve dissector looks up its protocol type in this table. */
    dissector_add_uint("ethertype", TSDISCO_GENEVE_PROTOCOL, tsdisco_handle);
    dissector_add_for_decode_as("udp.port", tsdisco_handle);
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
