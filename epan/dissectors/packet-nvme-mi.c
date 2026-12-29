/* packet-nvme-mi.c
 * Routines for NVMe Management Interface (NVMe-MI), over MCTP
 * Copyright 2022, Jeremy Kerr <jk@codeconstruct.com.au>
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/* NVMe-MI is defined by the NVM Express Management Interface specification:
 * https://nvmexpress.org/specification/nvme-mi-specification/
 *
 * This file handles the common NVMe-MI framing (4-byte header, MIC) and
 * request/response transaction tracking.  Per-type body decoding is split
 * into separate files that each register a dissector handle into the
 * "nvme-mi.type" table keyed by the NMIMT field:
 *
 *   packet-nvme-mi-control.c  NMIMT=0  Control Primitive (section 4.2.1)
 *   packet-nvme-mi-mi.c       NMIMT=1  MI Command        (section 5)
 *   packet-nvme-mi-admin.c    NMIMT=2  Admin Command     (section 6)
 */

#include <config.h>

#include <string.h>

#include <epan/conversation.h>
#include <epan/crc32-tvb.h>
#include <epan/expert.h>
#include <epan/packet.h>
#include <epan/prefs.h>
#include <epan/proto_data.h>
#include <epan/tfs.h>
#include <wsutil/array.h>
#include <wsutil/crc32.h>
#include "packet-mctp.h"
#include "packet-nvme-mi.h"

void proto_register_nvme_mi(void);
void proto_reg_handoff_nvme_mi(void);

static int proto_nvme_mi;

#define NVME_MI_STATUS_INVALID_PARAMETER         0x04
#define NVME_MI_STATUS_UNABLE_TO_ABORT           0x08

/* Reset Type 00h, Reset NVM Subsystem (NVMe-MI 2.2 Figure 125). */
#define NVME_MI_RSTTYP_NVM_SUBSYSTEM             0x00

static dissector_handle_t nvme_mi_handle;

/* Verify the MIC; when off, the MIC is still shown and excluded from the
 * payload. */
static bool nvme_mi_check_mic = true;

/* Read the Controller Information PCIe Routing ID as an ARI Device's
 * (NVMe-MI 2.2 Figure 120 has no ARI indication). */
bool nvme_mi_ctrlinfo_ari;

/* Common NVMe-MI header fields */
static int hf_nvme_mi_mctp_mt;
static int hf_nvme_mi_mctp_ic;
static int hf_nvme_mi_csi;
static int hf_nvme_mi_type;
static int hf_nvme_mi_ror;
static int hf_nvme_mi_ciap;
static int hf_nvme_mi_meb;
static int hf_nvme_mi_mic;
static int hf_nvme_mi_mic_status;
static int hf_nvme_mi_mic_unverified;
static int hf_nvme_mi_hdr_reserved1;
static int hf_nvme_mi_hdr_reserved2;
static int hf_nvme_mi_hdr_reserved3;
static int hf_nvme_mi_pel_reserved;
static int hf_nvme_mi_mpr_reserved;

static expert_field ei_nvme_mi_duplicate_mpr;
static expert_field ei_nvme_mi_late_control_response;
static expert_field ei_nvme_mi_message_too_large;

/* Invalid Parameter Error Response - Parameter Error Location (PEL) */
static int hf_nvme_mi_status;
static int hf_nvme_mi_pel_bit;
static int hf_nvme_mi_pel_byte;

/* Error Response - the status-dependent bytes 3:1 when they carry nothing */
static int hf_nvme_mi_resp_rsvd;

/* Bytes 3:1 for Status values with no Response Message format
 * (NVMe-MI 2.2 Figure 29): Reserved runs and Vendor Specific. */
static int hf_nvme_mi_resp_undefined;
static int hf_nvme_mi_resp_vendor;

/* More Processing Required Response - More Processing Required Time (MPRT) */
static int hf_nvme_mi_mprt;

/* Request/response cross-reference fields */
static int hf_nvme_mi_response_in;
static int hf_nvme_mi_response_to;
static int hf_nvme_mi_response_time;
static int hf_nvme_mi_response_is_mpr;
static int hf_nvme_mi_prev_no_response;
static int hf_nvme_mi_replay_of;
static int hf_nvme_mi_replay_request;
static int hf_nvme_mi_replay_mpr;
static int hf_nvme_mi_replay_data;

static int ett_nvme_mi;
static int ett_nvme_mi_hdr;

static expert_field ei_nvme_mi_mic_truncated;
static expert_field ei_nvme_mi_mic_bad;
static expert_field ei_nvme_mi_req_superseded;
static expert_field ei_nvme_mi_status_absent;
static expert_field ei_nvme_mi_reserved_type;
static expert_field ei_nvme_mi_partial_replay;
static expert_field ei_nvme_mi_too_short;
static expert_field ei_nvme_mi_oob_response_ic;
static expert_field ei_nvme_mi_ror_tag_owner;
static expert_field ei_nvme_mi_control_header_flags;
static expert_field ei_nvme_mi_response_meb;
static expert_field ei_nvme_mi_aem_header;
static expert_field ei_nvme_mi_response_csi_mismatch;
static expert_field ei_nvme_mi_response_csi_candidate;
static expert_field ei_nvme_mi_response_ambiguous;
static expert_field ei_nvme_mi_aem_tag_owner;
static expert_field ei_nvme_mi_cp_csi;
static expert_field ei_nvme_mi_unable_to_abort_not_abort;
static expert_field ei_nvme_mi_reserved_status;
static expert_field ei_nvme_mi_meb_unsupported;

/* NMIMT values NVMe-MI 2.2 Figure 20 defines; others are Reserved. */
static bool
nvme_mi_type_is_known(unsigned type)
{
    return type <= NVME_MI_TYPE_AEM && type != 0x3;
}

/* Command Slot lifecycle: an AEM is neither Request nor Response (Figure 20). */
static bool
nvme_mi_type_tracks_slot(unsigned type)
{
    return nvme_mi_type_is_known(type) && type != NVME_MI_TYPE_AEM;
}

/* Dissector table keyed by the NMIMT field; sub-dissectors register here. */
static dissector_table_t nvme_mi_type_dissector_table;

/* Response Message Status (NVMe-MI 2.2 "Response Message Status Values");
 * shared with the per-type body dissectors via packet-nvme-mi.h. */
const range_string nvme_mi_status_vals[] = {
    { NVME_MI_STATUS_SUCCESS, NVME_MI_STATUS_SUCCESS, "Success" },
    { NVME_MI_STATUS_MORE_PROCESSING_REQUIRED, NVME_MI_STATUS_MORE_PROCESSING_REQUIRED, "More Processing Required" },
    { 0x02, 0x02, "Internal Error" },
    { 0x03, 0x03, "Invalid Command Opcode" },
    { NVME_MI_STATUS_INVALID_PARAMETER, NVME_MI_STATUS_INVALID_PARAMETER, "Invalid Parameter" },
    { 0x05, 0x05, "Invalid Command Size" },
    { 0x06, 0x06, "Invalid Command Input Data Size" },
    { 0x07, 0x07, "Access Denied" },
    { 0x08, 0x08, "Unable to Abort" },
    { 0x09, 0x1f, "Reserved" },
    { 0x20, 0x20, "VPD Updates Exceeded" },
    { 0x21, 0x21, "PCIe Inaccessible" },
    { 0x22, 0x22, "Management Endpoint Buffer Cleared Due to Sanitize" },
    { 0x23, 0x23, "Enclosure Services Failure" },
    { 0x24, 0x24, "Enclosure Services Transfer Failure" },
    { 0x25, 0x25, "Enclosure Failure" },
    { 0x26, 0x26, "Enclosure Services Transfer Refused" },
    { 0x27, 0x27, "Unsupported Enclosure Function" },
    { 0x28, 0x28, "Enclosure Services Unavailable" },
    { 0x29, 0x29, "Enclosure Degraded" },
    { 0x2a, 0x2a, "Sanitize In Progress" },
    { 0x2b, 0xdf, "Reserved" },
    { 0xE0, 0xFF, "Vendor Specific" },
    { 0, 0, NULL },
};

static const value_string mi_mctp_type_vals[] = {
    { 4, "NVMe-MI" },
    { 0, NULL },
};

/* The whole four-bit NMIMT domain (NVMe-MI 2.2 Figure 20). */
const value_string mi_type_vals[] = {
    { NVME_MI_TYPE_CONTROL, "Control Primitive" },
    { NVME_MI_TYPE_MI,      "NVMe-MI Command" },
    { NVME_MI_TYPE_ADMIN,   "NVMe Admin Command" },
    { 0x3,                  "Reserved" },
    { NVME_MI_TYPE_PCIE,    "PCIe Command" },
    { NVME_MI_TYPE_AEM,     "Asynchronous Event" },
    { 0x6,                  "Reserved" },
    { 0x7,                  "Reserved" },
    { 0x8,                  "Reserved" },
    { 0x9,                  "Reserved" },
    { 0xA,                  "Reserved" },
    { 0xB,                  "Reserved" },
    { 0xC,                  "Reserved" },
    { 0xD,                  "Reserved" },
    { 0xE,                  "Reserved" },
    { 0xF,                  "Reserved" },
    { 0, NULL },
};

/* PCIe Command Set opcodes (NVMe-MI 2.2 Figure 151). */
const range_string nvme_mi_pcie_opcode_vals[] = {
    { 0x00, 0x00, "PCIe Configuration Read" },
    { 0x01, 0x01, "PCIe Configuration Write" },
    { 0x02, 0x02, "PCIe Memory Read" },
    { 0x03, 0x03, "PCIe Memory Write" },
    { 0x04, 0x04, "PCIe I/O Read" },
    { 0x05, 0x05, "PCIe I/O Write" },
    { 0x06, 0xFF, "Reserved" },
    { 0, 0, NULL },
};

static const true_false_string tfs_meb = { "data in MEB", "data in message" };

/* CSI is a one-bit Command Slot selector (NVMe-MI 2.2 "NVMe-MI Message
 * Fields"). */
static const true_false_string tfs_csi = { "Command Slot 1", "Command Slot 0" };

/* MPRT is a worst-case time in 100 ms units; FFFFh means >= 6,553.5 s
 * (NVMe-MI 2.2 "More Processing Required Response Fields"). */
static void
nvme_mi_fmt_mprt(char *buf, uint32_t value)
{
    if (value == 0xffff)
        snprintf(buf, ITEM_LABEL_LENGTH, ">= %.1f s (0xffff)", 6553.5);
    else
        snprintf(buf, ITEM_LABEL_LENGTH, "%u ms (%u x 100 ms)",
                 value * 100, value);
}

bool
nvme_mi_dissect_resp_status_bytes(tvbuff_t *tvb, packet_info *pinfo,
                                  proto_tree *tree, uint8_t status)
{
    switch (status) {
    case NVME_MI_STATUS_SUCCESS:
        return true;
    case NVME_MI_STATUS_INVALID_PARAMETER:
        /* Parameter Error Location (NVMe-MI 2.2 "Invalid Parameter Error
         * Response Fields"). */
        proto_tree_add_item(tree, hf_nvme_mi_pel_bit, tvb, 1, 1, ENC_NA);
        proto_tree_add_item(tree, hf_nvme_mi_pel_reserved,
                            tvb, 1, 1, ENC_NA);
        proto_tree_add_item(tree, hf_nvme_mi_pel_byte, tvb, 2, 2,
                            ENC_LITTLE_ENDIAN);
        break;
    case NVME_MI_STATUS_MORE_PROCESSING_REQUIRED:
        /* Byte 1 is reserved; MPRT occupies bytes 3:2 (the "More Processing
         * Required Response Fields" figure). */
        proto_tree_add_item(tree, hf_nvme_mi_mpr_reserved,
                            tvb, 1, 1, ENC_NA);
        proto_tree_add_item(tree, hf_nvme_mi_mprt, tvb, 2, 2,
                            ENC_LITTLE_ENDIAN);
        break;
    default:
        /* Figure 29's "Response Message Format Section" column: the Generic Error
         * Response is for 02h, 03h, 05h-08h and 20h-2Ah only. */
        if (status >= NVME_MI_STATUS_VENDOR_FIRST)
            proto_tree_add_item(tree, hf_nvme_mi_resp_vendor, tvb, 1, 3,
                                ENC_NA);
        else if ((status >= NVME_MI_STATUS_RSVD_LOW_FIRST &&
                  status <= NVME_MI_STATUS_RSVD_LOW_LAST) ||
                 (status >= NVME_MI_STATUS_RSVD_HIGH_FIRST &&
                  status <= NVME_MI_STATUS_RSVD_HIGH_LAST)) {
            proto_tree_add_expert(tree, pinfo, &ei_nvme_mi_reserved_status,
                                  tvb, 0, 1);
            proto_tree_add_item(tree, hf_nvme_mi_resp_undefined, tvb, 1, 3,
                                ENC_NA);
        } else
            /* Generic Error Response: bytes 3:1 of the payload (message bytes
             * 7:5) are Reserved (the "Generic Error Response" figure). */
            proto_tree_add_item(tree, hf_nvme_mi_resp_rsvd,
                                tvb, 1, 3, ENC_LITTLE_ENDIAN);
        break;
    }
    return false;
}

static void
nvme_mi_append_status_info(packet_info *pinfo, tvbuff_t *tvb, unsigned type,
                           bool resp, unsigned payload_len)
{
    if (!resp || type == NVME_MI_TYPE_AEM || payload_len == 0 ||
        !tvb_bytes_exist(tvb, 4, 1))
        return;

    uint8_t status = tvb_get_uint8(tvb, 4);
    if (status != NVME_MI_STATUS_SUCCESS)
        col_append_fstr(pinfo->cinfo, COL_INFO, ": %s",
                        rval_to_str_const(status, nvme_mi_status_vals,
                                          "Unknown status"));
}

void
nvme_mi_dissect_truncated(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
                          proto_item *it, expert_field *ei, int hf_data, int off)
{
    expert_add_info(pinfo, it, ei);
    /* Captured, not reported: a -1 length needs a captured byte at off,
     * and a sliced frame can end exactly there. */
    if (tvb_captured_length_remaining(tvb, off) > 0)
        proto_tree_add_item(tree, hf_data, tvb, off, -1, ENC_NA);
}

bool
nvme_mi_resp_opcode(const struct nvme_mi_transaction *trans, uint8_t nmimt,
                    unsigned *opcode)
{
    if (!trans || !trans->req_parsed || trans->nmimt != nmimt) {
        *opcode = 0;
        return false;
    }

    *opcode = trans->opcode;
    return true;
}

bool
nvme_mi_recover_resp_opcode(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
                            proto_item *it,
                            const struct nvme_mi_transaction *trans,
                            uint8_t nmimt, int hf_opcode,
                            expert_field *ei_orphan, unsigned *opcode,
                            proto_item **opcode_it)
{
    proto_item *gi;

    if (opcode_it)
        *opcode_it = NULL;

    /* Whether the opcode is known is decided here, tree or no tree. */
    if (!nvme_mi_resp_opcode(trans, nmimt, opcode)) {
        expert_add_info(pinfo, it, ei_orphan);
        return false;
    }

    gi = proto_tree_add_uint(tree, hf_opcode, tvb, 0, 0, *opcode);
    proto_item_set_generated(gi);
    if (opcode_it)
        *opcode_it = gi;
    return true;
}

/* Publish a fully parsed request context: parse into packet scope, then
 * copy once every selector is read.  'src' must be plain data. */
void *
nvme_mi_trans_publish_body_ctx(packet_info *pinfo,
                               struct nvme_mi_transaction *trans,
                               const void *src, size_t size)
{
    void *ctx;

    if (!trans)
        return NULL;
    /* Written by the first pass only: it holds what the request said. */
    if (pinfo->fd->visited && trans->body_ctx)
        return trans->body_ctx;

    /* Allocated once: "size" counts only on the first call.  A transaction has
     * one NVMe-MI Message Type, and every body dissector reaches its context
     * only after nvme_mi_recover_resp_opcode() matched trans->nmimt, so only
     * one struct type is ever stored here. */
    if (!trans->body_ctx)
        trans->body_ctx = wmem_alloc0(wmem_file_scope(), size);
    ctx = trans->body_ctx;
    memcpy(ctx, src, size);
    return ctx;
}

/* The null EID 0 (DSP0236 Table 2) is unstable across a request/response
 * pair during EID assignment, so it is kept out of conversation keys. */
static bool
nvme_mi_addr_is_null_eid(const address *addr)
{
    return addr->type == AT_MCTP && addr->len == 1 &&
           *(const uint8_t *)addr->data == 0;
}

/* True when the transport published a symmetric, non-empty physical
 * address pair, of any width. */
static bool
nvme_mi_has_phys_addrs(packet_info *pinfo)
{
    return pinfo->net_src.type != AT_NONE &&
           pinfo->net_src.len  > 0 &&
           pinfo->net_dst.type == pinfo->net_src.type &&
           pinfo->net_dst.len  == pinfo->net_src.len;
}

static void
nvme_mi_key_add_ingress_scope(conversation_element_t *key, unsigned *n,
                              const mctp_ingress_scope *scope)
{
    key[*n].type = CE_BLOB;
    key[*n].blob.val = (const uint8_t *)scope;
    key[*n].blob.len = sizeof(*scope);
    (*n)++;
}

static void
nvme_mi_key_add_pair(conversation_element_t *key, unsigned *n,
                     const address *a, const address *b)
{
    key[*n].type = CE_ADDRESS;
    copy_address_shallow(&key[*n].addr_val, a);
    (*n)++;
    key[*n].type = CE_ADDRESS;
    copy_address_shallow(&key[*n].addr_val, b);
    (*n)++;
}

/* The pair in a fixed order, so both directions name one endpoint. */
static void
nvme_mi_key_add_canonical_pair(conversation_element_t *key, unsigned *n,
                               const address *a, const address *b)
{
    if (cmp_address(a, b) <= 0)
        nvme_mi_key_add_pair(key, n, a, b);
    else
        nvme_mi_key_add_pair(key, n, b, a);
}

/* The physical-address endpoint key: the canonical pair, the scope (which
 * must outlive the lookup) and the terminator.  The caller has checked
 * nvme_mi_has_phys_addrs(). */
static void
nvme_mi_phys_endpoint_key(const packet_info *pinfo, conversation_element_t key[4],
                          const mctp_ingress_scope *scope)
{
    unsigned n = 0;

    nvme_mi_key_add_canonical_pair(key, &n, &pinfo->net_src, &pinfo->net_dst);
    nvme_mi_key_add_ingress_scope(key, &n, scope);
    key[n].type = CE_CONVERSATION_TYPE;
    key[n].conversation_type_val = CONVERSATION_NVME_MI;
}

/* The smallest MCTP transmission unit (DSP0236 8.4.2): with at least one
 * byte in the last packet (NVMe-MI 3.2.1), a message of L bytes has at most
 * ceil(L / 64) packets. */
#define NVME_MI_BASELINE_TU 64

struct nvme_mi_response {
    struct nvme_mi_transaction *trans;
    uint32_t frame;
    uint32_t header;
    unsigned length;    /* the whole message, type byte to MIC */
    uint32_t mic;
    bool mic_good;      /* checked and right */
    bool is_mpr;
};

struct nvme_mi_replay {
    /* The last Command Message processed in the slot (NVMe-MI 2.2 Figure 46),
     * and its response, or NULL when none reached NVMe-MI. */
    struct nvme_mi_transaction *trans;
    const struct nvme_mi_response *response;
    uint32_t request_frame;
    nstime_t request_time;  /* the Replay request's (section 1.8.41) */
    uint8_t rro;
    bool damaged;           /* the replay came, but was refused */
    /* Nonzero RRO: an open command sent since on the same tag and slot. */
    const struct nvme_mi_transaction *next;
};

/* The named Command Slot as an Abort or Replay found it: its result depends
 * on the slot's state "when the ... Control Primitive is received" (NVMe-MI
 * 2.2 sections 4.2.1.3 and 4.2.1.5), not on commands sent after it. */
struct nvme_mi_cp_target {
    struct nvme_mi_transaction *occupant;
    struct nvme_mi_transaction *last_command;
    const struct nvme_mi_response *last_response;
};

struct nvme_mi_meb_size {
    uint8_t port;
    uint32_t size;
};

struct nvme_mi_meb_commands {
    uint8_t commands[32]; /* MI opcode membership, not Admin command-list authority */
};

/* Endpoint-scoped context, on a conversation keyed on the endpoint pair. */
struct nvme_mi_endpoint {
    /* The endpoint's two Command Slots (NVMe-MI 2.2 1.8.15).  A response
     * clears one only while its own transaction is the occupant.  A request
     * whose MIC failed takes neither unless the endpoint answers it. */
    struct nvme_mi_transaction *occupant[2];
    struct nvme_mi_transaction *last_command[2];
    const struct nvme_mi_response *last_response[2];
    /* The pending replays, by MCTP tag and Command Slot. */
    struct nvme_mi_replay *replay[8][2];
    /* The newest Replay request, by the same two; it ends the wait for an
     * earlier one's replay. */
    uint32_t replay_newest[8][2];
    /* The request frame of the newest Abort or Replay that took effect. */
    uint32_t cp_applied[2];
    wmem_tree_t *mebs;
    /* Keyed by PORTID, each a frame-keyed tree: the list may differ
     * among Management Endpoints (NVMe-MI 2.2 5.8.6). */
    wmem_tree_t *meb_commands;
};

void
nvme_mi_mebs_observe(struct nvme_mi_endpoint *ep, packet_info *pinfo,
                      uint8_t port, uint32_t size)
{
    if (!ep || pinfo->fd->visited)
        return;
    if (!ep->mebs)
        ep->mebs = wmem_tree_new(wmem_file_scope());
    struct nvme_mi_meb_size *obs =
        wmem_new(wmem_file_scope(), struct nvme_mi_meb_size);
    obs->port = port;
    obs->size = size;
    wmem_tree_insert32(ep->mebs, pinfo->num, obs);
}

void
nvme_mi_meb_commands_observe(struct nvme_mi_endpoint *ep, packet_info *pinfo,
                             uint8_t port, const uint8_t commands[32])
{
    if (!ep || pinfo->fd->visited)
        return;
    if (!ep->meb_commands)
        ep->meb_commands = wmem_tree_new(wmem_file_scope());
    wmem_tree_t *per_port = wmem_tree_lookup32(ep->meb_commands, port);
    if (!per_port) {
        per_port = wmem_tree_new(wmem_file_scope());
        wmem_tree_insert32(ep->meb_commands, port, per_port);
    }
    struct nvme_mi_meb_commands *obs =
        wmem_new(wmem_file_scope(), struct nvme_mi_meb_commands);
    memcpy(obs->commands, commands, sizeof(obs->commands));
    wmem_tree_insert32(per_port, pinfo->num, obs);
}

bool
nvme_mi_meb_routes(const struct nvme_mi_endpoint *ep, uint32_t frame,
                    unsigned opcode)
{
    if (!ep || !ep->mebs || !ep->meb_commands || opcode > 255)
        return false;
    const struct nvme_mi_meb_size *size =
        wmem_tree_lookup32_le(ep->mebs, frame);
    if (!size || !size->size)
        return false;
    wmem_tree_t *per_port = wmem_tree_lookup32(ep->meb_commands, size->port);
    const struct nvme_mi_meb_commands *cmds =
        per_port ? wmem_tree_lookup32_le(per_port, frame) : NULL;
    return cmds && (cmds->commands[opcode / 8] & (1U << (opcode % 8)));
}

bool
nvme_mi_mebs_known(const struct nvme_mi_endpoint *ep, uint32_t frame,
                   uint32_t *size)
{
    const struct nvme_mi_meb_size *obs =
        ep && ep->mebs ? wmem_tree_lookup32_le(ep->mebs, frame) : NULL;

    if (!obs)
        return false;
    *size = obs->size;
    return true;
}

static void
nvme_mi_clear_replay_expectations(struct nvme_mi_endpoint *ep, unsigned csi)
{
    for (unsigned tag = 0; tag < array_length(ep->replay); tag++)
        ep->replay[tag][csi] = NULL;
}

static void
nvme_mi_forget_replay(struct nvme_mi_endpoint *ep, unsigned csi)
{
    ep->last_response[csi] = NULL;
    nvme_mi_clear_replay_expectations(ep, csi);
}

/* Whether a response is the replay 'r' expects.  The replay carries the
 * original's Message Header (NVMe-MI 2.2 section 4.2.1, Replay), so match that
 * when the original was seen, else the command's NMIMT and CSI. */
static bool
nvme_mi_replay_matches(const struct nvme_mi_replay *r, uint32_t header,
                       unsigned type, bool csi)
{
    if (!r)
        return false;
    if (r->response)
        return r->response->header == header;
    return r->trans->nmimt == type && r->trans->req_csi == csi;
}

/* Frame proto-data keys: 0 the transaction, 1 the endpoint, 2 a possible
 * response CSI mismatch. */
#define NVME_MI_PROTO_DATA_FRAME         0
#define NVME_MI_PROTO_DATA_ENDPOINT      1
#define NVME_MI_PROTO_DATA_CSI_CANDIDATE 2

/* First-pass snapshot: the response's named slot was empty while the other
 * slot held an unanswered same-type request (Figure 20). */
struct nvme_mi_csi_candidate {
    uint32_t req_frame;
    uint8_t  resp_csi;
    uint8_t  req_csi;
};

/* The frame's endpoint context, resolved on the first pass: the
 * transaction key without the tag, canonically ordered.  NULL without
 * physical addresses or an assigned EID. */
static struct nvme_mi_endpoint *
nvme_mi_endpoint_for_frame(packet_info *pinfo, bool resp)
{
    struct nvme_mi_endpoint *ep;
    conversation_t *conv = NULL;
    bool has_phys, eids_usable;

    ep = (struct nvme_mi_endpoint *)
        p_get_proto_data(wmem_file_scope(), pinfo, proto_nvme_mi,
                         NVME_MI_PROTO_DATA_ENDPOINT);
    if (ep || pinfo->fd->visited)
        return ep;

    has_phys    = nvme_mi_has_phys_addrs(pinfo);
    eids_usable = !nvme_mi_addr_is_null_eid(&pinfo->src) &&
                  !nvme_mi_addr_is_null_eid(&pinfo->dst);

    if (!has_phys && !eids_usable)
        return NULL;

    {
        /* At most: 2 physical addresses + 2 EIDs + scope + terminator. */
        conversation_element_t *key =
            wmem_alloc_array(pinfo->pool, conversation_element_t, 6);
        unsigned n = 0;
        mctp_ingress_scope scope;

        mctp_ingress_scope_get(pinfo, &scope);

        if (has_phys)
            nvme_mi_key_add_canonical_pair(key, &n, &pinfo->net_src, &pinfo->net_dst);
        if (eids_usable)
            nvme_mi_key_add_canonical_pair(key, &n, &pinfo->src, &pinfo->dst);

        /* The ingress domain (an EID is unique only within one network). */
        nvme_mi_key_add_ingress_scope(key, &n, &scope);

        key[n].type                  = CE_CONVERSATION_TYPE;
        key[n].conversation_type_val = CONVERSATION_NVME_MI;

        /* Cannot collide with a transaction key: the element before the scope
         * is an address here, a tag there. */
        conv = find_conversation_full(pinfo->num, key);
        if (!conv && resp && has_phys && eids_usable) {
            conversation_element_t fallback[4];

            /* A response to a Null Destination EID request: retry without EIDs. */
            nvme_mi_phys_endpoint_key(pinfo, fallback, &scope);
            conv = find_conversation_full(pinfo->num, fallback);
        }
        if (!conv)
            conv = conversation_new_full(pinfo->num, key);
    }

    ep = conversation_get_proto_data(conv, proto_nvme_mi);
    if (!ep) {
        ep = wmem_new0(wmem_file_scope(), struct nvme_mi_endpoint);
        conversation_add_proto_data(conv, proto_nvme_mi, ep);
    }

    p_add_proto_data(wmem_file_scope(), pinfo, proto_nvme_mi,
                     NVME_MI_PROTO_DATA_ENDPOINT, ep);
    return ep;
}

/* Per-slot in-flight transaction (NULL when the slot is idle); only written
 * when !pinfo->fd->visited. */
struct nvme_mi_conv_info {
    struct nvme_mi_transaction *command_slots[2];
    /* Control Primitives pair on TAG (NVMe-MI 2.2 Figure 40, 4.2.1), in a
     * place of their own per Command Slot, without displacing the command
     * transaction. */
    struct nvme_mi_transaction *cp_slot[2];
    /* The Control Primitive whose answer last emptied each cp_slot. */
    struct nvme_mi_transaction *cp_answered[2];
};

/* Per-frame annotation; points into the shared transaction. */
struct nvme_mi_frame_info {
    struct nvme_mi_transaction *trans;
    struct nvme_mi_endpoint    *endpoint;
    bool                        is_interim_mpr;
    bool                        duplicate_mpr;
    /* Admitted as the answer to a Control Primitive that a later one to the
     * same slot on the same tag had superseded (see cp_superseded in
     * packet-nvme-mi.h). */
    bool                        cp_late;
    /* The other request that the response fits as well: an open Control
     * Primitive, or a Replay whose replay was due.  0 if none. */
    uint32_t                    rival;
    const struct nvme_mi_replay *replay;
    /* Not admitted as the answer to its slot's request: a bad MIC, an
     * unverified header-error link, NMIMT or STATUS missing (Figure 28), TAG
     * not echoed (Figure 40), or Unable to Abort with no Abort outstanding
     * (Figure 29).  It keeps its transaction for display, but gets no Request
     * In, Response Time or MPR flag.  False (zero) is admitted. */
    bool                        refused;
    /* Refused as Unable to Abort answering a Control Primitive other than
     * Abort (Figure 29, 08h). */
    bool                        unable_to_abort_not_abort;
    /* A replayed response that is its command's response of record. */
    bool                        replay_response;
    /* The unanswered transaction this request displaced, or NULL. */
    struct nvme_mi_transaction *superseded;
};

/* A request displaced an unanswered predecessor; the endpoint's choice
 * (NVMe-MI 2.2 section 4.2) is not on the wire, so a note.  Reset NVM
 * Subsystem is owed no response (section 5.9). */
static void
nvme_mi_note_superseded(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
                        proto_item *it,
                        const struct nvme_mi_transaction *prev)
{
    if (prev->req_parsed && prev->nmimt == NVME_MI_TYPE_MI &&
        prev->opcode == NVME_MI_MI_OPC_RESET &&
        prev->reset_nvm_subsystem) {
        proto_item *gi = proto_tree_add_uint(tree, hf_nvme_mi_prev_no_response,
                                             tvb, 0, 0, prev->req_frame);
        proto_item_set_generated(gi);
        return;
    }

    expert_add_info(pinfo, it, &ei_nvme_mi_req_superseded);
}

/* The frame of the outstanding request a response on `conv` would answer,
 * or 0. */
static uint32_t
nvme_mi_conv_pending_req(const conversation_t *conv, unsigned type, bool csi)
{
    const struct nvme_mi_conv_info *mi_conv =
        conversation_get_proto_data(conv, proto_nvme_mi);
    const struct nvme_mi_transaction *t;

    if (!mi_conv)
        return 0;
    if (type == NVME_MI_TYPE_CONTROL)
        t = mi_conv->cp_slot[csi];
    else
        t = mi_conv->command_slots[csi];
    return t ? t->req_frame : 0;
}

/* The NVMe-MI conversation (Command Slots) this frame belongs to. */
static struct nvme_mi_conv_info *
nvme_mi_conv_for_frame(packet_info *pinfo, bool resp, unsigned type, bool csi)
{
    conversation_t *conv;
    struct nvme_mi_conv_info *mi_conv;

    /* Conversation key: physical address pair, the EIDs once the tag owner
     * has one, and the MCTP tag.  The tag is unique only per pair; the EIDs
     * change at assignment; one address may front several endpoints. */
    {
        bool src_owns_tag = (pinfo->srcport & 0x08) != 0;
        uint32_t tag      = src_owns_tag ? pinfo->srcport : pinfo->destport;
        bool has_phys     = nvme_mi_has_phys_addrs(pinfo);

        const address *owner_eid  = src_owns_tag ? &pinfo->src : &pinfo->dst;
        const address *device_eid = src_owns_tag ? &pinfo->dst : &pinfo->src;
        bool eids_usable = !nvme_mi_addr_is_null_eid(owner_eid);

        /* At most: 2 addresses + 2 EIDs + tag + scope + terminator. */
        conversation_element_t *key =
            wmem_alloc_array(pinfo->pool, conversation_element_t, 8);
        unsigned n = 0;
        unsigned device_eid_pos = 0;
        mctp_ingress_scope scope;

        mctp_ingress_scope_get(pinfo, &scope);

        if (has_phys)
            nvme_mi_key_add_pair(key, &n,
                    src_owns_tag ? &pinfo->net_src : &pinfo->net_dst,
                    src_owns_tag ? &pinfo->net_dst : &pinfo->net_src);

        if (eids_usable) {
            key[n].type = CE_ADDRESS;
            copy_address_shallow(&key[n].addr_val, owner_eid);
            n++;
            /* A null device EID (Table 2) is left out of the key. */
            if (!nvme_mi_addr_is_null_eid(device_eid)) {
                device_eid_pos = n;
                key[n].type = CE_ADDRESS;
                copy_address_shallow(&key[n].addr_val, device_eid);
                n++;
            }
        } else if (!has_phys) {
            /* Pre-assignment on a transport with no physical addresses:
             * the tag owner (the null EID) and the tag are all there is. */
            key[n].type = CE_ADDRESS;
            copy_address_shallow(&key[n].addr_val, owner_eid);
            n++;
        }

        key[n].type     = CE_UINT;
        key[n].uint_val = tag;
        n++;
        /* The ingress domain, after the tag. */
        nvme_mi_key_add_ingress_scope(key, &n, &scope);
        key[n].type                  = CE_CONVERSATION_TYPE;
        key[n].conversation_type_val = CONVERSATION_NVME_MI;

        conv = find_conversation_full(pinfo->num, key);
        if (resp && device_eid_pos != 0) {
            /* A response may also answer a Null Destination EID request,
             * keyed without the device EID (DSP0236 Table 2): retry that
             * shape, keeping the physical pair when the binding has one.
             * Take it when the full key has nothing, or when its slot holds
             * the later outstanding request (NVMe-MI 2.2 section 4.2). */
            conversation_element_t *fb =
                wmem_alloc_array(pinfo->pool, conversation_element_t, 8);
            conversation_t *null_conv;
            unsigned f = 0, i;

            for (i = 0; i < n; i++) {
                if (i == device_eid_pos)
                    continue;
                fb[f++] = key[i];
            }
            fb[f].type                  = CE_CONVERSATION_TYPE;
            fb[f].conversation_type_val = CONVERSATION_NVME_MI;

            null_conv = find_conversation_full(pinfo->num, fb);
            if (null_conv && conv) {
                bool slot = csi;

                /* As for the match itself: the other slot, if none is
                 * outstanding on the named one. */
                if (type == NVME_MI_TYPE_CONTROL &&
                    !nvme_mi_conv_pending_req(null_conv, type, csi) &&
                    !nvme_mi_conv_pending_req(conv, type, csi))
                    slot = !csi;
                if (nvme_mi_conv_pending_req(null_conv, type, slot) >
                    nvme_mi_conv_pending_req(conv, type, slot))
                    conv = null_conv;
            } else if (null_conv) {
                conv = null_conv;
            }
        }
        if (!conv)
            conv = conversation_new_full(pinfo->num, key);
    }
    mi_conv = conversation_get_proto_data(conv, proto_nvme_mi);
    if (!mi_conv) {
        mi_conv = wmem_new0(wmem_file_scope(), struct nvme_mi_conv_info);
        conversation_add_proto_data(conv, proto_nvme_mi, mi_conv);
    }

    return mi_conv;
}

/* Record this frame as the response a Replay would resend, if `trans` is still
 * the slot's last command: a late answer to an aborted command cannot revive
 * replay. */
static void
nvme_mi_record_response(struct nvme_mi_endpoint *ep, unsigned csi,
                        struct nvme_mi_transaction *trans, tvbuff_t *tvb,
                        packet_info *pinfo, bool is_mpr, bool integrity_ok)
{
    struct nvme_mi_response *response;

    if (ep->last_command[csi] != trans)
        return;

    response = wmem_new0(wmem_file_scope(), struct nvme_mi_response);
    response->trans = trans;
    response->frame = pinfo->num;
    response->header = tvb_get_letohl(tvb, 0);
    response->length = tvb_reported_length(tvb);
    response->is_mpr = is_mpr;
    response->mic_good = integrity_ok;
    if (integrity_ok)
        response->mic = tvb_get_letohl(tvb, response->length - 4);
    ep->last_response[csi] = response;
}

/* Whether the MICs show that a response is not the replay of 'original', which
 * has "the original MIC" (NVMe-MI 2.2 section 4.2.1.5).  Only two good ones do:
 * a damaged original is a reason for a Replay.  A replayed MPR has a new More
 * Processing Required Time, so another MIC. */
static bool
nvme_mi_not_replay_of(const struct nvme_mi_response *original, tvbuff_t *tvb,
                      bool integrity_ok)
{
    return original->mic_good && integrity_ok && !original->is_mpr &&
           original->mic != tvb_get_letohl(tvb, tvb_reported_length(tvb) - 4);
}

/* One NVMe-MI message, as far as its header, MIC and any Replay tell. */
struct nvme_mi_msg {
    /* The Message Header, and its items for expert infos. */
    bool resp, csi, meb, ciap;
    unsigned type;
    proto_item *ti;             /* the whole message */
    proto_item *hdr_it, *ic_it, *csi_it, *type_it, *ror_it, *ciap_it, *meb_it;
    bool out_of_band;
    bool ror_mismatch;          /* ROR contradicts the MCTP Tag Owner bit */
    unsigned transport_tag;
    unsigned payload_len;       /* without the header and MIC */
    bool status_absent;         /* a response without its Status byte */
    /* integrity_ok: the check ran and passed; mic_bad: it ran and failed.
     * No verdict leaves both false. */
    bool mic_enabled, mic_computed, integrity_ok, mic_bad;
    uint32_t mic_crc;
    /* The Replay this message answers, or NULL. */
    const struct nvme_mi_replay *replay;
    bool partial_replay;        /* it asked for a part (nonzero RRO) */
    bool replayed_final;        /* the final response, sent for an MPR */
    bool replay_response;       /* the command's response of record */
};

/* What a response says about which request it answers. */
struct nvme_mi_answer {
    bool status_known;      /* false: a command's response without its status */
    bool is_mpr;
    /* A Control Primitive answer pairs by its TAG on Success, or as an
     * Abort's on Unable to Abort (Figures 29 and 40). */
    bool by_tag;
    bool unable_to_abort;
    uint8_t tag;
};

/* Whether a Success (by TAG) or Unable to Abort cannot answer 'trans', a
 * Control Primitive (NVMe-MI 2.2 Figures 29 and 40). */
static bool
nvme_mi_cp_mismatch(const struct nvme_mi_transaction *trans,
                    const struct nvme_mi_answer *answer)
{
    return (answer->by_tag && trans->ctl_tag_known && answer->tag != trans->ctl_tag) ||
           (answer->unable_to_abort && trans->req_parsed &&
            trans->opcode != NVME_MI_CP_OPC_ABORT);
}

/* The last unanswered primitive to a Command Slot that a response answers: by
 * TAG, an Abort (for Unable to Abort), else any.  One whose MIC failed only if
 * no other fits, as the endpoint discards it (section 3.2.1).  With 'match',
 * the next one besides it that can still get a response (a damaged one is not
 * sent again).  Goes back at most 9 primitives; NULL if none. */
static struct nvme_mi_transaction *
nvme_mi_cp_find(const struct nvme_mi_conv_info *mi_conv, bool csi,
                const struct nvme_mi_answer *answer,
                const struct nvme_mi_transaction *match)
{
    struct nvme_mi_transaction *t = mi_conv->cp_slot[csi];
    struct nvme_mi_transaction *discarded = NULL;

    if (!t && mi_conv->cp_answered[csi])
        t = mi_conv->cp_answered[csi]->cp_superseded;
    for (unsigned hops = 0; t && hops < 9; hops++, t = t->cp_superseded) {
        if (t->resp_frame || t == match || (match && t->resp_mic_bad) ||
            (answer->by_tag && !(t->ctl_tag_known && t->ctl_tag == answer->tag)) ||
            (answer->unable_to_abort &&
             !(t->req_parsed && t->opcode == NVME_MI_CP_OPC_ABORT)))
            continue;
        if (!t->req_mic_bad)
            return t;
        if (!discarded)
            discarded = t;
    }
    return discarded;
}

/* The primitive a response answers: the last one to the slot the response
 * names (Figure 20), else one that fits, which may be superseded (section
 * 4.2.1), else the same for the other slot, whose link gets the CSI warning. */
static struct nvme_mi_transaction *
nvme_mi_cp_match(const struct nvme_mi_conv_info *mi_conv, const struct nvme_mi_msg *msg,
                 const struct nvme_mi_answer *answer,
                 struct nvme_mi_transaction *trans)
{
    if (!msg->mic_bad &&
        (!trans || trans->req_mic_bad || nvme_mi_cp_mismatch(trans, answer))) {
        struct nvme_mi_transaction *match =
            nvme_mi_cp_find(mi_conv, msg->csi, answer, NULL);

        if (!match)
            match = nvme_mi_cp_find(mi_conv, !msg->csi, answer, NULL);
        if (match)
            trans = match;
    }
    return trans ? trans : mi_conv->cp_slot[!msg->csi];
}

/* The frame of another open request that an admitted response fits as well, or
 * 0: a primitive to the same slot (both MICs failed or neither did), or the
 * Replay whose replay was due when the command was sent, unless an Abort or an
 * MPR to the command shows that it ended.  A whole replay has the original's
 * length and MIC and is an MPR only if that was; a part fails the MIC check.
 * Without the original, any response fits. */
static uint32_t
nvme_mi_find_rival(tvbuff_t *tvb, const struct nvme_mi_msg *msg,
                   const struct nvme_mi_conv_info *mi_conv,
                   const struct nvme_mi_endpoint *ep,
                   const struct nvme_mi_transaction *trans,
                   const struct nvme_mi_answer *answer)
{
    const struct nvme_mi_replay *due = trans->ended_replay;

    if (msg->type == NVME_MI_TYPE_CONTROL) {
        const struct nvme_mi_transaction *other =
            nvme_mi_cp_find(mi_conv, trans->req_csi, answer, trans);

        return other && other->req_mic_bad == trans->req_mic_bad ? other->req_frame : 0;
    }

    if (!ep || !due || due->damaged || trans->mpr_count ||
        due->request_frame < ep->cp_applied[msg->csi] ||
        !nvme_mi_replay_matches(due, tvb_get_letohl(tvb, 0), msg->type, msg->csi))
        return 0;
    if (due->rro)
        return msg->integrity_ok ? 0 : due->request_frame;
    if (!due->response || due->response->is_mpr ||
        (!answer->is_mpr && due->response->length == tvb_reported_length(tvb) &&
         !nvme_mi_not_replay_of(due->response, tvb, msg->integrity_ok)))
        return due->request_frame;
    return 0;
}

/* MI 2.2 section 4.2.1.3 (Abort), Figs 29/42: Success with CPAS 00/01/10 only.
 * Only a verified response undoes a Security Send.  A command sent after the
 * Abort is not aborted. */
static void
nvme_mi_apply_abort(packet_info *pinfo, const struct nvme_mi_msg *msg,
                    struct nvme_mi_endpoint *ep, const struct nvme_mi_transaction *trans,
                    const struct nvme_mi_cp_target *target, uint16_t cpsr)
{
    bool csi = msg->csi;

    if ((cpsr & 3) == 1 && msg->integrity_ok && target->occupant &&
        !target->occupant->resp_frame)
        nvme_mi_admin_command_aborted(pinfo, target->occupant);
    if (ep->occupant[csi] == target->occupant)
        ep->occupant[csi] = NULL;
    ep->cp_applied[csi] = MAX(ep->cp_applied[csi], trans->req_frame);
    if (ep->last_command[csi] == target->last_command) {
        ep->last_command[csi] = NULL;
        nvme_mi_forget_replay(ep, csi);
    }
}

/* Expect the replay, of the slot's latest command when the Replay was sent,
 * even if answered since.  If the endpoint never received that command, it
 * replays an older response (Appendix E step 3b), which often has the same
 * bytes and is then taken for this command's. */
static void
nvme_mi_apply_replay(const struct nvme_mi_msg *msg, const struct nvme_mi_conv_info *mi_conv,
                     struct nvme_mi_endpoint *ep, const struct nvme_mi_transaction *trans,
                     const struct nvme_mi_cp_target *target, uint16_t cpsr)
{
    bool csi = msg->csi;
    struct nvme_mi_transaction *cmd = ep->last_command[csi];
    const struct nvme_mi_response *original = ep->last_response[csi];

    if (cmd && cmd->req_frame > trans->req_frame) {
        cmd = target->last_command;
        original = target->last_response;
    }
    ep->cp_applied[csi] = trans->req_frame;
    nvme_mi_clear_replay_expectations(ep, csi);
    if (!(cpsr & 1) || !cmd)
        return;

    struct nvme_mi_transaction *next = mi_conv->command_slots[csi];
    struct nvme_mi_replay *expectation =
        wmem_new0(wmem_file_scope(), struct nvme_mi_replay);
    /* RR with no response seen: the original was paused or cut off in the
     * Transmit state (section 4.2.1.5). */
    expectation->trans = cmd;
    expectation->response = original;
    expectation->request_frame = trans->req_frame;
    expectation->request_time = trans->req_time;
    expectation->rro = trans->replay_rro;
    /* A command sent since on this tag and slot stops the replay (section
     * 4.2), so the next response is its own, unless the MIC or NMIMT shows a
     * replay.  A later Replay stops it too. */
    if (next && next->nmimt == cmd->nmimt &&
        !next->resp_frame && !next->req_mic_bad &&
        next->req_frame > trans->req_frame)
        expectation->next = next;
    if (expectation->next && !expectation->rro)
        next->ended_replay = expectation;
    else if (ep->replay_newest[msg->transport_tag][csi] <= trans->req_frame)
        ep->replay[msg->transport_tag][csi] = expectation;
}

/* What the Success of an Abort or Replay changes.  It acts on the slot as the
 * primitive found it; with no endpoint then, as it is now.  An earlier
 * primitive may not be performed (section 4.2.1), but its Success says that it
 * was. */
static void
nvme_mi_apply_cp(tvbuff_t *tvb, packet_info *pinfo, const struct nvme_mi_msg *msg,
                 const struct nvme_mi_conv_info *mi_conv, struct nvme_mi_endpoint *ep,
                 const struct nvme_mi_transaction *trans)
{
    if (trans->req_mic_bad || !trans->req_parsed || !trans->ctl_tag_known ||
        trans->req_csi != msg->csi || msg->payload_len != 4)
        return;

    uint16_t cpsr = tvb_get_letohs(tvb, 6);
    const struct nvme_mi_cp_target now = {
        ep->occupant[msg->csi], ep->last_command[msg->csi],
        ep->last_response[msg->csi]
    };
    const struct nvme_mi_cp_target *target =
        trans->cp_target ? trans->cp_target : &now;

    if (trans->opcode == NVME_MI_CP_OPC_ABORT && (cpsr & 3) != 3)
        nvme_mi_apply_abort(pinfo, msg, ep, trans, target, cpsr);
    /* Unless a later Abort or Replay ended this replay (sections 4.2.1.3 and
     * 4.2.1.5). */
    else if (trans->opcode == NVME_MI_CP_OPC_REPLAY &&
             trans->req_frame > ep->cp_applied[msg->csi])
        nvme_mi_apply_replay(msg, mi_conv, ep, trans, target, cpsr);
}

/* For a response with no request: note one that waits in the other slot. */
static void
nvme_mi_note_csi_candidate(packet_info *pinfo, const struct nvme_mi_msg *msg,
                           const struct nvme_mi_conv_info *mi_conv)
{
    const struct nvme_mi_transaction *other = mi_conv->command_slots[!msg->csi];

    if (msg->type == NVME_MI_TYPE_CONTROL || !msg->out_of_band || msg->mic_bad)
        return;

    if (other && other->nmimt == msg->type &&
        other->req_csi == !msg->csi && !other->resp_frame &&
        other->req_frame < pinfo->num) {
        struct nvme_mi_csi_candidate *cand =
            wmem_new(wmem_file_scope(), struct nvme_mi_csi_candidate);

        cand->req_frame = other->req_frame;
        cand->resp_csi  = msg->csi;
        cand->req_csi   = other->req_csi;
        p_add_proto_data(wmem_file_scope(), pinfo, proto_nvme_mi,
                         NVME_MI_PROTO_DATA_CSI_CANDIDATE, cand);
    }
}

/* First pass: pair a response with its request.  Returns NULL if none. */
static struct nvme_mi_frame_info *
nvme_mi_track_response(tvbuff_t *tvb, packet_info *pinfo, const struct nvme_mi_msg *msg,
                       struct nvme_mi_conv_info *mi_conv, struct nvme_mi_endpoint *ep)
{
    bool control = msg->type == NVME_MI_TYPE_CONTROL;
    bool csi = msg->csi;
    bool have_status = msg->payload_len >= 1 && tvb_bytes_exist(tvb, 4, 1);
    uint8_t status = have_status ? tvb_get_uint8(tvb, 4) : 0;
    struct nvme_mi_answer answer = {
        .status_known = control || have_status,
        .is_mpr = !control && have_status &&
                  status == NVME_MI_STATUS_MORE_PROCESSING_REQUIRED,
        .by_tag = msg->payload_len >= 4 && tvb_bytes_exist(tvb, 4, 4) &&
                  status == NVME_MI_STATUS_SUCCESS,
        .unable_to_abort = have_status && status == NVME_MI_STATUS_UNABLE_TO_ABORT,
    };
    struct nvme_mi_transaction **slot = control ? &mi_conv->cp_slot[csi]
                                                : &mi_conv->command_slots[csi];
    struct nvme_mi_transaction *trans;

    if (answer.by_tag)
        answer.tag = tvb_get_uint8(tvb, 5);

    /* Only a replay answers a command without emptying its slot here.  A
     * Replay stops the original's transmission (NVMe-MI 2.2 section
     * 4.2.1.5), so nothing more on this tag answers the command. */
    if (*slot && (*slot)->resp_frame)
        *slot = NULL;
    trans = *slot;
    if (control)
        trans = nvme_mi_cp_match(mi_conv, msg, &answer, trans);
    if (!trans) {
        nvme_mi_note_csi_candidate(pinfo, msg, mi_conv);
        return NULL;
    }

    /* Reuse the request's endpoint identity. */
    if (trans->endpoint)
        ep = trans->endpoint;

    /* A wrong TAG echo, or Unable to Abort for a non-Abort. */
    bool refused = msg->mic_bad || trans->nmimt != msg->type || msg->status_absent;
    bool cp_mismatch = !refused && control && nvme_mi_cp_mismatch(trans, &answer);
    refused |= cp_mismatch;

    /* A Null Destination EID request without physical addresses has
     * no endpoint (DSP0236 Table 2).  Its response names the device,
     * whose Command Slot the request held, unless a newer command
     * went there since (NVMe-MI 2.2 section 4.2).  trans->endpoint
     * stays NULL, as body dissectors read it on every pass.  Likewise,
     * an answered request whose MIC failed was not discarded. */
    if (ep && (!trans->endpoint || trans->req_mic_bad) &&
        !refused && answer.status_known && !control &&
        (!ep->last_command[csi] ||
         ep->last_command[csi]->req_frame < trans->req_frame)) {
        ep->occupant[csi] = trans;
        ep->last_command[csi] = trans;
        nvme_mi_forget_replay(ep, csi);
    }

    struct nvme_mi_frame_info *fi =
        wmem_new0(wmem_file_scope(), struct nvme_mi_frame_info);
    fi->trans = trans;
    fi->endpoint = ep;
    fi->is_interim_mpr = answer.is_mpr;
    fi->refused = refused;
    fi->unable_to_abort_not_abort = cp_mismatch && answer.unable_to_abort;
    fi->cp_late = control && trans != mi_conv->cp_slot[trans->req_csi];
    trans->resp_mic_bad |= msg->mic_bad;
    p_add_proto_data(wmem_file_scope(), pinfo, proto_nvme_mi,
                     NVME_MI_PROTO_DATA_FRAME, fi);
    if (refused)
        return fi;

    fi->rival = nvme_mi_find_rival(tvb, msg, mi_conv, ep, trans, &answer);
    if (answer.is_mpr) {
        fi->duplicate_mpr = trans->mpr_count != 0;
        trans->mpr_count++;
    }

    if (ep && answer.status_known && !control)
        nvme_mi_record_response(ep, csi, trans, tvb, pinfo, answer.is_mpr,
                                msg->integrity_ok);
    if (ep && control && answer.by_tag)
        nvme_mi_apply_cp(tvb, pinfo, msg, mi_conv, ep, trans);

    /* An MPR or an unknown status leaves the slot open. */
    if (answer.is_mpr || !answer.status_known)
        return fi;
    trans->resp_frame = pinfo->num;
    if (!control) {
        *slot = NULL;
        /* Release the endpoint slot only if this transaction holds it. */
        if (ep && ep->occupant[csi] == trans)
            ep->occupant[csi] = NULL;
    } else if (!fi->cp_late) {
        /* A late answer leaves the newer primitive in the slot. */
        mi_conv->cp_slot[trans->req_csi] = NULL;
        mi_conv->cp_answered[trans->req_csi] = trans;
    }
    return fi;
}

/* Capture fixed CP metadata independently of body/tree dispatch. */
static void
nvme_mi_record_cp_request(tvbuff_t *tvb, packet_info *pinfo, const struct nvme_mi_msg *msg,
                          const struct nvme_mi_endpoint *ep,
                          struct nvme_mi_transaction *trans)
{
    trans->opcode = tvb_get_uint8(tvb, 4);
    trans->ctl_tag = tvb_get_uint8(tvb, 5);
    trans->ctl_tag_known = true;
    trans->req_parsed = true;
    trans->replay_rro = tvb_get_uint8(tvb, 6);
    if (!ep)
        return;

    const struct nvme_mi_response *last_response = ep->last_response[msg->csi];
    /* Figure 46 refuses an RRO beyond the response it replays: the
     * slot's last final response, if seen, over MCTP. */
    if (trans->opcode == NVME_MI_CP_OPC_REPLAY && pinfo->ptype == PT_MCTP &&
        last_response && !last_response->is_mpr)
        trans->replay_packets_max =
            (last_response->length + NVME_MI_BASELINE_TU - 1) / NVME_MI_BASELINE_TU;
    if (trans->opcode == NVME_MI_CP_OPC_ABORT ||
        trans->opcode == NVME_MI_CP_OPC_REPLAY) {
        struct nvme_mi_cp_target *target =
            wmem_new(wmem_file_scope(), struct nvme_mi_cp_target);

        target->occupant      = ep->occupant[msg->csi];
        target->last_command  = ep->last_command[msg->csi];
        target->last_response = last_response;
        trans->cp_target = target;
    }
}

/* First pass: put a request in its Command Slot. */
static struct nvme_mi_frame_info *
nvme_mi_track_request(tvbuff_t *tvb, packet_info *pinfo, const struct nvme_mi_msg *msg,
                      struct nvme_mi_conv_info *mi_conv, struct nvme_mi_endpoint *ep)
{
    bool control = msg->type == NVME_MI_TYPE_CONTROL;
    bool csi = msg->csi;
    unsigned tag = msg->transport_tag;
    bool have_opcode = msg->payload_len >= 1 && tvb_bytes_exist(tvb, 4, 1);
    uint8_t opcode = have_opcode ? tvb_get_uint8(tvb, 4) : 0;
    struct nvme_mi_transaction **slot = control ? &mi_conv->cp_slot[csi]
                                                : &mi_conv->command_slots[csi];
    /* A request's failed MIC may not mean the endpoint discarded it. */
    struct nvme_mi_transaction *trans =
        wmem_new0(wmem_file_scope(), struct nvme_mi_transaction);

    trans->endpoint  = ep;
    trans->req_frame = pinfo->num;
    trans->req_time  = pinfo->fd->abs_ts;
    trans->nmimt     = (uint8_t)msg->type;
    /* The request's integrity verdict, for retention only. */
    trans->req_integrity_ok = msg->integrity_ok;
    trans->req_mic_bad      = msg->mic_bad;
    /* The slot this request named, for the response to echo. */
    trans->req_csi       = csi;
    trans->req_meb       = msg->meb;
    /* A command or another Replay ends the wait for this slot's replay on
     * this tag.  Other primitives, and requests to the other slot, leave
     * the replay to come (sections 4.2 and 4.2.1). */
    if (ep && (!control || opcode == NVME_MI_CP_OPC_REPLAY)) {
        if (control)
            ep->replay_newest[tag][csi] = pinfo->num;
        else
            trans->ended_replay = ep->replay[tag][csi];
        ep->replay[tag][csi] = NULL;
    }

    /* Record the opcode here, so recovery survives a disabled body. */
    if (control) {
        if (msg->payload_len >= 4 && tvb_bytes_exist(tvb, 4, 4))
            nvme_mi_record_cp_request(tvb, pinfo, msg, ep, trans);
    } else if (have_opcode) {
        trans->opcode     = opcode;
        trans->req_parsed = true;
    }

    /* A Reset's RSTTYP too (NMD0 bits 31:24, message byte 11;
     * Figures 67 and 125), so that a Reset NVM Subsystem is owed no
     * response (section 5.9) with the body disabled or the capture
     * cut after byte 11.  The whole NCREQ must be reported. */
    if (msg->type == NVME_MI_TYPE_MI &&
        trans->opcode == NVME_MI_MI_OPC_RESET &&
        msg->payload_len >= 12 && tvb_bytes_exist(tvb, 11, 1))
        trans->reset_nvm_subsystem =
            tvb_get_uint8(tvb, 11) == NVME_MI_RSTTYP_NVM_SUBSYSTEM;

    struct nvme_mi_frame_info *fi =
        wmem_new0(wmem_file_scope(), struct nvme_mi_frame_info);
    fi->trans = trans;
    fi->endpoint = ep;
    /* A displaced Control Primitive is not reported (section 4.2.1).
     * Displacement is asked of the endpoint's slots.  A request whose MIC
     * failed is discarded, its slot back to Idle (sections 3.2.1 and 4.2),
     * so it displaces nothing and a Replay does not name it; a response
     * to it shows that the endpoint did process it. */
    if (!control && ep && !msg->mic_bad) {
        fi->superseded = ep->occupant[csi];
        ep->occupant[csi] = trans;
        ep->last_command[csi] = trans;
        nvme_mi_forget_replay(ep, csi);
    }
    p_add_proto_data(wmem_file_scope(), pinfo, proto_nvme_mi,
                     NVME_MI_PROTO_DATA_FRAME, fi);

    if (control && *slot && !(*slot)->resp_frame)
        trans->cp_superseded = *slot;
    *slot = trans;
    return fi;
}

static void
nvme_mi_dissect_header(tvbuff_t *tvb, proto_tree *tree, struct nvme_mi_msg *msg)
{
    proto_tree *nvme_mi_hdr_tree = proto_tree_add_subtree(tree, tvb, 0, 4,
        ett_nvme_mi_hdr, &msg->hdr_it, "NVMe-MI header");

    proto_tree_add_item(nvme_mi_hdr_tree, hf_nvme_mi_mctp_mt,
                        tvb, 0, 4, ENC_LITTLE_ENDIAN);
    msg->ic_it = proto_tree_add_item_ret_boolean(nvme_mi_hdr_tree, hf_nvme_mi_mctp_ic, tvb, 0, 4,
        ENC_LITTLE_ENDIAN, &msg->mic_enabled);
    msg->csi_it = proto_tree_add_item_ret_boolean(nvme_mi_hdr_tree, hf_nvme_mi_csi, tvb, 0, 4,
        ENC_LITTLE_ENDIAN, &msg->csi);
    msg->type_it = proto_tree_add_item_ret_uint(nvme_mi_hdr_tree, hf_nvme_mi_type, tvb, 0, 4,
        ENC_LITTLE_ENDIAN, &msg->type);
    msg->ror_it = proto_tree_add_item_ret_boolean(nvme_mi_hdr_tree, hf_nvme_mi_ror, tvb, 0, 4,
        ENC_LITTLE_ENDIAN, &msg->resp);
    msg->ciap_it = proto_tree_add_item_ret_boolean(nvme_mi_hdr_tree, hf_nvme_mi_ciap, tvb, 0, 4,
        ENC_LITTLE_ENDIAN, &msg->ciap);
    msg->meb_it = proto_tree_add_item_ret_boolean(nvme_mi_hdr_tree, hf_nvme_mi_meb, tvb, 0, 4,
        ENC_LITTLE_ENDIAN, &msg->meb);

    proto_tree_add_item(nvme_mi_hdr_tree, hf_nvme_mi_hdr_reserved1,
                        tvb, 0, 4, ENC_LITTLE_ENDIAN);
    proto_tree_add_item(nvme_mi_hdr_tree, hf_nvme_mi_hdr_reserved2,
                        tvb, 0, 4, ENC_LITTLE_ENDIAN);
    proto_tree_add_item(nvme_mi_hdr_tree, hf_nvme_mi_hdr_reserved3,
                        tvb, 0, 4, ENC_LITTLE_ENDIAN);
}

/* The rules for the header bits; sets msg->ror_mismatch. */
static void
nvme_mi_check_header(tvbuff_t *tvb, packet_info *pinfo, struct nvme_mi_msg *msg)
{
    if (msg->out_of_band && (msg->resp || msg->type == NVME_MI_TYPE_AEM) && !msg->mic_enabled)
        expert_add_info(pinfo, msg->ic_it, &ei_nvme_mi_oob_response_ic);
    if (msg->type == NVME_MI_TYPE_CONTROL) {
        /* Figure 20: a Control Primitive request with either bit set draws
         * an Invalid Parameter Error Response whose PEL names that bit. */
        if (msg->ciap)
            expert_add_info_format(pinfo, msg->ciap_it,
                &ei_nvme_mi_control_header_flags,
                msg->resp ? "CIAP set to 1 is prohibited in a Control Primitive"
                       " (NVMe-MI 'NVMe-MI Message Fields')"
                     : "CIAP set to 1 is prohibited in a Control Primitive;"
                       " the Management Endpoint returns an Invalid Parameter"
                       " Error Response with PEL indicating CIAP"
                       " (NVMe-MI 'NVMe-MI Message Fields')");
        if (msg->meb)
            expert_add_info_format(pinfo, msg->meb_it,
                &ei_nvme_mi_control_header_flags,
                msg->resp ? "MEB set to 1 is prohibited in a Control Primitive"
                       " (NVMe-MI 'NVMe-MI Message Fields')"
                     : "MEB set to 1 is prohibited in a Control Primitive;"
                       " the Management Endpoint returns an Invalid Parameter"
                       " Error Response with PEL indicating MEB"
                       " (NVMe-MI 'NVMe-MI Message Fields')");
    } else if (msg->type == NVME_MI_TYPE_AEM) {
        /* MI 2.2 Figure 20: ROR does not apply to an AEM and is cleared, as
         * are CIAP and MEB; section 4.4.4 a): Tag Owner is set. */
        proto_item_append_text(msg->ror_it, " (not applicable to AEMs)");
        if (msg->resp)
            expert_add_info_format(pinfo, msg->ror_it, &ei_nvme_mi_aem_header,
                "ROR shall be cleared to 0 in an Asynchronous Event Message"
                " (NVMe-MI 'NVMe-MI Message Fields')");
        if (msg->ciap)
            expert_add_info_format(pinfo, msg->ciap_it, &ei_nvme_mi_aem_header,
                "CIAP shall be cleared to 0 in an Asynchronous Event Message"
                " (NVMe-MI 'NVMe-MI Message Fields')");
        if (msg->meb)
            expert_add_info_format(pinfo, msg->meb_it, &ei_nvme_mi_aem_header,
                "MEB set to 1 is prohibited outside a Command Message"
                " (NVMe-MI 'NVMe-MI Message Fields')");
        if (msg->csi)
            expert_add_info_format(pinfo, msg->csi_it, &ei_nvme_mi_aem_header,
                "CSI shall be cleared to 0 in an Asynchronous Event Message"
                " (NVMe-MI 'NVMe-MI Message Fields')");
        if (msg->out_of_band && !(pinfo->srcport & 0x08))
            expert_add_info(pinfo, msg->hdr_it, &ei_nvme_mi_aem_tag_owner);
    } else if (msg->resp && msg->meb) {
        expert_add_info(pinfo, msg->meb_it, &ei_nvme_mi_response_meb);
    }
    /* MI 2.2 sections 4.2.1.1 and 4.2.1.2: CSI is unused by Pause and
     * Resume, and set it draws an Invalid Parameter Error Response. */
    if (msg->type == NVME_MI_TYPE_CONTROL && !msg->resp && msg->csi &&
        tvb_reported_length(tvb) >= 5 && tvb_bytes_exist(tvb, 4, 1) && tvb_get_uint8(tvb, 4) <= 0x01)
        expert_add_info(pinfo, msg->csi_it, &ei_nvme_mi_cp_csi);
    /* ROR must match the MCTP Tag Owner bit (DSP0236 8.2): the receiver drops
     * a message that disagrees (MI 2.2 Figure 20, TP6042; DSP0236 8.7; MI 2.2
     * Figure 43 BUEMT), so it takes no part in Command Slot pairing. */
    msg->ror_mismatch = msg->out_of_band && msg->type != NVME_MI_TYPE_AEM &&
        msg->resp == ((pinfo->srcport & 0x08) != 0);
    if (msg->ror_mismatch)
        expert_add_info_format(pinfo, msg->ror_it, &ei_nvme_mi_ror_tag_owner,
            msg->resp ? "ROR is set but the MCTP Tag Owner bit marks this a"
                   " request: the Responder drops it without a response and"
                   " sets BPOPL (NVMe-MI 'NVMe-MI Message Fields')"
                 : "ROR marks a Request Message but the MCTP Tag Owner bit"
                   " is clear, claiming the tag was originated by the"
                   " Management Endpoint; it drops the message if it did not"
                   " originate that tag (DSP0236 8.7)");
}

/* The replay that a response is, on the first pass from what its endpoint
 * expects. */
static const struct nvme_mi_replay *
nvme_mi_find_replay(tvbuff_t *tvb, packet_info *pinfo, const struct nvme_mi_msg *msg,
                    const struct nvme_mi_endpoint *ep, const struct nvme_mi_frame_info *fi)
{
    if (!pinfo->fd->visited && msg->resp &&
        msg->type != NVME_MI_TYPE_CONTROL && nvme_mi_type_tracks_slot(msg->type) &&
        !(pinfo->srcport & 0x08)) {
        const struct nvme_mi_replay *candidate =
            ep ? ep->replay[msg->transport_tag][msg->csi] : NULL;

        if (nvme_mi_replay_matches(candidate, tvb_get_letohl(tvb, 0),
                                   msg->type, msg->csi))
            return candidate;
    }
    return fi ? fi->replay : NULL;
}

/* Check the MIC and take it off msg->payload_len. */
static void
nvme_mi_verify_mic(tvbuff_t *tvb, packet_info *pinfo, struct nvme_mi_msg *msg)
{
    msg->partial_replay = msg->replay && msg->replay->rro != 0;
    if (msg->mic_enabled) {
        if (msg->payload_len < 4) {
            /* IC set but no room for a MIC: keep the bytes as payload. */
            expert_add_info(pinfo, msg->ic_it, &ei_nvme_mi_mic_truncated);
            msg->mic_enabled = false;
        } else {
            /* MIC: CRC-32C over the message, little-endian (Appendix B); the
             * helper returns wire order, hence CRC32C_SWAP.  Skipped on a
             * sliced frame, so no throw precedes the slot lifecycle. */
            if (nvme_mi_check_mic && (!msg->partial_replay || msg->replay->next) &&
                tvb_bytes_exist(tvb, 0, msg->payload_len)) {
                /* CRC32C_SWAP expands its argument four times: swap a
                 * variable, not the call, or the CRC runs four times. */
                msg->mic_crc = ~crc32c_tvb_offset_calculate(tvb, 0, msg->payload_len,
                                                            0xffffffff);
                msg->mic_crc = CRC32C_SWAP(msg->mic_crc);
                msg->mic_computed = true;
            }
            msg->payload_len -= 4;
        }
    }

    bool mic_verified = msg->mic_enabled && msg->mic_computed &&
                        tvb_bytes_exist(tvb, msg->payload_len + 4, 4);
    msg->integrity_ok = mic_verified &&
                        tvb_get_letohl(tvb, msg->payload_len + 4) == msg->mic_crc;
    msg->mic_bad = mic_verified && !msg->integrity_ok;

    /* A replayed part has the MIC of the whole response (section 4.2.1.5).  A
     * message whose own MIC is good is not one, but the response to the command
     * sent since the Replay; for a part there is no verdict. */
    if (msg->partial_replay && msg->integrity_ok) {
        msg->replay = NULL;
        msg->partial_replay = false;
    } else if (msg->partial_replay) {
        msg->mic_computed = msg->integrity_ok = msg->mic_bad = false;
    }
}

/* First pass: record a replayed response. */
static struct nvme_mi_frame_info *
nvme_mi_accept_replay(tvbuff_t *tvb, packet_info *pinfo, struct nvme_mi_msg *msg,
                      struct nvme_mi_endpoint *ep)
{
    const struct nvme_mi_replay *replay = msg->replay;
    struct nvme_mi_frame_info *fi = wmem_new0(wmem_file_scope(), struct nvme_mi_frame_info);

    fi->trans = replay->trans;
    fi->endpoint = ep;
    fi->replay = replay;
    fi->refused = msg->mic_bad || msg->status_absent;
    p_add_proto_data(wmem_file_scope(), pinfo, proto_nvme_mi,
                     NVME_MI_PROTO_DATA_FRAME, fi);
    /* A retransmitted MPR (Fig 29) leaves the lifecycle untouched. */
    if (!fi->refused)
        ep->replay[msg->transport_tag][msg->csi] = NULL;
    else if (ep->replay[msg->transport_tag][msg->csi])
        ep->replay[msg->transport_tag][msg->csi]->damaged = true;
    if (fi->refused || (replay->response && !msg->replayed_final))
        return fi;

    /* With no original seen, this copy is the command's response, and
     * takes the original's place in the slot lifecycle.  A nonzero RRO
     * means a response of more than one packet, which an MPR (Figure 34,
     * 12 bytes) never is. */
    msg->replay_response = fi->replay_response = true;
    struct nvme_mi_transaction *cmd = replay->trans;
    /* Without one of its own, the endpoint its response bound it to,
     * whose expectation this is. */
    struct nvme_mi_endpoint *cep = cmd->endpoint ? cmd->endpoint : ep;
    bool status_known = msg->partial_replay ||
                        (msg->payload_len >= 1 && tvb_bytes_exist(tvb, 4, 1));
    bool is_mpr = !msg->partial_replay && status_known &&
                  tvb_get_uint8(tvb, 4) ==
                      NVME_MI_STATUS_MORE_PROCESSING_REQUIRED;

    if (status_known && !is_mpr) {
        if (!cmd->resp_frame)
            cmd->resp_frame = pinfo->num;
        if (cep->occupant[cmd->req_csi] == cmd)
            cep->occupant[cmd->req_csi] = NULL;
    }
    if (!msg->partial_replay && status_known)
        nvme_mi_record_response(cep, cmd->req_csi, cmd, tvb, pinfo,
                                is_mpr, msg->integrity_ok);
    return fi;
}

/* An error response may echo an invalid NMIMT (MI 2.2 4.1.2, Figures
 * 28-32): only the Generic and Invalid Parameter formats. */
static bool
nvme_mi_reserved_type_error(tvbuff_t *tvb, const struct nvme_mi_msg *msg, uint8_t *status)
{
    if (nvme_mi_type_is_known(msg->type) || !msg->resp || msg->payload_len != 4 ||
        !tvb_bytes_exist(tvb, 4, 4))
        return false;
    *status = tvb_get_uint8(tvb, 4);
    return (*status >= 0x02 && *status <= 0x08) ||
           (*status >= 0x20 && *status <= 0x2a);
}

/* Link a response to its request. */
static void
nvme_mi_add_response_refs(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
                          const struct nvme_mi_msg *msg, const struct nvme_mi_frame_info *fi,
                          const nstime_t *start_time)
{
    proto_item *it2;

    if (fi->trans->req_frame) {
        nstime_t ns;
        /* MI 2.2 section 1.8.41 measures to the start of the response.
         * Request time remains the request's completion timestamp; a
         * replay is sent for its Replay request (section 4.2.1.5). */
        nstime_delta(&ns, start_time,
                     fi->replay ? &fi->replay->request_time
                                : &fi->trans->req_time);

        it2 = proto_tree_add_uint(tree, hf_nvme_mi_response_to,
                                  tvb, 0, 0, fi->trans->req_frame);
        proto_item_set_generated(it2);
        if (fi->rival)
            expert_add_info_format(pinfo, it2,
                &ei_nvme_mi_response_ambiguous,
                msg->type == NVME_MI_TYPE_CONTROL
                    ? "Uncertain match: this may instead answer the"
                      " Control Primitive in frame %u, which fits as"
                      " well; linked to the later request, as an earlier"
                      " one may go unanswered (NVMe-MI section 4.2.1)"
                    : "Uncertain match: this may instead be the replay"
                      " that the Replay in frame %u asked for, sent"
                      " before the new command arrived; linked to the"
                      " command (NVMe-MI sections 4.2 and 4.2.1.5)",
                fi->rival);
        it2 = proto_tree_add_time(tree, hf_nvme_mi_response_time,
                                  tvb, 0, 0, &ns);
        proto_item_set_generated(it2);
        if (msg->out_of_band && fi->trans->req_csi != (uint8_t)msg->csi &&
            /* 4.2.1.1/4.2.1.2: Pause and Resume name no slot. */
            !(msg->type == NVME_MI_TYPE_CONTROL &&
              (!fi->trans->req_parsed || fi->trans->opcode <= 0x01)))
            expert_add_info_format(pinfo, msg->csi_it,
                &ei_nvme_mi_response_csi_mismatch,
                "Response CSI %u does not name Command Slot %u of its"
                " request in frame %u (NVMe-MI 'NVMe-MI Message Fields')",
                (unsigned)msg->csi, fi->trans->req_csi,
                fi->trans->req_frame);
    }
    if (fi->is_interim_mpr) {
        it2 = proto_tree_add_boolean(tree, hf_nvme_mi_response_is_mpr,
                                     tvb, 0, 0, true);
        proto_item_set_generated(it2);
    }
    if (fi->duplicate_mpr)
        proto_tree_add_expert(tree, pinfo, &ei_nvme_mi_duplicate_mpr,
                              tvb, 4, 1);
    if (fi->cp_late)
        proto_tree_add_expert(tree, pinfo,
                              &ei_nvme_mi_late_control_response,
                              tvb, 4, 1);
}

/* Cross-references; none for a refused response. */
static void
nvme_mi_add_cross_refs(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
                       const struct nvme_mi_msg *msg, const struct nvme_mi_frame_info *fi,
                       const nstime_t *start_time)
{
    if (fi && !fi->refused && msg->resp) {
        nvme_mi_add_response_refs(tvb, pinfo, tree, msg, fi, start_time);
    } else if (fi && !fi->refused) {
        if (fi->superseded)
            nvme_mi_note_superseded(tvb, pinfo, tree, msg->ti,
                                    fi->superseded);
        if (fi->trans->resp_frame) {
            proto_item *it2 = proto_tree_add_uint(tree, hf_nvme_mi_response_in,
                                                  tvb, 0, 0, fi->trans->resp_frame);
            proto_item_set_generated(it2);
        }
    }

    if (msg->resp && !fi) {
        const struct nvme_mi_csi_candidate *cand =
            p_get_proto_data(wmem_file_scope(), pinfo, proto_nvme_mi,
                             NVME_MI_PROTO_DATA_CSI_CANDIDATE);
        if (cand)
            expert_add_info_format(pinfo, msg->csi_it,
                &ei_nvme_mi_response_csi_candidate,
                "Possible response CSI mismatch: CSI %u has no matching"
                " request; an outstanding same-type request names CSI %u"
                " in frame %u (a missing request or reused tag is also"
                " possible)", cand->resp_csi, cand->req_csi,
                cand->req_frame);
    }

    if (fi && fi->refused && fi->unable_to_abort_not_abort)
        proto_tree_add_expert(tree, pinfo,
                              &ei_nvme_mi_unable_to_abort_not_abort,
                              tvb, 4, 1);
}

/* The integrity verdict.  A sliced MIC is "missing"; sliced covered bytes are
 * unverified. */
static void
nvme_mi_add_mic(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
                const struct nvme_mi_msg *msg)
{
    unsigned mic_flags;

    if (!tvb_bytes_exist(tvb, msg->payload_len + 4, 4))
        mic_flags = PROTO_CHECKSUM_NOT_PRESENT;
    else if (msg->mic_computed)
        mic_flags = PROTO_CHECKSUM_VERIFY;
    else
        mic_flags = PROTO_CHECKSUM_NO_FLAGS;

    proto_tree_add_checksum(tree, tvb, msg->payload_len + 4,
                            hf_nvme_mi_mic, hf_nvme_mi_mic_status,
                            &ei_nvme_mi_mic_bad, pinfo, msg->mic_crc,
                            ENC_LITTLE_ENDIAN, mic_flags);

    if (nvme_mi_check_mic && !msg->partial_replay &&
        mic_flags != PROTO_CHECKSUM_VERIFY) {
        proto_item *unverified = proto_tree_add_boolean(tree,
            hf_nvme_mi_mic_unverified, tvb, msg->payload_len + 4, 0, TRUE);
        proto_item_set_generated(unverified);
        proto_item_set_hidden(unverified);
    }
}

/* Link a replayed response to its Replay request and to the original. */
static void
nvme_mi_add_replay_refs(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
                        const struct nvme_mi_msg *msg)
{
    const struct nvme_mi_replay *replay = msg->replay;
    proto_item *it2;

    if (replay->response && !msg->replayed_final) {
        it2 = proto_tree_add_uint(tree, hf_nvme_mi_replay_of,
                                  tvb, 0, 0, replay->response->frame);
        proto_item_set_generated(it2);
        /* Not for a part, whose MIC has no verdict. */
        if (nvme_mi_not_replay_of(replay->response, tvb, msg->integrity_ok))
            expert_add_info_format(pinfo, it2,
                &ei_nvme_mi_response_ambiguous,
                "Uncertain match: a replay carries the original MIC, but"
                " this differs from the response in frame %u, so it may"
                " belong to another command, for example one that is not in"
                " the capture (NVMe-MI section 4.2.1.5)",
                replay->response->frame);
    }
    it2 = proto_tree_add_uint(tree, hf_nvme_mi_replay_request,
                              tvb, 0, 0, replay->request_frame);
    proto_item_set_generated(it2);
    if (replay->response && replay->response->is_mpr && !msg->replayed_final) {
        it2 = proto_tree_add_boolean(tree, hf_nvme_mi_replay_mpr,
                                     tvb, 0, 0, true);
        proto_item_set_generated(it2);
    }
}

static int
dissect_nvme_mi(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
                void *data)
{
    /* MCTP passes the message's start time; other callers pass NULL. */
    const nstime_t *start_time = data ? (const nstime_t *)data : &pinfo->abs_ts;
    proto_tree *nvme_mi_tree;
    struct nvme_mi_msg msg = { 0 };
    tvbuff_t *sub_tvb;
    unsigned len;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "NVMe-MI");
    col_clear(pinfo->cinfo, COL_INFO);

    len = tvb_reported_length(tvb);
    /* Before the length check, so a short message is still NVMe-MI. */
    msg.ti = proto_tree_add_item(tree, proto_nvme_mi, tvb, 0, -1, ENC_NA);
    if (len < 4) {
        col_add_fstr(pinfo->cinfo, COL_INFO, "Bogus length %u, minimum %u",
                     len, 4);
        expert_add_info(pinfo, msg.ti, &ei_nvme_mi_too_short);
        return tvb_captured_length(tvb);
    }

    nvme_mi_tree = proto_item_add_subtree(msg.ti, ett_nvme_mi);

    /* MI 2.2 section 3.1: includes the IC/type byte; in-band uses MDTS instead.
     * Only MCTP dispatch currently reaches this dissector. */
    msg.out_of_band = pinfo->ptype == PT_MCTP;
    if (msg.out_of_band && len > 4224)
        expert_add_info(pinfo, msg.ti, &ei_nvme_mi_message_too_large);

    nvme_mi_dissect_header(tvb, nvme_mi_tree, &msg);
    nvme_mi_check_header(tvb, pinfo, &msg);

    struct nvme_mi_frame_info *fi = p_get_proto_data(wmem_file_scope(), pinfo,
                                                     proto_nvme_mi,
                                                     NVME_MI_PROTO_DATA_FRAME);
    struct nvme_mi_endpoint *ep = nvme_mi_endpoint_for_frame(pinfo, msg.resp);
    if (fi && fi->endpoint)
        ep = fi->endpoint;
    msg.transport_tag = pinfo->srcport & 0x07;
    msg.replay = nvme_mi_find_replay(tvb, pinfo, &msg, ep, fi);
    msg.replay_response = fi && fi->replay_response;
    msg.payload_len = len - 4;
    nvme_mi_verify_mic(tvb, pinfo, &msg);

    /* Figure 20: MEB set in a Command Message to an endpoint without a
     * Management Endpoint Buffer, MEBS 0h in its own Port Information
     * (Figure 117), draws an Invalid Parameter Error Response. */
    uint32_t mebs;
    if (!msg.resp && msg.meb && !msg.mic_bad && !msg.ror_mismatch &&
        nvme_mi_type_tracks_slot(msg.type) && msg.type != NVME_MI_TYPE_CONTROL &&
        nvme_mi_mebs_known(ep, pinfo->num, &mebs) && mebs == 0)
        expert_add_info(pinfo, msg.meb_it, &ei_nvme_mi_meb_unsupported);

    /* The ROR bit does not apply to an Asynchronous Event Message, so it is
     * neither a request nor a response (NVMe-MI 2.2 "NVMe-MI Message
     * Fields"). */
    if (msg.type == NVME_MI_TYPE_AEM)
        col_add_fstr(pinfo->cinfo, COL_INFO, "NVMe-MI %s",
                     val_to_str_const(msg.type, mi_type_vals, "Reserved type"));
    else
        /* The name of NMIMT 1h, "NVMe-MI Command", has the prefix. */
        col_add_fstr(pinfo->cinfo, COL_INFO, "%s%s %s",
                     msg.type == NVME_MI_TYPE_MI ? "" : "NVMe-MI ",
                     val_to_str_const(msg.type, mi_type_vals, "Reserved type"),
                     tfs_get_string(msg.resp, &tfs_response_request));

    /* No STATUS reported: every Response Message starts with one (Figure 28;
     * Control Primitives, Figure 40). */
    msg.status_absent = msg.resp && nvme_mi_type_tracks_slot(msg.type) &&
                        !msg.partial_replay && msg.payload_len == 0;
    msg.replayed_final = msg.replay && msg.replay->response &&
        msg.replay->response->is_mpr && !msg.partial_replay && msg.payload_len > 0 &&
        tvb_bytes_exist(tvb, 4, 1) &&
        tvb_get_uint8(tvb, 4) != NVME_MI_STATUS_MORE_PROCESSING_REQUIRED;

    /* The Command Slot lifecycle; an AEM or Reserved type owns no slot. */
    if (!pinfo->fd->visited && msg.replay) {
        fi = nvme_mi_accept_replay(tvb, pinfo, &msg, ep);
    } else if (!pinfo->fd->visited && !msg.ror_mismatch && nvme_mi_type_tracks_slot(msg.type)) {
        struct nvme_mi_conv_info *mi_conv =
            nvme_mi_conv_for_frame(pinfo, msg.resp, msg.type, msg.csi);
        struct nvme_mi_frame_info *tracked = msg.resp
            ? nvme_mi_track_response(tvb, pinfo, &msg, mi_conv, ep)
            : nvme_mi_track_request(tvb, pinfo, &msg, mi_conv, ep);

        if (tracked) {
            fi = tracked;
            ep = fi->endpoint;
        }
    }

    uint8_t reserved_status = 0;
    bool reserved_error = nvme_mi_reserved_type_error(tvb, &msg, &reserved_status);
    if (!nvme_mi_type_is_known(msg.type) && !reserved_error)
        expert_add_info(pinfo, msg.type_it, &ei_nvme_mi_reserved_type);

    nvme_mi_add_cross_refs(tvb, pinfo, nvme_mi_tree, &msg, fi, start_time);

    /* No STATUS reported (Figure 28), on every pass; not for a sliced one. */
    if (msg.status_absent)
        expert_add_info(pinfo, msg.ti, &ei_nvme_mi_status_absent);

    sub_tvb = tvb_new_subset_length(tvb, 4, msg.payload_len);

    struct nvme_mi_dissect_ctx ctx = {
        .resp         = msg.resp,
        .integrity_ok = msg.integrity_ok,
        .admitted     = fi && !fi->refused,
        .replay       = msg.replay != NULL,
        .replay_response = msg.replay_response,
        .meb          = msg.resp ? (fi && fi->trans->req_meb) : msg.meb,
        .trans        = fi ? fi->trans : NULL,
        .endpoint     = ep,
    };
    /* Retention, then publication, then display. */
    if (msg.type == NVME_MI_TYPE_MI)
        nvme_mi_mi_pre_observe(sub_tvb, pinfo, &ctx);

    /* The integrity verdict, before the body, which may throw. */
    if (msg.mic_enabled)
        nvme_mi_add_mic(tvb, pinfo, nvme_mi_tree, &msg);

    if (msg.replay)
        nvme_mi_add_replay_refs(tvb, pinfo, nvme_mi_tree, &msg);
    if (msg.partial_replay) {
        /* section 4.2.1.5: the suffix is neither a body nor a CRC input. */
        expert_add_info_format(pinfo, msg.ti, &ei_nvme_mi_partial_replay,
                "Partial replay from packet %u: association retained;"
                " response body and original MIC not reconstructed",
                msg.replay->rro);
        proto_tree_add_item(nvme_mi_tree, hf_nvme_mi_replay_data,
                            sub_tvb, 0, -1, ENC_NA);
        return tvb_captured_length(tvb);
    }

    if (reserved_error) {
        proto_tree_add_item(nvme_mi_tree, hf_nvme_mi_status, sub_tvb, 0, 1,
                            ENC_NA);
        nvme_mi_dissect_resp_status_bytes(sub_tvb, pinfo, nvme_mi_tree,
                                          reserved_status);
        nvme_mi_append_status_info(pinfo, tvb, msg.type, msg.resp, msg.payload_len);
        return tvb_captured_length(tvb);
    }

    /* Fall back to data only when bytes are left. */
    if (!dissector_try_uint_with_data(nvme_mi_type_dissector_table, msg.type,
                                      sub_tvb, pinfo, nvme_mi_tree, false,
                                      &ctx) && msg.payload_len > 0)
        call_data_dissector(sub_tvb, pinfo, nvme_mi_tree);

    nvme_mi_append_status_info(pinfo, tvb, msg.type, msg.resp, msg.payload_len);
    return tvb_captured_length(tvb);
}

void
proto_register_nvme_mi(void)
{
    /* *INDENT-OFF* */
    static hf_register_info hf[] = {
        { &hf_nvme_mi_hdr_reserved1,
          { "Reserved (NMP)", "nvme-mi.header.reserved1",
            FT_UINT32, BASE_HEX, NULL, 0x00000600, NULL, HFILL } },
        { &hf_nvme_mi_hdr_reserved2,
          { "Reserved (byte 2)", "nvme-mi.header.reserved2",
            FT_UINT32, BASE_HEX, NULL, 0x00fc0000, NULL, HFILL } },
        { &hf_nvme_mi_hdr_reserved3,
          { "Reserved (byte 3)", "nvme-mi.header.reserved3",
            FT_UINT32, BASE_HEX, NULL, 0xff000000, NULL, HFILL } },
        { &hf_nvme_mi_pel_reserved,
          { "Reserved", "nvme-mi.pel.reserved",
            FT_UINT8, BASE_HEX, NULL, 0xf8, NULL, HFILL } },
        { &hf_nvme_mi_mpr_reserved,
          { "Reserved", "nvme-mi.mpr.reserved",
            FT_UINT8, BASE_HEX, NULL, 0,
            "Byte 5 of the NVMe-MI 'More Processing Required Response'", HFILL } },
        /* Common NVMe-MI header (4 bytes, NVMe-MI 2.2 "NVMe-MI Message
         * Fields") */
        { &hf_nvme_mi_mctp_mt,
          { "MCTP message type", "nvme-mi.mctp-mt",
            FT_UINT32, BASE_HEX, VALS(mi_mctp_type_vals), 0x7f,
            NULL, HFILL },
        },
        { &hf_nvme_mi_mctp_ic,
          { "MCTP IC", "nvme-mi.mctp-ic",
            FT_BOOLEAN, 32, NULL, 0x00000080,
            NULL, HFILL },
        },
        { &hf_nvme_mi_csi,
          { "CSI", "nvme-mi.csi",
            FT_BOOLEAN, 32, TFS(&tfs_csi), 0x00000100,
            "Command Slot Identifier", HFILL },
        },
        { &hf_nvme_mi_type,
          { "NVMe-MI Message Type (NMIMT)", "nvme-mi.type",
            FT_UINT32, BASE_HEX, VALS(mi_type_vals),
            0x00007800,
            NULL, HFILL },
        },
        { &hf_nvme_mi_ror,
          { "ROR", "nvme-mi.ror",
            FT_BOOLEAN, 32, TFS(&tfs_response_request), 0x00008000,
            NULL, HFILL },
        },
        { &hf_nvme_mi_ciap,
          { "CIAP", "nvme-mi.ciap",
            FT_BOOLEAN, 32, TFS(&tfs_set_notset), 0x00020000,
            "Command Initiated Auto Pause: pause the Management Endpoint when"
            " this Command Message enters the Process state", HFILL },
        },
        { &hf_nvme_mi_meb,
          { "MEB", "nvme-mi.meb",
            FT_BOOLEAN, 32, TFS(&tfs_meb), 0x00010000,
            NULL, HFILL },
        },
        { &hf_nvme_mi_mic,
          { "Message Integrity Check", "nvme-mi.mic",
            FT_UINT32, BASE_HEX, NULL, 0,
            "CRC-32C over the NVMe-MI Message ahead of it, little-endian"
            " (NVMe-MI Appendix B)",
            HFILL },
        },
        { &hf_nvme_mi_mic_status,
          { "Message Integrity Check Status", "nvme-mi.mic.status",
            FT_UINT8, BASE_NONE, VALS(proto_checksum_vals), 0,
            NULL, HFILL },
        },
        { &hf_nvme_mi_mic_unverified,
          { "Message Integrity Check Unverified", "nvme-mi.mic_unverified",
            FT_BOOLEAN, BASE_NONE, NULL, 0,
            "The MIC could not be verified against all captured bytes", HFILL },
        },

        /* Invalid Parameter Error Response (status 04h) - Parameter Error
         * Location over payload bytes 3:1; shared by the command message
         * types via nvme_mi_dissect_invalid_param_resp(). */
        { &hf_nvme_mi_pel_bit,
          { "Bit Location (BITLOC)", "nvme-mi.pel.bit",
            FT_UINT8, BASE_DEC, NULL, 0x07,
            "Least-significant bit of the parameter in error", HFILL },
        },
        { &hf_nvme_mi_status,
          { "Status", "nvme-mi.status",
            FT_UINT8, BASE_HEX | BASE_RANGE_STRING, RVALS(nvme_mi_status_vals), 0,
            "Common Error Response status for a reserved NMIMT request",
            HFILL },
        },
        { &hf_nvme_mi_pel_byte,
          { "Byte Location (BYTLOC)", "nvme-mi.pel.byte",
            FT_UINT16, BASE_DEC, NULL, 0,
            "Offset of the least-significant byte of the parameter in"
            " error, relative to the start of the Request Message", HFILL },
        },

        /* More Processing Required Response MPRT, payload bytes 3:2
         * (NVMe-MI 2.2 Figure 34), via nvme_mi_dissect_resp_status_bytes(). */
        { &hf_nvme_mi_mprt,
          { "More Processing Required Time (MPRT)", "nvme-mi.mprt",
            FT_UINT16, BASE_CUSTOM, CF_FUNC(nvme_mi_fmt_mprt), 0,
            "Worst-case additional processing time before the final"
            " Response Message (NVMe-MI 'More Processing Required"
            " Response Fields')", HFILL },
        },
        { &hf_nvme_mi_resp_rsvd,
          { "Reserved", "nvme-mi.resp_reserved",
            FT_UINT24, BASE_HEX, NULL, 0,
            "Reserved in an Error Response that carries no Parameter Error"
            " Location or More Processing Required Time (NVMe-MI"
            " 'Generic Error Response')", HFILL },
        },
        { &hf_nvme_mi_resp_undefined,
          { "Undefined Response Data", "nvme-mi.resp_undefined",
            FT_BYTES, BASE_NONE, NULL, 0,
            "Response bytes 7:5 for a Reserved Status (NVMe-MI 'Response Message Status Values')",
            HFILL },
        },
        { &hf_nvme_mi_resp_vendor,
          { "Vendor Specific Response Data", "nvme-mi.resp_vendor",
            FT_BYTES, BASE_NONE, NULL, 0,
            "Response bytes 7:5 for a Vendor Specific Status (NVMe-MI"
            " 'Response Message Status Values')", HFILL },
        },

        /* Request/response cross-reference (generated fields) */
        { &hf_nvme_mi_response_in,
          { "Response In", "nvme-mi.response_in",
            FT_FRAMENUM, BASE_NONE, FRAMENUM_TYPE(FT_FRAMENUM_RESPONSE), 0x0,
            "The response to this NVMe-MI request is in this frame", HFILL }
        },
        { &hf_nvme_mi_response_to,
          { "Request In", "nvme-mi.response_to",
            FT_FRAMENUM, BASE_NONE, FRAMENUM_TYPE(FT_FRAMENUM_REQUEST), 0x0,
            "This is a response to the NVMe-MI request in this frame", HFILL }
        },
        { &hf_nvme_mi_response_time,
          { "Response Time", "nvme-mi.response_time",
            FT_RELATIVE_TIME, BASE_NONE, NULL, 0x0,
            "The time between the request and the response; for a replayed"
            " response, from its Replay request", HFILL }
        },
        { &hf_nvme_mi_response_is_mpr,
          { "More Processing Required", "nvme-mi.response_is_mpr",
            FT_BOOLEAN, BASE_NONE, NULL, 0x0,
            "This is an interim response; the endpoint will send a final"
            " response when processing is complete", HFILL }
        },
        { &hf_nvme_mi_prev_no_response,
          { "Previous Request Expects No Response", "nvme-mi.prev_no_response",
            FT_FRAMENUM, BASE_NONE, FRAMENUM_TYPE(FT_FRAMENUM_NONE), 0x0,
            "The previous request on this slot was a Reset NVM Subsystem,"
            " which is owed no response (NVMe-MI section 5.9)",
            HFILL }
        },
        { &hf_nvme_mi_replay_of,
          { "Replay of response", "nvme-mi.replay_of",
            FT_FRAMENUM, BASE_NONE, FRAMENUM_TYPE(FT_FRAMENUM_RESPONSE), 0,
            NULL, HFILL },
        },
        { &hf_nvme_mi_replay_request,
          { "Replay requested in", "nvme-mi.replay_request",
            FT_FRAMENUM, BASE_NONE, FRAMENUM_TYPE(FT_FRAMENUM_REQUEST), 0,
            NULL, HFILL },
        },
        { &hf_nvme_mi_replay_mpr,
          { "Replayed MPR", "nvme-mi.replay_mpr",
            FT_BOOLEAN, BASE_NONE, NULL, 0, NULL, HFILL },
        },
        { &hf_nvme_mi_replay_data,
          { "Unreconstructed replay data", "nvme-mi.replay_data",
            FT_BYTES, SEP_SPACE, NULL, 0, NULL, HFILL },
        },

    };
    /* *INDENT-ON* */

    static int *ett[] = {
        &ett_nvme_mi,
        &ett_nvme_mi_hdr,
    };

    static ei_register_info ei[] = {
        { &ei_nvme_mi_late_control_response,
          { "nvme-mi.late_control_response", PI_SEQUENCE, PI_NOTE,
            "Response to a Control Primitive, arriving after a later Control"
            " Primitive on the same MCTP tag; only the response to the last"
            " Control Primitive is guaranteed (NVMe-MI 'Control Primitives')",
            EXPFILL } },
        { &ei_nvme_mi_duplicate_mpr,
          { "nvme-mi.duplicate_mpr", PI_SEQUENCE, PI_WARN,
            "More than one MPR for a Command Message without Replay", EXPFILL } },
        { &ei_nvme_mi_message_too_large,
          { "nvme-mi.message_too_large", PI_PROTOCOL, PI_WARN,
            "Out-of-band NVMe-MI message exceeds 4224 bytes", EXPFILL } },
        { &ei_nvme_mi_mic_truncated,
          { "nvme-mi.mic_truncated", PI_MALFORMED, PI_WARN,
            "IC bit is set but the message is too short to contain a MIC;"
            " trailing bytes treated as payload", EXPFILL }
        },
        { &ei_nvme_mi_mic_bad,
          { "nvme-mi.mic_bad", PI_CHECKSUM, PI_WARN,
            "Message Integrity Check does not match the computed CRC-32C",
            EXPFILL }
        },
        /* PI_NOTE: broader than the error section 4.2 defines (the endpoint
         * may have discarded the new request instead), so not a warning. */
        { &ei_nvme_mi_req_superseded,
          { "nvme-mi.req_superseded", PI_SEQUENCE, PI_NOTE,
            "The previous request on this command slot was left unanswered;"
            " request/response tracking assumes this request supersedes it,"
            " but the endpoint may instead have discarded this one and kept"
            " servicing the previous request", EXPFILL }
        },
        { &ei_nvme_mi_status_absent,
          { "nvme-mi.status_absent", PI_MALFORMED, PI_ERROR,
            "Response Message reports no Status byte (NVMe-MI 'Response"
            " Message Fields' makes STATUS mandatory at message byte 4); the"
            " outcome is unknown, so the command slot stays open and this"
            " message is not credited as the response to it", EXPFILL }
        },
        { &ei_nvme_mi_reserved_type,
          { "nvme-mi.reserved_type", PI_PROTOCOL, PI_WARN,
            "NVMe-MI Message Type is Reserved (NVMe-MI 'NVMe-MI"
            " Message Fields'); the"
            " message body cannot be decoded and the message takes no part in"
            " command slot tracking", EXPFILL }
        },
        { &ei_nvme_mi_partial_replay,
          { "nvme-mi.partial_replay", PI_UNDECODED, PI_NOTE,
            "Partial replay: response body and original MIC not reconstructed",
            EXPFILL }
        },
        { &ei_nvme_mi_too_short,
          { "nvme-mi.too_short", PI_MALFORMED, PI_ERROR,
            "NVMe-MI message is shorter than the four-byte NVMe-MI Message"
            " Header, so it cannot be a complete NVMe-MI Message (NVMe-MI"
            " 'NVMe-MI Message Fields')", EXPFILL }
        },
        { &ei_nvme_mi_ror_tag_owner,
          { "nvme-mi.ror_tag_owner", PI_PROTOCOL, PI_WARN,
            "The ROR bit disagrees with the MCTP Tag Owner bit (NVMe-MI"
            " 'NVMe-MI Message Fields', DSP0236 8.7)", EXPFILL }
        },
        { &ei_nvme_mi_oob_response_ic,
          { "nvme-mi.oob_response_ic", PI_PROTOCOL, PI_NOTE,
            "The IC bit shall be set on out-of-band Response and Asynchronous"
            " Event Messages (NVMe-MI 'NVMe-MI Message Fields')", EXPFILL }
        },
        { &ei_nvme_mi_control_header_flags,
          { "nvme-mi.control_header_flags", PI_PROTOCOL, PI_WARN,
            "CIAP or MEB set to 1 is prohibited in a Control Primitive"
            " (NVMe-MI 'NVMe-MI Message Fields')", EXPFILL }
        },
        { &ei_nvme_mi_response_meb,
          { "nvme-mi.response_meb", PI_PROTOCOL, PI_WARN,
            "MEB set to 1 is prohibited outside a Command Message; a Response"
            " Message clears it (NVMe-MI 'NVMe-MI Message Fields')", EXPFILL }
        },
        { &ei_nvme_mi_aem_header,
          { "nvme-mi.aem_header", PI_PROTOCOL, PI_WARN,
            "Asynchronous Event Message header field shall be cleared to 0"
            " (NVMe-MI 'NVMe-MI Message Fields')", EXPFILL }
        },
        { &ei_nvme_mi_response_csi_mismatch,
          { "nvme-mi.response_csi_mismatch", PI_PROTOCOL, PI_WARN,
            "Response CSI does not name the Command Slot of its request"
            " (NVMe-MI 'NVMe-MI Message Fields')", EXPFILL }
        },
        { &ei_nvme_mi_response_csi_candidate,
          { "nvme-mi.response_csi_candidate", PI_SEQUENCE, PI_NOTE,
            "Possible response CSI mismatch (NVMe-MI 'NVMe-MI Message Fields')",
            EXPFILL }
        },
        { &ei_nvme_mi_response_ambiguous,
          { "nvme-mi.response_ambiguous", PI_SEQUENCE, PI_WARN,
            "Uncertain match: the response may belong to another request",
            EXPFILL }
        },
        { &ei_nvme_mi_aem_tag_owner,
          { "nvme-mi.aem_tag_owner", PI_PROTOCOL, PI_WARN,
            "The MCTP Tag Owner bit is clear; an Asynchronous Event Message shall"
            " be sent with Tag Owner set to 1 (NVMe-MI section 4.4.4)", EXPFILL }
        },
        { &ei_nvme_mi_cp_csi,
          { "nvme-mi.cp_csi", PI_PROTOCOL, PI_NOTE,
            "CSI is not used by Pause or Resume and should be cleared to 0;"
            " if set, the Management Endpoint returns an Invalid Parameter"
            " Error Response (NVMe-MI sections 4.2.1.1, 4.2.1.2)",
            EXPFILL }
        },
        { &ei_nvme_mi_unable_to_abort_not_abort,
          { "nvme-mi.unable_to_abort_not_abort", PI_SEQUENCE, PI_WARN,
            "Unable to Abort answers only an Abort Control Primitive"
            " (NVMe-MI 'Response Message Status Values'); not linked to the"
            " outstanding"
            " Control Primitive", EXPFILL }
        },
        { &ei_nvme_mi_reserved_status,
          { "nvme-mi.reserved_status", PI_PROTOCOL, PI_WARN,
            "Response Message Status is a Reserved value (NVMe-MI"
            " 'Response Message Status Values')", EXPFILL }
        },
        { &ei_nvme_mi_meb_unsupported,
          { "nvme-mi.meb_unsupported", PI_PROTOCOL, PI_WARN,
            "MEB is set but the endpoint reports no Management Endpoint Buffer"
            " (MEBS 0h); the Management Endpoint returns an Invalid Parameter"
            " Error Response with PEL indicating MEB (NVMe-MI 'NVMe-MI Message"
            " Fields')", EXPFILL }
        },
    };

    expert_module_t *expert_nvme_mi;

    proto_nvme_mi = proto_register_protocol("NVMe-MI", "NVMe-MI", "nvme-mi");
    proto_register_field_array(proto_nvme_mi, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    expert_nvme_mi = expert_register_protocol(proto_nvme_mi);
    expert_register_field_array(expert_nvme_mi, ei, array_length(ei));

    nvme_mi_type_dissector_table = register_dissector_table("nvme-mi.type",
            "NVMe-MI Message Type", proto_nvme_mi, FT_UINT8, BASE_HEX);

    module_t *nvme_mi_module = prefs_register_protocol(proto_nvme_mi, NULL);
    prefs_register_bool_preference(nvme_mi_module, "check_mic",
            "Validate the Message Integrity Check",
            "Whether to compute the CRC-32C over each NVMe-MI message and"
            " verify it against the Message Integrity Check (MIC).",
            &nvme_mi_check_mic);
    prefs_register_bool_preference(nvme_mi_module, "ctrlinfo_ari",
            "Controller Information reports an ARI Device",
            "Whether the PCIe Routing ID in Controller Information is read as"
            " an ARI Device's 8-bit Function Number (NVMe-MI 'Controller Information"
            " Data Structure');"
            " the message does not say.",
            &nvme_mi_ctrlinfo_ari);

    nvme_mi_handle = register_dissector_with_description("nvme-mi",
            "NVMe-MI over MCTP", dissect_nvme_mi, proto_nvme_mi);
}

void
proto_reg_handoff_nvme_mi(void)
{
    dissector_add_uint("mctp.type", MCTP_TYPE_NVME, nvme_mi_handle);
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
