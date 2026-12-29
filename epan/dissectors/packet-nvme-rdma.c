/* packet-nvme-rdma.c
 * Routines for NVM Express over Fabrics(RDMA) dissection
 * Copyright 2016
 * Code by Parav Pandit
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/*
NVM Express is high speed interface for accessing solid state drives.
NVM Express specifications are maintained by NVM Express industry
association at http://www.nvmexpress.org.

This file adds support to dissect NVM Express over fabrics packets
for RDMA. This adds very basic support for dissecting commands
completions.

Current dissection supports dissection of
(a) NVMe cmd and cqe
(b) NVMe Fabric command and cqe
As part of it, it also calculates cmd completion latencies.

This protocol is similar to iSCSI and SCSI dissection where iSCSI is
transport protocol for carrying SCSI commands and responses. Similarly
NVMe Fabrics - RDMA transport protocol carries NVMe commands.

     +----------+
     |   NVMe   |
     +------+---+
            |
+-----------+---------+
|   NVMe Fabrics      |
+----+-----------+----+
     |           |
+----+---+   +---+----+
|  RDMA  |   |   FC   |
+--------+   +--------+

References:
NVMe Express fabrics specification is located at
http://www.nvmexpress.org/wp-content/uploads/NVMe_over_Fabrics_1_0_Gold_20160605.pdf

NVMe Express specification is located at
http://www.nvmexpress.org/wp-content/uploads/NVM-Express-1_2a.pdf

NVM Express RDMA TCP port assigned by IANA that maps to RDMA IP service
TCP port can be found at
http://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml?search=NVM+Express

*/
#include "config.h"

#include <stdlib.h>

#include <epan/packet.h>
#include <epan/prefs.h>
#include <epan/conversation.h>
#include <epan/addr_resolv.h>
#include <epan/expert.h>
#include <epan/proto_data.h>
#include <wsutil/pint.h>
#include <wsutil/sign_ext.h>

#include "packet-infiniband.h"
#include "packet-nvme.h"

#define SID_ULP_MASK   0x00000000FF000000
#define SID_PROTO_MASK 0x0000000000FF0000
#define SID_PORT_MASK  0x000000000000FFFF

#define SID_ULP         0x01
#define SID_PROTO_TCP   0x06
#define NVME_RDMA_TCP_PORT_RANGE    "4420" /* IANA registered */

#define SID_MASK (SID_ULP_MASK | SID_PROTO_MASK)
#define SID_ULP_TCP ((SID_ULP << 3 * 8) | (SID_PROTO_TCP << 2 * 8))

/*
 * The InfiniBand dissector saves the 232 bytes of CM REQ MAD data, of
 * which the REQ private data is the last 92 bytes. NVMe-oF RDMA uses an
 * RDMA IP CM Service ID, so the private data starts with the 36 byte IP
 * CM header, followed by the NVMe-oF RDMA connect private data: a 2 byte
 * record format and then the little-endian QID.
 */
#define CM_REQ_PRIVATE_DATA_OFFSET (MAD_DATA_SIZE - 92)
#define IP_CM_REQ_HEADER_LEN 36
#define CM_REQ_NVME_QID_OFFSET (CM_REQ_PRIVATE_DATA_OFFSET + IP_CM_REQ_HEADER_LEN + 2)

#define NVME_FABRIC_CMD_SIZE NVME_CMD_SIZE
#define NVME_FABRIC_CQE_SIZE NVME_CQE_SIZE

#define IB_PSN_MASK 0xFFFFFF /* the PSN has 24 bits */

/* p_add_proto_data() keys */
#define NVME_RDMA_DATA_PKT_KEY 0 /* struct nvme_rdma_pkt of a data packet */
#define NVME_RDMA_READ_REQ_KEY 1 /* struct nvme_rdma_op of an RDMA READ Request */
#define NVME_RDMA_RESENT_KEY   2 /* struct nvme_cmd_ctx of a retransmitted capsule */

/* The idea of RDMA context matching is as follows:
 * nvme_add_data_request() keeps the address, size and key of a command's SGL1
 * an RDMA READ Request or the first packet of an RDMA WRITE has the address,
 * size and key of the part of an SGL1 that it moves, which finds the command
 * the first READ Response packet has the PSN of the READ Request
 * each further packet has the next PSN of its stream; WRITEs and READ
 * Responses travel in opposite directions and interleave, so each has its own
 * the first pass stores the result with the frame, for the later passes
 * knowing command context and offset, we can decode the buffer
 */

/* One RDMA READ or WRITE.  A command may use several, each for a part of its
 * SGL1 (NVMe/RDMA 1.3 Figure 8). */
struct nvme_rdma_op {
    struct nvme_cmd_ctx *cmd;
    uint32_t off;        /* where its data starts in the command's data */
    uint32_t req_frame;  /* RDMA READ only: the Request */
    uint32_t data_frame; /* the first data packet */
};

struct nvme_rdma_pkt {
    struct nvme_rdma_op *op;
    unsigned idx;        /* place among the command's data packets */
};

struct nvme_rdma_stream {
    struct nvme_rdma_op *op; /* NULL if the command is not known */
    uint32_t psn;        /* of the last packet */
    uint32_t off;        /* where the next packet's data starts in the command's data */
};

struct nvme_rdma_q_ctx {
    struct nvme_q_ctx n_q_ctx;
    wmem_tree_t *read_ops; /* struct nvme_rdma_op by the READ Request's PSN */
    struct nvme_rdma_stream read_resp;
    struct nvme_rdma_stream write;
    int64_t ctrl_psn;    /* first pass: see nvme_rdma_ctrl_psn() */
};

struct nvme_rdma_cmd_ctx {
    struct nvme_cmd_ctx n_cmd_ctx;
    int64_t cqe_psn;     /* nvme_rdma_ctrl_psn() of the response capsule */
    uint32_t cmd_psn;    /* of the packet with the SQE */
};

void proto_reg_handoff_nvme_rdma(void);
void proto_register_nvme_rdma(void);

static int proto_nvme_rdma;
static dissector_handle_t ib_handler;
static int proto_ib;

/* NVMe Fabrics RDMA CM Private data */
static int hf_nvmeof_rdma_cm_req_recfmt;
static int hf_nvmeof_rdma_cm_req_qid;
static int hf_nvmeof_rdma_cm_req_hrqsize;
static int hf_nvmeof_rdma_cm_req_hsqsize;
static int hf_nvmeof_rdma_cm_req_cntlid;
static int hf_nvmeof_rdma_cm_req_reserved;

static int hf_nvmeof_rdma_cm_rsp_recfmt;
static int hf_nvmeof_rdma_cm_rsp_crqsize;
static int hf_nvmeof_rdma_cm_rsp_reserved;

static int hf_nvmeof_rdma_cm_rej_recfmt;
static int hf_nvmeof_rdma_cm_rej_status;

/* Data Transfers */
static int hf_nvmeof_from_host_unknown_data;
static int hf_nvmeof_from_host_capsule_part;
static int hf_nvmeof_from_host_capsule_resent;
static int hf_nvmeof_read_to_host_req;
static int hf_nvmeof_read_to_host_unmatched;
static int hf_nvmeof_read_from_host_resp;
static int hf_nvmeof_read_from_host_prev;
static int hf_nvmeof_read_from_host_next;
static int hf_nvmeof_read_from_host_unmatched;
static int hf_nvmeof_write_to_host_req;
static int hf_nvmeof_write_to_host_prev;
static int hf_nvmeof_write_to_host_next;
static int hf_nvmeof_write_to_host_unmatched;
static int hf_nvmeof_to_host_unknown_data;

/* Tracking commands, transfers and CQEs */
static int hf_nvmeof_data_resp;
static int hf_nvmeof_cmd_qid;


/* Initialize the subtree pointers */
static int ett_cm;
static int ett_data;

static expert_field ei_nvmeof_rdma_cm_recfmt;
static expert_field ei_nvmeof_rdma_cm_req_cntlid;
static expert_field ei_nvmeof_rdma_capsule_size;

/* NVMe/RDMA 1.3 Figure 11, which has no 0h and ends at FFh. */
static const range_string rdma_cm_rej_status_rvals[] = {
    { 0x0, 0x0,    "Not defined" },
    { 0x1, 0x1,    "RDMA Invalid Private Data Length" },
    { 0x2, 0x2,    "RDMA Invalid RECFMT" },
    { 0x3, 0x3,    "RDMA Invalid QID" },
    { 0x4, 0x4,    "RDMA Invalid HSQSIZE" },
    { 0x5, 0x5,    "RDMA Invalid HRQSIZE" },
    { 0x6, 0x6,    "RDMA No Resources" },
    { 0x7, 0x7,    "RDMA Invalid IRD" },
    { 0x8, 0x8,    "RDMA Invalid ORD" },
    { 0x9, 0x9,    "RDMA Invalid CNTLID" },
    { 0xA, 0xFFFF, "Reserved" },
    { 0, 0, NULL }
};

static range_t *gPORT_RANGE;

static conversation_infiniband_data *get_conversion_data(conversation_t *conv)
{
    conversation_infiniband_data *conv_data;

    conv_data = (conversation_infiniband_data *)conversation_get_proto_data(conv, proto_ib);
    if (!conv_data)
        return NULL;

    if ((conv_data->service_id & SID_MASK) != SID_ULP_TCP)
        return NULL;   /* the service id doesn't match that of TCP ULP - nothing for us to do here */

    if (!(value_is_in_range(gPORT_RANGE, (uint32_t)(conv_data->service_id & SID_PORT_MASK))))
        return NULL;   /* the port doesn't match that of NVM Express Fabrics - nothing for us to do here */
    return conv_data;
}

static conversation_t*
find_ib_conversation(packet_info *pinfo, conversation_infiniband_data **uni_conv_data)
{
    conversation_t *conv;
    conversation_infiniband_data *conv_data;

    conv = find_conversation(pinfo->num, &pinfo->dst, &pinfo->dst,
                             CONVERSATION_IBQP, pinfo->destport, pinfo->destport,
                             NO_ADDR_B|NO_PORT_B);
    if (!conv)
        return NULL;   /* nothing to do with no conversation context */

    conv_data = get_conversion_data(conv);
    *uni_conv_data = conv_data;
    if (!conv_data)
        return NULL;

    /* now that we found unidirectional conversation, find bidirectional
     * conversation, so that we can relate to nvme q.
     */
    return find_conversation(pinfo->num, &pinfo->src, &pinfo->dst,
                             CONVERSATION_IBQP, pinfo->srcport, pinfo->destport, 0);
}

static uint16_t find_nvme_qid(packet_info *pinfo)
{
    conversation_t *conv;
    conversation_infiniband_data *conv_data;

    conv = find_conversation(pinfo->num, &pinfo->dst, &pinfo->dst,
                             CONVERSATION_IBQP, pinfo->destport, pinfo->destport,
                             NO_ADDR_B|NO_PORT_B);
    if (!conv)
        return 0;   /* nothing to do with no conversation context */

    conv_data = get_conversion_data(conv);
    if (!conv_data)
        return 0;

    if (conv_data->client_to_server == false) {
        return pletohu16(&conv_data->mad_private_data[CM_REQ_NVME_QID_OFFSET]);
    }
    conv = find_conversation(pinfo->num, &pinfo->src, &pinfo->src,
                             CONVERSATION_IBQP, conv_data->src_qp, conv_data->src_qp,
                             NO_ADDR_B|NO_PORT_B);
    if (!conv)
        return 0;
    conv_data = get_conversion_data(conv);
    if (!conv_data)
        return 0;
    return pletohu16(&conv_data->mad_private_data[CM_REQ_NVME_QID_OFFSET]);
}

static struct nvme_rdma_q_ctx*
find_add_q_ctx(packet_info *pinfo, conversation_t *conv)
{
    struct nvme_rdma_q_ctx *q_ctx;
    uint16_t qid;

    q_ctx = (struct nvme_rdma_q_ctx*)conversation_get_proto_data(conv, proto_nvme_rdma);
    if (!q_ctx) {
        qid = find_nvme_qid(pinfo);
        q_ctx = wmem_new0(wmem_file_scope(), struct nvme_rdma_q_ctx);
        q_ctx->n_q_ctx.pending_cmds = wmem_tree_new(wmem_file_scope());
        q_ctx->n_q_ctx.done_cmds = wmem_tree_new(wmem_file_scope());
        q_ctx->n_q_ctx.data_requests = wmem_tree_new(wmem_file_scope());
        q_ctx->n_q_ctx.data_offsets = wmem_tree_new(wmem_file_scope());
        q_ctx->read_ops = wmem_tree_new(wmem_file_scope());
        q_ctx->n_q_ctx.qid = qid;
        conversation_add_proto_data(conv, proto_nvme_rdma, q_ctx);
    }
    return q_ctx;
}

static conversation_infiniband_data*
find_ib_cm_conversation(packet_info *pinfo)
{
    conversation_t *conv;

    conv = find_conversation(pinfo->num, &pinfo->src, &pinfo->dst,
                             CONVERSATION_IBQP, pinfo->srcport, pinfo->destport, 0);
    if (!conv)
        return NULL;

    return get_conversion_data(conv);
}

static void add_rdma_cm_qid(char *result, uint32_t val)
{
    snprintf(result, ITEM_LABEL_LENGTH, "%u (%s)", val, val ? "IOQ" : "AQ");
}

static void add_zero_base(char *result, uint32_t val)
{
    snprintf(result, ITEM_LABEL_LENGTH, "%u", val+1);
}

/* Record Format, which shall be 0h (NVMe/RDMA 1.3 Figures 5 to 7). */
static uint32_t add_rdma_cm_recfmt(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int hf)
{
    proto_item *ti;
    uint32_t recfmt;

    ti = proto_tree_add_item_ret_uint(tree, hf, tvb, 0, 2, ENC_LITTLE_ENDIAN, &recfmt);
    if (recfmt != 0)
        expert_add_info(pinfo, ti, &ei_nvmeof_rdma_cm_recfmt);
    return recfmt;
}

static void dissect_rdma_cm_req_packet(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree)
{
    proto_tree *cm_tree;
    proto_item *ti;
    uint32_t recfmt, qid, cntlid;
    /* NVME-RDMA connect private data starts at offset 0 of RDMA-CM
     * private data
     */

    /* create display subtree for private data */
    ti = proto_tree_add_item(tree, proto_nvme_rdma, tvb, 0, 32, ENC_NA);
    cm_tree = proto_item_add_subtree(ti, ett_cm);

    recfmt = add_rdma_cm_recfmt(tvb, pinfo, cm_tree, hf_nvmeof_rdma_cm_req_recfmt);

    proto_tree_add_item_ret_uint(cm_tree, hf_nvmeof_rdma_cm_req_qid, tvb,
                        2, 2, ENC_LITTLE_ENDIAN, &qid);
    proto_tree_add_item(cm_tree, hf_nvmeof_rdma_cm_req_hrqsize, tvb,
                        4, 2, ENC_LITTLE_ENDIAN);
    proto_tree_add_item(cm_tree, hf_nvmeof_rdma_cm_req_hsqsize, tvb,
                        6, 2, ENC_LITTLE_ENDIAN);
    ti = proto_tree_add_item_ret_uint(cm_tree, hf_nvmeof_rdma_cm_req_cntlid, tvb,
                        8, 2, ENC_LITTLE_ENDIAN, &cntlid);
    if (recfmt == 0 && qid == 0 && cntlid != 0)
        expert_add_info(pinfo, ti, &ei_nvmeof_rdma_cm_req_cntlid);
    proto_tree_add_item(cm_tree, hf_nvmeof_rdma_cm_req_reserved, tvb,
                        10, 22, ENC_NA);
}

static void dissect_rdma_cm_rsp_packet(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree)
{
    proto_tree *cm_tree;
    proto_item *ti;

    /* create display subtree for the private datat that start at offset 0 */
    ti = proto_tree_add_item(tree, proto_nvme_rdma, tvb, 0, 32, ENC_NA);
    cm_tree = proto_item_add_subtree(ti, ett_cm);

    add_rdma_cm_recfmt(tvb, pinfo, cm_tree, hf_nvmeof_rdma_cm_rsp_recfmt);
    proto_tree_add_item(cm_tree, hf_nvmeof_rdma_cm_rsp_crqsize, tvb,
            2, 2, ENC_LITTLE_ENDIAN);
    proto_tree_add_item(cm_tree, hf_nvmeof_rdma_cm_rsp_reserved, tvb,
            4, 28, ENC_NA);
}

static void dissect_rdma_cm_rej_packet(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree)
{
    proto_tree *cm_tree;
    proto_item *ti;

    /* create display subtree for the private datat that start at offset 0 */
    ti = proto_tree_add_item(tree, proto_nvme_rdma, tvb, 0, 4, ENC_NA);
    cm_tree = proto_item_add_subtree(ti, ett_cm);

    add_rdma_cm_recfmt(tvb, pinfo, cm_tree, hf_nvmeof_rdma_cm_rej_recfmt);
    proto_tree_add_item(cm_tree, hf_nvmeof_rdma_cm_rej_status, tvb,
            2, 2, ENC_LITTLE_ENDIAN);
}

static bool dissect_rdma_cm_packet(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
                                  uint16_t cm_attribute_id)
{
    switch (cm_attribute_id) {
    case ATTR_CM_REQ:
        dissect_rdma_cm_req_packet(tvb, pinfo, tree);
        break;
    case ATTR_CM_REP:
        dissect_rdma_cm_rsp_packet(tvb, pinfo, tree);
        break;
    case ATTR_CM_REJ:
        dissect_rdma_cm_rej_packet(tvb, pinfo, tree);
        break;
    default:
        break;
    }
    return true;
}

static bool
dissect_nvme_ib_cm(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
        void *data)
{
    /* infiniband dissector dissects RDMA-CM header and passes RDMA-CM
     * private data for further decoding, so we start at RDMA-CM
     * private data here
     */
    conversation_infiniband_data *conv_data = NULL;
    struct infinibandinfo *info = (struct infinibandinfo *)data;

    /* Exported PDU passes no infiniband info. */
    if (!info)
        return false;

    conv_data = find_ib_cm_conversation(pinfo);
    if (!conv_data)
        return false;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "NVMe Fabrics RDMA");
    return dissect_rdma_cm_packet(tvb, pinfo, tree, info->cm_attribute_id);
}


static struct nvme_rdma_cmd_ctx*
bind_cmd_to_qctx(packet_info *pinfo, struct nvme_q_ctx *q_ctx,
                 uint16_t cmd_id)
{
   struct nvme_rdma_cmd_ctx *ctx;

   if (!PINFO_FD_VISITED(pinfo)) {
       ctx = wmem_new0(wmem_file_scope(), struct nvme_rdma_cmd_ctx);

       nvme_add_cmd_to_pending_list(pinfo, q_ctx,
                                    &ctx->n_cmd_ctx, (void*)ctx, cmd_id);
    } else {
        /* Already visited this frame */
        ctx = (struct nvme_rdma_cmd_ctx*)
                  nvme_lookup_cmd_in_done_list(pinfo, q_ctx, cmd_id, false);
        /* if we have already visited frame but haven't found completion yet,
         * we won't find cmd in done q, so allocate a dummy ctx for doing
         * rest of the processing.
         */
        if (!ctx)
            ctx = wmem_new0(pinfo->pool, struct nvme_rdma_cmd_ctx);
    }
    return ctx;
}

static void
dissect_nvme_rdma_cmd(tvbuff_t *nvme_tvb, packet_info *pinfo, proto_tree *root_tree,
                      proto_tree *nvme_tree, struct nvme_rdma_q_ctx *q_ctx, uint32_t psn)
{
    struct nvme_rdma_cmd_ctx *cmd_ctx;
    uint16_t cmd_id;
    uint8_t opcode;

    opcode = tvb_get_uint8(nvme_tvb, 0);
    cmd_id = tvb_get_uint16(nvme_tvb, 2, ENC_LITTLE_ENDIAN);
    cmd_ctx = bind_cmd_to_qctx(pinfo, &q_ctx->n_q_ctx, cmd_id);
    cmd_ctx->cmd_psn = psn;
    if (opcode == NVME_FABRIC_OPC) {
        cmd_ctx->n_cmd_ctx.fabric = true;
        dissect_nvmeof_fabric_cmd(nvme_tvb, pinfo, nvme_tree, &q_ctx->n_q_ctx, &cmd_ctx->n_cmd_ctx, 0, true);
    } else {
        cmd_ctx->n_cmd_ctx.fabric = false;
        dissect_nvme_cmd(nvme_tvb, pinfo, root_tree, &q_ctx->n_q_ctx, &cmd_ctx->n_cmd_ctx);
    }
}

/* The command whose capsule this packet starts to send again, or NULL.  A
 * retransmission has the PSN of the original. */
static struct nvme_cmd_ctx *
nvme_rdma_resent_cmd(tvbuff_t *nvme_tvb, packet_info *pinfo, struct nvme_rdma_q_ctx *q_ctx,
                     uint32_t psn)
{
    struct nvme_rdma_cmd_ctx *cmd_ctx;

    if (PINFO_FD_VISITED(pinfo))
        return (struct nvme_cmd_ctx *)p_get_proto_data(wmem_file_scope(), pinfo, proto_nvme_rdma,
                                                       NVME_RDMA_RESENT_KEY);

    cmd_ctx = (struct nvme_rdma_cmd_ctx *)nvme_lookup_cmd_in_pending_list(&q_ctx->n_q_ctx,
                  tvb_get_uint16(nvme_tvb, 2, ENC_LITTLE_ENDIAN));
    if (!cmd_ctx || cmd_ctx->cmd_psn != psn)
        return NULL;
    p_add_proto_data(wmem_file_scope(), pinfo, proto_nvme_rdma, NVME_RDMA_RESENT_KEY,
                     &cmd_ctx->n_cmd_ctx);
    return &cmd_ctx->n_cmd_ctx;
}

struct nvme_rdma_sgl1_search {
    const struct keyed_data_req *req;
    struct nvme_cmd_ctx *cmd;
};

/* wmem_tree_foreach() callback: the newest command in progress whose SGL1
 * holds all of the requested range. */
static bool
nvme_rdma_match_sgl1(const void *key _U_, void *value, void *userdata)
{
    struct nvme_cmd_ctx *cmd = &((struct nvme_rdma_cmd_ctx *)value)->n_cmd_ctx;
    struct nvme_rdma_sgl1_search *search = (struct nvme_rdma_sgl1_search *)userdata;
    uint64_t off = search->req->addr - cmd->sgl1.addr;

    if (!cmd->cqe_pkt_num && search->req->key == cmd->sgl1.key &&
        off < cmd->sgl1.size && search->req->size <= cmd->sgl1.size - off &&
        (!search->cmd || cmd->cmd_pkt_num > search->cmd->cmd_pkt_num))
        search->cmd = cmd;
    return false;
}

/* First pass only: the PSN of a SEND, RDMA WRITE or RDMA READ Request of the
 * controller, which share one sequence, counted on past 24 bits.  It is taken
 * as the one nearest to the newest so far, so a retransmitted packet has a
 * lower PSN than the packets that first followed it. */
static int64_t
nvme_rdma_ctrl_psn(struct nvme_rdma_q_ctx *q_ctx, uint32_t psn)
{
    uint32_t ahead = (psn - (uint32_t)q_ctx->ctrl_psn) & IB_PSN_MASK;
    int64_t ctrl_psn = q_ctx->ctrl_psn + (int32_t)ws_sign_ext32(ahead, 24);

    if (ctrl_psn > q_ctx->ctrl_psn)
        q_ctx->ctrl_psn = ctrl_psn;
    return ctrl_psn;
}

/* First pass only: the operation that a packet with a RETH starts, or NULL if
 * its command is not known. */
static struct nvme_rdma_op *
nvme_rdma_new_op(struct nvme_rdma_q_ctx *q_ctx, const struct infinibandinfo *info)
{
    struct keyed_data_req req = {
        .addr = info->reth_remote_address,
        .key = info->reth_remote_key,
        .size = info->reth_dma_length
    };
    struct nvme_cmd_ctx *cmd = nvme_lookup_data_request(&q_ctx->n_q_ctx, &req);
    int64_t psn = nvme_rdma_ctrl_psn(q_ctx, info->packet_seq_num);
    struct nvme_rdma_op *op;

    /* A part of an SGL1 can look like the whole SGL1 of a completed command. */
    if (!cmd || cmd->cqe_pkt_num) {
        struct nvme_rdma_sgl1_search search = { .req = &req };

        wmem_tree_foreach(q_ctx->n_q_ctx.pending_cmds, nvme_rdma_match_sgl1, &search);
        if (search.cmd)
            cmd = search.cmd;
        else if (cmd && psn > ((struct nvme_rdma_cmd_ctx *)cmd)->cqe_psn)
            /* The transfers of a command come before its response capsule
             * (NVMe/RDMA 1.3 Figure 8), so this one is not a retransmission
             * but belongs to a command that is not known. */
            cmd = NULL;
    }
    if (!cmd)
        return NULL;
    op = wmem_new0(wmem_file_scope(), struct nvme_rdma_op);
    op->cmd = cmd;
    op->off = (uint32_t)(req.addr - cmd->sgl1.addr);
    return op;
}

/* The operation and place of a data packet, or NULL if its command is not
 * known.  op is the operation that a First or Only packet starts. */
static struct nvme_rdma_pkt *
nvme_rdma_track_pkt(packet_info *pinfo, struct nvme_rdma_q_ctx *q_ctx,
                    struct nvme_rdma_stream *stream, bool first,
                    struct nvme_rdma_op *op, uint32_t psn, unsigned len)
{
    struct nvme_rdma_pkt *pkt;
    struct nvme_cmd_ctx *cmd;

    if (PINFO_FD_VISITED(pinfo))
        return (struct nvme_rdma_pkt *)p_get_proto_data(wmem_file_scope(), pinfo, proto_nvme_rdma,
                                                        NVME_RDMA_DATA_PKT_KEY);

    if (first) {
        stream->op = op;
        if (op) {
            stream->off = op->off;
            op->data_frame = pinfo->num;
        }
    } else if (psn != ((stream->psn + 1) & IB_PSN_MASK)) {
        return NULL;
    }
    stream->psn = psn;
    if (!stream->op)
        return NULL;

    cmd = stream->op->cmd;
    pkt = wmem_new(wmem_file_scope(), struct nvme_rdma_pkt);
    pkt->op = stream->op;
    pkt->idx = cmd->data_tr_count++;
    if (pkt->idx < NVME_CMD_MAX_TRS)
        cmd->data_tr_pkt_num[pkt->idx] = pinfo->num;
    p_add_proto_data(wmem_file_scope(), pinfo, proto_nvme_rdma, NVME_RDMA_DATA_PKT_KEY, pkt);

    /* The shared decoder takes the offset from tr_bytes in this pass, and
     * from the frame's entry in later ones. */
    cmd->tr_bytes = stream->off;
    nvme_add_data_tr_off(&q_ctx->n_q_ctx, stream->off, pinfo->num);
    stream->off += len;
    return pkt;
}

static void
nvme_rdma_publish_cmd_link(proto_tree *tree, tvbuff_t *tvb, struct nvme_cmd_ctx *cmd)
{
    nvme_publish_to_cmd_link(tree, tvb, cmd->fabric ? hf_nvmeof_cmd_pkt : hf_nvme_cmd_pkt, cmd);
}

static void dissect_rdma_read_transfer(tvbuff_t *data_tvb, packet_info *pinfo, proto_tree *data_tree,
                       struct nvme_rdma_q_ctx *q_ctx, struct nvme_cmd_ctx *cmd, unsigned len)
{
    if (cmd->fabric)
        dissect_nvmeof_cmd_data(data_tvb, pinfo, data_tree, 0, cmd, len,
                                nvme_lookup_data_tr_off(&q_ctx->n_q_ctx, pinfo->num));
    else
        /* An RDMA READ moves data from host memory to the controller, so
         * these are the host's bytes for the command, not the controller's
         * response data. */
        dissect_nvme_data_response(data_tvb, pinfo, data_tree, &q_ctx->n_q_ctx,
                                   cmd, len, false,
                                   NVME_DATA_DIR_HOST_TO_CONTROLLER,
                                   (struct nvme_data_origin){
                                       .prov = NVME_DATA_PROV_NONE,
                                       .window = NVME_DATA_WINDOW_TRACKED,
                                   });
}

static void
dissect_nvme_from_host(tvbuff_t *nvme_tvb, packet_info *pinfo,
                       proto_tree *root_tree, proto_tree *nvme_tree,
                       struct infinibandinfo *info,
                       struct nvme_rdma_q_ctx *q_ctx,
                       unsigned len)

{
    switch (info->opCode) {
    case RC_RDMA_READ_RESPONSE_FIRST:
    case RC_RDMA_READ_RESPONSE_MIDDLE:
    case RC_RDMA_READ_RESPONSE_LAST:
    case RC_RDMA_READ_RESPONSE_ONLY:
    {
        bool first = info->opCode == RC_RDMA_READ_RESPONSE_FIRST ||
                     info->opCode == RC_RDMA_READ_RESPONSE_ONLY;
        struct nvme_rdma_op *op = first ?
            (struct nvme_rdma_op *)wmem_tree_lookup32(q_ctx->read_ops, info->packet_seq_num) : NULL;
        struct nvme_rdma_pkt *pkt = nvme_rdma_track_pkt(pinfo, q_ctx, &q_ctx->read_resp, first, op,
                                                        info->packet_seq_num, len);
        if (pkt) {
            struct nvme_cmd_ctx *cmd = pkt->op->cmd;
            unsigned idx = pkt->idx;
            proto_item *ti = proto_tree_add_item(nvme_tree, hf_nvmeof_read_from_host_resp, nvme_tvb, 0, len, ENC_NA);
            proto_tree *rdma_tree = proto_item_add_subtree(ti, ett_data);
            nvme_rdma_publish_cmd_link(rdma_tree, nvme_tvb, cmd);
            nvme_publish_link(rdma_tree, nvme_tvb, hf_nvmeof_data_req, pkt->op->req_frame, false);
            if (idx && (idx-1) < NVME_CMD_MAX_TRS)
                nvme_publish_link(rdma_tree, nvme_tvb, hf_nvmeof_read_from_host_prev , cmd->data_tr_pkt_num[idx-1], false);
            if (idx < NVME_CMD_MAX_TRS - 1)
                nvme_publish_link(rdma_tree, nvme_tvb, hf_nvmeof_read_from_host_next , cmd->data_tr_pkt_num[idx+1], false);

            dissect_rdma_read_transfer(nvme_tvb, pinfo, rdma_tree, q_ctx, cmd, len);
        } else {
            proto_tree_add_item(nvme_tree, hf_nvmeof_read_from_host_unmatched,
                                    nvme_tvb, 0, len, ENC_NA);
        }
        break;
    }
    case RC_SEND_ONLY:
        if (len >= NVME_FABRIC_CMD_SIZE)
            dissect_nvme_rdma_cmd(nvme_tvb, pinfo, root_tree, nvme_tree, q_ctx,
                                  info->packet_seq_num);
        else {
            proto_item *ti = proto_tree_add_item(nvme_tree, hf_nvmeof_from_host_unknown_data,
                            nvme_tvb, 0, len, ENC_NA);
            expert_add_info_format(pinfo, ti, &ei_nvmeof_rdma_capsule_size,
                                   "A command capsule has at least 64 bytes, not %u", len);
        }
        break;
    case RC_SEND_FIRST:
    case RC_SEND_MIDDLE:
    case RC_SEND_LAST:
    {
        /* The packets of a capsule are not joined.  The first one holds the
         * whole SQE, which is enough for the command and its completion. */
        struct nvme_cmd_ctx *resent = NULL;
        unsigned off = 0;

        if (info->opCode == RC_SEND_FIRST && len >= NVME_FABRIC_CMD_SIZE) {
            resent = nvme_rdma_resent_cmd(nvme_tvb, pinfo, q_ctx, info->packet_seq_num);
            if (!resent) {
                dissect_nvme_rdma_cmd(nvme_tvb, pinfo, root_tree, nvme_tree, q_ctx,
                                      info->packet_seq_num);
                off = NVME_FABRIC_CMD_SIZE;
            }
        }
        if (off < len) {
            proto_tree_add_item(nvme_tree, resent ? hf_nvmeof_from_host_capsule_resent :
                                                    hf_nvmeof_from_host_capsule_part,
                                nvme_tvb, off, len - off, ENC_NA);
            if (resent)
                nvme_rdma_publish_cmd_link(nvme_tree, nvme_tvb, resent);
        }
        break;
    }
    default:
        proto_tree_add_item(nvme_tree, hf_nvmeof_from_host_unknown_data, nvme_tvb,
                0, len, ENC_NA);
        break;
    }
}

static void
dissect_nvme_rdma_cqe(tvbuff_t *nvme_tvb, packet_info *pinfo,
                      proto_tree *root_tree, proto_tree *nvme_tree,
                      struct nvme_rdma_q_ctx *q_ctx, uint32_t psn)
{
    struct nvme_rdma_cmd_ctx *cmd_ctx;
    uint16_t cmd_id;

    cmd_id = tvb_get_uint16(nvme_tvb, 12, ENC_LITTLE_ENDIAN);

    if (!PINFO_FD_VISITED(pinfo)) {

        cmd_ctx = (struct nvme_rdma_cmd_ctx*)
                      nvme_lookup_cmd_in_pending_list(&q_ctx->n_q_ctx, cmd_id);
        if (!cmd_ctx)
            goto not_found;

        /* we have already seen this cqe, or an identical one */
        if (cmd_ctx->n_cmd_ctx.cqe_pkt_num)
            goto not_found;

        cmd_ctx->n_cmd_ctx.cqe_pkt_num = pinfo->num;
        cmd_ctx->cqe_psn = nvme_rdma_ctrl_psn(q_ctx, psn);
        nvme_add_cmd_cqe_to_done_list(&q_ctx->n_q_ctx, &cmd_ctx->n_cmd_ctx, cmd_id);
    } else {
        /* Already visited this frame */
        cmd_ctx = (struct nvme_rdma_cmd_ctx*)
                        nvme_lookup_cmd_in_done_list(pinfo, &q_ctx->n_q_ctx, cmd_id, true);
        if (!cmd_ctx)
            goto not_found;
    }

    nvme_update_cmd_end_info(pinfo, &cmd_ctx->n_cmd_ctx);

    if (cmd_ctx->n_cmd_ctx.fabric)
        dissect_nvmeof_fabric_cqe(nvme_tvb, pinfo, nvme_tree, &cmd_ctx->n_cmd_ctx, 0);
    else {
        dissect_nvme_cqe(nvme_tvb, pinfo, root_tree, &q_ctx->n_q_ctx, &cmd_ctx->n_cmd_ctx);
        /* All RDMA WRITEs of a command come before its response capsule
         * (NVMe/RDMA 1.3 section 3.3). */
        if (!q_ctx->n_q_ctx.qid)
            nvme_finish_security_receive(nvme_tvb, pinfo, root_tree, &cmd_ctx->n_cmd_ctx);
    }
    return;

not_found:
    proto_tree_add_item(nvme_tree, hf_nvmeof_to_host_unknown_data, nvme_tvb,
                        0, NVME_FABRIC_CQE_SIZE, ENC_NA);
}

static void
dissect_nvme_to_host(tvbuff_t *nvme_tvb, packet_info *pinfo,
                     proto_tree *root_tree, proto_tree *nvme_tree,
                     struct infinibandinfo *info,
                     struct nvme_rdma_q_ctx *q_ctx, unsigned len)
{
    switch (info->opCode) {
    case RC_RDMA_READ_REQUEST:
    {
        struct nvme_rdma_op *op;
        if (!PINFO_FD_VISITED(pinfo)) {
            op = nvme_rdma_new_op(q_ctx, info);
            /* Even if NULL: the PSN may be that of an older Request. */
            wmem_tree_insert32(q_ctx->read_ops, info->packet_seq_num, op);
            if (op) {
                op->req_frame = op->cmd->data_req_pkt_num = pinfo->num;
                p_add_proto_data(wmem_file_scope(), pinfo, proto_nvme_rdma, NVME_RDMA_READ_REQ_KEY, op);
            }
        } else {
            op = (struct nvme_rdma_op *)p_get_proto_data(wmem_file_scope(), pinfo, proto_nvme_rdma,
                                                         NVME_RDMA_READ_REQ_KEY);
        }
        if (op) {
            proto_item *ti = proto_tree_add_item(nvme_tree,
                    hf_nvmeof_read_to_host_req, nvme_tvb, 0, 0, ENC_NA);
            proto_tree *rdma_tree = proto_item_add_subtree(ti, ett_data);
            nvme_publish_link(rdma_tree, nvme_tvb, hf_nvmeof_data_resp, op->data_frame, false);
            nvme_rdma_publish_cmd_link(rdma_tree, nvme_tvb, op->cmd);
            nvme_update_transfer_request(pinfo, op->cmd, &q_ctx->n_q_ctx);
        } else {
            proto_tree_add_item(nvme_tree, hf_nvmeof_read_to_host_unmatched,
                                nvme_tvb, 0, len, ENC_NA);
        }
        break;
    }
    case RC_SEND_ONLY:
    case RC_SEND_ONLY_INVAL:
        if (len == NVME_FABRIC_CQE_SIZE)
            dissect_nvme_rdma_cqe(nvme_tvb, pinfo, root_tree, nvme_tree, q_ctx,
                                  info->packet_seq_num);
        else {
            proto_item *ti = proto_tree_add_item(nvme_tree, hf_nvmeof_to_host_unknown_data, nvme_tvb,
                    0, len, ENC_NA);
            expert_add_info_format(pinfo, ti, &ei_nvmeof_rdma_capsule_size,
                                   "A response capsule has 16 bytes, not %u", len);
        }
        break;
    case RC_SEND_FIRST:
    case RC_SEND_MIDDLE:
    case RC_SEND_LAST:
    case RC_SEND_LAST_INVAL:
    {
        proto_item *ti = proto_tree_add_item(nvme_tree, hf_nvmeof_to_host_unknown_data, nvme_tvb,
                0, len, ENC_NA);
        expert_add_info_format(pinfo, ti, &ei_nvmeof_rdma_capsule_size,
                               "A response capsule has 16 bytes, too few for a SEND of several packets");
        break;
    }
    case RC_RDMA_WRITE_ONLY:
    case RC_RDMA_WRITE_FIRST:
    case RC_RDMA_WRITE_LAST:
    case RC_RDMA_WRITE_MIDDLE:
    {
        bool first = info->opCode == RC_RDMA_WRITE_ONLY || info->opCode == RC_RDMA_WRITE_FIRST;
        struct nvme_rdma_op *op = first && !PINFO_FD_VISITED(pinfo) ? nvme_rdma_new_op(q_ctx, info) : NULL;
        struct nvme_rdma_pkt *pkt = nvme_rdma_track_pkt(pinfo, q_ctx, &q_ctx->write, first, op,
                                                        info->packet_seq_num, len);
        if (pkt) {
            struct nvme_cmd_ctx *cmd = pkt->op->cmd;
            unsigned idx = pkt->idx;
            proto_item *ti = proto_tree_add_item(nvme_tree, hf_nvmeof_write_to_host_req, nvme_tvb, 0, 0, ENC_NA);
            proto_tree *rdma_tree = proto_item_add_subtree(ti, ett_data);
            nvme_rdma_publish_cmd_link(rdma_tree, nvme_tvb, cmd);
            if (idx && (idx-1) < NVME_CMD_MAX_TRS)
                nvme_publish_link(rdma_tree, nvme_tvb, hf_nvmeof_write_to_host_prev , cmd->data_tr_pkt_num[idx-1], false);
            if (idx < NVME_CMD_MAX_TRS - 1)
                nvme_publish_link(rdma_tree, nvme_tvb, hf_nvmeof_write_to_host_next , cmd->data_tr_pkt_num[idx+1], false);
            /* An RDMA WRITE to the host carries the controller's response
             * data for the command.  nvme_rdma_track_pkt() keeps its offset,
             * so the one that the shared decoder infers is the real one and
             * no explicit origin is needed. */
            struct nvme_data_origin origin = NVME_DATA_ORIGIN_TRACKED;

            /* The last packet of one WRITE need not be the command's last. */
            origin.more_follows =
                nvme_lookup_data_tr_off(&q_ctx->n_q_ctx, pinfo->num) + len < cmd->sgl1.size;
            /* As over NVMe/TCP: an initial non-final block of a Security
             * Receive is a legal Level 0 Discovery prefix. */
            origin.level0_prefix = origin.more_follows &&
                nvme_lookup_data_tr_off(&q_ctx->n_q_ctx, pinfo->num) == 0;
            dissect_nvme_data_response(nvme_tvb, pinfo, root_tree,
                                       &q_ctx->n_q_ctx, cmd, len, false,
                                       NVME_DATA_DIR_CONTROLLER_TO_HOST, origin);
        } else {
            proto_tree_add_item(nvme_tree, hf_nvmeof_write_to_host_unmatched, nvme_tvb, 0, len, ENC_NA);
        }
        break;
    }
    default:
        proto_tree_add_item(nvme_tree, hf_nvmeof_to_host_unknown_data, nvme_tvb,
                0, len, ENC_NA);
        break;
    }
}

static bool
dissect_nvme_ib(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    struct infinibandinfo *info = (struct infinibandinfo *)data;
    conversation_infiniband_data *conv_data = NULL;
    conversation_t *conv;
    proto_tree *nvme_tree;
    proto_item *ti;
    struct nvme_rdma_q_ctx *q_ctx;
    unsigned len = tvb_reported_length(tvb);

    /* Exported PDU passes no infiniband info. */
    if (!info)
        return false;

    conv = find_ib_conversation(pinfo, &conv_data);
    if (!conv)
        return false;

    q_ctx = find_add_q_ctx(pinfo, conv);
    if (!q_ctx)
        return false;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "NVMe Fabrics RDMA");

    /* The InfiniBand dissector leaves the pad bytes at the end. */
    if (info->pad_count && info->pad_count <= len) {
        len -= info->pad_count;
        tvb = tvb_new_subset_length(tvb, 0, len);
    }

    ti = proto_tree_add_item(tree, proto_nvme_rdma, tvb, 0, len, ENC_NA);
    nvme_tree = proto_item_add_subtree(ti, ett_data);

    nvme_publish_qid(nvme_tree, hf_nvmeof_cmd_qid, q_ctx->n_q_ctx.qid);

    if (conv_data->client_to_server)
        dissect_nvme_from_host(tvb, pinfo, tree, nvme_tree, info, q_ctx, len);
    else
        dissect_nvme_to_host(tvb, pinfo, tree, nvme_tree, info, q_ctx, len);

    return true;
}

void
proto_register_nvme_rdma(void)
{
    module_t *nvme_rdma_module;
    static hf_register_info hf[] = {
        /* IB RDMA CM fields */
        { &hf_nvmeof_rdma_cm_req_recfmt,
            { "Record Format", "nvme-rdma.cm.req.recfmt",
               FT_UINT16, BASE_DEC, NULL, 0x0, NULL, HFILL}
        },
        { &hf_nvmeof_rdma_cm_req_qid,
            { "Queue ID (QID)", "nvme-rdma.cm.req.qid",
               FT_UINT16, BASE_CUSTOM, CF_FUNC(add_rdma_cm_qid), 0x0, NULL, HFILL}
        },
        { &hf_nvmeof_rdma_cm_req_hrqsize,
            { "RDMA QP Host Receive Queue Size", "nvme-rdma.cm.req.hrqsize",
               FT_UINT16, BASE_DEC, NULL, 0x0, NULL, HFILL}
        },
        { &hf_nvmeof_rdma_cm_req_hsqsize,
            { "RDMA QP Host Send Queue Size", "nvme-rdma.cm.req.hsqsize",
               FT_UINT16, BASE_CUSTOM, CF_FUNC(add_zero_base), 0x0, NULL, HFILL}
        },
        { &hf_nvmeof_rdma_cm_req_cntlid,
            { "Controller ID", "nvme-rdma.cm.req.cntlid",
               FT_UINT16, BASE_HEX, NULL, 0x0, NULL, HFILL}
        },
        { &hf_nvmeof_rdma_cm_req_reserved,
            { "Reserved", "nvme-rdma.cm.req.reserved",
               FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL}
        },
        { &hf_nvmeof_rdma_cm_rsp_recfmt,
            { "Record Format", "nvme-rdma.cm.rsp.recfmt",
               FT_UINT16, BASE_DEC, NULL, 0x0, NULL, HFILL}
        },
        { &hf_nvmeof_rdma_cm_rsp_crqsize,
            { "RDMA QP Controller Receive Queue Size", "nvme-rdma.cm.rsp.crqsize",
               FT_UINT16, BASE_DEC, NULL, 0x0, NULL, HFILL}
        },
        { &hf_nvmeof_rdma_cm_rsp_reserved,
            { "Reserved", "nvme-rdma.cm.rsp.reserved",
               FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL}
        },
        { &hf_nvmeof_rdma_cm_rej_recfmt,
            { "Record Format", "nvme-rdma.cm.rej.recfmt",
               FT_UINT16, BASE_DEC, NULL, 0x0, NULL, HFILL}
        },
        { &hf_nvmeof_rdma_cm_rej_status,
            { "Status (STS)", "nvme-rdma.cm.rej.status",
               FT_UINT16, BASE_HEX | BASE_RANGE_STRING, RVALS(rdma_cm_rej_status_rvals), 0x0, NULL, HFILL}
        },
        { &hf_nvmeof_from_host_unknown_data,
            { "Dissection unsupported", "nvme-rdma.unknown_data",
               FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL}
        },
        { &hf_nvmeof_from_host_capsule_part,
            { "Part of a Command Capsule in several packets (not decoded)", "nvme-rdma.unknown_data",
               FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL}
        },
        { &hf_nvmeof_from_host_capsule_resent,
            { "First part of a retransmitted Command Capsule (not decoded)", "nvme-rdma.unknown_data",
               FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL}
        },
        { &hf_nvmeof_read_to_host_req,
            { "RDMA Read Request Sent to Host", "nvme-rdma.read_to_host_req",
               FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL}
        },
        { &hf_nvmeof_read_to_host_unmatched,
            { "RDMA Read Request Sent to Host (no Command Match)", "nvme-rdma.read_to_host_req",
               FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL}
        },
        { &hf_nvmeof_read_from_host_resp,
            { "RDMA Read Transfer Sent from Host", "nvme-rdma.read_from_host_resp",
               FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL}
        },
        { &hf_nvmeof_read_from_host_prev,
            { "Previous Read Transfer", "nvme-rdma.read_from_host_prev",
               FT_FRAMENUM, BASE_NONE, NULL, 0x0, "Previous read transfer is in this frame", HFILL}
        },
        { &hf_nvmeof_read_from_host_next,
            { "Next Read Transfer", "nvme-rdma.read_from_host_next",
               FT_FRAMENUM, BASE_NONE, NULL, 0x0, "Next read transfer is in this frame", HFILL}
        },
        { &hf_nvmeof_read_from_host_unmatched,
            { "RDMA Read Transfer Sent from Host (no Command Match)", "nvme-rdma.read_from_host_resp",
               FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL}
        },
        { &hf_nvmeof_write_to_host_req,
            { "RDMA Write Request Sent to Host", "nvme-rdma.write_to_host_req",
               FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL}
        },
        { &hf_nvmeof_write_to_host_prev,
            { "Previous Write Transfer", "nvme-rdma.write_to_host_prev",
               FT_FRAMENUM, BASE_NONE, NULL, 0x0, "Previous write transfer is in this frame", HFILL}
        },
        { &hf_nvmeof_write_to_host_next,
            { "Next Write Transfer", "nvme-rdma.write_to_host_next",
               FT_FRAMENUM, BASE_NONE, NULL, 0x0, "Next write transfer is in this frame", HFILL}
        },
        { &hf_nvmeof_write_to_host_unmatched,
            { "RDMA Write Request Sent to Host (no Command Match)", "nvme-rdma.write_to_host_req",
               FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL}
        },
        { &hf_nvmeof_to_host_unknown_data,
            { "Dissection unsupported", "nvme-rdma.unknown_data",
               FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL}
        },
        { &hf_nvmeof_data_resp,
            { "DATA Transfer Response", "nvme-rdma.data_resp",
              FT_FRAMENUM, BASE_NONE, NULL, 0,
              "DATA transfer response for this transaction is in this frame", HFILL }
        },
        { &hf_nvmeof_cmd_qid,
            { "Cmd Qid", "nvme-rdma.cmd.qid",
              FT_UINT16, BASE_HEX, NULL, 0x0,
              "Qid on which command is issued", HFILL }
        },
    };
    static int *ett[] = {
        &ett_cm,
        &ett_data,
    };
    static ei_register_info ei[] = {
        { &ei_nvmeof_rdma_cm_recfmt,
            { "nvme-rdma.cm.recfmt.not_defined", PI_PROTOCOL, PI_WARN,
              "NVMe/RDMA 1.3 defines only Record Format 0h; the fields after this one are"
              " shown as in that format", EXPFILL } },
        { &ei_nvmeof_rdma_cm_req_cntlid,
            { "nvme-rdma.cm.req.cntlid.not_zero", PI_PROTOCOL, PI_WARN,
              "Controller ID shall be 0h for an Admin Queue", EXPFILL } },
        { &ei_nvmeof_rdma_capsule_size,
            { "nvme-rdma.capsule_size.invalid", PI_PROTOCOL, PI_WARN,
              "Capsule size is not valid", EXPFILL } },
    };
    expert_module_t *expert_nvme_rdma;

    proto_nvme_rdma = proto_register_protocol("NVM Express Fabrics RDMA",
                                              "NVMe Fabrics RDMA", "nvme-rdma");

    proto_register_field_array(proto_nvme_rdma, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));
    expert_nvme_rdma = expert_register_protocol(proto_nvme_rdma);
    expert_register_field_array(expert_nvme_rdma, ei, array_length(ei));

    /* Register preferences */
    nvme_rdma_module = prefs_register_protocol(proto_nvme_rdma, NULL);

    range_convert_str(wmem_epan_scope(), &gPORT_RANGE, NVME_RDMA_TCP_PORT_RANGE, MAX_TCP_PORT);
    prefs_register_range_preference(nvme_rdma_module,
                                    "subsystem_ports",
                                    "Subsystem Ports Range",
                                    "Range of NVMe Subsystem ports"
                                    "(default " NVME_RDMA_TCP_PORT_RANGE ")",
                                    &gPORT_RANGE, MAX_TCP_PORT);
}

void
proto_reg_handoff_nvme_rdma(void)
{
    heur_dissector_add("infiniband.mad.cm.private", dissect_nvme_ib_cm,
                       "NVMe Fabrics RDMA CM packets",
                       "nvme_rdma_cm_private", proto_nvme_rdma, HEURISTIC_ENABLE);
    heur_dissector_add("infiniband.payload", dissect_nvme_ib,
                       "NVMe Fabrics RDMA packets",
                       "nvme_rdma", proto_nvme_rdma, HEURISTIC_ENABLE);
    ib_handler = find_dissector_add_dependency("infiniband", proto_nvme_rdma);
    proto_ib = dissector_handle_get_protocol_index(ib_handler);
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
