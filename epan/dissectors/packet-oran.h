/* packet-oran.h
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef __PACKET_ORAN_H__
#define __PACKET_ORAN_H__

/* Section types from Table 7.3.1-1 */
enum section_c_types {
    SEC_C_UNUSED_RB = 0,
    SEC_C_NORMAL = 1,
    SEC_C_RSVD2 = 2,
    SEC_C_PRACH = 3,
    SEC_C_SLOT_CONTROL = 4,
    SEC_C_UE_SCHED = 5,
    SEC_C_CH_INFO = 6,
    SEC_C_LAA = 7,
    SEC_C_ACK_NACK_FEEDBACK = 8,
    SEC_C_SINR_REPORTING = 9,
    SEC_C_RRM_MEAS_REPORTS = 10,
    SEC_C_REQUEST_RRM_MEAS = 11,
    SEC_C_SRS_DESCRIPTION = 12,
    SEC_C_RRM_MEAS_REPORTS_NON_TIMING = 13,
    SEC_C_CO_SCHEDULING_INFO = 14,
    SEC_C_MAX_INDEX				/* used to size array below */
};

#define HIGHEST_EXTTYPE 35  /* Highest supported exttype */
#define MAX_SECTION_IDs 32  /* i.e. how many may be reported from one frame */
#define MAX_BEAMS_IN_FRAME 32

/* 8.3.3.15 Compression schemes */
#define COMP_NONE                             0
#define COMP_BLOCK_FP                         1
#define COMP_BLOCK_SCALE                      2
#define COMP_U_LAW                            3
#define COMP_MODULATION                       4
#define BFP_AND_SELECTIVE_RE                  5
#define MOD_COMPR_AND_SELECTIVE_RE            6
#define BFP_AND_SELECTIVE_RE_WITH_MASKS       7
#define MOD_COMPR_AND_SELECTIVE_RE_WITH_MASKS 8


/* PUBLIC_HEADER: This is used by custom dissectors and should be in the "install" target */
typedef struct oran_se_info {
    uint32_t exttype;       /* Section Extension type number */
    uint32_t extlen;        /* Signalled extension length, in 32-bit words */
    uint32_t startPrbc;     /* startPrbc from the section header */
    uint32_t numPrbc;       /* numPrbc from the section header */
    /* proto_item for the per-extension tree item created by packet-oran.c, so an
       external dissector can relabel it (e.g. the "(ext-NN: Reserved)" summary text). */
    void* extension_ti;
    /* proto_item for the extType field (hf_oran_exttype), so an external dissector can
       override its "Reserved"/unknown value label. */
    void* exttype_ti;
} oran_se_info;

typedef struct oran_tap_info {
    /* Key info */
    bool     userplane;

    uint16_t eaxc;
    /* Breakdown according to preference settings */
    uint16_t eaxc_du_port_id;
    uint16_t eaxc_bandsector_id;
    uint16_t eaxc_cc_id;
    uint16_t eaxc_ru_port_id;

    bool     uplink;
    /* Timing info */
    uint8_t frame;
    uint8_t slot;
    /* Missing SNs */
    uint32_t missing_sns;
    /* TODO: repeated SNs? */
    /* Accumulated state */
    uint32_t pdu_size;
    bool     section_types[SEC_C_MAX_INDEX];
    uint16_t section_ids[MAX_SECTION_IDs+1];
    uint8_t  num_section_ids;
    bool     extensions[HIGHEST_EXTTYPE+1];    /* wasting first entry */

    /* U-Plane stats */
    uint32_t num_prbs;
    uint32_t num_res;
    bool     non_zero_re_in_current_prb;
    uint32_t num_prbs_zero;
    uint32_t num_res_zero;

    float power_dBFS;
    float papr;

    uint32_t ul_delay_in_us;
    uint32_t ul_delay_configured_max;
    /* TODO: compression/bitwidth, beams? */
    /* N.B. bitwidth, method, but each section could potentially have different udcompHdr.. */

    uint32_t compression_methods;
    uint32_t compression_width;      /* TODO: support multiple widths? */

    /* BeamIds */
    uint8_t  num_beams;
    uint16_t beams[MAX_BEAMS_IN_FRAME];

} oran_tap_info;

typedef enum _bfw_method_t {
    se1,
    se11,
    st6,
    st4
} bfw_method_t;

typedef struct _oran_bfws_t {
    uint32_t beam_id;
    uint32_t start_prb;
    uint32_t end_prb;
    bfw_method_t method;
    uint16_t i_count;
    uint16_t q_count;
    float i[64];
    float q[64];
} oran_bfws_t;

#endif // __PACKET_ORAN_H__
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
