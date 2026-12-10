/** @file
 * Declarations of routines for {fragment,segment} reassembly
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/* make sure that all flags that are set in a fragment entry is also set for
 * the flags field of fd_head !!!
 */
#pragma once
#include <epan/packet_info.h>
#include <epan/proto.h>
#include "ws_symbol_export.h"

#ifdef __cplusplus
extern "C" {
#endif

/* in fd_head: packet is defragmented
 * in item: this item was used in defragmentation
 * (An item can have this set when the head does not if defragmentation
 * was reset due to changing the total length or partial reassembly.)
 */
#define FD_DEFRAGMENTED		0x0001

/* there are overlapping fragments */
#define FD_OVERLAP		0x0002

/* overlapping fragments contain different data */
#define FD_OVERLAPCONFLICT	0x0004

/* more than one fragment which indicates end-of data */
#define FD_MULTIPLETAILS	0x0008

/* fragment starts before the end of the datagram but extends
   past the end of the datagram */
#define FD_TOOLONGFRAGMENT	0x0010

/* fragment tvb is subset, don't tvb_free() it */
#define FD_SUBSET_TVB           0x0020

/* this flag is used to request fragment_add to continue the reassembly process */
#define FD_PARTIAL_REASSEMBLY   0x0040

/* fragment offset is indicated by sequence number and not byte offset
   into the defragmented packet */
#define FD_BLOCKSEQUENCE        0x0100

/* This flag is set in (only) fd_head to denote that datalen has been set to a valid value.
 * It's implied by FD_DEFRAGMENTED (we must know the total length of the
 * datagram if we have defragmented it...)
 */
#define FD_DATALEN_SET		0x0400

struct dissector_handle;

/**
 * @brief Represents a single fragment contributing to a reassembled PDU.
 */
typedef struct _fragment_item {
    struct _fragment_item* next;      /**< Pointer to the next fragment_item in the chain, or NULL if this is the last. */
    uint32_t  frame;                  /**< Frame number in the capture from which this fragment originates. */
    uint32_t  offset;                 /**< Fragment sequence number when FD_BLOCKSEQUENCE is set; byte offset within the datagram otherwise. */
    uint32_t  len;                    /**< Length in bytes of this fragment's payload. */
    uint32_t  flags;                  /**< Bitmask of FD_* flags describing the state and type of this fragment. */
    tvbuff_t* tvb_data;               /**< Tvbuff containing the raw bytes of this fragment. */
    uint32_t  occ;                    /**< Number of earlier calls with the same table and ID in the same
                                           frame when this fragment was added; distinguishes fragments of
                                           different reassemblies with the same ID in one frame. */
} fragment_item;


/**
 * @brief Represents the head of a fragment reassembly chain, tracking overall reassembly state across all contributing fragments.
 */
typedef struct _fragment_head {
    struct _fragment_item* next;          /**< Pointer to the first fragment_item in the reassembly chain. */
    struct _fragment_item* first_gap;     /**< Pointer to the last fragment before the first gap in the sequence;
                                               NULL if no fragment starting at offset 0 has been received. */
    unsigned  ref_count;                  /**< Reference count of this head entry in the reassembled_table. */
    uint32_t  contiguous_len;             /**< Number of contiguous bytes received from offset 0 up to the first gap. */
    uint32_t  frame;                      /**< Maximum frame number among all fragments added to this reassembly. */
    uint32_t  len;                        /**< Total byte length of the fully reassembled datagram; valid only when
                                               both FD_BLOCKSEQUENCE and FD_DEFRAGMENTED flags are set. */
    uint32_t  fragment_nr_offset;         /**< Offset applied to fragment sequence numbers to normalize the first
                                               fragment's number to zero when it does not start at 0. */
    uint32_t  datalen;                    /**< For FD_BLOCKSEQUENCE: index of the last block (total segments + 1);
                                               otherwise the total byte length of the full datagram.
                                               Valid only in the first fragment_item when FD_DATALEN is set. */
    uint32_t  reassembled_in;             /**< Frame number in which this PDU was fully reassembled;
                                               valid only when FD_DEFRAGMENTED is set. */
    uint8_t   reas_in_layer_num;          /**< Dissection layer depth at which reassembly completed within the
                                               reassembled_in frame; used by protocols such as SCTP where multiple
                                               data chunks may appear in one frame. */
    uint32_t  flags;                      /**< Bitmask of FD_* flags describing the overall reassembly state. */
    tvbuff_t* tvb_data;                   /**< Tvbuff containing the reassembled payload once reassembly is complete. */
    const char* error;                    /**< NULL if reassembly completed without error; otherwise a string
                                               describing the reassembly error that occurred. */
    struct _fragment_item* link_hint;     /**< Last fragment linked into the sorted list, used as a starting point
                                               for the next insertion; NULL when unknown (reset whenever fragments
                                               are removed or merged). */
    uint32_t  seq_max;                    /**< For FD_BLOCKSEQUENCE: number of consecutive distinct fragment
                                               numbers present from 0 (cached completeness scan); valid only
                                               when seq_max_invalid is false. */
    bool      seq_max_invalid;            /**< True when the fragment list was changed in a way that makes
                                               seq_max stale; the next completeness check rescans the list. */
    struct _fragment_item* link_hints[4]; /**< Fragments linked earlier than link_hint, used as additional
                                               starting points for interleaved offset streams; NULL when
                                               unknown (reset together with link_hint). */
    uint8_t   link_hint_next;             /**< Next slot of link_hints to replace. */
} fragment_head;

/*
 * Flags for fragment_add_seq_*
 */

/* we don't have any sequence numbers - fragments are assumed to appear in
 * order */
#define REASSEMBLE_FLAGS_NO_FRAG_NUMBER		0x0001

/* a special fudge for the 802.11 dissector */
#define REASSEMBLE_FLAGS_802_11_HACK		0x0002

/*
 * Flags for fragment_add_seq_single_*
 */

/* we want to age off old packets */
#define REASSEMBLE_FLAGS_AGING  0x0001

/*
 * Generates a fragment identifier based on the given parameters. "data" is an
 * opaque type whose interpretation is up to the caller of fragment_add*
 * functions and the fragment key function (possibly NULL if you do not care).
 *
 * Keys returned by this function are only used within this packet scope.
 */
typedef void * (*fragment_temporary_key)(const packet_info *pinfo,
    const uint32_t id, const void *data);

/*
 * Like fragment_temporary_key, but used for identifying reassembled fragments
 * which may persist through multiple packets.
 */
typedef void * (*fragment_persistent_key)(const packet_info *pinfo,
    const uint32_t id, const void *data);

/**
 * @brief Tracks all in-progress fragment chains and completed reassemblies for a single reassembly context.
 */
typedef struct {
    GHashTable*             fragment_table;          /**< Hash table mapping fragment keys to fragment_head entries for PDUs currently being reassembled. */
    GHashTable*             reassembled_table;       /**< Hash table mapping reassembled keys to completed fragment_head entries for fully reassembled PDUs. */
    fragment_temporary_key  temporary_key_func;      /**< Callback that constructs a short-lived lookup key from packet data for fragment_table queries. */
    fragment_persistent_key persistent_key_func;     /**< Callback that constructs a long-lived key allocated for permanent storage in the fragment_table. */
    GDestroyNotify          free_temporary_key_func; /**< GLib destroy callback used to release temporary keys after a lookup. */
} reassembly_table;

/**
 * @brief Table of functions for a reassembly table.
 */
typedef struct {
    /**
     * @brief Hash function for fragment table keys.
     */
    GHashFunc hash_func;

    /**
     * @brief Equality function for fragment table keys.
     */
    GEqualFunc equal_func;

    /**
     * @brief Create a temporary (short-lived) fragment key.
     */
    fragment_temporary_key temporary_key_func;

    /**
     * @brief Create a persistent (long-lived) fragment key.
     */
    fragment_persistent_key persistent_key_func;

    /**
     * @brief Destroy a temporary fragment key.
     */
    GDestroyNotify free_temporary_key_func;

    /**
     * @brief Destroy a persistent fragment key.
     */
    GDestroyNotify free_persistent_key_func;
} reassembly_table_functions;

/*
 * Tables of functions exported for the benefit of dissectors that
 * don't need special items in their keys.
 */
WS_DLL_PUBLIC const reassembly_table_functions
	addresses_reassembly_table_functions;		/* keys have endpoint addresses and an ID */
WS_DLL_PUBLIC const reassembly_table_functions
	addresses_ports_reassembly_table_functions;	/* keys have endpoint addresses and ports and an ID */

/**
 * @brief Register a reassembly table. By registering the table with epan, the creation and
 * destruction of the table can be managed by epan and not the dissector.
 *
 * @param table The reassembly table to register.
 * @param funcs The functions to use for the reassembly table.
 */
WS_DLL_PUBLIC void
reassembly_table_register(reassembly_table *table,
		      const reassembly_table_functions *funcs);

/**
 * @brief Initialize a reassembly table.
 *
 * init: If table doesn't exist: create table;
 *       else: just remove any entries;
 *
 * @param table The reassembly table to initialize or destroy.
 * @param funcs The functions to use for the reassembly table. This is only used when initializing a new table, and is ignored when destroying a table.
 */
WS_DLL_PUBLIC void
reassembly_table_init(reassembly_table *table,
		      const reassembly_table_functions *funcs);

/**
 * @brief Destroy a reassembly table.
 *
 * Remove entries and destroy table;
 *
 * @param table The reassembly table to destroy.
 */
WS_DLL_PUBLIC void
reassembly_table_destroy(reassembly_table *table);

/**
 * @brief Adds a fragment to a reassembly table.
 *
 * This function adds a new fragment to the reassembly table
 * If this is the first fragment seen for this datagram, a new entry
 * is created in the table, otherwise this fragment is just added
 * to the linked list of fragments for this packet.
 * The list of fragments for a specific datagram is kept sorted for
 * easier handling.
 *
 * Datagrams (messages) are identified by a key generated by
 * fragment_temporary_key or fragment_persistent_key, based on the "pinfo", "id"
 * and "data" pairs. (This is the sole purpose of "data".)
 *
 * Fragments are identified by "frag_offset".
 *
 * Returns a pointer to the head of the fragment data list if we have all the
 * fragments, NULL otherwise. Note that the reassembled fragments list may have
 * a non-zero fragment offset, the only guarantee is that no gaps exist within
 * the list.
 *
 * @note Reused keys are assumed to refer to the same reassembled message
 * (i.e., retransmission). If the same "id" is used more than once on a
 * connection, then "data" and custom reassembly_table_functions should be
 * used so that the keys hash differently.
 *
 * @param table The reassembly table to which the fragment should be added.
 * @param tvb The TVBuffer containing the fragment data.
 * @param offset The offset of the fragment within the TVBuffer.
 * @param pinfo Packet information for the current packet.
 * @param id Unique identifier for the fragment.
 * @param data Pointer to additional data associated with the fragment.
 * @param frag_offset Offset of the fragment within the original message.
 * @param frag_data_len Length of the fragment data.
 * @param more_frags Indicates if there are more fragments to come.
 */
WS_DLL_PUBLIC fragment_head *
fragment_add(reassembly_table *table, tvbuff_t *tvb, const int offset,
	     const packet_info *pinfo, const uint32_t id, const void *data,
	     const uint32_t frag_offset, const uint32_t frag_data_len,
	     const bool more_frags);

/**
 * @brief Adds a fragment to a reassembly table, allowing for multiple tables.
 *
 * Like fragment_add, except that the fragment may be added to multiple
 * reassembly tables. This is needed when multiple protocol layers try
 * to add the same packet to the reassembly table.
 *
 * @param table Pointer to the reassembly table.
 * @param tvb Pointer to the TVBuffer containing the fragment data.
 * @param offset Offset within the TVBuffer where the fragment starts.
 * @param pinfo Pointer to the PacketInfo structure.
 * @param id Unique identifier for the fragment.
 * @param data Pointer to the fragment data.
 * @param frag_offset Fragment offset within the packet.
 * @param frag_data_len Length of the fragment data.
 * @param more_frags Indicates if there are more fragments to come.
 * @return True if the fragment was added successfully, false otherwise.
 */
WS_DLL_PUBLIC fragment_head *
fragment_add_multiple_ok(reassembly_table *table, tvbuff_t *tvb,
			 const int offset, const packet_info *pinfo,
			 const uint32_t id, const void *data,
			 const uint32_t frag_offset,
			 const uint32_t frag_data_len,
			 const bool more_frags);

/**
 * @brief Adds an out-of-order fragment to a reassembly table and maintains a table for completed reassemblies.
 *
 * Like fragment_add, except that the fragment may originate from a frame
 * other than pinfo->num. For use when you are adding an out of order segment
 * that arrived in an earlier frame, so that show_fragment_tree will display
 * the correct fragment numbers.
 *
 * This is for protocols like TCP, where the correct reassembly to add a
 * segment to cannot be determined without processing previous segments
 * in sequence order, including handing them to subdissectors.
 *
 * Note that pinfo is still used to set reassembled_in if we have all the
 * fragments, so that results on subsequent passes can be the same as the
 * first pass.
 *
 * @param table Pointer to the reassembly table.
 * @param tvb Pointer to the TVBuffer containing the fragment data.
 * @param offset Offset of the fragment within the TVBuffer.
 * @param pinfo Pointer to the packet information structure.
 * @param id Identifier for the fragment.
 * @param data Pointer to additional data associated with the fragment.
 * @param frag_offset Offset of the fragment within the reassembled packet.
 * @param frag_data_len Length of the fragment data.
 * @param more_frags Indicates if there are more fragments to come.
 * @param frag_frame Frame number where the fragment was captured.
 * @return The result of the fragment addition.
 */
WS_DLL_PUBLIC fragment_head *
fragment_add_out_of_order(reassembly_table *table, tvbuff_t *tvb,
                          const int offset, const packet_info *pinfo,
                          const uint32_t id, const void *data,
                          const uint32_t frag_offset,
                          const uint32_t frag_data_len,
                          const bool more_frags, const uint32_t frag_frame);

/**
 * @brief Adds a fragment to the reassembly table and checks for completeness.
 *
 * Like fragment_add, but maintains a table for completed reassemblies.
 *
 * If the packet was seen before, return the head of the fully reassembled
 * fragments list (NULL if there was none).
 *
 * Otherwise (if reassembly was not possible before), try to add the new
 * fragment to the fragments table. If reassembly is now possible, remove all
 * (reassembled) fragments from the fragments table and store it as a completed
 * reassembly. The head of this reassembled fragments list is returned.
 *
 * Otherwise (if reassembly is still not possible after adding this fragment),
 * return NULL.
 *
 * @note Completed reassemblies are removed from the in-progress table, so
 * key can be reused to begin a new reassembled message. Conversely,
 * dissectors SHOULD NOT call this with a retransmitted fragment of a
 * completed reassembly. Dissectors atop a reliable protocol like TCP
 * may assume that the lower layer dissector handles retransmission,
 * but other dissectors (e.g., atop UDP or Ethernet) will have to handle
 * that situation themselves.
 *
 * @note On later passes, the completed reassembly is found by the frame
 * number, the ID, and how many calls with this table and ID were already
 * made while dissecting this frame: the n-th such call in a frame returns
 * what the n-th call added its fragment to on the first pass. This lets a
 * frame hold fragments of more than one reassembly with the same ID (e.g.,
 * the end of one PDU and the start of the next, with a single ID for a
 * stream). Dissectors should therefore call this function (or the other
 * functions of this family that maintain a table of completed reassemblies)
 * on every pass, in the same order and with the same IDs, rather than only
 * on the first pass and fragment_get_reassembled_id() on later passes.
 * In practice, if the ID is always unique in a frame this does not matter,
 * but it is usually simpler code to always call this function instead of
 * checking whether it is the first pass.
 *
 * @param table The reassembly table to add the fragment to.
 * @param tvb The TVBuffer containing the fragment data.
 * @param offset The offset of the fragment within the TVBuffer.
 * @param pinfo Packet information associated with the fragment.
 * @param id Unique identifier for the fragment.
 * @param data Pointer to the fragment data.
 * @param frag_offset Offset of the fragment within the reassembled message.
 * @param frag_data_len Length of the fragment data.
 * @param more_frags Indicates if there are more fragments to come.
 * @return A pointer to the reassembly header, or NULL if the fragment is not complete.
 */
WS_DLL_PUBLIC fragment_head *
fragment_add_check(reassembly_table *table, tvbuff_t *tvb, const int offset,
		   const packet_info *pinfo, const uint32_t id,
		   const void *data, const uint32_t frag_offset,
		   const uint32_t frag_data_len, const bool more_frags);

/**
 * @brief Adds a fragment to the reassembly table and checks for completeness.
 *
 * Like fragment_add_check, but handles retransmissions after reassembly.
 *
 * Start new reassembly only if there is no reassembly in progress and there
 * is no completed reassembly reachable from fallback_frame. If there is
 * completed reassembly (reachable from fallback_frame), simply links this
 * packet into the list, updating the flags if necessary (however actual data
 * and reassembled in frame won't be modified).
 *
 * @note On later passes, call this in the same order as on the first pass;
 * see fragment_add_check().
 * If fallback_frame had fragments of more than one reassembly with this ID,
 * the first of them is used.
 *
 * @param table The reassembly table where the fragment will be added.
 * @param tvb The TVBuffer containing the fragment data.
 * @param offset The offset of the fragment within the TVBuffer.
 * @param pinfo The packet information structure.
 * @param id The identifier for the datagram being fragmented.
 * @param data The actual fragment data.
 * @param frag_offset The offset of the fragment within the datagram.
 * @param frag_data_len The length of the fragment data.
 * @param more_frags Indicates if there are more fragments to come.
 * @param fallback_frame The frame number used for fallback reassembly.
 * @return A pointer to the reassembled packet or NULL if not complete.
 */
WS_DLL_PUBLIC fragment_head *
fragment_add_check_with_fallback(reassembly_table *table, tvbuff_t *tvb, const int offset,
		   const packet_info *pinfo, const uint32_t id,
		   const void *data, const uint32_t frag_offset,
		   const uint32_t frag_data_len, const bool more_frags,
		   const uint32_t fallback_frame);

/**
 * @brief Adds a fragment to a reassembly table for protocols where the total
 * reassembled length in octets is known, but not each fragment offset.
 *
 * Like fragment_add_check, but without explicit fragment offset. Fragments
 * are simply appended until "more_frags" is false. Equivalently, like
 * fragment_add_seq_next, but where the value given to fragment_set_tot_len
 * is treated as a length in octets instead of the number of fragments;
 * otherwise the behavior is the same.
 *
 * @note Out of order fragments will not be reassembled correctly.
 * Dissectors atop a reliable protocol like TCP may rely on the lower
 * level dissector reordering out or order segments (if the appropriate
 * out of order reassembly preference is enabled), but other dissectors
 * will have to handle out of order fragments themselves, if possible.
 *
 * @param table The reassembly table.
 * @param tvb The TV buffer containing the fragment data.
 * @param offset The offset of the fragment within the TV buffer.
 * @param pinfo Packet information.
 * @param id The reassembly ID.
 * @param data Pointer to the fragment data.
 * @param frag_data_len Length of the fragment data.
 * @param more_frags Indicates if there are more fragments to come.
 * @return A pointer to the reassembled data or NULL if not fully reassembled.
 */
WS_DLL_PUBLIC fragment_head *
fragment_add_check_next(reassembly_table *table, tvbuff_t *tvb, const int offset,
		   const packet_info *pinfo, const uint32_t id,
		   const void *data, const uint32_t frag_data_len,
		   const bool more_frags);

/**
 * @brief Adds a fragment to the reassembly table and handles sequence-based reassembly.
 *
 * Like fragment_add, but fragments have a block sequence number starting from
 * zero (for the first fragment of each datagram). This differs from
 * fragment_add for which the fragment may start at any offset.
 *
 * If this is the first fragment seen for this datagram, a new
 * "fragment_head" structure is allocated to refer to the reassembled
 * packet, and:
 *
 *	if "more_frags" is false, and either we have no sequence numbers, or
 *	are using the 802.11 hack (via fragment_add_seq_802_11), it is assumed that
 *	this is the only fragment in the datagram. The structure is not added to the
 *	hash table, and not given any fragments to refer to, but is just returned.
 *
 *      In this latter case reassembly wasn't done (since there was only one
 *      fragment in the packet); dissectors can check the 'next' pointer on the
 *      returned list to see if this case was hit or not.
 *
 * Otherwise, this fragment is just added to the linked list of fragments
 * for this packet; the fragment_item is also added to the fragment hash if
 * necessary.
 *
 * If this packet completes assembly, these functions return the head of the
 * fragment data; otherwise, they return null.
 *
 * @note Reused keys are assumed to refer to the same reassembled message
 * (i.e., retransmission). If the same "id" is used more than once on a
 * connection, then "data" and custom reassembly_table_functions should be
 * used so that the keys hash differently.
 *
 * @param table The reassembly table to use.
 * @param tvb The TVB containing the fragment data.
 * @param offset The offset of the fragment within the TVB.
 * @param pinfo Packet information for the current packet.
 * @param id Unique identifier for the reassembly session.
 * @param data Pointer to additional data associated with the fragment.
 * @param frag_number The sequence number of this fragment.
 * @param frag_data_len Length of the fragment data.
 * @param more_frags Indicates if there are more fragments to come.
 * @param flags Additional flags for the fragment.
 *
 * @return A pointer to the reassembly header or NULL on failure.
 */
WS_DLL_PUBLIC fragment_head *
fragment_add_seq(reassembly_table *table, tvbuff_t *tvb, const int offset,
		 const packet_info *pinfo, const uint32_t id, const void *data,
		 const uint32_t frag_number, const uint32_t frag_data_len,
		 const bool more_frags, const uint32_t flags);

/**
 * @brief Adds a fragment to the reassembly table and checks for sequence correctness.
 *
 * Like fragment_add_seq, but maintains a table for completed reassemblies
 * just like fragment_add_check.
 *
 * @note Completed reassemblies are removed from the in-progress table, so
 * key can be reused to begin a new reassembled message. Conversely,
 * dissectors SHOULD NOT call this with a retransmitted fragment of a
 * completed reassembly. Dissectors atop a reliable protocol like TCP
 * may assume that the lower layer dissector handles retransmission,
 * but other dissectors (e.g., atop UDP or Ethernet) will have to handle
 * that situation themselves.
 *
 * @note On later passes, call this in the same order as on the first pass;
 * see fragment_add_check().
 *
 * @param table The reassembly table to use.
 * @param tvb The TVB containing the fragment data.
 * @param offset The offset of the fragment within the TVB.
 * @param pinfo Packet information associated with the fragment.
 * @param id Unique identifier for the reassembled message.
 * @param data Pointer to the fragment data.
 * @param frag_number The sequence number of the fragment.
 * @param frag_data_len The length of the fragment data.
 * @param more_frags Indicates if there are more fragments to come.
 *
 * @return A pointer to the fragment list for the new fragment, or NULL on failure.
 */
WS_DLL_PUBLIC fragment_head *
fragment_add_seq_check(reassembly_table *table, tvbuff_t *tvb, const int offset,
		       const packet_info *pinfo, const uint32_t id,
		       const void *data,
		       const uint32_t frag_number, const uint32_t frag_data_len,
		       const bool more_frags);

/**
 * @brief Adds a fragment to an 802.11 reassembly table.
 *
 * Like fragment_add_seq_check, but immediately returns a fragment list for a
 * new fragment. This is a workaround specific for the 802.11 dissector, do not
 * use it elsewhere.
 *
 * @param table The reassembly table.
 * @param tvb The TV buffer containing the fragment data.
 * @param offset The offset of the fragment within the TV buffer.
 * @param pinfo Packet information for the current packet.
 * @param id The unique identifier for the reassembly.
 * @param data Pointer to additional data associated with the fragment.
 * @param frag_number The sequence number of the fragment.
 * @param frag_data_len The length of the fragment data.
 * @param more_frags Indicates if there are more fragments to come.
 *
 * @return A pointer to the fragment head or NULL on failure.
 */
WS_DLL_PUBLIC fragment_head *
fragment_add_seq_802_11(reassembly_table *table, tvbuff_t *tvb,
			const int offset, const packet_info *pinfo,
			const uint32_t id, const void *data,
			const uint32_t frag_number, const uint32_t frag_data_len,
			const bool more_frags);

/**
 * @brief Adds a fragment to a reassembly table for protocols with no individual
 * fragment numbers.
 *
 * Like fragment_add_seq_check, but without explicit fragment number. Fragments
 * are simply appended until "more_frags" is false.
 *
 * @note Out of order fragments will not be reassembled correctly.
 * Dissectors atop a reliable protocol like TCP may rely on the lower
 * level dissector reordering out or order segments (if the appropriate
 * out of order reassembly preference is enabled), but other dissectors
 * will have to handle out of order fragments themselves, if possible.
 *
 * @note The ID need not be unique for each reassembly; one ID for a
 * stream is fine, even if a frame holds the end of one reassembly and the
 * start of the next, or several complete ones. On later passes, call this
 * in the same order as on the first pass; see fragment_add_check().
 *
 * @param table The reassembly table.
 * @param tvb The TV buffer containing the fragment data.
 * @param offset The offset of the fragment within the TV buffer.
 * @param pinfo Packet information.
 * @param id The reassembly ID.
 * @param data Pointer to the fragment data.
 * @param frag_data_len Length of the fragment data.
 * @param more_frags Indicates if there are more fragments to come.
 * @return A pointer to the reassembled data or NULL if not fully reassembled.
 */
WS_DLL_PUBLIC fragment_head *
fragment_add_seq_next(reassembly_table *table, tvbuff_t *tvb, const int offset,
		      const packet_info *pinfo, const uint32_t id,
		      const void *data, const uint32_t frag_data_len,
		      const bool more_frags);

/**
 * @brief Adds a single fragment to a reassembly table.
 *
 * Like fragment_add_seq_check, but for protocols like PPP MP with a single
 * sequence number that increments for each fragment, thus acting like the sum
 * of the PDU sequence number and explicit fragment number in other protocols.
 * See Appendix A of RFC 4623 (PWE3 Fragmentation and Reassembly) for a list
 * of protocols that use this style, including PPP MP (RFC 1990), PWE3 MPLS
 * (RFC 4385), L2TPv2 (RFC 2661), L2TPv3 (RFC 3931), ATM, and Frame Relay.
 * It is guaranteed to reassemble a packet split up to "max_frags" in size,
 * but may manage to reassemble more in certain cases.
 *
 * @note On later passes, call this in the same order as on the first pass;
 * see fragment_add_check().
 *
 * @param table The reassembly table where the fragment should be added.
 * @param tvb The TVBuffer containing the fragment data.
 * @param offset The offset of the fragment within the TVBuffer.
 * @param pinfo Packet information associated with the fragment.
 * @param id Unique identifier for the fragment.
 * @param data Pointer to the fragment data.
 * @param frag_data_len Length of the fragment data.
 * @param first Indicates if this is the first fragment in a sequence.
 * @param last Indicates if this is the last fragment in a sequence.
 * @param max_frags Maximum number of fragments allowed for reassembly.
 * @return The result of the reassembly operation.
 */
WS_DLL_PUBLIC fragment_head *
fragment_add_seq_single(reassembly_table *table, tvbuff_t *tvb,
            const int offset, const packet_info *pinfo, const uint32_t id,
            const void* data, const uint32_t frag_data_len,
            const bool first, const bool last,
            const uint32_t max_frags);

/**
 * @brief Start a reassembly, expecting "tot_len" as the number of given fragments (not the number of bytes). Data can be added later using fragment_add_seq_check.
 *
 * A variation on the above that ages off fragments that have not been
 * reassembled. Useful if the sequence number loops to deal with leftover
 * fragments from the beginning of the capture or missing fragments.
 *
 * @param table Reassembly table to use for adding the fragment.
 * @param tvb The TVB containing the fragment data.
 * @param offset Offset within the TVB where the fragment data starts.
 * @param pinfo Packet information structure.
 * @param id Unique identifier for the reassembly session.
 * @param data Pointer to the fragment data.
 * @param frag_data_len Length of the fragment data.
 * @param first Flag indicating if this is the first fragment in the sequence.
 * @param last Flag indicating if this is the last fragment in the sequence.
 * @param max_frags Maximum number of fragments expected for this reassembly session.
 * @param max_age Maximum age (in seconds) for a fragment before it is considered expired.
 * @return The result of the reassembly operation.
 */
WS_DLL_PUBLIC fragment_head *
fragment_add_seq_single_aging(reassembly_table *table, tvbuff_t *tvb,
            const int offset, const packet_info *pinfo, const uint32_t id,
            const void* data, const uint32_t frag_data_len,
            const bool first, const bool last,
            const uint32_t max_frags, const uint32_t max_age);

/**
 * @brief Starts a sequence check for reassembly.
 *
 * @param table The reassembly table.
 * @param pinfo Packet information.
 * @param id Fragment identifier.
 * @param data Pointer to fragment data.
 * @param tot_len The total length of the reassembled data, in terms of the number of fragments expected for this reassembly session.
 */
WS_DLL_PUBLIC void
fragment_start_seq_check(reassembly_table *table, const packet_info *pinfo,
			 const uint32_t id, const void *data,
			 const uint32_t tot_len);

/**
 * @brief Adds a fragment with sequence numbering and sets an offset for subsequent fragments.
 *
 * Mark end of reassembly and returns the reassembled fragment (if completed).
 * Use it when fragments were added with "more_flags" set while you discovered
 * that no more fragments have to be added.
 * This is for fragments added with add_seq_next; it doesn't check for gaps,
 * and doesn't set datalen correctly for the fragment_add family.
 *
 * @note Calls to this are counted apart from the calls that add fragments
 * when later passes look up completed reassemblies (see
 * fragment_add_check()), so calling it only on the first pass does not
 * change what the other calls find. If it is called on later passes, call
 * it in the same order as on the first pass; it then returns the
 * reassembly that it completed on the first pass.
 *
 * @param table The reassembly table where the fragment will be stored.
 * @param pinfo Information about the current packet.
 * @param id Identifier for the reassembled message.
 * @param data Pointer to the data of the fragment.
 * @return A pointer to the fragment head if found, otherwise NULL.
 */
WS_DLL_PUBLIC fragment_head *
fragment_end_seq_next(reassembly_table *table, const packet_info *pinfo,
		      const uint32_t id, const void *data);

/**
 * @brief Adds a fragment with sequence numbering and sets an offset for subsequent fragments.
 *
 * To specify the offset for the fragment numbering, the first fragment is added with 0, and
 * afterwards this offset is set. All additional calls to off_seq_check will calculate
 * the number in sequence in regards to the offset.
 *
 * @param table Pointer to the reassembly table.
 * @param pinfo Pointer to the packet information structure.
 * @param id Identifier for the fragment.
 * @param data Pointer to the fragment data.
 * @param fragment_offset Offset for the fragment numbering.
 */
WS_DLL_PUBLIC void
fragment_add_seq_offset(reassembly_table *table, const packet_info *pinfo, const uint32_t id,
                    const void *data, const uint32_t fragment_offset);

/**
 * @brief Sets the expected total length for reassembly of a PDU.
 *
 * Sets the expected index for the last block (for fragment_add_seq functions)
 * or the expected number of bytes (for fragment_add functions). A reassembly
 * must already have started.
 *
 * Note that for FD_BLOCKSEQUENCE tot_len is the index for the tail fragment.
 * i.e. since the block numbers start at 0, if we specify tot_len==2, that
 * actually means we want to defragment 3 blocks, block 0, 1 and 2.
 *
 * @param table The reassembly table.
 * @param pinfo Packet information.
 * @param id Identifier for the reassembly session.
 * @param data Pointer to the data containing the total length.
 * @param tot_len The expected total length of the reassembled data.
 */
WS_DLL_PUBLIC void
fragment_set_tot_len(reassembly_table *table, const packet_info *pinfo,
		     const uint32_t id, const void *data, const uint32_t tot_len);


/**
 * Resets the total length of a reassembled fragment.
 *
 * @brief Clears the state of previously reassembled fragments and allows new fragments to extend the result again.
 *
 * Similar to fragment_set_tot_len, it sets the expected number of bytes (for
 * fragment_add functions) for a previously started reassembly. If the specified
 * length already matches the reassembled length, then nothing will be done.
 *
 * If the fragments were previously reassembled, then this state will be
 * cleared, allowing new fragments to extend the reassembled result again.
 *
 * @param table The reassembly table containing the fragment information.
 * @param pinfo Packet information for the current packet.
 * @param id Unique identifier for the fragment.
 * @param data Pointer to the fragment data.
 * @param tot_len The total length of the reassembled data.
 */
WS_DLL_PUBLIC void
fragment_reset_tot_len(reassembly_table *table, const packet_info *pinfo,
		       const uint32_t id, const void *data, const uint32_t tot_len);

/**
 * Truncates a fragmented packet in a reassembly table.
 *
 * Truncates the size of an already defragmented reassembly to tot_len,
 * discarding past that point, including splitting any fragments in the
 * middle as necessary. The specified length must be less than or equal
 * to the reassembled length. (If it already matches the reassembled length,
 * then nothing will be done.)
 *
 * Used for continuous streams like TCP, where the length of a segment cannot
 * be determined without first reassembling and handing to a subdissector.
 *
 * @brief Adjusts the length of a fragment and resets defragmentation if necessary.
 * @param table The reassembly table containing the fragment.
 * @param pinfo Information about the current packet.
 * @param id The identifier for the fragment.
 * @param data Pointer to the new data for the fragment.
 * @param tot_len The total length of the data.
 */
WS_DLL_PUBLIC void
fragment_truncate(reassembly_table *table, const packet_info *pinfo,
		       const uint32_t id, const void *data, const uint32_t tot_len);

/**
 * @brief Get the total length of reassembled data.
 *
 * Return the expected index for the last block (for fragment_add_seq functions)
 * or the expected number of bytes (for fragment_add functions).
 *
 * @param table The reassembly table.
 * @param pinfo Packet information.
 * @param id Fragment identifier.
 * @param data Pointer to fragment data.
 * @return uint32_t Total length of reassembled data.
 */
WS_DLL_PUBLIC uint32_t
fragment_get_tot_len(reassembly_table *table, const packet_info *pinfo,
		     const uint32_t id, const void *data);

/**
 * @brief Set the partial reassembly flag for a fragment head.
 *
 * This function will set the partial reassembly flag(FD_PARTIAL_REASSEMBLY) for a fh.
 * When this function is called, the fh MUST already exist, i.e.
 * the fh MUST be created by the initial call to fragment_add() before
 * this function is called. Also note that this function MUST be called to indicate
 * a fh will be extended (increase the already stored data). After calling this function,
 * and if FD_DEFRAGMENTED is set, the reassembly process will be continued.
 *
 * @param table The reassembly table containing the fragment head.
 * @param pinfo Information about the current packet.
 * @param id Identifier for the fragment head.
 * @param data Pointer to the additional data to be added to the fragment head.
 */
WS_DLL_PUBLIC void
fragment_set_partial_reassembly(reassembly_table *table,
				const packet_info *pinfo, const uint32_t id,
				const void *data);

/**
 * @brief Retrieves the partial or completed reassembly state for a packet.
 *
 * This function is used to check if there is partial or completed reassembly state
 * matching this packet. I.e. Are there reassembly going on or not for this packet?
 *
 * @param table The reassembly table to search within.
 * @param pinfo Packet information containing details about the current packet.
 * @param id Identifier used to identify the packet in the reassembly table.
 * @param data Additional data associated with the packet.
 * @return fragment_head* Pointer to the fragment head if a matching reassembly state is found, NULL otherwise.
 */
WS_DLL_PUBLIC fragment_head *
fragment_get(reassembly_table *table, const packet_info *pinfo,
	     const uint32_t id, const void *data);

/* The same for the reassemble table */
/**
 * @brief Get the reassembled data for a given ID.
 *
 * Returns the completed reassembly that the most recent call with this table
 * and ID in the current dissection of this frame (made with a function that
 * maintains a table of completed reassemblies, such as fragment_add_check()
 * or fragment_add_seq_next()) added its fragment to; if no such call was made
 * yet in this dissection, the one that the first such call on the first pass
 * added its fragment to. This does not count as a call.
 *
 * @warning If a frame can have fragments of more than one reassembly with
 * the same ID (e.g., one ID for a stream), do not call this instead of the
 * add function on later passes: it cannot tell which of them is wanted, and
 * returns the first one each time. Call the add function on every pass
 * instead; it returns the completed reassembly on later passes.
 *
 * @param table The reassembly table.
 * @param pinfo Packet information.
 * @param id Identifier for the fragment.
 * @return Pointer to the reassembled data, or NULL if not found.
 */
WS_DLL_PUBLIC fragment_head *
fragment_get_reassembled_id(reassembly_table *table, const packet_info *pinfo,
			    const uint32_t id);

/**
 * @brief Deletes a fragment from the reassembly table.
 *
 * This will free up all resources and delete reassembly state for this PDU.
 * Except if the PDU is completely reassembled, then it would NOT deallocate the
 * buffer holding the reassembled data but instead return the TVB
 *
 * So, if you call fragment_delete and it returns non-NULL, YOU are responsible to
 * tvb_free() .
 *
 * @param table The reassembly table.
 * @param pinfo Packet information.
 * @param id Fragment identifier.
 * @param data Pointer to additional data.
 * @return A pointer to the tvbuff containing the reassembled data if it was not freed, otherwise NULL.
 */
WS_DLL_PUBLIC tvbuff_t *
fragment_delete(reassembly_table *table, const packet_info *pinfo,
		const uint32_t id, const void *data);

/**
 * @brief Bundles all protocol tree and header field handles needed to display a reassembled fragment tree in the packet details view.
 *
 * A dissector populates this structure with its own registered handles and passes
 * it to show_fragment_tree() to render fragment details into the packet tree.
 *
 * This struct holds references to all the tree and field handles used when
 * displaying the reassembled fragment tree in the packet details view. A
 * dissector will populate this structure with its own tree and field handles
 * and then invoke show_fragment_tree to have those items added to the packet
 * details tree.
 */
typedef struct _fragment_items {
    int* ett_fragment;                  /**< Ett index for the subtree of a single fragment. */
    int* ett_fragments;                 /**< Ett index for the subtree containing all fragments. */

    int* hf_fragments;                  /**< HF index for the fragments container item (FT_NONE). */
    int* hf_fragment;                   /**< HF index for an individual fragment frame reference (FT_FRAMENUM). */
    int* hf_fragment_overlap;           /**< HF index for the flag indicating this fragment overlaps with another (FT_BOOLEAN). */
    int* hf_fragment_overlap_conflict;  /**< HF index for the flag indicating overlapping fragments contain conflicting data (FT_BOOLEAN). */
    int* hf_fragment_multiple_tails;    /**< HF index for the flag indicating more than one possible end fragment was found (FT_BOOLEAN). */
    int* hf_fragment_too_long_fragment; /**< HF index for the flag indicating a fragment exceeded the maximum datagram length (FT_BOOLEAN). */
    int* hf_fragment_error;             /**< HF index for a reassembly error frame reference (FT_FRAMENUM). */
    int* hf_fragment_count;             /**< HF index for the total number of fragments in the reassembly (FT_UINT32). */
    int* hf_reassembled_in;             /**< HF index for the frame number in which the PDU was fully reassembled (FT_FRAMENUM). */
    int* hf_reassembled_length;         /**< HF index for the total byte length of the reassembled PDU (FT_UINT32). */
    int* hf_reassembled_data;           /**< HF index for the raw bytes of the reassembled PDU payload (FT_BYTES). */

    const char* tag;                    /**< Short label string used to identify this protocol's fragments in the tree (e.g. "Message"). */
} fragment_items;

/**
 * @brief Process reassembled data and return a new tvbuff.
 *
 * @param tvb The original tvbuff containing the fragment.
 * @param offset The offset within the tvbuff where the fragment starts.
 * @param pinfo Packet information structure.
 * @param name Name of the reassembled data source.
 * @param fd_head Fragment head structure.
 * @param fit Fragment items structure.
 * @param update_col_infop Pointer to a boolean indicating whether to update column info.
 * @param tree Protocol tree for displaying fragment information.
 * @return tvbuff_t* A new tvbuff containing the reassembled data, or NULL if not applicable.
 */
WS_DLL_PUBLIC tvbuff_t *
process_reassembled_data(tvbuff_t *tvb, const int offset, packet_info *pinfo,
    const char *name, fragment_head *fd_head, const fragment_items *fit,
    bool *update_col_infop, proto_tree *tree);

/**
 * @brief Show the fragment tree for a sequence of fragments.
 *
 * @param ipfd_head Pointer to the fragment header.
 * @param fit Pointer to the fragment items.
 * @param tree Pointer to the protocol tree.
 * @param pinfo Pointer to the packet information.
 * @param tvb Pointer to the TV buffer.
 * @param fi Pointer to the protocol item for fragments.
 * @return true if successful, false otherwise.
 */
WS_DLL_PUBLIC bool
show_fragment_tree(fragment_head *ipfd_head, const fragment_items *fit,
    proto_tree *tree, packet_info *pinfo, tvbuff_t *tvb, proto_item **fi);

/**
 * @brief Display the sequence tree for fragmented data.
 *
 * This function is used to display the sequence tree for fragmented data in a packet.
 *
 * @param ipfd_head Pointer to the fragment head structure.
 * @param fit Pointer to the fragment items structure.
 * @param tree Pointer to the protocol tree where the fragment information will be added.
 * @param pinfo Pointer to the packet information structure.
 * @param tvb Pointer to the current TVB (Packet Buffer).
 * @param fi Pointer to a pointer that will hold the newly created protocol item.
 */
WS_DLL_PUBLIC bool
show_fragment_seq_tree(fragment_head *ipfd_head, const fragment_items *fit,
    proto_tree *tree, packet_info *pinfo, tvbuff_t *tvb, proto_item **fi);

/**
 * @brief Initialize internal structures used for reassembly.
 *
 * This function is responsible for registering initialization and cleanup routines
 * for reassembly tables, preparing the system to manage reassembly operations.
 */
extern void reassembly_tables_init(void);

/**
 * @brief Cleanup internal structures used for reassembly.
 *
 * This function is responsible for freeing any resources and cleaning up
 * internal data structures that are used to manage reassembly operations.
 */
extern void
reassembly_table_cleanup(void);

/* ===================== Streaming data reassembly helper ===================== */
/**
 * Macro to help to define ett or hf items variables for reassembly (especially for streaming reassembly).
 * The statement:
 *
 *     REASSEMBLE_ITEMS_DEFINE(foo_body, "Foo Body");  // in global scope
 *
 * will create global variables:
 *
 *     static int ett_foo_body_fragment;
 *     static int ett_foo_body_fragments;
 *     static int hf_foo_body_fragment;
 *     static int hf_foo_body_fragments;
 *     static int hf_foo_body_fragment_overlap;
 *     ...
 *     static int hf_foo_body_segment;
 *
 *     static const fragment_items foo_body_fragment_items = {
 *         &ett_foo_body_fragment,
 *         &ett_foo_body_fragments,
 *         &hf_foo_body_fragments,
 *         &hf_foo_body_fragment,
 *         &hf_foo_body_fragment_overlap,
 *         ...
 *         "Foo Body fragments"
 *     };
 */
#define REASSEMBLE_ITEMS_DEFINE(var_prefix, name_prefix) \
    static int ett_##var_prefix##_fragment; \
    static int ett_##var_prefix##_fragments; \
    static int hf_##var_prefix##_fragments; \
    static int hf_##var_prefix##_fragment; \
    static int hf_##var_prefix##_fragment_overlap; \
    static int hf_##var_prefix##_fragment_overlap_conflicts; \
    static int hf_##var_prefix##_fragment_multiple_tails; \
    static int hf_##var_prefix##_fragment_too_long_fragment; \
    static int hf_##var_prefix##_fragment_error; \
    static int hf_##var_prefix##_fragment_count; \
    static int hf_##var_prefix##_reassembled_in; \
    static int hf_##var_prefix##_reassembled_length; \
    static int hf_##var_prefix##_reassembled_data; \
    static int hf_##var_prefix##_segment; \
    static const fragment_items var_prefix##_fragment_items = { \
        &ett_##var_prefix##_fragment, \
        &ett_##var_prefix##_fragments, \
        &hf_##var_prefix##_fragments, \
        &hf_##var_prefix##_fragment, \
        &hf_##var_prefix##_fragment_overlap, \
        &hf_##var_prefix##_fragment_overlap_conflicts, \
        &hf_##var_prefix##_fragment_multiple_tails, \
        &hf_##var_prefix##_fragment_too_long_fragment, \
        &hf_##var_prefix##_fragment_error, \
        &hf_##var_prefix##_fragment_count, \
        &hf_##var_prefix##_reassembled_in, \
        &hf_##var_prefix##_reassembled_length, \
        &hf_##var_prefix##_reassembled_data, \
        name_prefix " fragments" \
    }

/**
 * Macro to help to initialize hf (head field) items for reassembly.
 * The statement:
 *
 *     void proto_register_foo(void) {
 *         static hf_register_info hf[] = {
 *             ...
 *             { &hf_proto_foo_payload,
 *                 { "Payload", "foo.payload",
 *                     FT_BYTES, BASE_NONE, NULL, 0, NULL, HFILL }
 *             },
 *
 *             // Add fragments items
 *             REASSEMBLE_INIT_HF_ITEMS(foo_body, "Foo Body", "foo.body"),
 *             ...
 *         };
 *         ...
 *     }
 *
 * will expand like:
 *
 *     void proto_register_foo(void) {
 *         static hf_register_info hf[] = {
 *             ...
 *             { &hf_proto_foo_payload,
 *                 { "Payload", "foo.payload",
 *                     FT_BYTES, BASE_NONE, NULL, 0, NULL, HFILL }
 *             },
 *
 *             // Add fragments items
 *             { &hf_foo_body_fragments, \
 *                 { "Reassembled Foo Body fragments", "foo.body.fragments", \
 * 	                FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL } \
 *             },
 *             { &hf_foo_body_fragment, \
 *                 { "Foo Body fragment", "foo.body.fragment", \
 * 	                FT_FRAMENUM, BASE_NONE, NULL, 0x0, NULL, HFILL } \
 *             },
 *             { &hf_foo_body_fragment_overlap, \
 *                 { "Foo Body fragment overlap", "foo.body.fragment.overlap", \
 *                     FT_BOOLEAN, BASE_NONE, NULL, 0x0, NULL, HFILL } \
 *             },
 *             ...
 *         };
 *         ...
 *     }
 */
#define REASSEMBLE_INIT_HF_ITEMS(var_prefix, name_prefix, abbrev_prefix) \
	    { &hf_##var_prefix##_fragments, \
            { "Reassembled " name_prefix " fragments", abbrev_prefix ".fragments", \
                FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL } \
        }, \
        { &hf_##var_prefix##_fragment, \
            { name_prefix " fragment", abbrev_prefix ".fragment", \
                FT_FRAMENUM, BASE_NONE, NULL, 0x0, NULL, HFILL } \
        }, \
        { &hf_##var_prefix##_fragment_overlap, \
            { name_prefix " fragment overlap", abbrev_prefix ".fragment.overlap", \
                FT_BOOLEAN, BASE_NONE, NULL, 0x0, NULL, HFILL } \
        }, \
        { &hf_##var_prefix##_fragment_overlap_conflicts, \
            { name_prefix " fragment overlapping with conflicting data", abbrev_prefix ".fragment.overlap.conflicts", \
                FT_BOOLEAN, BASE_NONE, NULL, 0x0, NULL, HFILL } \
        }, \
        { &hf_##var_prefix##_fragment_multiple_tails, \
            { name_prefix " has multiple tail fragments", abbrev_prefix ".fragment.multiple_tails", \
                FT_BOOLEAN, BASE_NONE, NULL, 0x0, NULL, HFILL } \
        }, \
        { &hf_##var_prefix##_fragment_too_long_fragment, \
            { name_prefix " fragment too long", abbrev_prefix ".fragment.too_long_fragment", \
                FT_BOOLEAN, BASE_NONE, NULL, 0x0, NULL, HFILL } \
        }, \
        { &hf_##var_prefix##_fragment_error, \
            { name_prefix " defragment error", abbrev_prefix ".fragment.error", \
                FT_FRAMENUM, BASE_NONE, NULL, 0x0, NULL, HFILL } \
        }, \
        { &hf_##var_prefix##_fragment_count, \
            { name_prefix " fragment count", abbrev_prefix ".fragment.count", \
                FT_UINT32, BASE_DEC, NULL, 0x0, NULL, HFILL } \
        }, \
        { &hf_##var_prefix##_reassembled_in, \
            { "Reassembled in", abbrev_prefix ".reassembled.in", \
                FT_FRAMENUM, BASE_NONE, NULL, 0x0, NULL, HFILL } \
        }, \
        { &hf_##var_prefix##_reassembled_length, \
            { "Reassembled length", abbrev_prefix ".reassembled.length", \
                FT_UINT32, BASE_DEC, NULL, 0x0, NULL, HFILL } \
        }, \
        { &hf_##var_prefix##_reassembled_data, \
            { "Reassembled data", abbrev_prefix ".reassembled.data", \
                FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL } \
        }, \
        { &hf_##var_prefix##_segment, \
            { name_prefix " segment", abbrev_prefix ".segment", \
                FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL} \
        }

/**
 * Macro to help to initialize protocol subtree (ett) items for reassembly.
 * The statement:
 *
 *     void proto_register_foo(void) {
 *         ...
 *         static int* ett[] = {
 *             &ett_foo_abc,
 *             ...
 *             // Add ett items
 *             REASSEMBLE_INIT_ETT_ITEMS(foo_body),
 *             ...
 *         };
 *         ...
 *     }
 *
 * will expand like:
 *
 *     void proto_register_foo(void) {
 *         ...
 *         static int* ett[] = {
 *             &ett_foo_abc,
 *             ...
 *             // Add ett items
 *             &ett_foo_body_fragment,
 *             &ett_foo_body_fragments,
 *             ...
 *         };
 *         ...
 *     }
 */
#define REASSEMBLE_INIT_ETT_ITEMS(var_prefix) \
        &ett_##var_prefix##_fragment, \
        &ett_##var_prefix##_fragments

/** a private structure for keeping streaming reassembly information  */
typedef struct streaming_reassembly_info_t streaming_reassembly_info_t;

/**
 * Allocate a streaming reassembly information in wmem_file_scope.
 */
WS_DLL_PUBLIC streaming_reassembly_info_t*
streaming_reassembly_info_new(void);

/**
 * This function provides a simple way to reassemble the streaming data of a higher level
 * protocol that is not on top of TCP but on another protocol which might be on top of TCP.
 *
 * For example, suppose there are two streaming protocols ProtoA and ProtoB. ProtoA is a protocol on top
 * of TCP. ProtoB is a protocol on top of ProtoA.
 *
 * ProtoA dissector should use tcp_dissect_pdus() or pinfo->can_desegment/desegment_offset/desegment_len
 * to reassemble its own messages on top of TCP. After the PDUs of ProtoA are reassembled, ProtoA dissector
 * can call reassemble_streaming_data_and_call_subdissector() to help ProtoB dissector to reassemble the
 * PDUs of ProtoB. ProtoB needs to use fields pinfo->can_desegment/desegment_offset/desegment_len to tell
 * its requirements about reassembly (to reassemble_streaming_data_and_call_subdissector()).
 * <pre>
 * -----            +-- Reassembled ProtoB PDU --+-- Reassembled ProtoB PDU --+-- Reassembled ProtoB PDU --+----------------
 * ProtoB:          | ProtoB header and payload  | ProtoB header and payload  | ProtoB header and payload  |            ...
 *                  +----------------------------+---------+------------------+--------+-------------------+--+-------------
 * -----            ^ >>> Reassemble with reassemble_streaming_data_and_call_subdissector() and pinfo->desegment_len.. <<< ^
 *                  +----------------------------+---------+------------------+--------+-------------------+--+-------------
 *                  |           ProtoA payload1            |      ProtoA payload2      |    ProtoA payload3   |         ...
 *                  +--------------------------------------+---------------------------+----------------------+-------------
 *                  ^                                      ^                           ^                      ^
 *                  |         >>> Do de-chunk <<<          |\   >>> Do de-chunk <<<     \  \ >>> Do de-chunk <<< \
 *                  |                                      |  \                           \    \                    \
 *                  |                                      |    \                           \      \                ...
 *                  |                                      |      \                           \        \                 \
 *         +-------- First Reassembled ProtoA PDU ---------+-- Second Reassembled ProtoA PDU ---+- Third Reassembled Prot...
 * ProtoA: | Header |           ProtoA payload1            | Header |       ProtoA payload2     | Header | ProtoA payload3 .
 *         +--------+----------------------+---------------+--------+---------------------------+--------+-+----------------
 * -----   ^     >>> Reassemble with tcp_dissect_pdus() or pinfo->can_desegment/desegment_offset/desegment_len <<<         ^
 *         +--------+----------------------+---------------+--------+---------------------------+--------+-+----------------
 * TCP:    |          TCP segment          |          TCP segment          |          TCP segment          |            ...
 * -----   +-------------------------------+-------------------------------+-------------------------------+----------------
 * </pre>
 *
 * The function reassemble_streaming_data_and_call_subdissector() uses fragment_add() and process_reassembled_data()
 * to complete its reassembly task.
 *
 * The reassemble_streaming_data_and_call_subdissector() will handle many cases. The most complicated one is:
 * <pre>
 * +-------------------------------------- Payload of a ProtoA PDU -----------------------------------------------+
 * | EoMSP: end of a multisegment PDU | OmNFP: one or more non-fragment PDUs | BoMSP: begin of a multisegment PDU |
 * +----------------------------------+--------------------------------------+------------------------------------+
 * </pre>
 *
 * Note, we use short name 'MSP' for 'Multisegment PDU', and 'NFP' for 'Non-fragment PDU'.
 *
 * In this case, the payload of a ProtoA PDU contains:
 * - EoMSP (Part1): At the begin of the ProtoA payload, there is the last part of a multisegment PDU of ProtoB.
 * - OmNFP (Part2): The middle part of ProtoA payload payload contains one or more non-fragment PDUs of ProtoB.
 * - BoMSP (Part3): At the tail of the ProtoA payload, there is the begin of a new multisegment PDU of ProtoB.
 *
 * All of three parts are optional. For example, one ProtoA payload could contain only EoMSP, OmNFP or BoMSP; or contain
 * EoMSP and OmNFP without BoMSP; or contain EoMSP and BoMSP without OmNFP; or contain OmNFP and BoMSP without
 * EoMSP.
 * <pre>
 *           +---- A ProtoB MSP ---+       +-- A ProtoB MSP --+-- A ProtoB MSP --+          +-- A ProtoB MSP --+
 *           |                     |       |                  |                  |          |                  |
 * +- A ProtoA payload -+  +-------+-------+-------+  +-------+-------+  +-------+-------+  +-------+  +-------+  +-------+
 * |  OmNFP  |  BoMSP   |  | EoMSP | OmNFP | BoMSP |  | EoMSP | BoMSP |  | EoMSP | OmNFP |  | BoMSP |  | EoMSP |  | OmNFP |
 * +---------+----------+  +-------+-------+-------+  +-------+-------+  +-------+-------+  +-------+  +-------+  +-------+
 *           |                     |       |                  |                  |          |                  |
 *           +---------------------+       +------------------+------------------+          +------------------+
 * </pre>
 *
 * And another case is the entire ProtoA payload is one of middle parts of a multisegment PDU. We call it:
 * - MoMSP: The middle part of a multisegment PDU of ProtoB.
 *
 * Following case shows a multisegment PDU composed of [BoMSP + MoMSP + MoMSP + MoMSP + EoMSP]:
 * <pre>
 *                 +------------------ A Multisegment PDU of ProtoB ----------------------+
 *                 |                                                                      |
 * +--- ProtoA payload1 ---+   +- payload2 -+  +- Payload3 -+  +- Payload4 -+   +- ProtoA payload5 -+
 * | EoMSP | OmNFP | BoMSP |   |    MoMSP   |  |    MoMSP   |  |    MoMSP   |   |  EoMSP  |  BoMSP  |
 * +-------+-------+-------+   +------------+  +------------+  +------------+   +---------+---------+
 *                 |                                                                      |
 *                 +----------------------------------------------------------------------+
 * </pre>
 *
 * The function reassemble_streaming_data_and_call_subdissector() will handle all of the above cases and manage
 * the information used during the reassembly. The caller (ProtoA dissector) only needs to initialize the relevant
 * variables and pass these variables and its own completed payload to this function.
 *
 * The subdissector (ProtoB dissector) needs to set the pinfo->desegment_len to cooperate with the function
 * reassemble_streaming_data_and_call_subdissector() to complete the reassembly task.
 * The pinfo->desegment_len should be DESEGMENT_ONE_MORE_SEGMENT or contain the estimated number of additional bytes required for completing
 * the current PDU (MSP), and set pinfo->desegment_offset to the offset in the tvbuff at which the dissector will
 * continue processing when next called. Next time the subdissector is called, it will be passed a tvbuff composed
 * of the end of the data from the previous tvbuff together with desegment_len more bytes. If the dissector cannot
 * tell how many more bytes it will need, it should set pinfo->desegment_len to DESEGMENT_ONE_MORE_SEGMENT or additional bytes required for parsing
 * message head. It will then be called again as soon as more data becomes available. Subdissector MUST NOT set the
 * pinfo->desegment_len to DESEGMENT_UNTIL_FIN, we don't support it yet.
 *
 * Note that if the subdissector sets pinfo->desegment_len to additional bytes required for parsing the header of
 * the message rather than the entire message when the length of entire message is unable to be determined, it MUST
 * return the length of the tvb handled by itself (for example, return 0 length if nothing is parsed in MoMSP),
 * otherwise it may cause some unexpected dissecting errors. However, if you want to be compatible with TCP's reassembly
 * method by setting the pinfo->desegment_len, you MUST set the pinfo->desegment_len to DESEGMENT_ONE_MORE_SEGMENT
 * when the entire message length cannot be determined, and return a length other than 0 (such as tvb_captured_length(tvb))
 * when exiting the subdissector dissect function (such as dissect_proto_b()).
 *
 * Following is sample code of ProtoB which on top of ProtoA mentioned above:
 * @code
 *     // file packet-proto-b.c
 *     ...
 *
 *     static int
 *     dissect_proto_b(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, void* data)
 *     {
 *         while (offset < tvb_len)
 *         {
 *             if (tvb_len - offset < PROTO_B_MESSAGE_HEAD_LEN) {
 *                 // need at least X bytes for getting a ProtoB message
 *                 if (pinfo->can_desegment) {
 *                     pinfo->desegment_offset = offset;
 *                     // It is strongly recommended to set pinfo->desegment_len to DESEGMENT_ONE_MORE_SEGMENT
 *                     // if the length of entire message is unknown.
 *                     pinfo->desegment_len = DESEGMENT_ONE_MORE_SEGMENT;
 *                     return tvb_len; // MUST return a length other than 0
 *
 *                     // Or set pinfo->desegment_len to how many additional bytes needed to parse head of
 *                     // a ProtoB message.
 *                     // pinfo->desegment_len = PROTO_B_MESSAGE_HEAD_LEN - (tvb_len - offset);
 *                     // return offset; // But you MUST return the length handled by ProtoB
 *                 }
 *                 ...
 *     	       }
 *             ...
 *             // e.g. length is at offset 4
 *             body_len = (unsigned)tvb_get_ntohl(tvb, offset + 4);
 *
 *             if (tvb_len - offset - PROTO_B_MESSAGE_HEAD_LEN < body_len) {
 *                 // need X bytes for dissecting a ProtoB message
 *                 if (pinfo->can_desegment) {
 *                     pinfo->desegment_offset = offset;
 *                     // calculate how many additional bytes need to parsing body of a ProtoB message
 *                     pinfo->desegment_len = body_len - (tvb_len - offset - PROTO_B_MESSAGE_HEAD_LEN);
 *                     // MUST return a length other than 0, if DESEGMENT_ONE_MORE_SEGMENT is used previously.
 *                     return tvb_len;
 *
 *                     // MUST return the length handled by ProtoB,
 *                     // if 'pinfo->desegment_len = PROTO_B_MESSAGE_HEAD_LEN - (tvb_len - offset);' is used previously.
 *                     // return offset;
 *                 }
 *                 ...
 *             }
 *             ...
 *         }
 *         return tvb_len; // all bytes of this tvb are parsed
 *     }
 * @endcode
 *
 * Following is sample code of ProtoA mentioned above:
 * @code
 *     // file packet-proto-a.c
 *     ...
 *     // reassembly table for streaming chunk mode
 *     static reassembly_table proto_a_streaming_reassembly_table;
 *     ...
 *     // heads for displaying reassembly information
 *     static int hf_msg_fragments;
 *     static int hf_msg_fragment;
 *     static int hf_msg_fragment_overlap;
 *     static int hf_msg_fragment_overlap_conflicts;
 *     static int hf_msg_fragment_multiple_tails;
 *     static int hf_msg_fragment_too_long_fragment;
 *     static int hf_msg_fragment_error;
 *     static int hf_msg_fragment_count;
 *     static int hf_msg_reassembled_in;
 *     static int hf_msg_reassembled_length;
 *     static int hf_msg_body_segment;
 *     ...
 *     static int ett_msg_fragment;
 *     static int ett_msg_fragments;
 *     ...
 *     static const fragment_items msg_frag_items = {
 *         &ett_msg_fragment,
 *         &ett_msg_fragments,
 *         &hf_msg_fragments,
 *         &hf_msg_fragment,
 *         &hf_msg_fragment_overlap,
 *         &hf_msg_fragment_overlap_conflicts,
 *         &hf_msg_fragment_multiple_tails,
 *         &hf_msg_fragment_too_long_fragment,
 *         &hf_msg_fragment_error,
 *         &hf_msg_fragment_count,
 *         &hf_msg_reassembled_in,
 *         &hf_msg_reassembled_length,
 *         "ProtoA Message fragments"
 *     };
 *     ...
 *     static int
 *     dissect_proto_a(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, void* data)
 *     {
 *         ...
 *         streaming_reassembly_info_t* streaming_reassembly_info = NULL;
 *         ...
 *         proto_a_tree = proto_item_add_subtree(ti, ett_proto_a);
 *         ...
 *         if (!PINFO_FD_VISITED(pinfo)) {
 *             streaming_reassembly_info = streaming_reassembly_info_new();
 *             // save streaming reassembly info in the stream conversation or something like that
 *             save_reassembly_info(pinfo, stream_id, flow_dir, streaming_reassembly_info);
 *         } else {
 *             streaming_reassembly_info = get_reassembly_info(pinfo, stream_id, flow_dir);
 *         }
 *         ...
 *         while (offset < tvb_len)
 *         {
 *             ...
 *             payload_len = xxx;
 *             ...
 *             if (dissecting_in_streaming_mode) {
 *                 // reassemble and call subdissector
 *                 reassemble_streaming_data_and_call_subdissector(tvb, pinfo, offset,
 *                     payload_len, proto_a_tree, proto_tree_get_parent_tree(proto_a_tree),
 *                     proto_a_streaming_reassembly_table, streaming_reassembly_info,
 *                     get_virtual_frame_num64(tvb, pinfo, offset), subdissector_handle,
 *                     proto_tree_get_parent_tree(tree), NULL,
 *                     "ProtoA", &msg_frag_items, hf_msg_body_segment);
 *             ...
 *         }
 *     }
 *
 *     ...
 *     void proto_register_proto_a(void) {
 *         ...
 *         static hf_register_info hf[] = {
 *             ...
 *             {&hf_msg_fragments,
 *                 {"Reassembled ProtoA Message fragments", "protoa.msg.fragments",
 *                 FT_NONE, BASE_NONE, NULL, 0x00, NULL, HFILL } },
 *             {&hf_msg_fragment,
 *                 {"Message fragment", "protoa.msg.fragment",
 *                 FT_FRAMENUM, BASE_NONE, NULL, 0x00, NULL, HFILL } },
 *             {&hf_msg_fragment_overlap,
 *                 {"Message fragment overlap", "protoa.msg.fragment.overlap",
 *                 FT_BOOLEAN, 0, NULL, 0x00, NULL, HFILL } },
 *             {&hf_msg_fragment_overlap_conflicts,
 *                 {"Message fragment overlapping with conflicting data",
 *                 "protoa.msg.fragment.overlap.conflicts",
 *                 FT_BOOLEAN, 0, NULL, 0x00, NULL, HFILL } },
 *             {&hf_msg_fragment_multiple_tails,
 *                 {"Message has multiple tail fragments",
 *                 "protoa.msg.fragment.multiple_tails",
 *                 FT_BOOLEAN, 0, NULL, 0x00, NULL, HFILL } },
 *             {&hf_msg_fragment_too_long_fragment,
 *                 {"Message fragment too long", "protoa.msg.fragment.too_long_fragment",
 *                 FT_BOOLEAN, 0, NULL, 0x00, NULL, HFILL } },
 *             {&hf_msg_fragment_error,
 *                 {"Message defragmentation error", "protoa.msg.fragment.error",
 *                 FT_FRAMENUM, BASE_NONE, NULL, 0x00, NULL, HFILL } },
 *             {&hf_msg_fragment_count,
 *                 {"Message fragment count", "protoa.msg.fragment.count",
 *                 FT_UINT32, BASE_DEC, NULL, 0x00, NULL, HFILL } },
 *             {&hf_msg_reassembled_in,
 *                 {"Reassembled in", "protoa.msg.reassembled.in",
 *                 FT_FRAMENUM, BASE_NONE, NULL, 0x00, NULL, HFILL } },
 *             {&hf_msg_reassembled_length,
 *                 {"Reassembled length", "protoa.msg.reassembled.length",
 *                 FT_UINT32, BASE_DEC, NULL, 0x00, NULL, HFILL } },
 *             {&hf_msg_body_segment,
 *                 {"ProtoA body segment", "protoa.msg.body.segment",
 *                 FT_BYTES, BASE_NONE, NULL, 0x00, NULL, HFILL } },
 *         }
 *         ...
 *         static int *ett[] = {
 *             ...
 *             &ett_msg_fragment,
 *             &ett_msg_fragments
 *         }
 *         ...
 *         reassembly_table_register(&proto_a_streaming_reassembly_table,
 *                                    &addresses_ports_reassembly_table_functions);
 *         ...
 *     }
 * @endcode
 *
 * Alternatively, the code of ProtoA (packet-proto-a.c) can be made simpler with helper macros:
 * @code
 *     // file packet-proto-a.c
 *     ...
 *     // reassembly table for streaming chunk mode
 *     static reassembly_table proto_a_streaming_reassembly_table;
 *     // reassembly head field items definition
 *     REASSEMBLE_ITEMS_DEFINE(proto_a_body, "ProtoA Body");
 *     ...
 *     static int
 *     dissect_proto_a(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, void* data)
 *     {
 *         ...
 *         streaming_reassembly_info_t* streaming_reassembly_info = NULL;
 *         ...
 *         proto_a_tree = proto_item_add_subtree(ti, ett_proto_a);
 *         ...
 *         if (!PINFO_FD_VISITED(pinfo)) {
 *             streaming_reassembly_info = streaming_reassembly_info_new();
 *             // save streaming reassembly info in the stream conversation or something like that
 *             save_reassembly_info(pinfo, stream_id, flow_dir, streaming_reassembly_info);
 *         } else {
 *             streaming_reassembly_info = get_reassembly_info(pinfo, stream_id, flow_dir);
 *         }
 *         ...
 *         while (offset < tvb_len)
 *         {
 *             ...
 *             payload_len = xxx;
 *             ...
 *             if (dissecting_in_streaming_mode) {
 *                 // reassemble and call subdissector
 *                 reassemble_streaming_data_and_call_subdissector(tvb, pinfo, offset,
 *                     payload_len, proto_a_tree, proto_tree_get_parent_tree(proto_a_tree),
 *                     proto_a_streaming_reassembly_table, streaming_reassembly_info,
 *                     get_virtual_frame_num64(tvb, pinfo, offset), subdissector_handle,
 *                     proto_tree_get_parent_tree(tree), NULL, "ProtoA Body",
 *                     &proto_a_body_fragment_items, hf_proto_a_body_segment);
 *             ...
 *         }
 *     }
 *
 *     ...
 *     void proto_register_proto_a(void) {
 *         ...
 *         static hf_register_info hf[] = {
 *             ...
 *             REASSEMBLE_INIT_HF_ITEMS(proto_a_body, "ProtoA Body", "protoa.body")
 *         }
 *         ...
 *         static int *ett[] = {
 *             ...
 *             REASSEMBLE_INIT_ETT_ITEMS(proto_a_body)
 *         }
 *         ...
 *         reassembly_table_register(&proto_a_streaming_reassembly_table,
 *                                    &addresses_ports_reassembly_table_functions);
 *         ...
 *     }
 * @endcode
 *
 * @param  tvb            TVB contains (ProtoA) payload which will be passed to subdissector.
 * @param  pinfo          Packet information.
 * @param  offset         The beginning offset of payload in TVB.
 * @param  length         The length of payload in TVB.
 * @param  segment_tree   The tree for adding segment items.
 * @param  reassembled_tree   The tree for adding reassembled information items.
 * @param  streaming_reassembly_table   The reassembly table used for this kind of streaming reassembly.
 * @param  reassembly_info   The structure for keeping streaming reassembly information. This should be initialized
 *                           by streaming_reassembly_info_new(). Subdissector should keep it for each flow of per stream,
 *                           like per direction flow of a STREAM of HTTP/2 or each request or response message flow of
 *                           HTTP/1.1 chunked stream.
 * @param  cur_frame_num     The uniq index of current payload and number must always be increasing from the previous frame
 *                           number, so we can use "<" and ">" comparisons to determine before and after in time. You can use
 *                           get_virtual_frame_num64() if the ProtoA does not has a suitable field representing payload frame num.
 * @param  subdissector_handle   The subdissector the reassembly for. We will call subdissector for reassembly and dissecting.
 *                               The subdissector should set pinfo->desegment_len to the length it needed if the payload is
 *                               not enough for it to dissect.
 * @param  subdissector_tree     The tree to be passed to subdissector.
 * @param  subdissector_data     The data argument to be passed to subdissector.
 * @param  label                 The name of the data being reassembling. It can just be the name of protocol (ProtoA), for
 *                               example, "[ProtoA segment of a reassembled PDU]".
 * @param  frag_hf_items         The fragment field items for displaying fragment and reassembly information in tree. Please
 *                               refer to process_reassembled_data().
 * @param  hf_segment_data       The field item to show something like "ProtoA segment data (123 bytes)".
 *
 * @return Handled data length. Just equal to the length argument now.
 */
WS_DLL_PUBLIC int
reassemble_streaming_data_and_call_subdissector(
	tvbuff_t* tvb, packet_info* pinfo, unsigned offset, int length,
	proto_tree* segment_tree, proto_tree* reassembled_tree, reassembly_table streaming_reassembly_table,
	streaming_reassembly_info_t* reassembly_info, uint64_t cur_frame_num,
	struct dissector_handle* subdissector_handle, proto_tree* subdissector_tree, void* subdissector_data,
	const char* label, const fragment_items* frag_hf_items, int hf_segment_data
);

/**
 * Return a 64 bits virtual frame number that is identified as follows:
 * <pre>
 * +--- 32 bits ---+--------- 8 bits -------+----- 24 bits --------------+
 * |  pinfo->num   | pinfo->curr_layer_num  |  tvb->raw_offset + offset  |
 * +---------------------------------------------------------------------+
 * </pre>
 * This allows for a single virtual frame to be uniquely identified across a capture with the
 * added benefit that the number will always be increasing from the previous virtual frame so
 * we can use "<" and ">" comparisons to determine before and after in time.
 *
 * This frame number similar to HTTP2 frame number.
 */
static inline uint64_t
get_virtual_frame_num64(tvbuff_t* tvb, packet_info* pinfo, int offset)
{
	return (((uint64_t)pinfo->num) << 32) + (((uint64_t)pinfo->curr_layer_num) << 24)
		+ ((uint64_t)tvb_raw_offset(tvb) + offset);
}

/**
 * How many additional bytes are still expected to complete this reassembly?
 *
 * @return How many additional bytes are expected to complete this reassembly.
 *         It may also be DESEGMENT_ONE_MORE_SEGMENT.
 *         0 means this reassembly is completed.
 */
WS_DLL_PUBLIC int
additional_bytes_expected_to_complete_reassembly(streaming_reassembly_info_t* reassembly_info);

/* ========================================================================= */

#ifdef __cplusplus
}
#endif
