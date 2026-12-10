/* conversation.h
 * Routines for building lists of packets that are part of a "conversation"
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#pragma once
#include "ws_symbol_export.h"

#include <epan/packet.h>			/* for conversation dissector type */
#include <epan/wmem_scopes.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * @file
 * The conversation API lets you correlate packets based on values in a
 * packet, typically address+port tuples. You can search for conversations
 * based on their value tuples and attach data to them.
 */

/**
 * Flags to pass to "conversation_new()" to indicate that address and/or port
 * values for the conversation should be wildcards. In some cases, detailed
 * below, when the wildcard is matched with a non-wildcard value, the wildcard
 * is replaced with the specific matched value. (I.e., there is an assumption
 * that the true conversation is a address and port 5-tuple, with the wildcards
 * indicating not yet known values.)
 *
 * NO_ADDR2 and NO_PORT2 indicate that the address 2 and port 2 field,
 * respectively, are wildcards. These options can be used together.
 * Conversations created with these flags will be altered to set the
 * missing address or port upon being matched with find_conversation
 * (only for connection oriented protocols, i.e. not for CONVERSATION_UDP
 * only currently. XXX - This may not always work, see #8010.) The canonical
 * use case is a control protocol setting up a data connection on some
 * *other* ports or addresses than the current frame, where the current
 * protocol message only specifies the port and/or address for one side
 * of the connection, and the other side will be filled in by a response,
 * e.g. SDP.
 *
 * NO_PORT2_FORCE indicates that port 2 is a wildcard, but that the
 * conversation should *not* be altered to have port 2 set when the
 * conversation is matched. The use case is a protocol with a given
 * server port, but where a client can send messages from many different
 * client ports which are all part of the same conversation. It implies
 * NO_PORT2, which does not need to also be indicated.
 *
 * The CONVERSATION_TEMPLATE option must be used with a wildcard option.
 * When a conversation with CONVERSATION_TEMPLATE is found, a new conversation
 * is created with the specific values, but the CONVERSATION_TEMPLATE wildcard
 * conversation remains to match other find requests with different specific
 * values for the wildcarded address and/or port. The use case is a protocol
 * with a given server port where clients can connect from many different
 * client ports, but each client port should be mapped to its own unique
 * conversation unlike NO_PORT2_FORCE.
 *
 * The NO_PORTS option indicates that the port fields are not used at all,
 * and this is an address-only conversation. This is similar in behavior
 * to creating a conversation when both port values are 0 and the port type
 * is PT_NONE (as is the case  in a frame until any port values are set),
 * but might prevent the need to temporarily clear the packet_info port
 * values in some cases and/or be somewhat more efficient. Conversations
 * with this option do *not* have their ports filled in upon a match.
 *
 * There are no options for indicating that address or port 1 only is a
 * wildcard. Swap the address and ports instead so that the intended
 * wildcard address or port is in the second position. Note that address
 * and port conversations are bidirectional, so this makes no difference.
 */
#define NO_ADDR2 0x01
#define NO_PORT2 0x02
#define NO_PORT2_FORCE 0x04
#define CONVERSATION_TEMPLATE 0x08
#define NO_PORTS 0x010
/* 0x8000 is used internally to mark deinterlaced conversations. */

/**
 * Flags to pass to "find_conversation()" to indicate that addresses and/or
 * ports are not provided as search values. NO_ADDR_B and NO_PORT_B indicate
 * that the address B and port B search arguments, respectively, are not
 * provided, while NO_PORT_X indicates that neither port is provided.
 *
 * Address and port search values not provided only match against existing
 * conversation which have wildcard values for the corresponding address or
 * port. By default, explicit address and port search values will match
 * conversations with wildcards with the same value, possibly replacing the
 * wildcard in the existing conversation as detailed above. With the NO_GREEDY
 * flag, this behavior is changed, and specified addresses and ports only match
 * against their exact value, not wildcards. The EXACT_EXCLUDED flag only finds
 * conversations with at least one wildcard value to be filled in, and does
 * not match conversations that have a full 5-tuple.
 */
#define NO_MASK_B 0xFFFF0000
#define NO_ADDR_B 0x00010000
#define NO_PORT_B 0x00020000
#define NO_PORT_X 0x00040000
#define NO_GREEDY 0x00100000
#define EXACT_EXCLUDED 0x00200000

/** Flags to handle endpoints */
#define USE_LAST_ENDPOINT 0x08		/**< Use last endpoint created, regardless of type */

/**
 * @brief Conversation key types recognized by Wireshark dissectors.
 *
 * XXX: There should be a way to register conversation types used only
 * within one dissector, similar to address types, instead of changing
 * the global typedef.
 */
typedef enum {
    CONVERSATION_NONE,           /**< No conversation key */
    CONVERSATION_SCTP,           /**< SCTP association */
    CONVERSATION_TCP,            /**< TCP address/port pair */
    CONVERSATION_UDP,            /**< UDP address/port pair */
    CONVERSATION_DCCP,           /**< Datagram Congestion Control Protocol (DCCP) */
    CONVERSATION_IPX,            /**< IPX socket number */
    CONVERSATION_NCP,            /**< NetWare Core Protocol (NCP) connection */
    CONVERSATION_EXCHG,          /**< Fibre Channel exchange */
    CONVERSATION_DDP,            /**< AppleTalk Datagram Delivery Protocol (DDP) address/port pair */
    CONVERSATION_SBCCS,          /**< FICON (SBCCS) channel connection */
    CONVERSATION_IDP,            /**< XNS Internet Datagram Protocol (IDP) socket */
    CONVERSATION_TIPC,           /**< TIPC port */
    CONVERSATION_USB,            /**< USB endpoint; 0xffff denotes the host */
    CONVERSATION_I2C,            /**< I2C bus conversation */
    CONVERSATION_IBQP,           /**< InfiniBand Queue Pair (QP) number */
    CONVERSATION_BLUETOOTH,      /**< Bluetooth connection */
    CONVERSATION_TDMOP,          /**< TDMoP (TDM over Packet) circuit */
    CONVERSATION_DVBCI,          /**< DVB Common Interface (DVB-CI) session */
    CONVERSATION_ISO14443,       /**< ISO 14443 contactless smart card session */
    CONVERSATION_ISDN,           /**< ISDN channel number */
    CONVERSATION_H223,           /**< H.223 logical channel number */
    CONVERSATION_X25,            /**< X.25 logical channel number */
    CONVERSATION_IAX2,           /**< IAX2 call identifier */
    CONVERSATION_DLCI,           /**< Frame Relay Data Link Connection Identifier (DLCI) */
    CONVERSATION_ISUP,           /**< ISDN User Part (ISUP) Circuit Identification Code (CIC) */
    CONVERSATION_BICC,           /**< Bearer Independent Call Control (BICC) circuit identifier */
    CONVERSATION_GSMTAP,         /**< GSMTAP virtual radio conversation */
    CONVERSATION_IUUP,           /**< Iu UP (UMTS Iu interface user plane) */
    CONVERSATION_DVBBBF,         /**< DVB Base Band Frame ISI/PLP_ID */
    CONVERSATION_IWARP_MPA,      /**< iWARP Marker PDU Aligned (MPA) framing conversation */
    CONVERSATION_BT_UTP,         /**< BitTorrent uTP connection ID */
    CONVERSATION_LOG,            /**< Logging source conversation */
    CONVERSATION_LTP,            /**< LTP Engine ID and Session Number */
    CONVERSATION_MCTP,           /**< Management Component Transport Protocol (MCTP) */
    CONVERSATION_NVME_MI,        /**< NVMe Management Interface (NVMe-MI) conversation */
    CONVERSATION_BP,             /**< Bundle Protocol endpoint IDs */
    CONVERSATION_SNMP,           /**< SNMP community/context conversation */
    CONVERSATION_QUIC,           /**< QUIC connection */
    CONVERSATION_IDN,            /**< Internationalized Domain Name (IDN) conversation */
    CONVERSATION_IP,             /**< IPv4 address pair */
    CONVERSATION_IPV6,           /**< IPv6 address pair */
    CONVERSATION_ETH,            /**< Classic Ethernet (no interface/VLAN deinterleaving) */
    CONVERSATION_ETH_NN,         /**< Ethernet deinterleaved: Interface=No, VLAN=No */
    CONVERSATION_ETH_NV,         /**< Ethernet deinterleaved: Interface=No, VLAN=Yes */
    CONVERSATION_ETH_IN,         /**< Ethernet deinterleaved: Interface=Yes, VLAN=No */
    CONVERSATION_ETH_IV,         /**< Ethernet deinterleaved: Interface=Yes, VLAN=Yes */
    CONVERSATION_VSPC_VMOTION,   /**< VMware vSPC vMotion conversation (Telnet-based) */
    CONVERSATION_OPENVPN,        /**< OpenVPN tunnel conversation */
    CONVERSATION_PROXY,          /**< Proxy protocol conversation */
    CONVERSATION_GNSS,           /**< Global Navigation Satellite System (GNSS) conversation */
    CONVERSATION_DNP3,           /**< DNP3 (Distributed Network Protocol 3) conversation */
    CONVERSATION_ILNP,           /**< Identifier-Locator Network Protocol (ILNP) conversation */
    CONVERSATION_SYNCHROPHASOR,  /**< Synchrophasor conversation */
    CONVERSATION_UDX,            /**< UDX stream */
    CONVERSATION_AX25,           /**< AX.25 link (address pair, KISS port, interface) */
    CONVERSATION_COTP,           /**< OSI Connection-Oriented Transport Protocol connection */
} conversation_type;

/*
 * XXX - for now, we just #define these to be the same as the
 * corresponding CONVERSATION_ values, for backwards source
 * compatibility.
 *
 * In the long term, we should make this into a separate enum,
 * with elements corresponding to conversation types that do
 * not have known endpoints removed.
 */
/* Types of conversation endpoints Wireshark knows about. */
#define ENDPOINT_NONE		CONVERSATION_NONE
#define ENDPOINT_SCTP		CONVERSATION_SCTP
#define ENDPOINT_TCP		CONVERSATION_TCP
#define ENDPOINT_UDP		CONVERSATION_UDP
#define ENDPOINT_DCCP		CONVERSATION_DCCP
#define ENDPOINT_IPX		CONVERSATION_IPX
#define ENDPOINT_NCP		CONVERSATION_NCP
#define ENDPOINT_EXCHG		CONVERSATION_EXCHG
#define ENDPOINT_DDP		CONVERSATION_DDP
#define ENDPOINT_SBCCS		CONVERSATION_SBCCS
#define ENDPOINT_IDP		CONVERSATION_IDP
#define ENDPOINT_TIPC		CONVERSATION_TIPC
#define ENDPOINT_USB		CONVERSATION_USB
#define ENDPOINT_I2C		CONVERSATION_I2C
#define ENDPOINT_IBQP		CONVERSATION_IBQP
#define ENDPOINT_BLUETOOTH	CONVERSATION_BLUETOOTH
#define ENDPOINT_TDMOP		CONVERSATION_TDMOP
#define ENDPOINT_DVBCI		CONVERSATION_DVBCI
#define ENDPOINT_ISO14443	CONVERSATION_ISO14443
#define ENDPOINT_ISDN		CONVERSATION_ISDN
#define ENDPOINT_H223		CONVERSATION_H223
#define ENDPOINT_X25		CONVERSATION_X25
#define ENDPOINT_IAX2		CONVERSATION_IAX2
#define ENDPOINT_DLCI		CONVERSATION_DLCI
#define ENDPOINT_ISUP		CONVERSATION_ISUP
#define ENDPOINT_BICC		CONVERSATION_BICC
#define ENDPOINT_GSMTAP		CONVERSATION_GSMTAP
#define ENDPOINT_IUUP		CONVERSATION_IUUP
#define ENDPOINT_DVBBBF		CONVERSATION_DVBBBF
#define ENDPOINT_IWARP_MPA	CONVERSATION_IWARP_MPA
#define ENDPOINT_BT_UTP		CONVERSATION_BT_UTP
#define ENDPOINT_LOG		CONVERSATION_LOG
#define ENDPOINT_MCTP		CONVERSATION_MCTP
#define ENDPOINT_NVME_MI	CONVERSATION_NVME_MI
#define ENDPOINT_SNMP		CONVERSATION_SNMP
#define ENDPOINT_IP		CONVERSATION_IP
#define ENDPOINT_IPv6		CONVERSATION_IPv6
#define ENDPOINT_ETH		CONVERSATION_ETH
#define ENDPOINT_ILNP		CONVERSATION_ILNP
#define ENDPOINT_UDX		CONVERSATION_UDX
#define ENDPOINT_AX25		CONVERSATION_AX25

typedef conversation_type endpoint_type;

/**
 * Conversation element type.
 */
typedef enum {
    CE_CONVERSATION_TYPE,   /**< CONVERSATION_ value */
    CE_ADDRESS,             /**< address */
    CE_PORT,                /**< unsigned integer representing a port */
    CE_STRING,              /**< string */
    CE_UINT,                /**< unsigned integer not representing a port */
    CE_UINT64,              /**< 64-bit unsigned integer */
    CE_INT,                 /**< signed integer */
    CE_INT64,               /**< 64-bit signed integer */
    CE_BLOB,                /**< arbitrary binary data */
} conversation_element_type;

/**
 * Elements used to identify conversations for *_full routines and
 * pinfo->conv_elements.
 * Arrays must be terminated with an element .type set to CE_CONVERSATION_TYPE.
 *
 * This is currently set only by conversation_set_elements_by_id(); it
 * is not set for conversations identified by address/port endpoints.
 *
 * In find_conversation_pinfo() and find_or_create_conversation(), if
 * any dissector has set this, then, unless some dissector has set the
 * pair of address/port endpoints (see below), the array of elements
 * is used to look up or create the conversation.  Otherwise, the
 * current addresses and ports in the packet_info structure are used.
 *
 * XXX - is there any reason why we shouldn't use an array of conversation
 * elements, with the appropriate addresses and ports, and set it for
 * all protocols that use conversations specified by a pair of address/port
 * endpoints?  That might simplify find_conversation_pinfo() by having
 * them always use the array of elements if it's present, and just fail if
 * it's not.
 */
typedef struct conversation_element {
    conversation_element_type type; /**< Type of the conversation element. */
    union {
        conversation_type conversation_type_val; /**< Conversation type marker. */
        address addr_val;                        /**< Network address (IPv4, IPv6, etc.). */
        unsigned int port_val;                   /**< Port number. */
        const char *str_val;                     /**< String identifier. */
        unsigned int uint_val;                   /**< Unsigned integer value. */
        uint64_t uint64_val;                     /**< 64-bit unsigned integer value. */
        int int_val;                             /**< Signed integer value. */
        int64_t int64_val;                       /**< 64-bit signed integer value. */
        struct {
            const uint8_t *val;                  /**< Pointer to binary blob. */
            size_t len;                          /**< Length of the blob. */
        } blob;                                  /**< Arbitrary binary data. */
    };
} conversation_element_t;

/**
 * Data structure representing a conversation.
 */
typedef struct conversation {
    struct conversation *next;	/** pointer to next conversation on hash chain */
    struct conversation *last;	/** pointer to the last conversation on hash chain */
    struct conversation *latest_found; /** pointer to the last conversation on hash chain */
    uint32_t	conv_index;		/** unique ID for conversation */
    uint32_t setup_frame;		/** frame number that setup this conversation */
    /* Assume that setup_frame is also the lowest frame number for now. */
    uint32_t last_frame;		/** highest frame number in this conversation */
    wmem_tree_t *data_list;		/** list of data associated with conversation */
    wmem_tree_t *dissector_tree;	/** tree containing protocol dissector client associated with conversation */
    unsigned	options;		/** wildcard flags */
    conversation_element_t *key_ptr;	/** Keys are conversation element arrays terminated with a CE_CONVERSATION_TYPE */
} conversation_t;

/*
 * For some protocols, we store, in the packet_info structure, a pair
 * of address/port endpoints, for use by code that might want to
 * construct a conversation for that protocol.
 *
 * This appears to have been done in order to allow protocols to save
 * that information *without* overwriting the addresses or ports in the
 * packet_info structure, so that the other code that uses those values,
 * such as the code that fills in the address and port columns in the
 * packet summary, will pick up the values put there by protocols such
 * as IP and UDP, rather than the values put there by protocols such as
 * TDMoP, FCIP, TIPC, and DVB Dynamic Mode Adaptation. See commit
 * 66b441f3d63e21949530d672bf1406dea94ed254 and issue #11340.
 *
 * That is set by conversation_set_conv_addr_port_endpoints().
 *
 * In find_conversation_pinfo() and find_or_create_conversation(), if
 * any dissector has set this, that address/port endpoint pair is used
 * to look up or create the conversation.
 *
 * Prior to 4.0, conversations identified by a single integer value
 * (such as a circuit ID) were handled by creating a pair of address/port
 * endpoints with null addresses, the first port equal to the integer
 * value, the second port missing, and a port type being an ENDPOINT_
 * type specifying the protocol for the conversation.  Now we use an
 * array of elements, with a CE_UINT value for the integer followed
 * by a CE_CONVERSATION_TYPE value specifying the protocol for the
 * conversation.
 *
 * XXX - is there any reason why we shouldn't use an array of conversation
 * elements, with the appropriate addresses and ports, instead of this
 * structure?  It would at least simplify find_conversation_pinfo() and
 * find_or_create_conversation().
 */
struct conversation_addr_port_endpoints;

/*
 * Getters for conversation_addr_port_endpoints, refer to
 * packet_info.h:{PINFO_{SRC,DST,...} macros for the reason.
 */
address *conversation_addr_port_endpoints_addr1(struct conversation_addr_port_endpoints *endpoints);
address *conversation_addr_port_endpoints_addr2(struct conversation_addr_port_endpoints *endpoints);
uint32_t conversation_addr_port_endpoints_port1(struct conversation_addr_port_endpoints *endpoints);
uint32_t conversation_addr_port_endpoints_port2(struct conversation_addr_port_endpoints *endpoints);

typedef struct conversation_addr_port_endpoints* conversation_addr_port_endpoints_t;

/**
 * @brief Retrieve the first address from a conversation key.
 *
 * @param key The conversation element key.
 * @return Pointer to the first address in the key.
 */
WS_DLL_PUBLIC const address* conversation_key_addr1(const conversation_element_t *key);

/**
 * @brief Retrieve the first port from a conversation key.
 *
 * @param key The conversation element key.
 * @return The first port in the key, or 0 if not present.
 */
WS_DLL_PUBLIC uint32_t conversation_key_port1(const conversation_element_t *key);

/**
 * @brief Retrieve the second address from a conversation key.
 *
 * @param key The conversation element key.
 * @return Pointer to the second address in the key.
 */
WS_DLL_PUBLIC const address* conversation_key_addr2(const conversation_element_t *key);

/**
 * @brief Retrieve the second port from a conversation key.
 *
 * @param key The conversation element key.
 * @return The second port in the key, or 0 if not present.
 */
WS_DLL_PUBLIC uint32_t conversation_key_port2(const conversation_element_t *key);

/**
 * @brief Create a new hash tables for conversations.
 */
extern void conversation_init(void);

/**
 * @brief Initialize some variables every time a file is loaded or re-loaded.
 *
 * This function initializes necessary variables for handling conversations in Wireshark.
 * It prepares data structures and sets up default values to ensure proper operation when
 * new files are loaded or existing ones are reloaded.
 */
extern void conversation_epan_reset(void);

/**
 * @brief Create a new conversation identified by a list of elements.
 * @param setup_frame The first frame in the conversation.
 * @param elements An array of element types and values. Must not be NULL. Must be terminated with a CE_CONVERSATION_TYPE element.
 * @return The new conversation.
 */
WS_DLL_PUBLIC WS_RETNONNULL conversation_t *conversation_new_full(const uint32_t setup_frame, conversation_element_t *elements);

/**
 * @brief Given two address/port pairs for a packet, create a new conversation
 * identified by address/port pairs.
 *
 * The options field is used to specify whether the address 2 value
 * and/or port 2 value are not given and any value is acceptable
 * when searching for this conversation. Null address values will
 * be replaced with empty (AT_NONE) addresses.
 *
 * @param setup_frame The first frame in the conversation.
 * @param addr1 The first address in the identifying tuple.
 * @param addr2 The second address in the identifying tuple.
 * @param ctype The conversation type.
 * @param port1 The first port in the identifying tuple.
 * @param port2 The second port in the identifying tuple.
 * @param options NO_ADDR2, NO_PORT2, NO_PORT2_FORCE, or CONVERSATION_TEMPLATE.
 *        Options except for NO_PORT2 and NO_PORT2_FORCE can be ORed.
 * @return The new conversation.
 */
WS_DLL_PUBLIC WS_RETNONNULL conversation_t *conversation_new(const uint32_t setup_frame, const address *addr1, const address *addr2,
    const conversation_type ctype, const uint32_t port1, const uint32_t port2, const unsigned options);

/**
 * @brief Create a new conversation identified by a conversation index.
 * @param setup_frame The first frame in the conversation.
 * @param ctype The conversation type.
 * @param id The conversation index.
 * @return The new conversation.
 */
WS_DLL_PUBLIC WS_RETNONNULL conversation_t *conversation_new_by_id(const uint32_t setup_frame, const conversation_type ctype, const uint32_t id);

/**
 * @brief Create a new conversation in the err_pkts table.
 *
 * @param setup_frame The first frame in the conversation.
 * @param ctype The conversation type.
 * @param id The conversation index.
 * @param rid The reference conversation index, supposedly a member of one of the port_addr tables.
 * @return The new conversation.
 */
WS_DLL_PUBLIC WS_RETNONNULL conversation_t *conversation_new_err_pkts(const uint32_t setup_frame, const conversation_type ctype, const uint32_t id, const uint32_t rid);

/**
 * @brief Returns the Deinterlacing support status
 *
 * @param pinfo Packet info.
 * @return true if deinterlacing is supported and enabled by the user pref, false otherwise
 */
WS_DLL_PUBLIC bool is_deinterlacing_supported(const packet_info *pinfo);

/**
 * @brief Create a deinterlaced conversation, based on two addresses,
 * a type, and several keys (VLAN, Mac, Interface).
 *
 * @param setup_frame The first frame in the conversation.
 * @param addr1 The first address in the identifying tuple.
 * @param addr2 The second address in the identifying tuple.
 * @param ctype The conversation type.
 * @param port1 The first port in the identifying tuple.
 * @param port2 The second port in the identifying tuple.
 * @param anchor The frame number to anchor the conversation to, which is used to determine the initial frame number of the conversation and to find the other key values (VLAN, Mac, Interface) for the conversation.
 * @param options NO_ADDR2, NO_PORT2, NO_PORT2_FORCE, or CONVERSATION_TEMPLATE.
 *        Options except for NO_PORT2 and NO_PORT2_FORCE can be ORed.
 * @return The new conversation.
 */
WS_DLL_PUBLIC WS_RETNONNULL conversation_t *conversation_new_deinterlaced(const uint32_t setup_frame, const address *addr1, const address *addr2,
    const conversation_type ctype, const uint32_t port1, const uint32_t port2, const uint32_t anchor, const unsigned options);

/**
 * @brief Create a deinterlacer conversation, based on two addresses,
 * a type, and several keys (VLAN, Mac, Interface).
 *
 * @param setup_frame The first frame in the conversation.
 * @param addr1 The first address in the identifying tuple.
 * @param addr2 The second address in the identifying tuple.
 * @param ctype The conversation type.
 * @param key1  The first key in the identifying tuple.
 * @param key2  The second key in the identifying tuple.
 * @param key3  The third key in the identifying tuple.
 * @return The new conversation.
 */
WS_DLL_PUBLIC WS_RETNONNULL conversation_t *conversation_new_deinterlacer(const uint32_t setup_frame, const address *addr1, const address *addr2,
    const conversation_type ctype, const uint32_t key1, const uint32_t key2, const uint32_t key3);

/**
 * @brief A helper function for creating conversations according to the runtime deinterlacing strategy,
 * which means the returned conversation is either a classic (historical) object, or a deinterlaced one.
 *
 * @param pinfo Packet info.
 * @param ctype The conversation type.
 * @param options NO_ADDR2, NO_PORT2, NO_PORT2_FORCE, or CONVERSATION_TEMPLATE.
 *        Options except for NO_PORT2 and NO_PORT2_FORCE can be ORed.
 * @return The new conversation.
 */
WS_DLL_PUBLIC WS_RETNONNULL conversation_t *conversation_new_strat(const packet_info *pinfo, const conversation_type ctype, const unsigned options);

/**
 * @brief A helper function for creating conversations according to the runtime deinterlacing strategy,
 * which means the returned conversation is either a classic (historical) object, or a deinterlaced one.
 *
 * @param pinfo Packet info.
 * @param setup_frame The first frame in the conversation.
 * @param addr1 The first address in the identifying tuple.
 * @param addr2 The second address in the identifying tuple.
 * @param ctype The conversation type.
 * @param port1 The first port in the identifying tuple.
 * @param port2 The second port in the identifying tuple.
 * @param options NO_ADDR2, NO_PORT2, NO_PORT2_FORCE, or CONVERSATION_TEMPLATE.
 *        Options except for NO_PORT2 and NO_PORT2_FORCE can be ORed.
 * @return The new conversation.
 */
WS_DLL_PUBLIC WS_RETNONNULL conversation_t *conversation_new_strat_xtd(const packet_info *pinfo, const uint32_t setup_frame, const address *addr1, const address *addr2,
    const conversation_type ctype, const uint32_t port1, const uint32_t port2, const unsigned options);

/**
 * @brief Search for a conversation based on the structure and values of an element list.
 * @param frame_num Frame number. Must be greater than or equal to the conversation's initial frame number.
 * @param elements An array of element types and values. Must not be NULL. Must be terminated with a CE_CONVERSATION_TYPE element.
 * @return The matching conversation if found, otherwise NULL.
 */
WS_DLL_PUBLIC conversation_t *find_conversation_full(const uint32_t frame_num, conversation_element_t *elements);

/**
 * Given two address/port pairs for a packet, search for a conversation
 * containing packets between those address/port pairs.  Returns NULL if
 * not found.
 *
 * We try to find the most exact match that we can, and then proceed to
 * try wildcard matches on the "addr_b" and/or "port_b" argument if a more
 * exact match failed.
 *
 * Either or both of the "addr_b" and "port_b" arguments may be specified as
 * a wildcard by setting the NO_ADDR_B or NO_PORT_B flags in the "options"
 * argument.  We do only wildcard matches on addresses and ports specified
 * as wildcards.
 *
 * I.e.:
 *
 *	if neither "addr_b" nor "port_b" were specified as wildcards, we
 *	do an exact match (addr_a/port_a and addr_b/port_b) and, if that
 *	succeeds, we return a pointer to the matched conversation;
 *
 *	otherwise, if "port_b" wasn't specified as a wildcard, we try to
 *	match any address 2 with the specified port 2 (addr_a/port_a and
 *	{any}/addr_b) and, if that succeeds, we return a pointer to the
 *	matched conversation;
 *
 *	otherwise, if "addr_b" wasn't specified as a wildcard, we try to
 *	match any port 2 with the specified address 2 (addr_a/port_a and
 *	addr_b/{any}) and, if that succeeds, we return a pointer to the
 *	matched conversation;
 *
 *	otherwise, we try to match any address 2 and any port 2
 *	(addr_a/port_a and {any}/{any}) and, if that succeeds, we return
 *	a pointer to the matched conversation;
 *
 *	otherwise, we found no matching conversation, and return NULL.
 *
 * Null address values will be replaced with empty (AT_NONE) addresses.
 *
 * @param frame_num Frame number. Must be greater than or equal to the conversation's initial frame number.
 * @param addr_a The first address in the identifying tuple.
 * @param addr_b The second address in the identifying tuple.
 * @param ctype The conversation type.
 * @param port_a The first port in the identifying tuple.
 * @param port_b The second port in the identifying tuple.
 * @param options Wildcard options as described above.
 * @return The matching conversation if found, otherwise NULL.
 */
WS_DLL_PUBLIC conversation_t *find_conversation(const uint32_t frame_num, const address *addr_a, const address *addr_b,
    const conversation_type ctype, const uint32_t port_a, const uint32_t port_b, const unsigned options);

 /**
  * @brief Finds a conversation using deinterlacing based on frame number, addresses, ports, and type.
  *
  * @param frame_num The frame number associated with the conversation.
  * @param addr_a The first address of the conversation.
  * @param addr_b The second address of the conversation.
  * @param ctype The type of the conversation.
  * @param port_a The port number for the first address.
  * @param port_b The port number for the second address.
  * @param anchor The anchor value for the conversation.
  * @param options Options to control the search behavior.
  * @return conversation_t* A pointer to the found conversation, or NULL if not found.
  */
WS_DLL_PUBLIC conversation_t *find_conversation_deinterlaced(const uint32_t frame_num, const address *addr_a, const address *addr_b,
    const conversation_type ctype, const uint32_t port_a, const uint32_t port_b, const uint32_t anchor, const unsigned options);

/**
 * @brief Finds a conversation using deinterlacing based on frame number and addresses.
 *
 * @param frame_num The frame number of the packet.
 * @param addr_a The first address of the conversation.
 * @param addr_b The second address of the conversation.
 * @param ctype The type of conversation.
 * @param key_a Additional key for the conversation (port A).
 * @param key_b Additional key for the conversation (port B).
 * @param key_c Additional key for the conversation (anchor).
 * @return conversation_t* Pointer to the found conversation, or NULL if not found.
 */
WS_DLL_PUBLIC conversation_t *find_conversation_deinterlacer(const uint32_t frame_num, const address *addr_a, const address *addr_b,
    const conversation_type ctype, const uint32_t key_a, const uint32_t key_b, const uint32_t key_c);

/**
 * @brief A wrapper function of find_conversation_deinterlacer().
 *
 *  A wrapper function of find_conversation_deinterlacer() using data from pinfo,
 *  which evaluates the execution context first (user preference, VLAN, interface,..),
 *  and then calls find_conversation_deinterlacer().
 *  The frame number and addresses are taken from pinfo.
 * @param pinfo Packet info.
 * @return Pointer to the found conversation, or NULL if not found.
 */
WS_DLL_PUBLIC conversation_t *find_conversation_deinterlacer_pinfo(const packet_info *pinfo);

/**
 * @brief Finds a conversation by its ID.
 *
 * @param frame The frame number associated with the conversation.
 * @param ctype The type of conversation.
 * @param id The unique identifier for the conversation.
 * @return conversation_t* A pointer to the conversation if found, otherwise NULL.
 */
WS_DLL_PUBLIC conversation_t *find_conversation_by_id(const uint32_t frame, const conversation_type ctype, const uint32_t id);

 /**
  * @brief Finds a conversation using error packets.
  *
  * @param frame The frame number.
  * @param ctype The conversation type.
  * @param id The ID of the conversation element.
  * @param rid The remote ID of the conversation element.
  * @return conversation_t* A pointer to the found conversation, or NULL if not found.
  */
WS_DLL_PUBLIC conversation_t *find_conversation_err_pkts(const uint32_t frame, const conversation_type ctype, const uint32_t id, const uint32_t rid);

/**
 * @brief A helper function that calls find_conversation() using data from pinfo,
 *  and returns a conversation according to the runtime deinterlacing strategy.
 *  The frame number and addresses are taken from pinfo, and direction.
 *
 * @param pinfo Packet info.
 * @param ctype The conversation type.
 * @param options Options to control the search behavior.
 * @param direction The direction of the conversation to find, true for forward and false for reverse.
 * @return Pointer to the found conversation, or NULL if not found.
 */
WS_DLL_PUBLIC conversation_t *find_conversation_strat(const packet_info *pinfo, const conversation_type ctype, const unsigned options, const bool direction);

/**
 * @brief Finds a conversation using extended parameters.
 *
 * This function searches for an existing conversation based on the provided
 * packet information, frame number, addresses, conversation type, ports,
 * and options. If deinterlacing is supported, it uses the underlying conversation
 * to find the target conversation.
 *
 * @param pinfo Packet information containing necessary details.
 * @param setup_frame Frame number of the setup packet.
 * @param addr1 First address in the conversation.
 * @param addr2 Second address in the conversation.
 * @param ctype Type of the conversation.
 * @param port1 Port number for the first address.
 * @param port2 Port number for the second address.
 * @param options Additional options for conversation search.
 * @return Pointer to the found conversation, or NULL if not found.
 */
WS_DLL_PUBLIC conversation_t *find_conversation_strat_xtd(const packet_info *pinfo, const uint32_t setup_frame, const address *addr1, const address *addr2,
    const conversation_type ctype, const uint32_t port1, const uint32_t port2, const unsigned options);


/**
 * @brief A helper function that calls find_conversation() using data from pinfo
 *  The frame number and addresses are taken from pinfo.
 * @param pinfo Packet info.
 * @param options Options to control the search behavior.
 * @return Pointer to the found conversation, or NULL if not found.
 */
WS_DLL_PUBLIC conversation_t *find_conversation_pinfo(const packet_info *pinfo, const unsigned options);

/**
 * @brief A helper function that calls find_conversation() using data from pinfo.
 *        It's a simplified version of find_conversation_pinfo() to avoid unnecessary checks and be limited to read-only, which is the minimal need for displaying packets in packet_list.
 *        The frame number and addresses are taken from pinfo.
 *
 * @param pinfo Pointer to the packet_info structure containing the necessary data.
 * @param options Options for finding the conversation.
 * @return Pointer to the found conversation or NULL if not found.
 */
WS_DLL_PUBLIC conversation_t *find_conversation_pinfo_strat(const packet_info *pinfo, const unsigned options);

/**
 * @brief A helper function that calls find_conversation() using data from pinfo.
 *
 *  It's a simplified version of find_conversation_pinfo() to avoid
 *  unnecessary checks and be limited to read-only, which is the minimal
 *  need for displaying packets in packet_list.
 *  The frame number and addresses are taken from pinfo.
 *
 * @param pinfo Pointer to the packet_info structure containing the necessary data.
 * @param options Options for finding the conversation.
 * @return Pointer to the found conversation or NULL if not found.
 */
WS_DLL_PUBLIC conversation_t *find_conversation_pinfo_ro(const packet_info *pinfo, const unsigned options);

/**
 * @brief A helper function that calls find_conversation() and, if a conversation is not found, calls conversation_new().
 *
 * A helper function that calls find_conversation() and, if a conversation is
 * not found, calls conversation_new().
 * The frame number and addresses are taken from pinfo.
 * No options are used, though we could extend this API to include an options
 * parameter.
 *
 * @param pinfo Packet info.
 * @return The existing or new conversation.
 */
WS_DLL_PUBLIC WS_RETNONNULL conversation_t *find_or_create_conversation(const packet_info *pinfo);

/**
 * @brief Finds or creates a conversation based on the provided packet information.
 *
 * This function attempts to find an existing conversation using the packet's source and destination addresses,
 * protocol type, destination port, and source port. If no conversation is found, it creates a new one.
 *
 * @param pinfo The packet information structure containing the necessary details for finding or creating a conversation.
 * @return A pointer to the conversation_t structure representing the found or created conversation.
 */
WS_DLL_PUBLIC WS_RETNONNULL conversation_t *find_or_create_conversation_strat(const packet_info *pinfo);

/**
 * @brief A helper function that calls find_conversation_by_id() and, if a
 *  conversation is not found, calls conversation_new_by_id().
 *  The frame number is taken from pinfo.
 *
 * @param pinfo Packet info.
 * @param ctype The conversation type.
 * @param id The conversation index.
 * @return The existing or new conversation.
 */
WS_DLL_PUBLIC WS_RETNONNULL conversation_t *find_or_create_conversation_by_id(packet_info *pinfo, const conversation_type ctype, const uint32_t id);

/**
 * @brief Associate data with a conversation.
 * @param conv Conversation. Must not be NULL.
 * @param proto Protocol ID.
 * @param proto_data Pointer to the data to associate.
 */
WS_DLL_PUBLIC void conversation_add_proto_data(conversation_t *conv, const int proto, void *proto_data);

/**
 * @brief Fetch data associated with a conversation.
 * @param conv Conversation. Must not be NULL.
 * @param proto Protocol ID.
 * @return The data previously set with conversation_add_proto_data, otherwise NULL.
 */
WS_DLL_PUBLIC void *conversation_get_proto_data(const conversation_t *conv, const int proto);

/**
 * @brief Remove data associated with a conversation.
 * @param conv Conversation. Must not be NULL.
 * @param proto Protocol ID.
 */
WS_DLL_PUBLIC void conversation_delete_proto_data(conversation_t *conv, const int proto);

/**
 * @brief Set the dissector for a conversation.
 *
 * @param conversation The conversation to set the dissector for.
 * @param handle The dissector handle to use.
 */
WS_DLL_PUBLIC void conversation_set_dissector(conversation_t *conversation, const dissector_handle_t handle);

 /**
  * @brief Set a dissector for a conversation starting from a specific frame number.
  *
  * @param conversation The conversation to set the dissector for.
  * @param starting_frame_num The frame number from which to start setting the dissector.
  * @param handle The dissector handle to set.
  */

WS_DLL_PUBLIC void conversation_set_dissector_from_frame_number(conversation_t *conversation,
    const uint32_t starting_frame_num, const dissector_handle_t handle);

/**
 * @brief Retrieves the dissector associated with a conversation at a specific frame number.
 *
 * @param conversation The conversation to query.
 * @param frame_num The frame number within the conversation.
 * @return A dissector handle if found, otherwise NULL.
 */
WS_DLL_PUBLIC dissector_handle_t conversation_get_dissector(conversation_t *conversation, const uint32_t frame_num);

/**
 * @brief Set the address and port endpoints for a conversation in the packet info.
 *
 * Save address+port information in the current packet info; it can be matched
 * by find_conversation_pinfo or find_conversation.
 * Supports wildcarding.
 * @param pinfo Packet info.
 * @param addr1 The first address in the identifying tuple.
 * @param addr2 The second address in the identifying tuple.
 * @param ctype The conversation type.
 * @param port1 The first port in the identifying tuple.
 * @param port2 The second port in the identifying tuple.
 */
WS_DLL_PUBLIC void conversation_set_conv_addr_port_endpoints(struct _packet_info *pinfo, address* addr1, address* addr2,
    conversation_type ctype, uint32_t port1, uint32_t port2);

/**
 * @brief Set the conversation elements for a conversation in the packet info.
 *
 * Save conversation elements including ID information in the current
 * packet info which can be matched by conversation_get_id_from_elements.
 * Does not support wildcarding.
 * @param pinfo Packet info.
 * @param ctype The conversation type.
 * @param id A unique ID.
 */
WS_DLL_PUBLIC void conversation_set_elements_by_id(struct _packet_info *pinfo,
    conversation_type ctype, uint32_t id);

/**
 * @brief Get the ID value from the conversation elements in the packet info.
 * @param pinfo Packet info.
 * @param ctype The conversation type.
 * @param options USE_LAST_ENDPOINT or 0.
 * @return The ID value from the elements if successful, or 0
 *   on failure.
 */
WS_DLL_PUBLIC uint32_t conversation_get_id_from_elements(struct _packet_info *pinfo,
    conversation_type ctype, const unsigned options);

/**
 * @brief Given two address/port pairs for a packet, search for a matching
 * conversation and, if found and it has a conversation dissector,
 * call that dissector and return true, otherwise return false.
 *
 * This helper uses call_dissector_only which will NOT call the default
 * "data" dissector if the packet was rejected.
 * Our caller is responsible to call the data dissector explicitly in case
 * this function returns false.
 *
 * @param addr_a The first address in the identifying tuple.
 * @param addr_b The second address in the identifying tuple.
 * @param ctype The conversation type.
 * @param port_a The first port in the identifying tuple.
 * @param port_b The second port in the identifying tuple.
 * @param tvb The current data buffer containing the packet.
 * @param pinfo Packet information structure.
 * @param tree Protocol tree for displaying dissected information.
 * @param data User-specific data passed to the dissector.
 * @param options Wildcard options as described in find_conversation().
 * @return True if a matching conversation with a dissector was found and called, false otherwise
 */
WS_DLL_PUBLIC bool try_conversation_dissector(const address *addr_a, const address *addr_b, const conversation_type ctype,
    const uint32_t port_a, const uint32_t port_b, tvbuff_t *tvb, packet_info *pinfo,
    proto_tree *tree, void* data, const unsigned options);

/**
 * @brief Attempts to dissect a packet using a conversation-based strategy.
 *
 * This function tries to find an existing conversation that matches the given parameters and
 * uses it to dissect the packet. If no matching conversation is found, it attempts to create
 * one with specific options.
 *
 * @param pinfo Pointer to the packet information structure.
 * @param ctype The type of conversation.
 * @param tvb Pointer to the TVBuffer containing the packet data.
 * @param tree Pointer to the protocol tree for displaying dissected information.
 * @param data User-specific data passed to the dissector.
 * @param options Options for conversation creation, such as NO_ADDR_B or NO_PORT_B.
 * @param direction Direction of the conversation (e.g., client-server).
 * @return True if the packet was successfully dissected, false otherwise.
 */
WS_DLL_PUBLIC bool try_conversation_dissector_strat(packet_info *pinfo, const conversation_type ctype,
    tvbuff_t *tvb, proto_tree *tree, void* data, const unsigned options, const bool direction);

 /**
  * @brief Tries to use an existing dissector for a given conversation type and ID.
  * Attempt to dissect a packet using a specific conversation ID.
  * @param ctype The type of conversation.
  * @param id The unique identifier of the conversation.
  * @param tvb The current data buffer containing the packet.
  * @param pinfo Packet information structure.
  * @param tree Protocol tree for displaying dissected information.
  * @param data User-specific data passed to the dissector.
  * @return True if the packet was successfully dissected, false otherwise.
  */
WS_DLL_PUBLIC bool try_conversation_dissector_by_id(const conversation_type ctype, const uint32_t id, tvbuff_t *tvb,
    packet_info *pinfo, proto_tree *tree, void* data);

/* These routines are used to set undefined values for a conversation */

/**
 * @brief Set the second port in a conversation created with conversation_new.
 * @param conv Conversation. Must be created with conversation_new.
 * @param port The second port to set.
 */
WS_DLL_PUBLIC void conversation_set_port2(conversation_t *conv, const uint32_t port);

/**
 * @brief Set the second address in a conversation created with conversation_new.
 * @param conv Conversation. Must be created with conversation_new.
 * @param addr The second address to set.
 */
WS_DLL_PUBLIC void conversation_set_addr2(conversation_t *conv, const address *addr);

/**
 * @brief Get a hash table of conversation hash table.
 *
 * @return A wmem_map_t * of (const char *: wmem_map_t *).
 * Each value is a wmem_map_t * of (const conversation_element_t *: void *).
 */
WS_DLL_PUBLIC wmem_map_t *get_conversation_hashtables(void);

/* Temporary function to handle port_type to conversation_type conversion
   For now it's a 1-1 mapping, but the intention is to remove
   many of the port_type instances in favor of conversation_type
 */

/**
 * @brief Converts a port_type to an endpoint_type.
 *
 * This function is used to convert a port_type enumeration value to its corresponding
 * endpoint_type enumeration value. The conversion is currently a 1-1 mapping, but the intention
 * is to remove many of the port_type instances in favor of endpoint_type.
 *
 * @param pt The port_type to be converted.
 * @return The corresponding endpoint_type.
 */
WS_DLL_PUBLIC conversation_type conversation_pt_to_conversation_type(port_type pt);

/**
 * @brief Converts a port_type to an endpoint_type.
 *
 * This function maps a given port_type to its corresponding endpoint_type.
 * For now, it's a 1-1 mapping, but the intention is to remove many of the
 * port_type instances in favor of endpoint_type.
 *
 * @param pt The port_type to convert.
 * @return The corresponding endpoint_type.
 */
WS_DLL_PUBLIC endpoint_type conversation_pt_to_endpoint_type(port_type pt);

#ifdef __cplusplus
}
#endif /* __cplusplus */
