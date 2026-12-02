/* packet-sftp.c
 * Routines for ssh packet dissection
 *
 * Jérôme Hamm
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * Copied from packet-ssh.c
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 *
 * Note:  support for SFTP.
 *
 */

/* SFTP is defined in:
 *
 * draft-ietf-secsh-filexfer-13 - SSH File Transfer Protocol (2007)
 *
 */

#include "config.h"
#define WS_LOG_DOMAIN "sftp"

#include <epan/packet.h>
#include <epan/expert.h>
#include <wsutil/str_util.h>

void proto_register_sftp(void);

static int proto_sftp;

static int hf_ssh_sftp_len;
static int hf_ssh_sftp_type;
static int hf_ssh_sftp_version;
static int hf_ssh_sftp_id;
static int hf_ssh_sftp_path_len;
static int hf_ssh_sftp_path;
static int hf_ssh_sftp_pflags;
static int hf_ssh_sftp_name_count;
static int hf_ssh_sftp_name_fn_len;
static int hf_ssh_sftp_name_fn;
static int hf_ssh_sftp_name_ln_len;
static int hf_ssh_sftp_name_ln;
static int hf_ssh_sftp_attrs_flags;
static int hf_ssh_sftp_attrs_size;
static int hf_ssh_sftp_attrs_uid;
static int hf_ssh_sftp_attrs_gid;
static int hf_ssh_sftp_attrs_permissions;
static int hf_ssh_sftp_attrs_atime;
static int hf_ssh_sftp_attrs_mtime;
static int hf_ssh_sftp_attrs_extended_count;
static int hf_ssh_sftp_attrs_extended_type_len;
static int hf_ssh_sftp_attrs_extended_type;
static int hf_ssh_sftp_attrs_extended_data_len;
static int hf_ssh_sftp_attrs_extended_data;
static int hf_ssh_sftp_handle_len;
static int hf_ssh_sftp_handle;
static int hf_ssh_sftp_status;
static int hf_ssh_sftp_error_message_len;
static int hf_ssh_sftp_error_message;
static int hf_ssh_sftp_offset;
static int hf_ssh_sftp_length;
static int hf_ssh_sftp_data_len;
static int hf_ssh_sftp_data;
static int hf_ssh_lang_tag_length;
static int hf_ssh_lang_tag;

static int hf_sftp_ext;
static int hf_sftp_ext_name_length;
static int hf_sftp_ext_name;
static int hf_sftp_ext_value_length;
static int hf_sftp_ext_value;
static int hf_sftp_extreq_length;
static int hf_sftp_extreq;

static int ett_sftp;
static int ett_sftp_attrs;
static int ett_sftp_extension;

static expert_field ei_sftp_trailing_data;

//static dissector_handle_t sftp_handle;

#define SSH_FXP_INIT                1
#define SSH_FXP_VERSION             2
#define SSH_FXP_OPEN                3
#define SSH_FXP_CLOSE               4
#define SSH_FXP_READ                5
#define SSH_FXP_WRITE               6
#define SSH_FXP_LSTAT               7
#define SSH_FXP_FSTAT               8
#define SSH_FXP_SETSTAT             9
#define SSH_FXP_FSETSTAT           10
#define SSH_FXP_OPENDIR            11
#define SSH_FXP_READDIR            12
#define SSH_FXP_REMOVE             13
#define SSH_FXP_MKDIR              14
#define SSH_FXP_RMDIR              15
#define SSH_FXP_REALPATH           16
#define SSH_FXP_STAT               17
#define SSH_FXP_RENAME             18
#define SSH_FXP_READLINK           19
#define SSH_FXP_LINK               21
#define SSH_FXP_BLOCK              22
#define SSH_FXP_UNBLOCK            23

#define SSH_FXP_STATUS            101
#define SSH_FXP_HANDLE            102
#define SSH_FXP_DATA              103
#define SSH_FXP_NAME              104
#define SSH_FXP_ATTRS             105

#define SSH_FXP_EXTENDED          200
#define SSH_FXP_EXTENDED_REPLY    201

#define SSH_FILEXFER_ATTR_SIZE          0x00000001
#define SSH_FILEXFER_ATTR_UIDGID        0x00000002
#define SSH_FILEXFER_ATTR_PERMISSIONS   0x00000004
#define SSH_FILEXFER_ATTR_ACMODTIME     0x00000008
#define SSH_FILEXFER_ATTR_EXTENDED      0x80000000

static const value_string ssh2_sftp_vals[] = {
    {SSH_FXP_INIT,                       "SSH_FXP_INIT"},
    {SSH_FXP_VERSION,                    "SSH_FXP_VERSION"},
    {SSH_FXP_OPEN,                       "SSH_FXP_OPEN"},
    {SSH_FXP_CLOSE,                      "SSH_FXP_CLOSE"},
    {SSH_FXP_READ,                       "SSH_FXP_READ"},
    {SSH_FXP_WRITE,                      "SSH_FXP_WRITE"},
    {SSH_FXP_LSTAT,                      "SSH_FXP_LSTAT"},
    {SSH_FXP_FSTAT,                      "SSH_FXP_FSTAT"},
    {SSH_FXP_SETSTAT,                    "SSH_FXP_SETSTAT"},
    {SSH_FXP_FSETSTAT,                   "SSH_FXP_FSETSTAT"},
    {SSH_FXP_OPENDIR,                    "SSH_FXP_OPENDIR"},
    {SSH_FXP_READDIR,                    "SSH_FXP_READDIR"},
    {SSH_FXP_REMOVE,                     "SSH_FXP_REMOVE"},
    {SSH_FXP_MKDIR,                      "SSH_FXP_MKDIR"},
    {SSH_FXP_RMDIR,                      "SSH_FXP_RMDIR"},
    {SSH_FXP_REALPATH,                   "SSH_FXP_REALPATH"},
    {SSH_FXP_STAT,                       "SSH_FXP_STAT"},
    {SSH_FXP_RENAME,                     "SSH_FXP_RENAME"},
    {SSH_FXP_READLINK,                   "SSH_FXP_READLINK"},
    {SSH_FXP_LINK,                       "SSH_FXP_LINK"},
    {SSH_FXP_BLOCK,                      "SSH_FXP_BLOCK"},
    {SSH_FXP_UNBLOCK,                    "SSH_FXP_UNBLOCK"},
    {SSH_FXP_STATUS,                     "SSH_FXP_STATUS"},
    {SSH_FXP_HANDLE,                     "SSH_FXP_HANDLE"},
    {SSH_FXP_DATA,                       "SSH_FXP_DATA"},
    {SSH_FXP_NAME,                       "SSH_FXP_NAME"},
    {SSH_FXP_ATTRS,                      "SSH_FXP_ATTRS"},
    {SSH_FXP_EXTENDED,                   "SSH_FXP_EXTENDED"},
    {SSH_FXP_EXTENDED_REPLY,             "SSH_FXP_EXTENDED_REPLY"},
    {0, NULL}
};

static int dissect_sftp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void* data _U_);
static int dissect_sftp_attrs(tvbuff_t *packet_tvb, packet_info *pinfo,
        int offset, proto_item *msg_type_tree);

// This is a generic SSH string type dissection function, RFC 4251, Section 5.
static uint32_t
dissect_ssh_string(proto_tree *tree, int hf_str_len, int hf_str, tvbuff_t *tvb, uint32_t offset)
{
    uint32_t len;
    proto_tree_add_item_ret_uint(tree, hf_str_len, tvb, offset, 4, ENC_BIG_ENDIAN, &len);
    offset += 4;
    proto_tree_add_item(tree, hf_str, tvb, offset, len, ENC_ASCII);
    offset += len;
    return offset;
}

static int dissect_sftp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void* data _U_)
{
        unsigned offset = 0;
        unsigned   plen;
        unsigned   slen;
        if (pinfo->can_desegment) {
                if (tvb_captured_length_remaining(tvb, offset) < 4) {
                        pinfo->desegment_offset = offset;
                        pinfo->desegment_len = DESEGMENT_ONE_MORE_SEGMENT;
                        return tvb_captured_length(tvb);
                }
        }

        plen = tvb_get_ntohl(tvb, offset);
        if (pinfo->can_desegment) {
                unsigned length_remaining = tvb_captured_length_remaining(tvb, offset + 4);
                if (length_remaining < plen) {
                        pinfo->desegment_offset = offset;
                        pinfo->desegment_len = plen - length_remaining;
                        return tvb_captured_length(tvb);
                }
        }

        wmem_strbuf_t *title = wmem_strbuf_new(pinfo->pool, "");
        proto_item *ti = proto_tree_add_item(tree, proto_sftp, tvb, offset, -1, ENC_NA);
        proto_tree *sftp_tree = proto_item_add_subtree(ti, ett_sftp);
        proto_tree_add_item(sftp_tree, hf_ssh_sftp_len, tvb, offset, 4, ENC_BIG_ENDIAN);
        offset += 4;
        uint8_t typ;
        proto_tree_add_item_ret_uint8(sftp_tree, hf_ssh_sftp_type, tvb, offset, 1, ENC_BIG_ENDIAN, &typ);
        offset += 1;
        col_append_sep_str(pinfo->cinfo, COL_INFO, NULL, val_to_str(pinfo->pool, typ, ssh2_sftp_vals, "Unknown (%u)"));
        uint32_t id = 0;
        if (typ != SSH_FXP_INIT && typ != SSH_FXP_VERSION) {
                proto_tree_add_item_ret_uint(sftp_tree, hf_ssh_sftp_id, tvb, offset, 4, ENC_BIG_ENDIAN, &id);
                offset += 4;
        }
        switch(typ){
        case SSH_FXP_INIT:{
                int ver = tvb_get_ntohl(tvb, offset) ;
                wmem_strbuf_append_printf(title, " SSH_FXP_INIT (%d) version %d", typ, ver);
                proto_tree_add_item(sftp_tree, hf_ssh_sftp_version, tvb, offset, 4, ENC_BIG_ENDIAN);
                offset += 4;
                break;
                }
        case SSH_FXP_VERSION:{
                int ver = tvb_get_ntohl(tvb, offset) ;
                wmem_strbuf_append_printf(title, " SSH_FXP_VERSION (%d) version %d", typ, ver);
                proto_tree_add_item(sftp_tree, hf_ssh_sftp_version, tvb, offset, 4, ENC_BIG_ENDIAN);
                offset += 4;
                while (offset < plen) {
                    uint32_t name_len = tvb_get_ntohl(tvb, offset);
                    uint32_t value_len = tvb_get_ntohl(tvb, offset + 4 + name_len);
                    uint32_t ext_len = 8 + name_len + value_len;
                    uint8_t *ext_name = tvb_get_string_enc(pinfo->pool, tvb, offset + 4, name_len, ENC_ASCII);
                    uint8_t *ext_value = tvb_get_string_enc(pinfo->pool, tvb, offset + 8 + name_len, value_len, ENC_ASCII);

                    proto_item *ext_item = proto_tree_add_none_format(sftp_tree, hf_sftp_ext, tvb, offset, ext_len, "Extension: %s %s", ext_name, ext_value);
                    proto_tree *ext_tree = proto_item_add_subtree(ext_item, ett_sftp_extension);
                    offset = dissect_ssh_string(ext_tree, hf_sftp_ext_name_length, hf_sftp_ext_name, tvb, offset);
                    offset = dissect_ssh_string(ext_tree, hf_sftp_ext_value_length, hf_sftp_ext_value, tvb, offset);
                }
                break;
                }
        case SSH_FXP_OPEN:{
                proto_tree_add_item_ret_uint(sftp_tree, hf_ssh_sftp_path_len, tvb, offset, 4, ENC_BIG_ENDIAN, &slen);
                offset += 4;
                uint8_t * path = tvb_get_string_enc(pinfo->pool, tvb, offset, slen, ENC_UTF_8);
                proto_tree_add_item(sftp_tree, hf_ssh_sftp_path, tvb, offset, slen, ENC_UTF_8);
                offset += slen;
                proto_tree_add_item(sftp_tree, hf_ssh_sftp_pflags, tvb, offset, 4, ENC_BIG_ENDIAN);
                offset += 4;
                slen = dissect_sftp_attrs(tvb, pinfo, offset, sftp_tree);
                offset += slen;
                wmem_strbuf_append_printf(title, " SSH_FXP_OPEN (%d) id=%u [%s]", typ, id, path);
                break;
                }
        case SSH_FXP_CLOSE:{
                proto_tree_add_item_ret_uint(sftp_tree, hf_ssh_sftp_handle_len, tvb, offset, 4, ENC_BIG_ENDIAN, &slen);
                offset += 4;
                char * handle = tvb_bytes_to_str(pinfo->pool, tvb, offset, slen);
                proto_tree_add_item(sftp_tree, hf_ssh_sftp_handle, tvb, offset, slen, ENC_NA);
                offset += slen;
                wmem_strbuf_append_printf(title, " SSH_FXP_CLOSE (%d) id=%u {%s}", typ, id, handle);
                break;
                }
        case SSH_FXP_READ:{
                proto_tree_add_item_ret_uint(sftp_tree, hf_ssh_sftp_handle_len, tvb, offset, 4, ENC_BIG_ENDIAN, &slen);
                offset += 4;
                char * handle = tvb_bytes_to_str(pinfo->pool, tvb, offset, slen);
                proto_tree_add_item(sftp_tree, hf_ssh_sftp_handle, tvb, offset, slen, ENC_NA);
                offset += slen;
                proto_tree_add_item(sftp_tree, hf_ssh_sftp_offset, tvb, offset, 8, ENC_BIG_ENDIAN);
                offset += 8;
                proto_tree_add_item(sftp_tree, hf_ssh_sftp_length, tvb, offset, 4, ENC_BIG_ENDIAN);
                offset += 4;
                wmem_strbuf_append_printf(title, " SSH_FXP_READ (%d) id=%u {%s}", typ, id, handle);
                break;
                }
        case SSH_FXP_WRITE:{
                proto_tree_add_item_ret_uint(sftp_tree, hf_ssh_sftp_handle_len, tvb, offset, 4, ENC_BIG_ENDIAN, &slen);
                offset += 4;
                char * handle = tvb_bytes_to_str(pinfo->pool, tvb, offset, slen);
                proto_tree_add_item(sftp_tree, hf_ssh_sftp_handle, tvb, offset, slen, ENC_NA);
                offset += slen;
                proto_tree_add_item(sftp_tree, hf_ssh_sftp_offset, tvb, offset, 8, ENC_BIG_ENDIAN);
                offset += 8;
                unsigned int dlen;
                proto_tree_add_item_ret_uint(sftp_tree, hf_ssh_sftp_data_len, tvb, offset, 4, ENC_BIG_ENDIAN, &dlen);
                offset += 4;
                proto_tree_add_item(sftp_tree, hf_ssh_sftp_data, tvb, offset, dlen, ENC_NA);
                offset += dlen;
                wmem_strbuf_append_printf(title, " SSH_FXP_WRITE (%d) id=%u {%s} len=%u", typ, id, handle, dlen);
                break;
                }
        case SSH_FXP_LSTAT:{
                proto_tree_add_item_ret_uint(sftp_tree, hf_ssh_sftp_path_len, tvb, offset, 4, ENC_BIG_ENDIAN, &slen);
                offset += 4;
                uint8_t * path = tvb_get_string_enc(pinfo->pool, tvb, offset, slen, ENC_UTF_8);
                wmem_strbuf_append_printf(title, " SSH_FXP_LSTAT (%d) id=%u [%s]", typ, id, path);
                proto_tree_add_item(sftp_tree, hf_ssh_sftp_path, tvb, offset, slen, ENC_UTF_8);
                offset += slen;
                break;
                }
        case SSH_FXP_FSTAT:{
                proto_tree_add_item_ret_uint(sftp_tree, hf_ssh_sftp_handle_len, tvb, offset, 4, ENC_BIG_ENDIAN, &slen);
                offset += 4;
                char * handle = tvb_bytes_to_str(pinfo->pool, tvb, offset, slen);
                proto_tree_add_item(sftp_tree, hf_ssh_sftp_handle, tvb, offset, slen, ENC_NA);
                offset += slen;
                wmem_strbuf_append_printf(title, " SSH_FXP_FSTAT (%d) id=%u {%s}", typ, id, handle);
                break;
                }
        case SSH_FXP_SETSTAT:{
                proto_tree_add_item_ret_uint(sftp_tree, hf_ssh_sftp_path_len, tvb, offset, 4, ENC_BIG_ENDIAN, &slen);
                offset += 4;
                uint8_t * path = tvb_get_string_enc(pinfo->pool, tvb, offset, slen, ENC_UTF_8);
                proto_tree_add_item(sftp_tree, hf_ssh_sftp_path, tvb, offset, slen, ENC_UTF_8);
                offset += slen;
                slen = dissect_sftp_attrs(tvb, pinfo, offset, sftp_tree);
                offset += slen;
                wmem_strbuf_append_printf(title, " SSH_FXP_SETSTAT (%d) id=%u [%s]", typ, id, path);
                break;
                }
        case SSH_FXP_FSETSTAT:{
                break;
                }
        case SSH_FXP_OPENDIR:{
                proto_tree_add_item_ret_uint(sftp_tree, hf_ssh_sftp_path_len, tvb, offset, 4, ENC_BIG_ENDIAN, &slen);
                offset += 4;
                uint8_t * path = tvb_get_string_enc(pinfo->pool, tvb, offset, slen, ENC_UTF_8);
                proto_tree_add_item(sftp_tree, hf_ssh_sftp_path, tvb, offset, slen, ENC_UTF_8);
                offset += slen;
                wmem_strbuf_append_printf(title, " SSH_FXP_OPENDIR (%d) id=%u [%s]", typ, id, path);
                break;
                }
        case SSH_FXP_READDIR:{
                proto_tree_add_item_ret_uint(sftp_tree, hf_ssh_sftp_handle_len, tvb, offset, 4, ENC_BIG_ENDIAN, &slen);
                offset += 4;
                char * handle = tvb_bytes_to_str(pinfo->pool, tvb, offset, slen);
                proto_tree_add_item(sftp_tree, hf_ssh_sftp_handle, tvb, offset, slen, ENC_NA);
                offset += slen;
                wmem_strbuf_append_printf(title, " SSH_FXP_READDIR (%d) id=%u {%s}", typ, id, handle);
                break;
                }
        case SSH_FXP_REMOVE:{
                proto_tree_add_item_ret_uint(sftp_tree, hf_ssh_sftp_path_len, tvb, offset, 4, ENC_BIG_ENDIAN, &slen);
                offset += 4;
                uint8_t * path = tvb_get_string_enc(pinfo->pool, tvb, offset, slen, ENC_UTF_8);
                wmem_strbuf_append_printf(title, " SSH_FXP_REMOVE (%d) id=%u [%s]", typ, id, path);
                proto_tree_add_item(sftp_tree, hf_ssh_sftp_path, tvb, offset, slen, ENC_UTF_8);
                offset += slen;
                break;
                }
        case SSH_FXP_MKDIR:{
                break;
                }
        case SSH_FXP_RMDIR:{
                break;
                }
        case SSH_FXP_REALPATH:{
                proto_tree_add_item_ret_uint(sftp_tree, hf_ssh_sftp_path_len, tvb, offset, 4, ENC_BIG_ENDIAN, &slen);
                offset += 4;
                uint8_t * path = tvb_get_string_enc(pinfo->pool, tvb, offset, slen, ENC_UTF_8);
                wmem_strbuf_append_printf(title, " SSH_FXP_REALPATH (%d) id=%u [%s]", typ, id, path);
                proto_tree_add_item(sftp_tree, hf_ssh_sftp_path, tvb, offset, slen, ENC_UTF_8);
                offset += slen;
                break;
                }
        case SSH_FXP_STAT:{
                proto_tree_add_item_ret_uint(sftp_tree, hf_ssh_sftp_path_len, tvb, offset, 4, ENC_BIG_ENDIAN, &slen);
                offset += 4;
                uint8_t * path = tvb_get_string_enc(pinfo->pool, tvb, offset, slen, ENC_UTF_8);
                wmem_strbuf_append_printf(title, " SSH_FXP_STAT (%d) id=%u [%s]", typ, id, path);
                proto_tree_add_item(sftp_tree, hf_ssh_sftp_path, tvb, offset, slen, ENC_UTF_8);
                offset += slen;
                break;
                }
        case SSH_FXP_RENAME:{
                proto_tree_add_item_ret_uint(sftp_tree, hf_ssh_sftp_path_len, tvb, offset, 4, ENC_BIG_ENDIAN, &slen);
                offset += 4;
                uint8_t * oldpath = tvb_get_string_enc(pinfo->pool, tvb, offset, slen, ENC_UTF_8);
                proto_tree_add_item(sftp_tree, hf_ssh_sftp_path, tvb, offset, slen, ENC_UTF_8);
                offset += slen;
                proto_tree_add_item_ret_uint(sftp_tree, hf_ssh_sftp_path_len, tvb, offset, 4, ENC_BIG_ENDIAN, &slen);
                offset += 4;
                uint8_t * newpath = tvb_get_string_enc(pinfo->pool, tvb, offset, slen, ENC_UTF_8);
                proto_tree_add_item(sftp_tree, hf_ssh_sftp_path, tvb, offset, slen, ENC_UTF_8);
                offset += slen;
                wmem_strbuf_append_printf(title, " SSH_FXP_RENAME (%d) id=%u [%s] > [%s]", typ, id, oldpath, newpath);
                break;
                }
        case SSH_FXP_READLINK:{
                break;
                }
        case SSH_FXP_LINK:{
                break;
                }
        case SSH_FXP_BLOCK:{
                break;
                }
        case SSH_FXP_UNBLOCK:{
                break;
                }
        case SSH_FXP_STATUS:{
                unsigned int code;
                proto_tree_add_item_ret_uint(sftp_tree, hf_ssh_sftp_status, tvb, offset, 4, ENC_BIG_ENDIAN, &code);
                offset += 4;
                proto_tree_add_item_ret_uint(sftp_tree, hf_ssh_sftp_error_message_len, tvb, offset, 4, ENC_BIG_ENDIAN, &slen);
                offset += 4;
                uint8_t * err_msg = tvb_get_string_enc(pinfo->pool, tvb, offset, slen, ENC_UTF_8);
                proto_tree_add_item(sftp_tree, hf_ssh_sftp_error_message, tvb, offset, slen, ENC_UTF_8);
                offset += slen;
                proto_tree_add_item_ret_uint(sftp_tree, hf_ssh_lang_tag_length, tvb, offset, 4, ENC_BIG_ENDIAN, &slen);
                offset += 4;
                proto_tree_add_item(sftp_tree, hf_ssh_lang_tag, tvb, offset, slen, ENC_UTF_8);
                offset += slen;
                wmem_strbuf_append_printf(title, " SSH_FXP_STATUS (%d) id=%u code=%u [%s]", typ, id, code, err_msg);
                break;
                }
        case SSH_FXP_HANDLE:{
                proto_tree_add_item_ret_uint(sftp_tree, hf_ssh_sftp_handle_len, tvb, offset, 4, ENC_BIG_ENDIAN, &slen);
                offset += 4;
                char * handle = tvb_bytes_to_str(pinfo->pool, tvb, offset, slen);
                proto_tree_add_item(sftp_tree, hf_ssh_sftp_handle, tvb, offset, slen, ENC_NA);
                offset += slen;
                wmem_strbuf_append_printf(title, " SSH_FXP_HANDLE (%d) id=%u {%s}", typ, id, handle);
                break;
                }
        case SSH_FXP_DATA:{
                unsigned dlen;
                proto_tree_add_item_ret_uint(sftp_tree, hf_ssh_sftp_data_len, tvb, offset, 4, ENC_BIG_ENDIAN, &dlen);
                offset += 4;
                proto_tree_add_item(sftp_tree, hf_ssh_sftp_data, tvb, offset, dlen, ENC_NA);
                offset += dlen;
                wmem_strbuf_append_printf(title, " SSH_FXP_DATA (%d) id=%u len=%u", typ, id, dlen);
                break;
                }
        case SSH_FXP_NAME:{
                wmem_strbuf_append_printf(title, " SSH_FXP_NAME (%d)", typ);
                unsigned count = tvb_get_ntohl(tvb, offset) ;
                proto_tree_add_item(sftp_tree, hf_ssh_sftp_name_count, tvb, offset, 4, ENC_BIG_ENDIAN);
                offset += 4;
                unsigned cnt;
                for(cnt=0;cnt<count;cnt++){
                        proto_tree_add_item_ret_uint(sftp_tree, hf_ssh_sftp_name_fn_len, tvb, offset, 4, ENC_BIG_ENDIAN, &slen);
                        offset += 4;
                        proto_tree_add_item(sftp_tree, hf_ssh_sftp_name_fn, tvb, offset, slen, ENC_UTF_8);
                        offset += slen;
                        proto_tree_add_item_ret_uint(sftp_tree, hf_ssh_sftp_name_ln_len, tvb, offset, 4, ENC_BIG_ENDIAN, &slen);
                        offset += 4;
                        proto_tree_add_item(sftp_tree, hf_ssh_sftp_name_ln, tvb, offset, slen, ENC_UTF_8);
                        offset += slen;
                        slen = dissect_sftp_attrs(tvb, pinfo, offset, sftp_tree);
                        offset += slen;
                }
                break;
                }
        case SSH_FXP_ATTRS:{
                wmem_strbuf_append_printf(title, " SSH_FXP_ATTRS (%d) id=%d", typ, id);
                slen = dissect_sftp_attrs(tvb, pinfo, offset, sftp_tree);
                offset += slen;
                break;
                }
        case SSH_FXP_EXTENDED:{
                offset = dissect_ssh_string(sftp_tree, hf_sftp_extreq_length, hf_sftp_extreq, tvb, offset);
                break;
                }
        case SSH_FXP_EXTENDED_REPLY:{
                // limits@openssh.com is a known request with 4 uint64, but in
                // order to implement that we need to be stateful... For now,
                // rely on the expert info below to make it visible.
                break;
                }
        default:{
                wmem_strbuf_append_printf(title, " unknown (%d)", typ);
                break;
                }
        }
        proto_item_append_text(ti, ",%s", wmem_strbuf_get_str(title));
        proto_item_set_len(sftp_tree, plen+4);
        if (offset >= 4 && offset - 4 < plen) {
            // XXX if offset is smaller than 9 (length + type +
            // request-id/version), then an overflow must have happened
            // somewhere. Need expert info or DISSECTOR_ASSERT for that?
            unsigned trailing = 4 + plen - offset;
            proto_tree_add_expert_format(sftp_tree, pinfo, &ei_sftp_trailing_data,
                                         tvb, offset, trailing,
                                         "%u trailing byte%s unprocessed",
                                         trailing, plurality(trailing, " was", "s were"));
            offset = 4 + plen;
        }
        return offset;
}

static int dissect_sftp_attrs(tvbuff_t *packet_tvb, packet_info *pinfo,
        int offset, proto_item *msg_type_tree)
{
        wmem_strbuf_t *title = wmem_strbuf_new(pinfo->pool, "SFTP attributes");
        proto_item * sftp_attrs_tree = proto_tree_add_subtree(msg_type_tree, packet_tvb, offset, -1, ett_sftp_attrs, NULL, NULL);

        int offset0 = offset;
        unsigned flags = tvb_get_ntohl(packet_tvb, offset) ;
        proto_tree_add_item(sftp_attrs_tree, hf_ssh_sftp_attrs_flags, packet_tvb, offset, 4, ENC_BIG_ENDIAN);
        offset += 4;
        if(flags & SSH_FILEXFER_ATTR_SIZE){
            proto_tree_add_item(sftp_attrs_tree, hf_ssh_sftp_attrs_size, packet_tvb, offset, 8, ENC_BIG_ENDIAN);
            offset += 8;
        }
        if(flags & SSH_FILEXFER_ATTR_UIDGID){
            proto_tree_add_item(sftp_attrs_tree, hf_ssh_sftp_attrs_uid, packet_tvb, offset, 4, ENC_BIG_ENDIAN);
            offset += 4;
            proto_tree_add_item(sftp_attrs_tree, hf_ssh_sftp_attrs_gid, packet_tvb, offset, 4, ENC_BIG_ENDIAN);
            offset += 4;
        }
        if(flags & SSH_FILEXFER_ATTR_PERMISSIONS){
            proto_tree_add_item(sftp_attrs_tree, hf_ssh_sftp_attrs_permissions, packet_tvb, offset, 4, ENC_BIG_ENDIAN);
            offset += 4;
        }
        if(flags & SSH_FILEXFER_ATTR_ACMODTIME){
            proto_tree_add_item(sftp_attrs_tree, hf_ssh_sftp_attrs_atime, packet_tvb, offset, 4, ENC_TIME_SECS|ENC_BIG_ENDIAN);
            offset += 4;
            proto_tree_add_item(sftp_attrs_tree, hf_ssh_sftp_attrs_mtime, packet_tvb, offset, 4, ENC_TIME_SECS|ENC_BIG_ENDIAN);
            offset += 4;
        }
        if(flags & SSH_FILEXFER_ATTR_EXTENDED){
            unsigned ext_count, ext_len;
            proto_tree_add_item_ret_uint(sftp_attrs_tree, hf_ssh_sftp_attrs_extended_count, packet_tvb, offset, 4, ENC_BIG_ENDIAN, &ext_count);
            offset += 4;
            /* Each extended attribute is a type string and a data string, both with a 4 byte length;
             * every one takes at least 8 bytes, which bounds the loop by the data present. */
            for (unsigned i = 0; i < ext_count && tvb_reported_length_remaining(packet_tvb, offset) >= 8; i++) {
                proto_tree_add_item_ret_uint(sftp_attrs_tree, hf_ssh_sftp_attrs_extended_type_len, packet_tvb, offset, 4, ENC_BIG_ENDIAN, &ext_len);
                offset += 4;
                proto_tree_add_item(sftp_attrs_tree, hf_ssh_sftp_attrs_extended_type, packet_tvb, offset, ext_len, ENC_UTF_8);
                offset += ext_len;
                proto_tree_add_item_ret_uint(sftp_attrs_tree, hf_ssh_sftp_attrs_extended_data_len, packet_tvb, offset, 4, ENC_BIG_ENDIAN, &ext_len);
                offset += 4;
                proto_tree_add_item(sftp_attrs_tree, hf_ssh_sftp_attrs_extended_data, packet_tvb, offset, ext_len, ENC_NA);
                offset += ext_len;
            }
        }

        proto_item_set_text(sftp_attrs_tree, "%s", wmem_strbuf_get_str(title));
        proto_item_set_len(sftp_attrs_tree, offset - offset0);

        return offset - offset0;
}

void
proto_register_sftp(void)
{
    static hf_register_info hf[] = {
        { &hf_ssh_sftp_len,
          { "SFTP packet length", "sftp.packet_length",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_type,
          { "SFTP packet type", "sftp.packet_type",
            FT_UINT8, BASE_DEC, VALS(ssh2_sftp_vals), 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_version,
          { "SFTP version", "sftp.version",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_id,
          { "SFTP id", "sftp.id",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_path_len,
          { "SFTP path length", "sftp.path_len",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_path,
          { "SFTP path", "sftp.path",
            FT_STRING, BASE_NONE, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_pflags,
          { "SFTP pflags", "sftp.pflags",
            FT_UINT32, BASE_HEX, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_name_count,
          { "SFTP count", "sftp.name_count",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_name_fn_len,
          { "SFTP name file name length", "sftp.name_fn_len",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_name_fn,
          { "SFTP name file name", "sftp.name_fn",
            FT_STRING, BASE_NONE, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_name_ln_len,
          { "SFTP name long name length", "sftp.name_ln_len",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_name_ln,
          { "SFTP name long name", "sftp.name_ln",
            FT_STRING, BASE_NONE, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_attrs_flags,
          { "SFTP attributes flags", "sftp.attrs.flags",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_attrs_size,
          { "SFTP attributes file size", "sftp.attrs.size",
            FT_UINT64, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_attrs_uid,
          { "SFTP attributes uid", "sftp.attrs.uid",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_attrs_gid,
          { "SFTP attributes gid", "sftp.attrs.gid",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_attrs_permissions,
          { "SFTP attributes permissions", "sftp.attrs.permissions",
            FT_UINT32, BASE_OCT, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_attrs_atime,
          { "SFTP attributes access time", "sftp.attrs.atime",
            FT_ABSOLUTE_TIME, ABSOLUTE_TIME_LOCAL, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_attrs_mtime,
          { "SFTP attributes modification time", "sftp.attrs.mtime",
            FT_ABSOLUTE_TIME, ABSOLUTE_TIME_LOCAL, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_attrs_extended_count,
          { "SFTP attributes extended count", "sftp.attrs.extended_count",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_attrs_extended_type_len,
          { "SFTP attributes extended type length", "sftp.attrs.extended_type_len",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_attrs_extended_data_len,
          { "SFTP attributes extended data length", "sftp.attrs.extended_data_len",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_attrs_extended_type,
          { "SFTP attributes extended type", "sftp.attrs.extended_type",
            FT_STRING, BASE_NONE, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_attrs_extended_data,
          { "SFTP attributes extended data", "sftp.attrs.extended_data",
            FT_BYTES, BASE_NONE, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_offset,
          { "SFTP offset", "sftp.offset",
            FT_UINT64, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_length,
          { "SFTP length", "sftp.length",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_handle_len,
          { "SFTP handle length", "sftp.handle_len",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_handle,
          { "SFTP handle", "sftp.handle",
            FT_BYTES, BASE_NONE, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_status,
          { "SFTP error/status code", "sftp.status",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_error_message_len,
          { "SFTP error message length", "sftp.error_message_len",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_error_message,
          { "SFTP error message", "sftp.error_message",
            FT_STRING, BASE_NONE, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_data_len,
          { "SFTP data length", "sftp.data_len",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_sftp_data,
          { "SFTP data", "sftp.data",
            FT_BYTES, BASE_NONE, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_lang_tag_length,
          { "Language tag length", "sftp.lang_tag_length",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        { &hf_ssh_lang_tag,
          { "Language tag", "sftp.lang_tag",
            FT_STRING, BASE_NONE, NULL, 0x0,
            NULL, HFILL }},

        { &hf_sftp_ext,
          { "Extension", "sftp.ext",
            FT_NONE, BASE_NONE, NULL, 0x0,
            NULL, HFILL }},

        { &hf_sftp_ext_name_length,
          { "Extension name length", "sftp.ext_name_length",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        { &hf_sftp_ext_name,
          { "Extension name", "sftp.ext_name",
            FT_STRING, BASE_NONE, NULL, 0x0,
            NULL, HFILL }},

        { &hf_sftp_ext_value_length,
          { "Extension value length", "sftp.ext_value_length",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        { &hf_sftp_ext_value,
          { "Extension value", "sftp.ext_value",
            FT_STRING, BASE_NONE, NULL, 0x0,
            NULL, HFILL }},

        { &hf_sftp_extreq_length,
          { "Extended Request length", "sftp.extreq_length",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        { &hf_sftp_extreq,
          { "Extended Request", "sftp.extreq",
            FT_STRING, BASE_NONE, NULL, 0x0,
            NULL, HFILL }},

    };

    static int *ett[] = {
        &ett_sftp,
        &ett_sftp_attrs,
        &ett_sftp_extension,
    };

    static ei_register_info ei[] = {
        { &ei_sftp_trailing_data,  { "sftp.trailing_data", PI_UNDECODED, PI_WARN, "Trailing data, partially decoded", EXPFILL }},
    };

    expert_module_t *expert_sftp;

    proto_sftp = proto_register_protocol("SSH File Transfer Protocol", "SFTP", "sftp");
    proto_register_field_array(proto_sftp, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));
    expert_sftp = expert_register_protocol(proto_sftp);
    expert_register_field_array(expert_sftp, ei, array_length(ei));

    /* sftp_handle = */ register_dissector("sftp", dissect_sftp, proto_sftp);
}
