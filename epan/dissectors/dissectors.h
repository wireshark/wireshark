/* dissectors.h
 * Definitions for protocol registration
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef __DISSECTOR_REGISTER_H__
#define __DISSECTOR_REGISTER_H__

#include <stdbool.h>
#include <epan/dissectors/dissectors-groups.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

#ifndef NULL
#define NULL ((void*)0)
#endif
typedef struct _dissector_reg {
    const char *cb_name;
    void (*cb_func)(void);
    const char* filter_name;
    int group;
    bool do_register; /* whether to call the registration callback */
} dissector_reg_t;

typedef struct _dissector_reg_hf {
    const char* cb_name;
    void (*cb_func)(void);
} dissector_reg_hf_t;

typedef struct _dissector_group_info {
    int group;
    const char* filter_name;
} dissector_group_info_t;

typedef struct _group_reg {
    const char* cb_name;
    dissector_group_info_t (*cb_func)(void);
} dissector_group_t;

extern dissector_reg_t dissector_reg_proto[];
extern dissector_reg_hf_t const dissector_reg_handoff[];
extern dissector_group_t const dissector_reg_group[];

extern const unsigned long dissector_reg_proto_count;
extern const unsigned long dissector_reg_handoff_count;
extern const unsigned long dissector_reg_group_count;

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* __DISSECTOR_REGISTER_H__ */

/*
 * Editor modelines  -  https://www.wireshark.org/tools/modelines.html
 *
 * Local Variables:
 * c-basic-offset: 4
 * tab-width: 8
 * indent-tabs-mode: nil
 * End:
 *
 * vi: set shiftwidth=4 tabstop=8 expandtab:
 * :indentSize=4:tabSize=8:noTabs=true:
 */
