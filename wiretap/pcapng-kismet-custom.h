/** @file
 *
 * Support for Kismet custom pcapng blocks and options
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 2001 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef WTAP_PCAPNG_KISMET_CUSTOM_H
#define WTAP_PCAPNG_KISMET_CUSTOM_H

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/*
 * Kismet custom blocks and options.
 *
 * https://www.iana.org/assignments/enterprise-numbers/enterprise-numbers
 */
#define PEN_KISMET 55922

/*
 * Kismet GPS entry: a magic number, a version, the length of the fields,
 * the fields present, and the fields.  See pcapng-kismet-custom.c.
 */
#define KISMET_GPS_MAGIC        0x47
#define KISMET_GPS_VERSION      1
#define KISMET_GPS_HEADER_LEN   8

/* Fields present; each field is 4 octets, in the order of these bits. */
#define KISMET_GPS_FLAG_LON         0x00000002  /* longitude, fixed3_7 */
#define KISMET_GPS_FLAG_LAT         0x00000004  /* latitude, fixed3_7 */
#define KISMET_GPS_FLAG_ALT         0x00000008  /* altitude, fixed6_4 */
#define KISMET_GPS_FLAG_ALT_G       0x00000010  /* altitude above ground, fixed6_4 */
#define KISMET_GPS_FLAG_GPSTIME     0x00000020  /* GPS time, seconds */
#define KISMET_GPS_FLAG_FRACTIME    0x00000040  /* fractional GPS time, nanoseconds */
#define KISMET_GPS_FLAG_EPH         0x00000080  /* horizontal error, fixed3_6 */
#define KISMET_GPS_FLAG_EPV         0x00000100  /* vertical error, fixed3_6 */
#define KISMET_GPS_FLAG_EPT         0x00000200  /* time error, nanoseconds */
#define KISMET_GPS_FLAG_TS_HIGH     0x00000400  /* upper 32 bits of a time stamp in microseconds */
#define KISMET_GPS_FLAG_TS_LOW      0x00000800  /* lower 32 bits of a time stamp in microseconds */

#define KISMET_GPS_KNOWN_FIELDS \
    (KISMET_GPS_FLAG_LON|KISMET_GPS_FLAG_LAT|KISMET_GPS_FLAG_ALT| \
     KISMET_GPS_FLAG_ALT_G|KISMET_GPS_FLAG_GPSTIME|KISMET_GPS_FLAG_FRACTIME| \
     KISMET_GPS_FLAG_EPH|KISMET_GPS_FLAG_EPV|KISMET_GPS_FLAG_EPT| \
     KISMET_GPS_FLAG_TS_HIGH|KISMET_GPS_FLAG_TS_LOW)

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* WTAP_PCAPNG_KISMET_CUSTOM_H */
