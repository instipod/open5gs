/*
 * Copyright (C) 2026 by Sukchan Lee <acetcom@gmail.com>
 *
 * This file is part of Open5GS.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#ifndef UPF_BGP_MSG_H
#define UPF_BGP_MSG_H

#include "ogs-proto.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * BGP-4 messages (RFC 4271), limited to what an announce-only speaker needs.
 * These functions only read and write buffers. They keep no state.
 */
#define UPF_BGP_PORT                    179
#define UPF_BGP_VERSION                 4
#define UPF_BGP_HEADER_LEN              19
#define UPF_BGP_MAX_MSG_LEN             4096
#define UPF_BGP_AS_TRANS                23456       /* RFC 6793 */
#define UPF_BGP_LOCAL_PREF              100

#define UPF_BGP_OPEN                    1
#define UPF_BGP_UPDATE                  2
#define UPF_BGP_NOTIFICATION            3
#define UPF_BGP_KEEPALIVE               4
#define UPF_BGP_ROUTE_REFRESH           5           /* RFC 2918 */

/* NOTIFICATION error codes and the subcodes used here */
#define UPF_BGP_ERR_HEADER              1
#define UPF_BGP_ERR_HEADER_NOT_SYNC         1
#define UPF_BGP_ERR_HEADER_LENGTH           2
#define UPF_BGP_ERR_HEADER_TYPE             3
#define UPF_BGP_ERR_OPEN                2
#define UPF_BGP_ERR_OPEN_VERSION            1
#define UPF_BGP_ERR_OPEN_PEER_AS            2
#define UPF_BGP_ERR_OPEN_ROUTER_ID          3
#define UPF_BGP_ERR_OPEN_PARAMETER          4
#define UPF_BGP_ERR_OPEN_HOLD_TIME          6
#define UPF_BGP_ERR_UPDATE              3
#define UPF_BGP_ERR_UPDATE_ATTR_LIST        1
#define UPF_BGP_ERR_HOLD_TIMER          4
#define UPF_BGP_ERR_FSM                 5           /* RFC 6608 */
#define UPF_BGP_ERR_FSM_OPENSENT            1
#define UPF_BGP_ERR_FSM_OPENCONFIRM         2
#define UPF_BGP_ERR_FSM_ESTABLISHED         3
#define UPF_BGP_ERR_CEASE               6           /* RFC 4486 */
#define UPF_BGP_ERR_CEASE_SHUTDOWN          2
#define UPF_BGP_ERR_CEASE_REJECTED          5
#define UPF_BGP_ERR_CEASE_COLLISION         7

/* Address families, also used as an index */
#define UPF_BGP_IPV4                    0
#define UPF_BGP_IPV6                    1
#define UPF_BGP_MAX_FAMILY              2

/* The content of a NOTIFICATION */
typedef struct upf_bgp_error_s {
    uint8_t code;
    uint8_t subcode;
    uint8_t data[2];
    int data_len;
} upf_bgp_error_t;

typedef struct upf_bgp_open_s {
    uint32_t asn;
    uint16_t hold_time;
    uint32_t router_id;                 /* Network byte order */

    bool multiprotocol;                 /* Any address family was listed */
    bool family[UPF_BGP_MAX_FAMILY];
    bool as4;                           /* asn is from the capability */
    bool route_refresh;
} upf_bgp_open_t;

typedef struct upf_bgp_prefix_s {
    uint8_t family;
    uint8_t len;                        /* In bits */
    uint8_t addr[OGS_IPV6_LEN];         /* Unused bits are zero */
} upf_bgp_prefix_t;

typedef struct upf_bgp_attr_s {
    uint32_t asn;
    bool ibgp;
    bool as4;                           /* Peer supports 4-byte ASNs */
    uint8_t next_hop[OGS_IPV6_LEN];
} upf_bgp_attr_t;

/* The build functions return the message length.
 * The buffer must have room for UPF_BGP_MAX_MSG_LEN bytes. */
int upf_bgp_build_open(uint8_t *buf, const upf_bgp_open_t *open);
int upf_bgp_build_keepalive(uint8_t *buf);
int upf_bgp_build_notification(uint8_t *buf, const upf_bgp_error_t *error);

/*
 * Announce or withdraw (attr == NULL) prefixes. All prefixes must have the
 * same family. The number of prefixes that fit is stored in *used.
 */
int upf_bgp_build_update(uint8_t *buf, const upf_bgp_attr_t *attr,
        const upf_bgp_prefix_t *prefix, int num_of_prefix, int *used);

/*
 * Check the header of the message at buf. Returns the message length,
 * 0 if more data is needed, or OGS_ERROR with *error filled in.
 */
int upf_bgp_parse_header(const uint8_t *buf, size_t len,
        uint8_t *type, upf_bgp_error_t *error);

/* body and len exclude the header, which must have been checked before. */
int upf_bgp_parse_open(const uint8_t *body, size_t len,
        upf_bgp_open_t *open, upf_bgp_error_t *error);
int upf_bgp_check_update(const uint8_t *body, size_t len,
        upf_bgp_error_t *error);
/* Returns the family, or OGS_ERROR if it is not IPv4/IPv6 unicast. */
int upf_bgp_parse_route_refresh(const uint8_t *body, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* UPF_BGP_MSG_H */
