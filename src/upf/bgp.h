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

#ifndef UPF_BGP_H
#define UPF_BGP_H

#include "ogs-pfcp.h"
#include "bgp-msg.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Announce-only BGP speaker.
 *
 * The UE addresses and framed routes of the sessions are announced to the
 * configured neighbors. Routes received from the neighbors are ignored.
 *
 * Everything runs in the event loop of the UPF. There is a single timer.
 * Its handler looks for deadlines that have passed, so that a late or
 * spurious expiry is harmless.
 */
typedef struct upf_sess_s upf_sess_t;

/* One bit per neighbor in upf_bgp_route_t */
#define UPF_BGP_MAX_NEIGHBOR            16

#define UPF_BGP_DEFAULT_HOLD_TIME       90

typedef enum {
    UPF_BGP_STATE_IDLE = 0,
    UPF_BGP_STATE_CONNECT,
    UPF_BGP_STATE_OPENSENT,
    UPF_BGP_STATE_OPENCONFIRM,
    UPF_BGP_STATE_ESTABLISHED,
} upf_bgp_state_e;

typedef struct upf_bgp_neighbor_s upf_bgp_neighbor_t;

typedef struct upf_bgp_conn_s {
    upf_bgp_neighbor_t *neighbor;
    bool inbound;

    upf_bgp_state_e state;
    ogs_socket_t fd;
    ogs_poll_t *read;
    ogs_poll_t *write;                  /* Only while waiting to send */

    /* Monotonic time. 0 : Not running */
    ogs_time_t hold_at;                 /* Also limits the connection setup */
    ogs_time_t keepalive_at;

    ogs_time_t hold_time;               /* Negotiated */
    upf_bgp_open_t open;                /* Received */

    uint8_t recvbuf[UPF_BGP_MAX_MSG_LEN * 4];
    size_t recvlen;
    uint8_t sendbuf[UPF_BGP_MAX_MSG_LEN * 2];
    size_t sendlen;
} upf_bgp_conn_t;

struct upf_bgp_neighbor_s {
    int index;

    /* Configuration */
    ogs_sockaddr_t addr;
    ogs_sockaddr_t local_addr;          /* ogs_sa_family 0 : Any */
    char *netns;                        /* Empty : Current netns */
    uint32_t asn;
    int ttl;
    bool passive;
    uint16_t hold_time;                 /* Seconds */
    bool has_next_hop[UPF_BGP_MAX_FAMILY];
    uint8_t next_hop[UPF_BGP_MAX_FAMILY][OGS_IPV6_LEN];

    upf_bgp_conn_t out;
    upf_bgp_conn_t in;

    ogs_time_t connect_at;
    ogs_time_t backoff;

    /* The connection in use, while the session is established */
    upf_bgp_conn_t *established;
    bool announce[UPF_BGP_MAX_FAMILY];
    upf_bgp_attr_t attr[UPF_BGP_MAX_FAMILY];
};

typedef struct upf_bgp_server_s {
    ogs_sockaddr_t addr;
    char *netns;                        /* Empty : Current netns */
    ogs_socket_t fd;
    ogs_poll_t *poll;
} upf_bgp_server_t;

typedef struct upf_bgp_route_s {
    ogs_lnode_t lnode;                  /* bgp.route_list */
    ogs_lnode_t dirty_node;             /* bgp.dirty_list, if pending != 0 */

    upf_bgp_prefix_t prefix;
    char *netns;

    /* Number of sessions. The route is withdrawn when it becomes 0. */
    int refcount;

    uint32_t advertised;                /* Neighbors that have the route */
    uint32_t pending;                   /* Neighbors to be checked */
} upf_bgp_route_t;

typedef struct upf_bgp_s {
    bool enabled;

    uint32_t asn;
    uint32_t router_id;                 /* Network byte order */

    upf_bgp_neighbor_t *neighbor[UPF_BGP_MAX_NEIGHBOR];
    int num_of_neighbor;
    upf_bgp_server_t server[UPF_BGP_MAX_NEIGHBOR];
    int num_of_server;

    ogs_timer_t *timer;
    ogs_time_t flush_at;

    ogs_hash_t *route_hash;
    ogs_list_t route_list;
    ogs_list_t dirty_list;
} upf_bgp_t;

void upf_bgp_init(void);
void upf_bgp_final(void);
upf_bgp_t *upf_bgp_self(void);

/* parent is positioned at the `bgp` key. */
int upf_bgp_parse_config(ogs_yaml_iter_t *parent);

int upf_bgp_open(void);
void upf_bgp_close(void);

/* Announce the current UE addresses and framed routes of the session,
 * and withdraw those that it no longer has. */
void upf_bgp_sess_update(upf_sess_t *sess);
void upf_bgp_sess_withdraw(upf_sess_t *sess);

#ifdef __cplusplus
}
#endif

#endif /* UPF_BGP_H */
