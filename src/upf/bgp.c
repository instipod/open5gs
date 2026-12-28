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

#include "context.h"
#include "bgp.h"

#include "tun/ogs-tun.h"

#if HAVE_NETINET_IN_H
#include <netinet/in.h>
#endif

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

/* Wait for more changes, so that they are sent in one UPDATE. The UE address
 * of a session may also move to another session within this time. */
#define FLUSH_DELAY         ogs_time_from_msec(10)
/* Let the event loop handle user traffic between batches */
#define FLUSH_MAX_MSG       16
#define READ_MAX            4
#define MAX_PREFIX          1024

#define CONNECT_TIMEOUT     ogs_time_from_sec(30)
#define OPEN_TIMEOUT        ogs_time_from_sec(60)
#define MIN_BACKOFF         ogs_time_from_sec(5)
#define MAX_BACKOFF         ogs_time_from_sec(60)

#define NEIGHBOR_BIT(__n)   (1U << (__n)->index)

static upf_bgp_t self;

static void bgp_timer_expired(void *data);
static void read_cb(short when, ogs_socket_t fd, void *data);
static void write_cb(short when, ogs_socket_t fd, void *data);

upf_bgp_t *upf_bgp_self(void)
{
    return &self;
}

void upf_bgp_init(void)
{
    memset(&self, 0, sizeof(self));

    ogs_list_init(&self.route_list);
    ogs_list_init(&self.dirty_list);
    self.route_hash = ogs_hash_make();
    ogs_assert(self.route_hash);
}

/******************************************************************************
 * Timer
 */
static void set_earliest(ogs_time_t *earliest, ogs_time_t deadline)
{
    if (deadline && (!*earliest || deadline < *earliest))
        *earliest = deadline;
}

static void update_timer(void)
{
    ogs_time_t earliest = 0, now;
    int i;

    if (!self.timer)
        return;

    set_earliest(&earliest, self.flush_at);
    for (i = 0; i < self.num_of_neighbor; i++) {
        upf_bgp_neighbor_t *neighbor = self.neighbor[i];

        set_earliest(&earliest, neighbor->connect_at);
        set_earliest(&earliest, neighbor->out.hold_at);
        set_earliest(&earliest, neighbor->out.keepalive_at);
        set_earliest(&earliest, neighbor->in.hold_at);
        set_earliest(&earliest, neighbor->in.keepalive_at);
    }

    if (!earliest) {
        ogs_timer_stop(self.timer);
        return;
    }

    now = ogs_get_monotonic_time();
    ogs_timer_start(self.timer, earliest > now ? earliest - now : 1);
}

static void schedule_flush(ogs_time_t delay)
{
    ogs_time_t at = ogs_get_monotonic_time() + delay;

    if (!self.flush_at || at < self.flush_at)
        self.flush_at = at;
}

/******************************************************************************
 * Routes
 */
static int route_key(uint8_t *key, size_t size,
        const upf_bgp_prefix_t *prefix, const char *netns)
{
    size_t len = strlen(netns);

    ogs_assert(sizeof(*prefix) + len <= size);
    memcpy(key, prefix, sizeof(*prefix));
    memcpy(key + sizeof(*prefix), netns, len);

    return sizeof(*prefix) + len;
}

static const char *prefix_to_string(
        const upf_bgp_prefix_t *prefix, char *buf, size_t size)
{
    char addr[OGS_ADDRSTRLEN] = "";

    inet_ntop(prefix->family == UPF_BGP_IPV4 ? AF_INET : AF_INET6,
            prefix->addr, addr, sizeof(addr));
    ogs_snprintf(buf, size, "%s/%d", addr, prefix->len);

    return buf;
}

static void route_free_if_unused(upf_bgp_route_t *route)
{
    uint8_t key[sizeof(route->prefix) + OGS_MAX_FILEPATH_LEN];
    int keylen;

    if (route->refcount || route->advertised || route->pending)
        return;

    keylen = route_key(key, sizeof(key), &route->prefix, route->netns);
    ogs_hash_set(self.route_hash, key, keylen, NULL);
    ogs_list_remove(&self.route_list, &route->lnode);
    ogs_free(route->netns);
    ogs_free(route);
}

static void route_set_pending(upf_bgp_route_t *route, uint32_t bits)
{
    if (!bits)
        return;
    if (!route->pending)
        ogs_list_add(&self.dirty_list, &route->dirty_node);
    route->pending |= bits;
}

static void route_clear_pending(upf_bgp_route_t *route, uint32_t bits)
{
    if (!route->pending)
        return;
    route->pending &= ~bits;
    if (!route->pending)
        ogs_list_remove(&self.dirty_list, &route->dirty_node);
}

static bool route_is_for_neighbor(
        const upf_bgp_route_t *route, const upf_bgp_neighbor_t *neighbor)
{
    return neighbor->established &&
        neighbor->announce[route->prefix.family] &&
        !strcmp(neighbor->netns, route->netns);
}

/* The number of sessions has become zero or is no longer zero. */
static void route_changed(upf_bgp_route_t *route)
{
    char buf[OGS_ADDRSTRLEN + 4];
    int i;

    ogs_debug("BGP route[%s]%s%s %s",
            prefix_to_string(&route->prefix, buf, sizeof(buf)),
            route->netns[0] ? " netns:" : "", route->netns,
            route->refcount ? "added" : "removed");

    for (i = 0; i < self.num_of_neighbor; i++)
        if (route_is_for_neighbor(route, self.neighbor[i]))
            route_set_pending(route, NEIGHBOR_BIT(self.neighbor[i]));

    if (route->pending)
        schedule_flush(FLUSH_DELAY);
}

static upf_bgp_route_t *route_ref(
        const upf_bgp_prefix_t *prefix, const char *netns)
{
    uint8_t key[sizeof(*prefix) + OGS_MAX_FILEPATH_LEN];
    int keylen = route_key(key, sizeof(key), prefix, netns);
    upf_bgp_route_t *route = ogs_hash_get(self.route_hash, key, keylen);

    if (!route) {
        route = ogs_calloc(1, sizeof(*route));
        ogs_assert(route);
        route->prefix = *prefix;
        route->netns = ogs_strdup(netns);
        ogs_assert(route->netns);
        ogs_hash_set(self.route_hash, key, keylen, route);
        ogs_list_add(&self.route_list, &route->lnode);
    }

    if (route->refcount++ == 0)
        route_changed(route);

    return route;
}

static void route_unref(upf_bgp_route_t *route)
{
    ogs_assert(route->refcount > 0);
    if (--route->refcount == 0) {
        route_changed(route);
        route_free_if_unused(route);
    }
}

/* Copy the first len bits, because the prefix is compared as a whole. */
static void set_prefix(upf_bgp_prefix_t *prefix,
        uint8_t family, uint8_t len, const void *addr)
{
    memset(prefix, 0, sizeof(*prefix));
    prefix->family = family;
    prefix->len = len;
    memcpy(prefix->addr, addr, (len + 7) / 8);
    if (len % 8)
        prefix->addr[len / 8] &= 0xff << (8 - len % 8);
}

static uint8_t mask_to_len(const uint32_t *mask, uint8_t maxlen)
{
    uint8_t len = 0;

    while (len < maxlen &&
            (be32toh(mask[len / 32]) & (0x80000000U >> (len % 32))))
        len++;

    return len;
}

static int add_framed_routes(upf_bgp_route_t **route, int num,
        const upf_sess_t *sess, const ogs_ipsubnet_t *framed,
        uint8_t family, const char *netns)
{
    int i;

    if (!framed)
        return num;

    for (i = 0; i < OGS_MAX_NUM_OF_FRAMED_ROUTES_IN_PDI; i++) {
        upf_bgp_prefix_t prefix;
        uint8_t len;

        if (!framed[i].family)
            break;

        len = mask_to_len(framed[i].mask, family == UPF_BGP_IPV4 ?
                OGS_IPV4_LEN * 8 : OGS_IPV6_LEN * 8);
        if (len == 0) {
            ogs_warn("Framed default route of F-SEID[UP:0x%lx] "
                    "is not announced by BGP", (long)sess->upf_n4_seid);
            continue;
        }

        set_prefix(&prefix, family, len, framed[i].sub);
        route[num++] = route_ref(&prefix, netns);
    }

    return num;
}

static const char *ue_ip_netns(const ogs_pfcp_ue_ip_t *ue_ip)
{
    return ue_ip->subnet && ue_ip->subnet->dev ? ue_ip->subnet->dev->netns : "";
}

void upf_bgp_sess_update(upf_sess_t *sess)
{
    upf_bgp_route_t *route[2 + 2 * OGS_MAX_NUM_OF_FRAMED_ROUTES_IN_PDI];
    upf_bgp_route_t **new = NULL;
    upf_bgp_prefix_t prefix;
    int num = 0;

    ogs_assert(sess);

    if (!self.enabled)
        return;

    if (sess->ipv4) {
        set_prefix(&prefix, UPF_BGP_IPV4, OGS_IPV4_LEN * 8, sess->ipv4->addr);
        route[num++] = route_ref(&prefix, ue_ip_netns(sess->ipv4));
    }
    if (sess->ipv6) {
        set_prefix(&prefix, UPF_BGP_IPV6,
                OGS_IPV6_DEFAULT_PREFIX_LEN, sess->ipv6->addr);
        route[num++] = route_ref(&prefix, ue_ip_netns(sess->ipv6));
    }

    /* Framed routes use the subnet of the UE address, if possible the one
     * with the same address family. */
    if (sess->ipv4 || sess->ipv6) {
        num = add_framed_routes(route, num, sess,
                sess->ipv4_framed_routes, UPF_BGP_IPV4,
                ue_ip_netns(sess->ipv4 ? sess->ipv4 : sess->ipv6));
        num = add_framed_routes(route, num, sess,
                sess->ipv6_framed_routes, UPF_BGP_IPV6,
                ue_ip_netns(sess->ipv6 ? sess->ipv6 : sess->ipv4));
    }

    if (num) {
        new = ogs_calloc(num, sizeof(*new));
        ogs_assert(new);
        memcpy(new, route, num * sizeof(*new));
    }

    /* The new references are held, so routes that stay are not withdrawn. */
    upf_bgp_sess_withdraw(sess);
    sess->bgp_route = new;
    sess->num_of_bgp_route = num;

    update_timer();
}

void upf_bgp_sess_withdraw(upf_sess_t *sess)
{
    int i;

    ogs_assert(sess);

    if (!sess->bgp_route)
        return;

    for (i = 0; i < sess->num_of_bgp_route; i++)
        route_unref(sess->bgp_route[i]);
    ogs_free(sess->bgp_route);
    sess->bgp_route = NULL;
    sess->num_of_bgp_route = 0;

    update_timer();
}

/******************************************************************************
 * Neighbor
 */
static const char *neighbor_name(const upf_bgp_neighbor_t *neighbor)
{
    static char name[OGS_ADDRSTRLEN + OGS_MAX_FILEPATH_LEN + 8];
    char buf[OGS_ADDRSTRLEN];

    ogs_snprintf(name, sizeof(name), "%s%s%s",
            OGS_ADDR(&neighbor->addr, buf),
            neighbor->netns[0] ? " netns:" : "", neighbor->netns);

    return name;
}

static void schedule_connect(upf_bgp_neighbor_t *neighbor)
{
    ogs_time_t delay;

    if (neighbor->passive)
        return;

    /* Between 75% and 100%, so that both sides do not stay in step */
    delay = neighbor->backoff;
    delay -= ogs_random32() % (delay / 4);
    neighbor->connect_at = ogs_get_monotonic_time() + delay;
    neighbor->backoff = ogs_min(neighbor->backoff * 2, MAX_BACKOFF);
}

static void neighbor_up(upf_bgp_neighbor_t *neighbor, upf_bgp_conn_t *conn)
{
    upf_bgp_route_t *route = NULL;
    ogs_sockaddr_t local;
    socklen_t addrlen = sizeof(local.ss);
    int i;

    memset(&local, 0, sizeof(local));
    if (getsockname(conn->fd, &local.sa, &addrlen) != 0)
        ogs_log_message(OGS_LOG_ERROR, ogs_socket_errno,
                "getsockname() failed");

    for (i = 0; i < UPF_BGP_MAX_FAMILY; i++) {
        upf_bgp_attr_t *attr = &neighbor->attr[i];
        bool known = true;

        memset(attr, 0, sizeof(*attr));
        attr->asn = self.asn;
        attr->ibgp = neighbor->asn == self.asn;
        attr->as4 = conn->open.as4;
        if (neighbor->has_next_hop[i])
            memcpy(attr->next_hop, neighbor->next_hop[i], OGS_IPV6_LEN);
        else if (i == UPF_BGP_IPV4 && local.ogs_sa_family == AF_INET)
            memcpy(attr->next_hop, &local.sin.sin_addr, OGS_IPV4_LEN);
        else if (i == UPF_BGP_IPV6 && local.ogs_sa_family == AF_INET6)
            memcpy(attr->next_hop, &local.sin6.sin6_addr, OGS_IPV6_LEN);
        else
            known = false;

        neighbor->announce[i] = known && conn->open.family[i];
    }

    neighbor->established = conn;
    neighbor->connect_at = 0;
    neighbor->backoff = MIN_BACKOFF;

    ogs_list_for_each(&self.route_list, route)
        if (route->refcount && route_is_for_neighbor(route, neighbor))
            route_set_pending(route, NEIGHBOR_BIT(neighbor));
    schedule_flush(1);

    ogs_info("BGP neighbor[%s] established (%s, hold time %ds, "
            "IPv4:%s IPv6:%s)",
            neighbor_name(neighbor), conn->inbound ? "inbound" : "outbound",
            (int)ogs_time_sec(conn->hold_time),
            neighbor->announce[UPF_BGP_IPV4] ? "yes" : "no",
            neighbor->announce[UPF_BGP_IPV6] ? "yes" : "no");
}

static void neighbor_down(upf_bgp_neighbor_t *neighbor)
{
    upf_bgp_route_t *route = NULL, *next = NULL;

    neighbor->established = NULL;

    /* The neighbor has dropped all routes of this session. */
    ogs_list_for_each_safe(&self.route_list, next, route) {
        route->advertised &= ~NEIGHBOR_BIT(neighbor);
        route_clear_pending(route, NEIGHBOR_BIT(neighbor));
        route_free_if_unused(route);
    }
}

/******************************************************************************
 * Connection
 *
 * The functions that return bool return false if the connection was closed.
 */
static void conn_close(upf_bgp_conn_t *conn)
{
    upf_bgp_neighbor_t *neighbor = conn->neighbor;

    if (conn->state == UPF_BGP_STATE_IDLE)
        return;

    if (conn->read)
        ogs_pollset_remove(conn->read);
    if (conn->write)
        ogs_pollset_remove(conn->write);
    ogs_closesocket(conn->fd);

    conn->read = conn->write = NULL;
    conn->fd = INVALID_SOCKET;
    conn->state = UPF_BGP_STATE_IDLE;
    conn->hold_at = conn->keepalive_at = 0;
    conn->recvlen = conn->sendlen = 0;

    if (neighbor->established == conn)
        neighbor_down(neighbor);
    if (!neighbor->established && !neighbor->connect_at)
        schedule_connect(neighbor);
}

static void conn_fail(upf_bgp_conn_t *conn, const char *reason)
{
    ogs_warn("BGP neighbor[%s] %s: %s", neighbor_name(conn->neighbor),
            conn->neighbor->established == conn ?
                "session is down" : "connection failed", reason);
    conn_close(conn);
}

static bool conn_write(upf_bgp_conn_t *conn)
{
    while (conn->sendlen) {
        ssize_t n = ogs_send(
                conn->fd, conn->sendbuf, conn->sendlen, MSG_NOSIGNAL);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno == OGS_EAGAIN) {
                if (!conn->write) {
                    conn->write = ogs_pollset_add(ogs_runtime()->pollset,
                            OGS_POLLOUT, conn->fd, write_cb, conn);
                    ogs_assert(conn->write);
                }
                return true;
            }
            conn_fail(conn, strerror(errno));
            return false;
        }

        conn->sendlen -= n;
        memmove(conn->sendbuf, conn->sendbuf + n, conn->sendlen);
    }

    if (conn->write) {
        ogs_pollset_remove(conn->write);
        conn->write = NULL;
    }

    return true;
}

static bool conn_send(upf_bgp_conn_t *conn, const uint8_t *msg, int len)
{
    if (conn->sendlen + len > sizeof(conn->sendbuf)) {
        conn_fail(conn, "send buffer is full");
        return false;
    }

    memcpy(conn->sendbuf + conn->sendlen, msg, len);
    conn->sendlen += len;

    return conn_write(conn);
}

/* Send a NOTIFICATION if possible, and close the connection. */
static void conn_notify(upf_bgp_conn_t *conn,
        const upf_bgp_error_t *error, const char *reason)
{
    uint8_t msg[UPF_BGP_MAX_MSG_LEN];
    char buf[OGS_HUGE_LEN];
    int len = upf_bgp_build_notification(msg, error);

    if (conn->state >= UPF_BGP_STATE_OPENSENT &&
        conn->sendlen + len <= sizeof(conn->sendbuf)) {
        ssize_t n;

        memcpy(conn->sendbuf + conn->sendlen, msg, len);
        conn->sendlen += len;
        n = ogs_send(conn->fd, conn->sendbuf, conn->sendlen, MSG_NOSIGNAL);
        if (n != conn->sendlen)
            ogs_debug("BGP NOTIFICATION was not sent");
    }

    ogs_snprintf(buf, sizeof(buf), "%s (sent NOTIFICATION %d/%d)",
            reason, error->code, error->subcode);
    conn_fail(conn, buf);
}

static void conn_notify_code(upf_bgp_conn_t *conn,
        uint8_t code, uint8_t subcode, const char *reason)
{
    upf_bgp_error_t error;

    memset(&error, 0, sizeof(error));
    error.code = code;
    error.subcode = subcode;
    conn_notify(conn, &error, reason);
}

static bool conn_send_open(upf_bgp_conn_t *conn)
{
    upf_bgp_neighbor_t *neighbor = conn->neighbor;
    uint8_t msg[UPF_BGP_MAX_MSG_LEN];
    upf_bgp_open_t open;

    memset(&open, 0, sizeof(open));
    open.asn = self.asn;
    open.hold_time = neighbor->hold_time;
    open.router_id = self.router_id;
    open.as4 = true;
    open.route_refresh = true;

    /* Only offer what can be announced with a valid next hop */
    open.family[UPF_BGP_IPV4] = neighbor->addr.ogs_sa_family == AF_INET ||
        neighbor->has_next_hop[UPF_BGP_IPV4];
    open.family[UPF_BGP_IPV6] = neighbor->addr.ogs_sa_family == AF_INET6 ||
        neighbor->has_next_hop[UPF_BGP_IPV6];

    conn->state = UPF_BGP_STATE_OPENSENT;
    conn->hold_at = ogs_get_monotonic_time() + OPEN_TIMEOUT;

    conn->read = ogs_pollset_add(ogs_runtime()->pollset,
            OGS_POLLIN, conn->fd, read_cb, conn);
    ogs_assert(conn->read);

    return conn_send(conn, msg, upf_bgp_build_open(msg, &open));
}

static bool conn_send_keepalive(upf_bgp_conn_t *conn)
{
    uint8_t msg[UPF_BGP_MAX_MSG_LEN];

    if (conn->hold_time)
        conn->keepalive_at = ogs_get_monotonic_time() + conn->hold_time / 3;

    /* Data that is still to be sent serves the same purpose. */
    if (conn->state == UPF_BGP_STATE_ESTABLISHED && conn->sendlen)
        return true;

    return conn_send(conn, msg, upf_bgp_build_keepalive(msg));
}

static void conn_restart_hold(upf_bgp_conn_t *conn)
{
    conn->hold_at = conn->hold_time ?
        ogs_get_monotonic_time() + conn->hold_time : 0;
}

/*
 * RFC 4271 6.8: the speaker with the higher BGP Identifier keeps the
 * connection that it initiated. RFC 6286: use the ASN if they are equal.
 */
static bool local_connection_wins(const upf_bgp_conn_t *conn)
{
    uint32_t local = be32toh(self.router_id);
    uint32_t remote = be32toh(conn->open.router_id);

    if (local != remote)
        return local > remote;
    return self.asn > conn->neighbor->asn;
}

static bool resolve_collision(upf_bgp_conn_t *conn)
{
    upf_bgp_neighbor_t *neighbor = conn->neighbor;
    upf_bgp_conn_t *other = conn->inbound ? &neighbor->out : &neighbor->in;
    upf_bgp_conn_t *loser = NULL;

    if (other->state == UPF_BGP_STATE_ESTABLISHED)
        loser = conn;
    else if (other->state == UPF_BGP_STATE_OPENCONFIRM)
        loser = local_connection_wins(conn) ? &neighbor->in : &neighbor->out;
    else
        return true;

    conn_notify_code(loser, UPF_BGP_ERR_CEASE, UPF_BGP_ERR_CEASE_COLLISION,
            "connection collision");

    return loser != conn;
}

static bool handle_open(upf_bgp_conn_t *conn, const uint8_t *body, size_t len)
{
    upf_bgp_neighbor_t *neighbor = conn->neighbor;
    upf_bgp_error_t error;
    uint16_t hold_time;

    if (upf_bgp_parse_open(body, len, &conn->open, &error) != OGS_OK) {
        conn_notify(conn, &error, "invalid OPEN");
        return false;
    }
    if (conn->open.asn != neighbor->asn) {
        char buf[OGS_HUGE_LEN];

        ogs_snprintf(buf, sizeof(buf), "neighbor has ASN %u, expected %u",
                conn->open.asn, neighbor->asn);
        conn_notify_code(conn,
                UPF_BGP_ERR_OPEN, UPF_BGP_ERR_OPEN_PEER_AS, buf);
        return false;
    }
    if (neighbor->asn == self.asn && conn->open.router_id == self.router_id) {
        conn_notify_code(conn, UPF_BGP_ERR_OPEN, UPF_BGP_ERR_OPEN_ROUTER_ID,
                "neighbor has the same router ID");
        return false;
    }

    if (!resolve_collision(conn))
        return false;

    hold_time = ogs_min(neighbor->hold_time, conn->open.hold_time);
    conn->hold_time = ogs_time_from_sec(hold_time);
    conn->state = UPF_BGP_STATE_OPENCONFIRM;
    conn_restart_hold(conn);

    return conn_send_keepalive(conn);
}

static void handle_route_refresh(upf_bgp_conn_t *conn, int family)
{
    upf_bgp_neighbor_t *neighbor = conn->neighbor;
    upf_bgp_route_t *route = NULL;

    if (family == OGS_ERROR)
        return;

    /* A route without a session is still to be withdrawn. */
    ogs_list_for_each(&self.route_list, route) {
        if (route->prefix.family == family && route->refcount &&
            route_is_for_neighbor(route, neighbor)) {
            route->advertised &= ~NEIGHBOR_BIT(neighbor);
            route_set_pending(route, NEIGHBOR_BIT(neighbor));
        }
    }
    schedule_flush(1);
}

static bool unexpected_message(upf_bgp_conn_t *conn, uint8_t type)
{
    char buf[OGS_HUGE_LEN];
    uint8_t subcode =
        conn->state == UPF_BGP_STATE_OPENSENT ? UPF_BGP_ERR_FSM_OPENSENT :
        conn->state == UPF_BGP_STATE_OPENCONFIRM ?
            UPF_BGP_ERR_FSM_OPENCONFIRM : UPF_BGP_ERR_FSM_ESTABLISHED;

    ogs_snprintf(buf, sizeof(buf), "unexpected message type %d", type);
    conn_notify_code(conn, UPF_BGP_ERR_FSM, subcode, buf);

    return false;
}

static bool handle_message(upf_bgp_conn_t *conn,
        uint8_t type, const uint8_t *body, size_t len)
{
    upf_bgp_error_t error;
    char buf[OGS_HUGE_LEN];

    if (type == UPF_BGP_NOTIFICATION) {
        ogs_snprintf(buf, sizeof(buf),
                "received NOTIFICATION %d/%d", body[0], body[1]);
        conn_fail(conn, buf);
        return false;
    }

    switch (conn->state) {
    case UPF_BGP_STATE_OPENSENT:
        if (type != UPF_BGP_OPEN)
            break;
        return handle_open(conn, body, len);

    case UPF_BGP_STATE_OPENCONFIRM:
        if (type != UPF_BGP_KEEPALIVE)
            break;
        conn->state = UPF_BGP_STATE_ESTABLISHED;
        conn_restart_hold(conn);
        neighbor_up(conn->neighbor, conn);
        return true;

    case UPF_BGP_STATE_ESTABLISHED:
        if (type == UPF_BGP_OPEN)
            break;
        if (type == UPF_BGP_ROUTE_REFRESH) {
            handle_route_refresh(conn, upf_bgp_parse_route_refresh(body, len));
            return true;
        }
        if (type == UPF_BGP_UPDATE &&
            upf_bgp_check_update(body, len, &error) != OGS_OK) {
            conn_notify(conn, &error, "invalid UPDATE");
            return false;
        }
        conn_restart_hold(conn);
        return true;

    default:
        break;
    }

    return unexpected_message(conn, type);
}

static bool handle_received(upf_bgp_conn_t *conn)
{
    upf_bgp_error_t error;
    size_t offset = 0;
    uint8_t type;
    int len;

    while ((len = upf_bgp_parse_header(conn->recvbuf + offset,
                    conn->recvlen - offset, &type, &error)) > 0) {
        if (!handle_message(conn, type,
                    conn->recvbuf + offset + UPF_BGP_HEADER_LEN,
                    len - UPF_BGP_HEADER_LEN))
            return false;
        offset += len;
    }
    if (len < 0) {
        conn_notify(conn, &error, "invalid message header");
        return false;
    }

    /* Less than one message is left, so there is always room to read. */
    conn->recvlen -= offset;
    memmove(conn->recvbuf, conn->recvbuf + offset, conn->recvlen);

    return true;
}

static void conn_read(upf_bgp_conn_t *conn)
{
    int i;

    for (i = 0; i < READ_MAX; i++) {
        ssize_t n = ogs_recv(conn->fd, conn->recvbuf + conn->recvlen,
                sizeof(conn->recvbuf) - conn->recvlen, 0);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno != OGS_EAGAIN)
                conn_fail(conn, strerror(errno));
            return;
        }
        if (n == 0) {
            conn_fail(conn, "closed by the neighbor");
            return;
        }

        conn->recvlen += n;
        if (!handle_received(conn))
            return;
    }
}

static void read_cb(short when, ogs_socket_t fd, void *data)
{
    upf_bgp_conn_t *conn = data;

    ogs_assert(conn);

    /* The connection may have been closed by an earlier handler. */
    if (conn->state < UPF_BGP_STATE_OPENSENT || conn->fd != fd)
        return;

    conn_read(conn);
    update_timer();
}

static void conn_connected(upf_bgp_conn_t *conn)
{
    ogs_sockaddr_t addr;
    socklen_t addrlen = sizeof(addr.ss);
    int err = 0;
    socklen_t errlen = sizeof(err);

    if (getsockopt(conn->fd, SOL_SOCKET, SO_ERROR, (void *)&err, &errlen) != 0)
        err = errno;
    if (err) {
        conn_fail(conn, strerror(err));
        return;
    }
    if (getpeername(conn->fd, &addr.sa, &addrlen) != 0)
        return; /* Still in progress */

    if (conn->write) {
        ogs_pollset_remove(conn->write);
        conn->write = NULL;
    }
    conn_send_open(conn);
}

static void write_cb(short when, ogs_socket_t fd, void *data)
{
    upf_bgp_conn_t *conn = data;

    ogs_assert(conn);

    if (conn->state == UPF_BGP_STATE_IDLE || conn->fd != fd || !conn->write)
        return;

    if (conn->state == UPF_BGP_STATE_CONNECT)
        conn_connected(conn);
    else if (conn_write(conn) && !conn->sendlen &&
            conn->state == UPF_BGP_STATE_ESTABLISHED)
        schedule_flush(1);

    update_timer();
}

/******************************************************************************
 * Sockets
 */
static int set_ttl(ogs_socket_t fd, int family, int ttl)
{
    int rc;

    if (family == AF_INET)
        rc = setsockopt(fd, IPPROTO_IP, IP_TTL, (void *)&ttl, sizeof(ttl));
    else
        rc = setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS,
                (void *)&ttl, sizeof(ttl));
    if (rc != 0) {
        ogs_log_message(OGS_LOG_ERROR, ogs_socket_errno,
                "setsockopt(TTL) failed");
        return OGS_ERROR;
    }

    return OGS_OK;
}

/* The socket stays in the network namespace where it was created. */
static ogs_socket_t open_socket(int family, const char *netns)
{
    ogs_socket_t fd = INVALID_SOCKET;
    int saved_netns = -1, on = 1;

    if (netns[0] && ogs_tun_netns_enter(netns, &saved_netns) != OGS_OK) {
        ogs_error("Cannot enter netns[%s] for BGP", netns);
        return INVALID_SOCKET;
    }

    fd = socket(family, SOCK_STREAM, IPPROTO_TCP);
    if (fd == INVALID_SOCKET)
        ogs_log_message(OGS_LOG_ERROR, ogs_socket_errno,
                "socket() failed for BGP");

    if (netns[0] && ogs_tun_netns_leave(saved_netns) != OGS_OK) {
        /* PFCP and GTP-U must not run in the wrong namespace. */
        ogs_fatal("Cannot leave netns[%s]", netns);
        ogs_assert_if_reached();
    }

    if (fd == INVALID_SOCKET)
        return INVALID_SOCKET;

    if (family == AF_INET6 && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY,
                (void *)&on, sizeof(on)) != 0) {
        ogs_log_message(OGS_LOG_ERROR, ogs_socket_errno,
                "setsockopt(IPV6_V6ONLY) failed");
        ogs_closesocket(fd);
        return INVALID_SOCKET;
    }
    if (ogs_nonblocking(fd) != OGS_OK || ogs_closeonexec(fd) != OGS_OK) {
        ogs_closesocket(fd);
        return INVALID_SOCKET;
    }

    return fd;
}

static void neighbor_connect(upf_bgp_neighbor_t *neighbor)
{
    upf_bgp_conn_t *conn = &neighbor->out;
    int rc;

    neighbor->connect_at = 0;

    if (conn->state != UPF_BGP_STATE_IDLE)
        return;

    /* Do not cause a collision. The inbound connection is limited in time,
     * and closing it schedules the next attempt. */
    if (neighbor->in.state != UPF_BGP_STATE_IDLE)
        return;

    conn->fd = open_socket(neighbor->addr.ogs_sa_family, neighbor->netns);
    if (conn->fd == INVALID_SOCKET) {
        schedule_connect(neighbor);
        return;
    }

    conn->state = UPF_BGP_STATE_CONNECT;
    conn->hold_at = ogs_get_monotonic_time() + CONNECT_TIMEOUT;

    if (neighbor->ttl && set_ttl(conn->fd,
                neighbor->addr.ogs_sa_family, neighbor->ttl) != OGS_OK) {
        conn_fail(conn, "cannot set the TTL");
        return;
    }
    ogs_tcp_nodelay(conn->fd, true);

    if (neighbor->local_addr.ogs_sa_family &&
        bind(conn->fd, &neighbor->local_addr.sa,
            ogs_sockaddr_len(&neighbor->local_addr)) != 0) {
        conn_fail(conn, strerror(errno));
        return;
    }

    rc = connect(conn->fd,
            &neighbor->addr.sa, ogs_sockaddr_len(&neighbor->addr));
    if (rc != 0 && errno != EINPROGRESS) {
        conn_fail(conn, strerror(errno));
        return;
    }

    conn->write = ogs_pollset_add(ogs_runtime()->pollset,
            OGS_POLLOUT, conn->fd, write_cb, conn);
    ogs_assert(conn->write);
}

static void handle_accepted(
        upf_bgp_server_t *server, ogs_socket_t fd, ogs_sockaddr_t *from)
{
    upf_bgp_neighbor_t *neighbor = NULL;
    upf_bgp_conn_t *conn = NULL;
    char buf[OGS_ADDRSTRLEN];
    int i;

    for (i = 0; i < self.num_of_neighbor; i++) {
        if (ogs_sockaddr_is_equal_addr(&self.neighbor[i]->addr, from) &&
            !strcmp(self.neighbor[i]->netns, server->netns)) {
            neighbor = self.neighbor[i];
            break;
        }
    }
    if (!neighbor) {
        ogs_warn("BGP connection from unknown neighbor[%s] rejected",
                OGS_ADDR(from, buf));
        ogs_closesocket(fd);
        return;
    }
    if (neighbor->established) {
        ogs_debug("BGP neighbor[%s] is already established",
                neighbor_name(neighbor));
        ogs_closesocket(fd);
        return;
    }

    conn = &neighbor->in;
    if (conn->state != UPF_BGP_STATE_IDLE)
        conn_notify_code(conn,
                UPF_BGP_ERR_CEASE, UPF_BGP_ERR_CEASE_REJECTED,
                "replaced by a new connection");

    conn->fd = fd;
    conn->state = UPF_BGP_STATE_CONNECT;

    if (ogs_nonblocking(fd) != OGS_OK || ogs_closeonexec(fd) != OGS_OK ||
        (neighbor->ttl &&
         set_ttl(fd, neighbor->addr.ogs_sa_family, neighbor->ttl) != OGS_OK)) {
        conn_fail(conn, "cannot set socket options");
        return;
    }
    ogs_tcp_nodelay(fd, true);

    conn_send_open(conn);
}

static void accept_cb(short when, ogs_socket_t fd, void *data)
{
    upf_bgp_server_t *server = data;
    ogs_sockaddr_t from;
    socklen_t addrlen = sizeof(from.ss);
    ogs_socket_t new_fd;

    ogs_assert(server);

    memset(&from, 0, sizeof(from));
    new_fd = accept(fd, &from.sa, &addrlen);
    if (new_fd == INVALID_SOCKET) {
        if (errno != OGS_EAGAIN)
            ogs_log_message(OGS_LOG_ERROR, ogs_socket_errno,
                    "accept() failed for BGP");
        return;
    }

    handle_accepted(server, new_fd, &from);
    update_timer();
}

static int open_server(upf_bgp_server_t *server)
{
    char buf[OGS_ADDRSTRLEN];
    ogs_socket_t fd;

    fd = open_socket(server->addr.ogs_sa_family, server->netns);
    if (fd == INVALID_SOCKET)
        return OGS_ERROR;

    if (ogs_listen_reusable(fd, true) != OGS_OK ||
        bind(fd, &server->addr.sa, ogs_sockaddr_len(&server->addr)) != 0 ||
        listen(fd, UPF_BGP_MAX_NEIGHBOR) != 0) {
        int err = errno;

        ogs_log_message(OGS_LOG_ERROR, err, "BGP server [%s]:%d failed",
                OGS_ADDR(&server->addr, buf), OGS_PORT(&server->addr));
        if (err == EACCES)
            ogs_error("CAP_NET_BIND_SERVICE is required "
                    "to use a port below 1024");
        ogs_closesocket(fd);
        return OGS_ERROR;
    }

    server->fd = fd;
    server->poll = ogs_pollset_add(ogs_runtime()->pollset,
            OGS_POLLIN, fd, accept_cb, server);
    ogs_assert(server->poll);

    ogs_info("BGP server [%s]:%d%s%s",
            OGS_ADDR(&server->addr, buf), OGS_PORT(&server->addr),
            server->netns[0] ? " netns:" : "", server->netns);

    return OGS_OK;
}

/******************************************************************************
 * UPDATE
 */

/* Send the next UPDATE. Returns false if there is nothing left to do. */
static bool send_update(upf_bgp_neighbor_t *neighbor)
{
    static upf_bgp_route_t *route[MAX_PREFIX];
    static upf_bgp_prefix_t prefix[MAX_PREFIX];
    const uint32_t bit = NEIGHBOR_BIT(neighbor);
    uint8_t msg[UPF_BGP_MAX_MSG_LEN];
    upf_bgp_route_t *this = NULL, *next = NULL;
    int i, len, num = 0, used = 0;
    bool withdraw = false;

    ogs_list_for_each_entry_safe(
            &self.dirty_list, next, this, dirty_node) {
        bool announced = this->advertised & bit;

        if (!(this->pending & bit))
            continue;

        /* It has changed back in the meantime. */
        if (announced == (this->refcount > 0)) {
            route_clear_pending(this, bit);
            route_free_if_unused(this);
            continue;
        }

        /* One message only has one family, and announces or withdraws. */
        if (num == 0)
            withdraw = announced;
        else if (withdraw != announced ||
                prefix[0].family != this->prefix.family)
            continue;

        route[num] = this;
        prefix[num] = this->prefix;
        if (++num == MAX_PREFIX)
            break;
    }

    if (num == 0)
        return false;

    len = upf_bgp_build_update(msg,
            withdraw ? NULL : &neighbor->attr[prefix[0].family],
            prefix, num, &used);
    ogs_assert(used > 0);

    for (i = 0; i < used; i++) {
        if (withdraw)
            route[i]->advertised &= ~bit;
        else
            route[i]->advertised |= bit;
        route_clear_pending(route[i], bit);
        route_free_if_unused(route[i]);
    }

    ogs_debug("BGP neighbor[%s] %s %d prefixes", neighbor_name(neighbor),
            withdraw ? "withdraw" : "announce", used);

    return conn_send(neighbor->established, msg, len);
}

static void flush(void)
{
    int i, j;

    self.flush_at = 0;

    for (i = 0; i < self.num_of_neighbor; i++) {
        upf_bgp_neighbor_t *neighbor = self.neighbor[i];

        /* With data left to be sent, write_cb() continues later. */
        for (j = 0; neighbor->established &&
                neighbor->established->sendlen == 0; j++) {
            if (j == FLUSH_MAX_MSG) {
                schedule_flush(1);
                break;
            }
            if (!send_update(neighbor))
                break;
        }
    }
}

static void conn_check_deadline(upf_bgp_conn_t *conn, ogs_time_t now)
{
    if (conn->hold_at && conn->hold_at <= now) {
        if (conn->state == UPF_BGP_STATE_CONNECT)
            conn_fail(conn, "timeout");
        else
            conn_notify_code(conn,
                    UPF_BGP_ERR_HOLD_TIMER, 0, "hold timer expired");
        return;
    }
    if (conn->keepalive_at && conn->keepalive_at <= now)
        conn_send_keepalive(conn);
}

static void bgp_timer_expired(void *data)
{
    ogs_time_t now = ogs_get_monotonic_time();
    int i;

    for (i = 0; i < self.num_of_neighbor; i++) {
        upf_bgp_neighbor_t *neighbor = self.neighbor[i];

        conn_check_deadline(&neighbor->out, now);
        conn_check_deadline(&neighbor->in, now);
        if (neighbor->connect_at && neighbor->connect_at <= now)
            neighbor_connect(neighbor);
    }

    if (self.flush_at && self.flush_at <= now)
        flush();

    update_timer();
}

/******************************************************************************
 * Open and close
 */
static void warn_if_not_announced(const ogs_pfcp_subnet_t *subnet)
{
    int family = subnet->family == AF_INET ? UPF_BGP_IPV4 : UPF_BGP_IPV6;
    const char *netns = subnet->dev ? subnet->dev->netns : "";
    char buf[OGS_ADDRSTRLEN];
    int i;

    inet_ntop(subnet->family, subnet->sub.sub, buf, sizeof(buf));

    for (i = 0; i < self.num_of_neighbor; i++)
        if (!strcmp(self.neighbor[i]->netns, netns))
            break;
    if (i == self.num_of_neighbor)
        ogs_warn("No BGP neighbor for subnet[%s/%d]%s%s", buf,
                subnet->prefixlen, netns[0] ? " netns:" : "", netns);

    for (i = 0; i < self.num_of_neighbor; i++) {
        upf_bgp_neighbor_t *neighbor = self.neighbor[i];

        if (!strcmp(neighbor->netns, netns) &&
            neighbor->addr.ogs_sa_family != subnet->family &&
            !neighbor->has_next_hop[family])
            ogs_warn("Subnet[%s/%d] is not announced to BGP neighbor[%s]: "
                    "no %s address in `next_hop`",
                    buf, subnet->prefixlen, neighbor_name(neighbor),
                    family == UPF_BGP_IPV4 ? "IPv4" : "IPv6");
    }
}

int upf_bgp_open(void)
{
    ogs_pfcp_subnet_t *subnet = NULL;
    int i;

    if (!self.enabled)
        return OGS_OK;

    ogs_list_for_each(&ogs_pfcp_self()->subnet_list, subnet)
        warn_if_not_announced(subnet);

    self.timer = ogs_timer_add(
            ogs_runtime()->timer_mgr, bgp_timer_expired, NULL);
    ogs_assert(self.timer);

    for (i = 0; i < self.num_of_server; i++)
        if (open_server(&self.server[i]) != OGS_OK)
            return OGS_ERROR;

    for (i = 0; i < self.num_of_neighbor; i++)
        if (!self.neighbor[i]->passive)
            self.neighbor[i]->connect_at = ogs_get_monotonic_time();

    update_timer();

    return OGS_OK;
}

void upf_bgp_close(void)
{
    int i;

    for (i = 0; i < self.num_of_server; i++) {
        upf_bgp_server_t *server = &self.server[i];

        if (server->poll)
            ogs_pollset_remove(server->poll);
        if (server->fd != INVALID_SOCKET)
            ogs_closesocket(server->fd);
        server->poll = NULL;
        server->fd = INVALID_SOCKET;
    }

    for (i = 0; i < self.num_of_neighbor; i++) {
        upf_bgp_conn_t *conn[] =
            { &self.neighbor[i]->out, &self.neighbor[i]->in };
        int j;

        for (j = 0; j < OGS_ARRAY_SIZE(conn); j++)
            if (conn[j]->state != UPF_BGP_STATE_IDLE)
                conn_notify_code(conn[j],
                        UPF_BGP_ERR_CEASE, UPF_BGP_ERR_CEASE_SHUTDOWN,
                        "UPF is shutting down");
        self.neighbor[i]->connect_at = 0;
    }

    if (self.timer)
        ogs_timer_delete(self.timer);
    self.timer = NULL;
    self.flush_at = 0;
}

void upf_bgp_final(void)
{
    int i;

    upf_bgp_close();

    /* The sessions have been removed, and with them the routes. */
    ogs_assert(ogs_list_first(&self.route_list) == NULL);
    ogs_hash_destroy(self.route_hash);

    for (i = 0; i < self.num_of_neighbor; i++) {
        ogs_free(self.neighbor[i]->netns);
        ogs_free(self.neighbor[i]);
    }
    for (i = 0; i < self.num_of_server; i++)
        ogs_free(self.server[i].netns);

    memset(&self, 0, sizeof(self));
}

/******************************************************************************
 * Configuration
 */
static int parse_uint(ogs_yaml_iter_t *iter, const char *key,
        uint32_t min, uint32_t max, uint32_t *value)
{
    const char *v = ogs_yaml_iter_value(iter);
    unsigned long long n;

    if (!v)
        return OGS_ERROR;

    /* 10 digits are enough for 32 bits */
    if (!v[0] || strlen(v) > 10 || strspn(v, "0123456789") != strlen(v) ||
        (n = strtoull(v, NULL, 10)) < min || n > max) {
        ogs_error("Invalid upf.bgp.%s [%s]: expected %u-%u", key, v, min, max);
        return OGS_ERROR;
    }

    *value = n;
    return OGS_OK;
}

static int parse_asn(ogs_yaml_iter_t *iter, const char *key, uint32_t *asn)
{
    if (parse_uint(iter, key, 1, UINT32_MAX, asn) != OGS_OK)
        return OGS_ERROR;
    if (*asn == UPF_BGP_AS_TRANS) {
        ogs_error("Invalid upf.bgp.%s [%u]: reserved ASN", key, *asn);
        return OGS_ERROR;
    }

    return OGS_OK;
}

/* Hostnames are not allowed, as they would block the event loop. */
static int parse_addr(ogs_yaml_iter_t *iter, const char *key,
        bool allow_any, ogs_sockaddr_t *addr)
{
    const char *v = ogs_yaml_iter_value(iter);
    bool any = false, valid = false;

    if (!v)
        return OGS_ERROR;

    memset(addr, 0, sizeof(*addr));
    if (inet_pton(AF_INET, v, &addr->sin.sin_addr) == 1) {
        uint32_t ip = be32toh(addr->sin.sin_addr.s_addr);

        addr->ogs_sa_family = AF_INET;
        any = ip == 0;
        valid = ip < 0xe0000000; /* Multicast and reserved */
    } else if (inet_pton(AF_INET6, v, &addr->sin6.sin6_addr) == 1) {
        const struct in6_addr *ip = &addr->sin6.sin6_addr;

        addr->ogs_sa_family = AF_INET6;
        any = IN6_IS_ADDR_UNSPECIFIED(ip);
        valid = !IN6_IS_ADDR_MULTICAST(ip) && !IN6_IS_ADDR_LINKLOCAL(ip) &&
            !IN6_IS_ADDR_V4MAPPED(ip);
    }

    if (!valid || (any && !allow_any)) {
        ogs_error("Invalid upf.bgp.%s [%s]: expected an IP address "
                "that is not link-local", key, v);
        return OGS_ERROR;
    }

    return OGS_OK;
}

static int parse_netns(ogs_yaml_iter_t *iter, const char *key, char **netns)
{
    const char *v = ogs_yaml_iter_value(iter);

    if (!v || !v[0] || strlen(v) >= OGS_MAX_FILEPATH_LEN) {
        ogs_error("Invalid upf.bgp.%s", key);
        return OGS_ERROR;
    }

    ogs_free(*netns);
    *netns = ogs_strdup(v);
    ogs_assert(*netns);

    return OGS_OK;
}

static void set_port(ogs_sockaddr_t *addr, uint32_t port)
{
    if (addr->ogs_sa_family == AF_INET)
        addr->sin.sin_port = htobe16(port);
    else
        addr->sin6.sin6_port = htobe16(port);
}

static int parse_server(ogs_yaml_iter_t *iter)
{
    upf_bgp_server_t *server = NULL;
    uint32_t port = UPF_BGP_PORT;

    if (self.num_of_server == OGS_ARRAY_SIZE(self.server)) {
        ogs_error("Too many entries in upf.bgp.server");
        return OGS_ERROR;
    }

    /* From here on, it is freed by upf_bgp_final() */
    server = &self.server[self.num_of_server++];
    server->fd = INVALID_SOCKET;
    server->netns = ogs_strdup("");
    ogs_assert(server->netns);

    while (ogs_yaml_iter_next(iter)) {
        const char *key = ogs_yaml_iter_key(iter);
        int rv = OGS_OK;

        if (!key)
            return OGS_ERROR;
        if (!strcmp(key, "address"))
            rv = parse_addr(iter, "server.address", true, &server->addr);
        else if (!strcmp(key, "port"))
            rv = parse_uint(iter, "server.port", 1, 65535, &port);
        else if (!strcmp(key, "netns"))
            rv = parse_netns(iter, "server.netns", &server->netns);
        else
            ogs_warn("unknown key `%s`", key);
        if (rv != OGS_OK)
            return rv;
    }

    if (!server->addr.ogs_sa_family) {
        ogs_error("No upf.bgp.server.address");
        return OGS_ERROR;
    }
    set_port(&server->addr, port);

    return OGS_OK;
}

static int parse_next_hop(ogs_yaml_iter_t *parent, upf_bgp_neighbor_t *neighbor)
{
    ogs_yaml_iter_t iter;

    if (ogs_yaml_iter_recurse_values(parent, &iter) != OGS_OK)
        return OGS_ERROR;

    do {
        ogs_sockaddr_t addr;
        int family;

        if (ogs_yaml_iter_type(&iter) == YAML_SEQUENCE_NODE &&
            !ogs_yaml_iter_next(&iter))
            break;

        if (parse_addr(&iter, "neighbor.next_hop", false, &addr) != OGS_OK)
            return OGS_ERROR;

        family = addr.ogs_sa_family == AF_INET ? UPF_BGP_IPV4 : UPF_BGP_IPV6;
        if (neighbor->has_next_hop[family]) {
            ogs_error("More than one upf.bgp.neighbor.next_hop "
                    "of the same address family");
            return OGS_ERROR;
        }
        neighbor->has_next_hop[family] = true;
        if (family == UPF_BGP_IPV4)
            memcpy(neighbor->next_hop[family],
                    &addr.sin.sin_addr, OGS_IPV4_LEN);
        else
            memcpy(neighbor->next_hop[family],
                    &addr.sin6.sin6_addr, OGS_IPV6_LEN);
    } while (ogs_yaml_iter_type(&iter) == YAML_SEQUENCE_NODE);

    return OGS_OK;
}

static int parse_neighbor(ogs_yaml_iter_t *iter)
{
    upf_bgp_neighbor_t *neighbor = NULL;
    uint32_t port = UPF_BGP_PORT;
    uint32_t hold_time = UPF_BGP_DEFAULT_HOLD_TIME;
    uint32_t multihop = 0;

    if (self.num_of_neighbor == OGS_ARRAY_SIZE(self.neighbor)) {
        ogs_error("Too many entries in upf.bgp.neighbor");
        return OGS_ERROR;
    }

    /* From here on, it is freed by upf_bgp_final() */
    neighbor = ogs_calloc(1, sizeof(*neighbor));
    ogs_assert(neighbor);
    neighbor->index = self.num_of_neighbor;
    self.neighbor[self.num_of_neighbor++] = neighbor;

    neighbor->backoff = MIN_BACKOFF;
    neighbor->out.neighbor = neighbor->in.neighbor = neighbor;
    neighbor->out.fd = neighbor->in.fd = INVALID_SOCKET;
    neighbor->in.inbound = true;
    neighbor->netns = ogs_strdup("");
    ogs_assert(neighbor->netns);

    while (ogs_yaml_iter_next(iter)) {
        const char *key = ogs_yaml_iter_key(iter);
        int rv = OGS_OK;

        if (!key)
            return OGS_ERROR;
        if (!strcmp(key, "address")) {
            rv = parse_addr(iter, "neighbor.address", false, &neighbor->addr);
        } else if (!strcmp(key, "asn")) {
            rv = parse_asn(iter, "neighbor.asn", &neighbor->asn);
        } else if (!strcmp(key, "port")) {
            rv = parse_uint(iter, "neighbor.port", 1, 65535, &port);
        } else if (!strcmp(key, "local_address")) {
            rv = parse_addr(iter, "neighbor.local_address",
                    false, &neighbor->local_addr);
        } else if (!strcmp(key, "netns")) {
            rv = parse_netns(iter, "neighbor.netns", &neighbor->netns);
        } else if (!strcmp(key, "ebgp_multihop")) {
            rv = parse_uint(iter, "neighbor.ebgp_multihop", 1, 255, &multihop);
        } else if (!strcmp(key, "passive")) {
            int passive = ogs_yaml_iter_bool(iter);
            if (passive == OGS_ERROR)
                rv = OGS_ERROR;
            else
                neighbor->passive = passive;
        } else if (!strcmp(key, "hold_time")) {
            rv = parse_uint(iter, "neighbor.hold_time", 0, 65535, &hold_time);
        } else if (!strcmp(key, "next_hop")) {
            rv = parse_next_hop(iter, neighbor);
        } else
            ogs_warn("unknown key `%s`", key);
        if (rv != OGS_OK)
            return rv;
    }

    if (!neighbor->addr.ogs_sa_family) {
        ogs_error("No upf.bgp.neighbor.address");
        return OGS_ERROR;
    }
    if (!neighbor->asn) {
        ogs_error("No upf.bgp.neighbor.asn for neighbor[%s]",
                neighbor_name(neighbor));
        return OGS_ERROR;
    }
    if (neighbor->local_addr.ogs_sa_family &&
        neighbor->local_addr.ogs_sa_family != neighbor->addr.ogs_sa_family) {
        ogs_error("upf.bgp.neighbor.local_address of neighbor[%s] "
                "has another address family", neighbor_name(neighbor));
        return OGS_ERROR;
    }
    if (hold_time == 1 || hold_time == 2) {
        ogs_error("Invalid upf.bgp.neighbor.hold_time [%u]: "
                "expected 0 or at least 3", hold_time);
        return OGS_ERROR;
    }

    set_port(&neighbor->addr, port);
    neighbor->hold_time = hold_time;
    neighbor->ttl = multihop; /* Completed in validate_config() */

    return OGS_OK;
}

static int parse_list(ogs_yaml_iter_t *parent, const char *key,
        int (*parse)(ogs_yaml_iter_t *iter))
{
    ogs_yaml_iter_t array, iter;

    ogs_yaml_iter_recurse(parent, &array);

    /* A single entry does not have to be in a list. */
    if (ogs_yaml_iter_type(&array) == YAML_MAPPING_NODE)
        return parse(&array);

    if (ogs_yaml_iter_require_type(&array, key, YAML_SEQUENCE_NODE) != OGS_OK)
        return OGS_ERROR;

    while (ogs_yaml_iter_next(&array)) {
        ogs_yaml_iter_recurse(&array, &iter);
        if (ogs_yaml_iter_require_type(
                    &iter, key, YAML_MAPPING_NODE) != OGS_OK ||
            parse(&iter) != OGS_OK)
            return OGS_ERROR;
    }

    return OGS_OK;
}

static bool has_server(const upf_bgp_neighbor_t *neighbor)
{
    int i;

    for (i = 0; i < self.num_of_server; i++)
        if (self.server[i].addr.ogs_sa_family ==
                neighbor->addr.ogs_sa_family &&
            !strcmp(self.server[i].netns, neighbor->netns))
            return true;

    return false;
}

static int validate_config(void)
{
    int i, j;

    if (!self.asn) {
        ogs_error("No upf.bgp.asn");
        return OGS_ERROR;
    }
    if (!self.router_id) {
        ogs_error("No upf.bgp.router_id");
        return OGS_ERROR;
    }
    if (!self.num_of_neighbor) {
        ogs_error("No upf.bgp.neighbor");
        return OGS_ERROR;
    }

    for (i = 0; i < self.num_of_neighbor; i++) {
        upf_bgp_neighbor_t *neighbor = self.neighbor[i];

        for (j = 0; j < i; j++) {
            if (ogs_sockaddr_is_equal_addr(
                        &neighbor->addr, &self.neighbor[j]->addr) &&
                !strcmp(neighbor->netns, self.neighbor[j]->netns)) {
                ogs_error("Duplicate upf.bgp.neighbor[%s]",
                        neighbor_name(neighbor));
                return OGS_ERROR;
            }
        }

        if (neighbor->passive && !has_server(neighbor)) {
            ogs_error("Passive upf.bgp.neighbor[%s] requires a upf.bgp.server "
                    "with the same address family and netns",
                    neighbor_name(neighbor));
            return OGS_ERROR;
        }

        if (neighbor->asn == self.asn) {
            if (neighbor->ttl)
                ogs_warn("`ebgp_multihop` is ignored for iBGP neighbor[%s]",
                        neighbor_name(neighbor));
            neighbor->ttl = 0; /* System default */
        } else if (!neighbor->ttl) {
            neighbor->ttl = 1;
        }
    }

    return OGS_OK;
}

int upf_bgp_parse_config(ogs_yaml_iter_t *parent)
{
    ogs_yaml_iter_t iter;
    ogs_sockaddr_t addr;

    ogs_assert(parent);

    ogs_yaml_iter_recurse(parent, &iter);
    if (ogs_yaml_iter_require_type(
                &iter, "upf.bgp", YAML_MAPPING_NODE) != OGS_OK)
        return OGS_ERROR;

    while (ogs_yaml_iter_next(&iter)) {
        const char *key = ogs_yaml_iter_key(&iter);
        int rv = OGS_OK;

        if (!key)
            return OGS_ERROR;
        if (!strcmp(key, "asn")) {
            rv = parse_asn(&iter, "asn", &self.asn);
        } else if (!strcmp(key, "router_id")) {
            rv = parse_addr(&iter, "router_id", false, &addr);
            if (rv == OGS_OK && addr.ogs_sa_family != AF_INET) {
                ogs_error("Invalid upf.bgp.router_id: expected IPv4 format");
                rv = OGS_ERROR;
            }
            if (rv == OGS_OK)
                self.router_id = addr.sin.sin_addr.s_addr;
        } else if (!strcmp(key, "server")) {
            rv = parse_list(&iter, "upf.bgp.server", parse_server);
        } else if (!strcmp(key, "neighbor")) {
            rv = parse_list(&iter, "upf.bgp.neighbor", parse_neighbor);
        } else
            ogs_warn("unknown key `%s`", key);
        if (rv != OGS_OK)
            return rv;
    }

    if (validate_config() != OGS_OK)
        return OGS_ERROR;

    self.enabled = true;

    return OGS_OK;
}
