/*
 * Copyright (C) 2019 by Sukchan Lee <acetcom@gmail.com>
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

#include "ogs-tun.h"

#undef OGS_LOG_DOMAIN
#define OGS_LOG_DOMAIN __ogs_sock_domain

int ogs_tun_netns_probe(const char *netns, ogs_list_t *list, ogs_list_t *list6,
        const char *dev, uint16_t port, ogs_sockopt_t *option)
{
    int rv, saved_netns = -1;

    if (netns && ogs_tun_netns_enter(netns, &saved_netns) != OGS_OK) {
        ogs_error("Cannot enter netns[%s] for dev[%s]", netns, dev);
        return OGS_ERROR;
    }

    rv = ogs_socknode_probe(list, list6, dev, port, option);

    if (netns && ogs_tun_netns_leave(saved_netns) != OGS_OK) {
        ogs_error("Cannot leave netns[%s] for dev[%s]", netns, dev);
        return OGS_ERROR;
    }

    return rv;
}

/* The socket stays in the network namespace where it was created. */
ogs_sock_t *ogs_tun_netns_udp_server(ogs_socknode_t *node)
{
    ogs_sock_t *sock = NULL;
    int saved_netns = -1;

    ogs_assert(node);

    if (node->netns &&
        ogs_tun_netns_enter(node->netns, &saved_netns) != OGS_OK) {
        ogs_error("Cannot enter netns[%s]", node->netns);
        return NULL;
    }

    sock = ogs_udp_server(node->addr, node->option);

    if (node->netns && ogs_tun_netns_leave(saved_netns) != OGS_OK) {
        ogs_error("Cannot leave netns[%s]", node->netns);
        if (sock)
            ogs_sock_destroy(sock);
        return NULL;
    }

    return sock;
}
