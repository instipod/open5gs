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

#include <net/if.h>
#include <net/route.h>
#include <fcntl.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <linux/if_tun.h>

#ifndef IFNAMSIZ
#define IFNAMSIZ 32
#endif

#define NETNS_RUN_DIR "/var/run/netns"
#define NETNS_SELF "/proc/self/ns/net"

ogs_socket_t ogs_tun_open(char *ifname, int len, int is_tap)
{
    ogs_socket_t fd = INVALID_SOCKET;

    const char *dev = "/dev/net/tun";
    int rc;
    struct ifreq ifr;
    int flags = IFF_NO_PI;

    ogs_assert(ifname);

    fd = open(dev, O_RDWR);
    if (fd < 0) {
        ogs_log_message(OGS_LOG_ERROR, ogs_socket_errno,
                "open() failed : dev[%s]", dev);
        return INVALID_SOCKET;
    }

    memset(&ifr, 0, sizeof(ifr));

    ifr.ifr_flags = (is_tap ? (flags | IFF_TAP) : (flags | IFF_TUN));
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ-1);

    rc = ioctl(fd, TUNSETIFF, (void *)&ifr);
    if (rc < 0) {
        ogs_log_message(OGS_LOG_ERROR, ogs_socket_errno,
                "ioctl() failed : dev[%s] flags[0x%x]", dev, flags);
        goto cleanup;
    }

    return fd;

cleanup:
    close(fd);
    return INVALID_SOCKET;
}

int ogs_tun_set_ip(char *ifname, ogs_ipsubnet_t *gw, ogs_ipsubnet_t *sub)
{
    return OGS_OK;
}

int ogs_tun_netns_enter(const char *netns, int *saved_fd)
{
    char path[OGS_MAX_FILEPATH_LEN + sizeof(NETNS_RUN_DIR) + 1];
    int self_fd, fd, err;

    ogs_assert(netns);
    ogs_assert(saved_fd);

    if (strchr(netns, '/'))
        ogs_snprintf(path, sizeof(path), "%s", netns);
    else
        ogs_snprintf(path, sizeof(path), "%s/%s", NETNS_RUN_DIR, netns);

    /* /proc/self is the main thread, so call this from the main thread */
    self_fd = open(NETNS_SELF, O_RDONLY | O_CLOEXEC);
    if (self_fd < 0) {
        ogs_log_message(OGS_LOG_ERROR, ogs_errno,
                "open() failed : netns[%s]", NETNS_SELF);
        return OGS_ERROR;
    }

    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        ogs_log_message(OGS_LOG_ERROR, ogs_errno,
                "open() failed : netns[%s]", path);
        close(self_fd);
        return OGS_ERROR;
    }

    if (setns(fd, CLONE_NEWNET) < 0) {
        err = ogs_errno;
        ogs_log_message(OGS_LOG_ERROR, err,
                "setns() failed : netns[%s]", path);
        if (err == EPERM)
            ogs_error("CAP_SYS_ADMIN is required to use `netns`");
        close(fd);
        close(self_fd);
        return OGS_ERROR;
    }

    close(fd);
    *saved_fd = self_fd;

    return OGS_OK;
}

int ogs_tun_netns_leave(int saved_fd)
{
    int rv = OGS_OK;

    if (setns(saved_fd, CLONE_NEWNET) < 0) {
        ogs_log_message(OGS_LOG_ERROR, ogs_errno,
                "setns() failed : cannot restore the network namespace");
        rv = OGS_ERROR;
    }
    close(saved_fd);

    return rv;
}
