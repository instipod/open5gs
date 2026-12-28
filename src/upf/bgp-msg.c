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

#include "bgp-msg.h"

#define MARKER_LEN              16
#define SAFI_UNICAST            1

#define PARAM_CAPABILITY        2

#define CAP_MULTIPROTOCOL       1
#define CAP_ROUTE_REFRESH       2
#define CAP_AS4                 65

#define ATTR_FLAG_OPTIONAL      0x80
#define ATTR_FLAG_TRANSITIVE    0x40
#define ATTR_FLAG_EXTENDED      0x10

#define ATTR_ORIGIN             1
#define ATTR_AS_PATH            2
#define ATTR_NEXT_HOP           3
#define ATTR_LOCAL_PREF         5
#define ATTR_MP_REACH_NLRI      14
#define ATTR_MP_UNREACH_NLRI    15
#define ATTR_AS4_PATH           17

#define ORIGIN_IGP              0
#define AS_SEQUENCE             2

static const uint16_t afi[UPF_BGP_MAX_FAMILY] = { 1, 2 };

static uint8_t *put8(uint8_t *p, uint8_t v)
{
    *p = v;
    return p + 1;
}

static uint8_t *put16(uint8_t *p, uint16_t v)
{
    p[0] = v >> 8;
    p[1] = v;
    return p + 2;
}

static uint8_t *put32(uint8_t *p, uint32_t v)
{
    return put16(put16(p, v >> 16), v);
}

static uint8_t *put_data(uint8_t *p, const void *data, size_t len)
{
    memcpy(p, data, len);
    return p + len;
}

static uint16_t get16(const uint8_t *p)
{
    return (p[0] << 8) | p[1];
}

static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)get16(p) << 16) | get16(p + 2);
}

static int family_from_afi(uint16_t value, uint8_t safi)
{
    int i;

    if (safi == SAFI_UNICAST)
        for (i = 0; i < UPF_BGP_MAX_FAMILY; i++)
            if (afi[i] == value)
                return i;

    return OGS_ERROR;
}

static int set_error(upf_bgp_error_t *error, uint8_t code, uint8_t subcode)
{
    memset(error, 0, sizeof(*error));
    error->code = code;
    error->subcode = subcode;
    return OGS_ERROR;
}

/* The length is filled in by finish() */
static uint8_t *put_header(uint8_t *buf, uint8_t type)
{
    memset(buf, 0xff, MARKER_LEN);
    return put8(buf + MARKER_LEN + 2, type);
}

static int finish(uint8_t *buf, uint8_t *end)
{
    int len = end - buf;

    ogs_assert(len >= UPF_BGP_HEADER_LEN && len <= UPF_BGP_MAX_MSG_LEN);
    put16(buf + MARKER_LEN, len);
    return len;
}

int upf_bgp_build_open(uint8_t *buf, const upf_bgp_open_t *open)
{
    uint8_t *p, *params, *caps;
    int i;

    ogs_assert(buf);
    ogs_assert(open);

    p = put_header(buf, UPF_BGP_OPEN);
    p = put8(p, UPF_BGP_VERSION);
    p = put16(p, open->asn > 0xffff ? UPF_BGP_AS_TRANS : open->asn);
    p = put16(p, open->hold_time);
    p = put_data(p, &open->router_id, sizeof(open->router_id));

    params = p++;
    p = put8(p, PARAM_CAPABILITY);
    caps = p++;

    for (i = 0; i < UPF_BGP_MAX_FAMILY; i++) {
        if (!open->family[i])
            continue;
        p = put8(p, CAP_MULTIPROTOCOL);
        p = put8(p, 4);
        p = put16(p, afi[i]);
        p = put8(p, 0);
        p = put8(p, SAFI_UNICAST);
    }
    if (open->route_refresh) {
        p = put8(p, CAP_ROUTE_REFRESH);
        p = put8(p, 0);
    }
    if (open->as4) {
        p = put8(p, CAP_AS4);
        p = put8(p, 4);
        p = put32(p, open->asn);
    }

    *caps = p - caps - 1;
    *params = p - params - 1;

    return finish(buf, p);
}

int upf_bgp_build_keepalive(uint8_t *buf)
{
    ogs_assert(buf);

    return finish(buf, put_header(buf, UPF_BGP_KEEPALIVE));
}

int upf_bgp_build_notification(uint8_t *buf, const upf_bgp_error_t *error)
{
    uint8_t *p;

    ogs_assert(buf);
    ogs_assert(error);

    p = put_header(buf, UPF_BGP_NOTIFICATION);
    p = put8(p, error->code);
    p = put8(p, error->subcode);
    p = put_data(p, error->data, error->data_len);

    return finish(buf, p);
}

/* Store as many prefixes as there is room for before end. */
static uint8_t *put_prefixes(uint8_t *p, const uint8_t *end,
        const upf_bgp_prefix_t *prefix, int num_of_prefix, int *used)
{
    int i;

    for (i = 0; i < num_of_prefix; i++) {
        int len = (prefix[i].len + 7) / 8;

        ogs_assert(prefix[i].family == prefix[0].family);
        if (end - p < 1 + len)
            break;
        p = put8(p, prefix[i].len);
        p = put_data(p, prefix[i].addr, len);
    }
    *used = i;

    return p;
}

static uint8_t *put_attr(uint8_t *p, uint8_t flags, uint8_t type, uint8_t len)
{
    return put8(put8(put8(p, flags), type), len);
}

static uint8_t *put_path_attrs(uint8_t *p, const upf_bgp_attr_t *attr)
{
    p = put_attr(p, ATTR_FLAG_TRANSITIVE, ATTR_ORIGIN, 1);
    p = put8(p, ORIGIN_IGP);

    if (attr->ibgp) {
        p = put_attr(p, ATTR_FLAG_TRANSITIVE, ATTR_AS_PATH, 0);
    } else if (attr->as4) {
        p = put_attr(p, ATTR_FLAG_TRANSITIVE, ATTR_AS_PATH, 6);
        p = put32(put8(put8(p, AS_SEQUENCE), 1), attr->asn);
    } else {
        p = put_attr(p, ATTR_FLAG_TRANSITIVE, ATTR_AS_PATH, 4);
        p = put16(put8(put8(p, AS_SEQUENCE), 1),
                attr->asn > 0xffff ? UPF_BGP_AS_TRANS : attr->asn);
    }

    return p;
}

/* Attributes with a higher type code than NEXT_HOP */
static uint8_t *put_more_attrs(uint8_t *p, const upf_bgp_attr_t *attr)
{
    if (attr->ibgp) {
        p = put_attr(p, ATTR_FLAG_TRANSITIVE, ATTR_LOCAL_PREF, 4);
        p = put32(p, UPF_BGP_LOCAL_PREF);
    } else if (!attr->as4 && attr->asn > 0xffff) {
        p = put_attr(p, ATTR_FLAG_OPTIONAL|ATTR_FLAG_TRANSITIVE,
                ATTR_AS4_PATH, 6);
        p = put32(put8(put8(p, AS_SEQUENCE), 1), attr->asn);
    }

    return p;
}

int upf_bgp_build_update(uint8_t *buf, const upf_bgp_attr_t *attr,
        const upf_bgp_prefix_t *prefix, int num_of_prefix, int *used)
{
    const uint8_t *end = buf + UPF_BGP_MAX_MSG_LEN;
    uint8_t *p, *attrs, *mp;

    ogs_assert(buf);
    ogs_assert(prefix);
    ogs_assert(num_of_prefix > 0);
    ogs_assert(used);

    p = put_header(buf, UPF_BGP_UPDATE);

    if (prefix->family == UPF_BGP_IPV4) {
        if (!attr) {
            uint8_t *withdrawn = p;

            /* Leave room for the Total Path Attribute Length */
            p = put_prefixes(p + 2, end - 2, prefix, num_of_prefix, used);
            put16(withdrawn, p - withdrawn - 2);
            return finish(buf, put16(p, 0));
        }

        p = put16(p, 0);
        attrs = p;
        p = put_path_attrs(p + 2, attr);
        p = put_attr(p, ATTR_FLAG_TRANSITIVE, ATTR_NEXT_HOP, OGS_IPV4_LEN);
        p = put_data(p, attr->next_hop, OGS_IPV4_LEN);
        p = put_more_attrs(p, attr);
        put16(attrs, p - attrs - 2);
        return finish(buf,
                put_prefixes(p, end, prefix, num_of_prefix, used));
    }

    p = put16(p, 0);
    attrs = p;
    p += 2;
    if (attr) {
        p = put_path_attrs(p, attr);
        p = put_more_attrs(p, attr);
    }

    /* The multiprotocol attribute is last, so it can fill the message. */
    p = put8(p, ATTR_FLAG_OPTIONAL|ATTR_FLAG_EXTENDED);
    p = put8(p, attr ? ATTR_MP_REACH_NLRI : ATTR_MP_UNREACH_NLRI);
    mp = p;
    p = put16(p + 2, afi[prefix->family]);
    p = put8(p, SAFI_UNICAST);
    if (attr) {
        p = put8(p, OGS_IPV6_LEN);
        p = put_data(p, attr->next_hop, OGS_IPV6_LEN);
        p = put8(p, 0); /* Reserved */
    }
    p = put_prefixes(p, end, prefix, num_of_prefix, used);
    put16(mp, p - mp - 2);
    put16(attrs, p - attrs - 2);

    return finish(buf, p);
}

int upf_bgp_parse_header(const uint8_t *buf, size_t len,
        uint8_t *type, upf_bgp_error_t *error)
{
    int i, msg_len;
    bool valid;

    ogs_assert(buf);
    ogs_assert(type);
    ogs_assert(error);

    if (len < UPF_BGP_HEADER_LEN)
        return 0;

    for (i = 0; i < MARKER_LEN; i++)
        if (buf[i] != 0xff)
            return set_error(error,
                    UPF_BGP_ERR_HEADER, UPF_BGP_ERR_HEADER_NOT_SYNC);

    msg_len = get16(buf + MARKER_LEN);
    *type = buf[MARKER_LEN + 2];

    switch (*type) {
    case UPF_BGP_OPEN:
        valid = msg_len >= UPF_BGP_HEADER_LEN + 10;
        break;
    case UPF_BGP_UPDATE:
        valid = msg_len >= UPF_BGP_HEADER_LEN + 4;
        break;
    case UPF_BGP_NOTIFICATION:
        valid = msg_len >= UPF_BGP_HEADER_LEN + 2;
        break;
    case UPF_BGP_KEEPALIVE:
        valid = msg_len == UPF_BGP_HEADER_LEN;
        break;
    case UPF_BGP_ROUTE_REFRESH:
        valid = msg_len == UPF_BGP_HEADER_LEN + 4;
        break;
    default:
        set_error(error, UPF_BGP_ERR_HEADER, UPF_BGP_ERR_HEADER_TYPE);
        error->data[0] = *type;
        error->data_len = 1;
        return OGS_ERROR;
    }

    if (!valid || msg_len > UPF_BGP_MAX_MSG_LEN) {
        set_error(error, UPF_BGP_ERR_HEADER, UPF_BGP_ERR_HEADER_LENGTH);
        put16(error->data, msg_len);
        error->data_len = 2;
        return OGS_ERROR;
    }

    return len < msg_len ? 0 : msg_len;
}

static int parse_capabilities(
        const uint8_t *p, size_t len, upf_bgp_open_t *open)
{
    const uint8_t *end = p + len;
    int family;

    while (p < end) {
        uint8_t code, cap_len;

        if (end - p < 2 || end - p < 2 + p[1])
            return OGS_ERROR;
        code = p[0];
        cap_len = p[1];
        p += 2;

        switch (code) {
        case CAP_MULTIPROTOCOL:
            if (cap_len != 4)
                return OGS_ERROR;
            open->multiprotocol = true;
            family = family_from_afi(get16(p), p[3]);
            if (family != OGS_ERROR)
                open->family[family] = true;
            break;
        case CAP_ROUTE_REFRESH:
            open->route_refresh = true;
            break;
        case CAP_AS4:
            if (cap_len != 4)
                return OGS_ERROR;
            open->as4 = true;
            open->asn = get32(p);
            break;
        default:
            break;
        }
        p += cap_len;
    }

    return OGS_OK;
}

int upf_bgp_parse_open(const uint8_t *body, size_t len,
        upf_bgp_open_t *open, upf_bgp_error_t *error)
{
    const uint8_t *p, *end;

    ogs_assert(body);
    ogs_assert(open);
    ogs_assert(error);

    memset(open, 0, sizeof(*open));

    if (len < 10)
        return set_error(error, UPF_BGP_ERR_OPEN, 0);

    if (body[0] != UPF_BGP_VERSION) {
        set_error(error, UPF_BGP_ERR_OPEN, UPF_BGP_ERR_OPEN_VERSION);
        put16(error->data, UPF_BGP_VERSION);
        error->data_len = 2;
        return OGS_ERROR;
    }

    open->asn = get16(body + 1);
    open->hold_time = get16(body + 3);
    memcpy(&open->router_id, body + 5, sizeof(open->router_id));

    if (open->hold_time == 1 || open->hold_time == 2)
        return set_error(error, UPF_BGP_ERR_OPEN, UPF_BGP_ERR_OPEN_HOLD_TIME);
    if (open->router_id == 0)
        return set_error(error, UPF_BGP_ERR_OPEN, UPF_BGP_ERR_OPEN_ROUTER_ID);

    p = body + 10;
    end = body + len;
    if (body[9] != end - p)
        return set_error(error, UPF_BGP_ERR_OPEN, 0);

    while (p < end) {
        if (end - p < 2 || end - p < 2 + p[1])
            return set_error(error, UPF_BGP_ERR_OPEN, 0);
        if (p[0] != PARAM_CAPABILITY)
            return set_error(error,
                    UPF_BGP_ERR_OPEN, UPF_BGP_ERR_OPEN_PARAMETER);
        if (parse_capabilities(p + 2, p[1], open) != OGS_OK)
            return set_error(error, UPF_BGP_ERR_OPEN, 0);
        p += 2 + p[1];
    }

    /* RFC 4760: without the capability, only IPv4 unicast is supported. */
    if (!open->multiprotocol)
        open->family[UPF_BGP_IPV4] = true;

    return OGS_OK;
}

/* Received routes are not used, so only the framing is checked. */
int upf_bgp_check_update(const uint8_t *body, size_t len,
        upf_bgp_error_t *error)
{
    size_t withdrawn;

    ogs_assert(body);
    ogs_assert(error);

    if (len >= 4) {
        withdrawn = get16(body);
        if (withdrawn + 4 <= len &&
            withdrawn + 4 + get16(body + 2 + withdrawn) <= len)
            return OGS_OK;
    }

    return set_error(error, UPF_BGP_ERR_UPDATE, UPF_BGP_ERR_UPDATE_ATTR_LIST);
}

int upf_bgp_parse_route_refresh(const uint8_t *body, size_t len)
{
    ogs_assert(body);

    if (len != 4)
        return OGS_ERROR;

    return family_from_afi(get16(body), body[3]);
}
