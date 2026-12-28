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

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "upf/context.h"
#include "core/abts.h"

#define PEER_ASN 65000

/******************************************************************************
 * Messages
 */
static void check_bytes(abts_case *tc, const char *hex,
        const uint8_t *buf, int len)
{
    char str[UPF_BGP_MAX_MSG_LEN * 2 + 1];
    int i;

    for (i = 0; i < len; i++)
        sprintf(str + i * 2, "%02x", buf[i]);
    str[len * 2] = 0;
    ABTS_STR_EQUAL(tc, hex, str);
}

#define MARKER "ffffffffffffffffffffffffffffffff"

static upf_bgp_prefix_t make_prefix(const char *addr, int len)
{
    upf_bgp_prefix_t prefix;

    memset(&prefix, 0, sizeof(prefix));
    prefix.family = strchr(addr, ':') ? UPF_BGP_IPV6 : UPF_BGP_IPV4;
    prefix.len = len;
    ogs_assert(inet_pton(prefix.family == UPF_BGP_IPV6 ? AF_INET6 : AF_INET,
                addr, prefix.addr) == 1);
    return prefix;
}

static void test_build_open(abts_case *tc, void *data)
{
    uint8_t buf[UPF_BGP_MAX_MSG_LEN];
    upf_bgp_open_t open, parsed;
    upf_bgp_error_t error;
    uint8_t type;
    int len;

    memset(&open, 0, sizeof(open));
    open.asn = 4200000001U;
    open.hold_time = 90;
    open.router_id = htobe32(0xc0000201);
    open.family[UPF_BGP_IPV4] = open.family[UPF_BGP_IPV6] = true;
    open.as4 = open.route_refresh = true;

    len = upf_bgp_build_open(buf, &open);
    check_bytes(tc, MARKER "0033" "01" "04" "5ba0" "005a" "c0000201" "16"
            "0214" "010400010001" "010400020001" "0200" "4104fa56ea01",
            buf, len);

    ABTS_INT_EQUAL(tc, len, upf_bgp_parse_header(buf, len, &type, &error));
    ABTS_INT_EQUAL(tc, UPF_BGP_OPEN, type);
    ABTS_INT_EQUAL(tc, OGS_OK, upf_bgp_parse_open(buf + UPF_BGP_HEADER_LEN,
                len - UPF_BGP_HEADER_LEN, &parsed, &error));
    ABTS_TRUE(tc, parsed.asn == open.asn);
    ABTS_TRUE(tc, parsed.router_id == open.router_id);
    ABTS_INT_EQUAL(tc, 90, parsed.hold_time);
    ABTS_TRUE(tc, parsed.family[0] && parsed.family[1]);
    ABTS_TRUE(tc, parsed.as4 && parsed.route_refresh);
}

static void test_build_update(abts_case *tc, void *data)
{
    uint8_t buf[UPF_BGP_MAX_MSG_LEN];
    upf_bgp_prefix_t v4[2], v6;
    upf_bgp_attr_t attr;
    int len, used;

    v4[0] = make_prefix("10.45.0.2", 32);
    v4[1] = make_prefix("10.99.0.0", 15);
    v6 = make_prefix("2001:db8:cafe:1::", 64);

    memset(&attr, 0, sizeof(attr));
    attr.asn = 65001;
    attr.as4 = true;
    inet_pton(AF_INET, "192.0.2.1", attr.next_hop);

    /* eBGP */
    len = upf_bgp_build_update(buf, &attr, v4, 2, &used);
    ABTS_INT_EQUAL(tc, 2, used);
    check_bytes(tc, MARKER "0033" "02" "0000" "0014"
            "40010100" "40020602010000fde9" "400304c0000201"
            "200a2d0002" "0f0a63", buf, len);

    /* eBGP to a neighbor without 4-byte ASNs */
    attr.as4 = false;
    attr.asn = 4200000001U;
    len = upf_bgp_build_update(buf, &attr, v4, 1, &used);
    check_bytes(tc, MARKER "0037" "02" "0000" "001b"
            "40010100" "40020402015ba0" "400304c0000201"
            "c011060201fa56ea01" "200a2d0002", buf, len);

    /* iBGP */
    attr.ibgp = true;
    len = upf_bgp_build_update(buf, &attr, v4, 1, &used);
    check_bytes(tc, MARKER "0031" "02" "0000" "0015"
            "40010100" "400200" "400304c0000201" "40050400000064"
            "200a2d0002", buf, len);

    len = upf_bgp_build_update(buf, NULL, v4, 1, &used);
    check_bytes(tc, MARKER "001c" "02" "0005" "200a2d0002" "0000", buf, len);

    /* IPv6 */
    attr.ibgp = false;
    attr.as4 = true;
    attr.asn = 65001;
    inet_pton(AF_INET6, "2001:db8::2", attr.next_hop);
    len = upf_bgp_build_update(buf, &attr, &v6, 1, &used);
    check_bytes(tc, MARKER "0046" "02" "0000" "002f"
            "40010100" "40020602010000fde9"
            "900e001e" "00020110" "20010db8000000000000000000000002" "00"
            "4020010db8cafe0001", buf, len);

    len = upf_bgp_build_update(buf, NULL, &v6, 1, &used);
    check_bytes(tc, MARKER "0027" "02" "0000" "0010"
            "900f000c" "000201" "4020010db8cafe0001", buf, len);
}

/* Prefixes that do not fit are left for the next message. */
static void test_build_update_full(abts_case *tc, void *data)
{
    static upf_bgp_prefix_t prefix[2000];
    uint8_t buf[UPF_BGP_MAX_MSG_LEN];
    upf_bgp_error_t error;
    upf_bgp_attr_t attr;
    int family, withdraw, i, len, used;
    uint8_t type;

    memset(&attr, 0, sizeof(attr));
    attr.asn = 65001;

    for (family = 0; family < UPF_BGP_MAX_FAMILY; family++) {
        int size = family == UPF_BGP_IPV4 ? 5 : 9;

        for (i = 0; i < OGS_ARRAY_SIZE(prefix); i++)
            prefix[i] = family == UPF_BGP_IPV4 ?
                make_prefix("10.45.0.2", 32) : make_prefix("2001:db8::", 64);

        for (withdraw = 0; withdraw < 2; withdraw++) {
            len = upf_bgp_build_update(buf, withdraw ? NULL : &attr,
                    prefix, OGS_ARRAY_SIZE(prefix), &used);
            ABTS_TRUE(tc, used > 0 && used < OGS_ARRAY_SIZE(prefix));
            ABTS_TRUE(tc, len <= UPF_BGP_MAX_MSG_LEN);
            ABTS_TRUE(tc, len + size > UPF_BGP_MAX_MSG_LEN);
            ABTS_INT_EQUAL(tc, len,
                    upf_bgp_parse_header(buf, len, &type, &error));
            ABTS_INT_EQUAL(tc, OGS_OK,
                    upf_bgp_check_update(buf + UPF_BGP_HEADER_LEN,
                        len - UPF_BGP_HEADER_LEN, &error));
        }
    }
}

typedef struct bad_header_s {
    int marker;
    int len;
    int type;
    int subcode;
} bad_header_t;

static const bad_header_t bad_headers[] = {
    { 0xfe, 19, UPF_BGP_KEEPALIVE, UPF_BGP_ERR_HEADER_NOT_SYNC },
    { 0xff, 0, UPF_BGP_KEEPALIVE, UPF_BGP_ERR_HEADER_LENGTH },
    { 0xff, 20, UPF_BGP_KEEPALIVE, UPF_BGP_ERR_HEADER_LENGTH },
    { 0xff, 28, UPF_BGP_OPEN, UPF_BGP_ERR_HEADER_LENGTH },
    { 0xff, 22, UPF_BGP_UPDATE, UPF_BGP_ERR_HEADER_LENGTH },
    { 0xff, 4097, UPF_BGP_UPDATE, UPF_BGP_ERR_HEADER_LENGTH },
    { 0xff, 20, UPF_BGP_NOTIFICATION, UPF_BGP_ERR_HEADER_LENGTH },
    { 0xff, 22, UPF_BGP_ROUTE_REFRESH, UPF_BGP_ERR_HEADER_LENGTH },
    { 0xff, 19, 0, UPF_BGP_ERR_HEADER_TYPE },
    { 0xff, 19, 6, UPF_BGP_ERR_HEADER_TYPE },
};

static void test_parse_malformed(abts_case *tc, void *data)
{
    uint8_t *body, buf[UPF_BGP_MAX_MSG_LEN];
    upf_bgp_open_t open;
    upf_bgp_error_t error;
    uint8_t type;
    int i, len;

    for (i = 0; i < OGS_ARRAY_SIZE(bad_headers); i++) {
        memset(buf, bad_headers[i].marker, 16);
        buf[16] = bad_headers[i].len >> 8;
        buf[17] = bad_headers[i].len;
        buf[18] = bad_headers[i].type;
        ABTS_INT_EQUAL(tc, OGS_ERROR,
                upf_bgp_parse_header(buf, sizeof(buf), &type, &error));
        ABTS_INT_EQUAL(tc, UPF_BGP_ERR_HEADER, error.code);
        ABTS_INT_EQUAL(tc, bad_headers[i].subcode, error.subcode);
    }

    memset(&open, 0, sizeof(open));
    open.asn = 65001;
    open.hold_time = 90;
    open.router_id = htobe32(1);
    open.as4 = open.family[0] = open.family[1] = true;
    len = upf_bgp_build_open(buf, &open);
    for (i = 0; i < len; i++)
        ABTS_INT_EQUAL(tc, 0, upf_bgp_parse_header(buf, i, &type, &error));

    /* Every truncation is an error, and is not read past its end: the exact
     * allocation lets the address sanitizer notice. */
    len -= UPF_BGP_HEADER_LEN;
    for (i = 1; i < len; i++) {
        body = malloc(i);
        ogs_assert(body);
        memcpy(body, buf + UPF_BGP_HEADER_LEN, i);
        ABTS_INT_EQUAL(tc, OGS_ERROR,
                upf_bgp_parse_open(body, i, &open, &error));
        /* Also with a consistent length */
        if (i > 10) {
            body[9] = i - 10;
            ABTS_INT_EQUAL(tc, OGS_ERROR,
                    upf_bgp_parse_open(body, i, &open, &error));
        }
        free(body);
    }

    body = buf + UPF_BGP_HEADER_LEN;
    body[4] = 2; /* Hold Time */
    ABTS_INT_EQUAL(tc, OGS_ERROR, upf_bgp_parse_open(body, len, &open, &error));
    ABTS_INT_EQUAL(tc, UPF_BGP_ERR_OPEN_HOLD_TIME, error.subcode);
    body[4] = 90;
    body[0] = 3; /* Version */
    ABTS_INT_EQUAL(tc, OGS_ERROR, upf_bgp_parse_open(body, len, &open, &error));
    ABTS_INT_EQUAL(tc, UPF_BGP_ERR_OPEN_VERSION, error.subcode);
    body[0] = 4;
    body[10] = 1; /* Parameter type */
    ABTS_INT_EQUAL(tc, OGS_ERROR, upf_bgp_parse_open(body, len, &open, &error));
    ABTS_INT_EQUAL(tc, UPF_BGP_ERR_OPEN_PARAMETER, error.subcode);

    /* Without capabilities, only IPv4 is supported. */
    body[9] = 0;
    ABTS_INT_EQUAL(tc, OGS_OK, upf_bgp_parse_open(body, 10, &open, &error));
    ABTS_TRUE(tc, open.family[UPF_BGP_IPV4] && !open.family[UPF_BGP_IPV6]);
    ABTS_TRUE(tc, !open.as4);

    /* UPDATE: withdrawn routes or attributes longer than the message */
    memcpy(buf, "\x00\x01\x00\x00", 4);
    ABTS_INT_EQUAL(tc, OGS_ERROR, upf_bgp_check_update(buf, 4, &error));
    memcpy(buf, "\x00\x00\x00\x01", 4);
    ABTS_INT_EQUAL(tc, OGS_ERROR, upf_bgp_check_update(buf, 4, &error));
    memcpy(buf, "\xff\xff\xff\xff", 4);
    ABTS_INT_EQUAL(tc, OGS_ERROR, upf_bgp_check_update(buf, 4, &error));
    memcpy(buf, "\x00\x00\x00\x00", 4);
    ABTS_INT_EQUAL(tc, OGS_OK, upf_bgp_check_update(buf, 4, &error));

    /* ROUTE-REFRESH for IPv4 multicast */
    memcpy(buf, "\x00\x01\x00\x02", 4);
    ABTS_INT_EQUAL(tc, OGS_ERROR, upf_bgp_parse_route_refresh(buf, 4));
}

/******************************************************************************
 * Configuration
 */
static int parse_config(const char *yaml)
{
    yaml_parser_t parser;
    yaml_document_t document;
    void *saved_document = ogs_config()->document;
    ogs_socknode_t node;
    int rv;

    rv = yaml_parser_initialize(&parser);
    ogs_assert(rv);
    yaml_parser_set_input_string(&parser,
            (const unsigned char *)yaml, strlen(yaml));
    rv = yaml_parser_load(&parser, &document);
    yaml_parser_delete(&parser);
    ogs_assert(rv);

    /* The configuration is only valid with a GTP-U server. */
    memset(&node, 0, sizeof(node));
    ogs_list_add(&ogs_gtp_self()->gtpu_list, &node);
    ogs_config()->document = &document;

    rv = upf_context_parse_config();

    ogs_config()->document = saved_document;
    ogs_list_remove(&ogs_gtp_self()->gtpu_list, &node);
    yaml_document_delete(&document);

    return rv;
}

static void reset_bgp(void)
{
    upf_bgp_final();
    upf_bgp_init();
}

typedef struct config_case_s {
    const char *bgp;
    int result;
} config_case_t;

#define BASE "asn: 65001, router_id: 192.0.2.1, "
#define N(__s) "{ " BASE "neighbor: { address: 192.0.2.2, asn: 1, " __s " } }"

static const config_case_t config_cases[] = {
    { N(""), OGS_OK },
    { "{ " BASE "neighbor: [{ address: 192.0.2.2, asn: 4294967295 }, "
        "{ address: '2001:db8::1', asn: 65001 }] }", OGS_OK },
    { N("port: 1179, local_address: 192.0.2.1, ebgp_multihop: 255, "
        "hold_time: 0, passive: false, "
        "next_hop: [192.0.2.1, '2001:db8::2']"), OGS_OK },
    { "{ " BASE "server: { address: 0.0.0.0 }, "
        "neighbor: { address: 192.0.2.2, asn: 1, passive: true } }", OGS_OK },
    /* The same address in another namespace */
    { "{ " BASE "neighbor: [{ address: 192.0.2.2, asn: 1 }, "
        "{ address: 192.0.2.2, asn: 1, netns: ims }] }", OGS_OK },

    { "", OGS_ERROR },
    { "[]", OGS_ERROR },
    { "{ " BASE "}", OGS_ERROR },
    { "{ " BASE "neighbor: 192.0.2.2 }", OGS_ERROR },
    { "{ " BASE "neighbor: [192.0.2.2] }", OGS_ERROR },
    { "{ router_id: 192.0.2.1, "
        "neighbor: { address: 192.0.2.2, asn: 1 } }", OGS_ERROR },
    { "{ asn: 1, neighbor: { address: 192.0.2.2, asn: 1 } }", OGS_ERROR },
    { "{ asn: 1, router_id: '2001:db8::1', "
        "neighbor: { address: 192.0.2.2, asn: 1 } }", OGS_ERROR },
    { "{ " BASE "neighbor: { asn: 1 } }", OGS_ERROR },
    { "{ " BASE "neighbor: { address: 192.0.2.2 } }", OGS_ERROR },
    { "{ " BASE "neighbor: { address: router.local, asn: 1 } }", OGS_ERROR },
    { "{ " BASE "neighbor: { address: 'fe80::1', asn: 1 } }", OGS_ERROR },
    { "{ " BASE "neighbor: { address: 224.0.0.1, asn: 1 } }", OGS_ERROR },
    { "{ " BASE "neighbor: { address: 0.0.0.0, asn: 1 } }", OGS_ERROR },
    { "{ " BASE "neighbor: { address: 192.0.2.2, asn: 0 } }", OGS_ERROR },
    { "{ " BASE "neighbor: { address: 192.0.2.2, asn: 23456 } }", OGS_ERROR },
    { "{ " BASE "neighbor: { address: 192.0.2.2, asn: 4294967296 } }",
        OGS_ERROR },
    { "{ " BASE "neighbor: { address: 192.0.2.2, asn: -1 } }", OGS_ERROR },
    { "{ " BASE "neighbor: [{ address: 192.0.2.2, asn: 1 }, "
        "{ address: 192.0.2.2, asn: 2 }] }", OGS_ERROR },
    { N("hold_time: 2"), OGS_ERROR },
    { N("port: 0"), OGS_ERROR },
    { N("ebgp_multihop: 256"), OGS_ERROR },
    { N("passive: true"), OGS_ERROR },
    { N("local_address: '2001:db8::1'"), OGS_ERROR },
    { N("next_hop: [192.0.2.1, 192.0.2.3]"), OGS_ERROR },
    { N("next_hop: { a: b }"), OGS_ERROR },
};

static void test_config(abts_case *tc, void *data)
{
    const config_case_t *test = data;
    ogs_log_level_e config_level =
        ogs_log_get_domain_level(__ogs_config_domain);
    ogs_log_level_e upf_level = ogs_log_get_domain_level(__upf_log_domain);
    char yaml[1024];

    ogs_snprintf(yaml, sizeof(yaml), "upf: { bgp: %s }", test->bgp);

    if (test->result == OGS_ERROR) {
        ogs_log_set_domain_level(__ogs_config_domain, OGS_LOG_FATAL);
        ogs_log_set_domain_level(__upf_log_domain, OGS_LOG_FATAL);
    }
    abts_int_equal(tc, test->result, parse_config(yaml), __LINE__);
    ogs_log_set_domain_level(__upf_log_domain, upf_level);
    ogs_log_set_domain_level(__ogs_config_domain, config_level);

    ABTS_INT_EQUAL(tc, test->result == OGS_OK, upf_bgp_self()->enabled);
    reset_bgp();
}

static void test_config_ttl(abts_case *tc, void *data)
{
    ABTS_INT_EQUAL(tc, OGS_OK, parse_config("upf: { bgp: { " BASE
            "neighbor: [{ address: 192.0.2.2, asn: 1 }, "
            "{ address: 192.0.2.3, asn: 1, ebgp_multihop: 3 }, "
            "{ address: 192.0.2.4, asn: 65001 }] } }"));
    ABTS_INT_EQUAL(tc, 1, upf_bgp_self()->neighbor[0]->ttl);
    ABTS_INT_EQUAL(tc, 3, upf_bgp_self()->neighbor[1]->ttl);
    ABTS_INT_EQUAL(tc, 0, upf_bgp_self()->neighbor[2]->ttl);
    reset_bgp();
}

/******************************************************************************
 * Sessions
 */
static ogs_pfcp_node_t pfcp_node;

typedef struct test_sess_s {
    upf_sess_t *sess;
    ogs_pfcp_pdr_t *pdr;
} test_sess_t;

static test_sess_t sess_new(void)
{
    test_sess_t t;

    t.sess = ogs_calloc(1, sizeof(*t.sess));
    ogs_assert(t.sess);
    ogs_pfcp_pool_init(&t.sess->pfcp);
    t.sess->pfcp_node = &pfcp_node;
    t.pdr = ogs_pfcp_pdr_add(&t.sess->pfcp);

    return t;
}

/* Either address may be NULL */
static void sess_set_ip(test_sess_t *t, const char *ipv4, const char *ipv6)
{
    ogs_pfcp_ue_ip_addr_t *ue_ip = &t->pdr->ue_ip_addr;
    uint8_t type = ipv4 && ipv6 ? OGS_PDU_SESSION_TYPE_IPV4V6 :
        ipv4 ? OGS_PDU_SESSION_TYPE_IPV4 : OGS_PDU_SESSION_TYPE_IPV6;

    memset(ue_ip, 0, sizeof(*ue_ip));
    if (ipv4) {
        ue_ip->ipv4 = 1;
        inet_pton(AF_INET, ipv4, ipv6 ? &ue_ip->both.addr : &ue_ip->addr);
    }
    if (ipv6) {
        ue_ip->ipv6 = 1;
        inet_pton(AF_INET6, ipv6, ipv4 ? ue_ip->both.addr6 : ue_ip->addr6);
    }
    t->pdr->ue_ip_addr_len = 1;
    ogs_assert(OGS_PFCP_CAUSE_REQUEST_ACCEPTED ==
            upf_sess_set_ue_ip(t->sess, type, t->pdr));
}

static void sess_free(test_sess_t *t)
{
    upf_sess_t *sess = t->sess;

    upf_bgp_sess_withdraw(sess);
    if (sess->ipv4) {
        ogs_hash_unset_if_owner(upf_self()->ipv4_hash,
                sess->ipv4->addr, OGS_IPV4_LEN, sess);
        ogs_pfcp_ue_ip_free(sess->ipv4);
    }
    if (sess->ipv6) {
        ogs_hash_unset_if_owner(upf_self()->ipv6_hash, sess->ipv6->addr,
                OGS_IPV6_DEFAULT_PREFIX_LEN >> 3, sess);
        ogs_pfcp_ue_ip_free(sess->ipv6);
    }
    upf_sess_set_ue_ipv4_framed_routes(sess, NULL);
    upf_sess_set_ue_ipv6_framed_routes(sess, NULL);
    ogs_pfcp_sess_clear(&sess->pfcp);
    ogs_pfcp_pool_final(&sess->pfcp);
    ogs_free(sess);
}

/* All routes in the table, in order of creation */
static const char *routes(void)
{
    static char str[1024];
    upf_bgp_route_t *route = NULL;

    str[0] = 0;
    ogs_list_for_each(&upf_bgp_self()->route_list, route) {
        char buf[OGS_ADDRSTRLEN];

        inet_ntop(route->prefix.family == UPF_BGP_IPV4 ? AF_INET : AF_INET6,
                route->prefix.addr, buf, sizeof(buf));
        sprintf(str + strlen(str), "%s/%d*%d%s%s ", buf, route->prefix.len,
                route->refcount, route->netns[0] ? "@" : "", route->netns);
    }

    return str;
}

static void test_routes(abts_case *tc, void *data)
{
    char *framed4[] = { "10.99.1.7/24", "0.0.0.0/1", NULL };
    char *framed6[] = { "2001:db8:f00::/47", "2001:db8:f01::/48", NULL };
    char *framed6_less[] = { "2001:db8:f01::/48", NULL };
    test_sess_t a = sess_new(), b = sess_new(), c = sess_new();

    /* Nothing is done without configuration. */
    sess_set_ip(&a, "10.45.0.2", NULL);
    upf_bgp_sess_update(a.sess);
    ABTS_STR_EQUAL(tc, "", routes());

    ogs_assert(OGS_OK == parse_config("upf: { bgp: " N("") " }"));

    /* The IPv6 interface identifier is not part of the route. */
    sess_set_ip(&a, "10.45.0.2", "2001:db8:cafe:1::2");
    upf_bgp_sess_update(a.sess);
    ABTS_STR_EQUAL(tc, "10.45.0.2/32*1 2001:db8:cafe:1::/64*1 ", routes());
    upf_bgp_sess_update(a.sess);
    ABTS_STR_EQUAL(tc, "10.45.0.2/32*1 2001:db8:cafe:1::/64*1 ", routes());

    /* b takes over the address of a. The end of a does not withdraw it. */
    sess_set_ip(&b, "10.45.0.2", NULL);
    upf_bgp_sess_update(b.sess);
    ABTS_STR_EQUAL(tc, "10.45.0.2/32*2 2001:db8:cafe:1::/64*1 ", routes());
    sess_free(&a);
    ABTS_STR_EQUAL(tc, "10.45.0.2/32*1 ", routes());

    upf_sess_set_ue_ipv4_framed_routes(b.sess, framed4);
    upf_sess_set_ue_ipv6_framed_routes(b.sess, framed6);
    upf_bgp_sess_update(b.sess);
    ABTS_STR_EQUAL(tc, "10.45.0.2/32*1 10.99.1.0/24*1 0.0.0.0/1*1 "
            "2001:db8:f00::/47*1 2001:db8:f01::/48*1 ", routes());

    /* Removed framed routes are not announced any more. */
    upf_sess_set_ue_ipv4_framed_routes(b.sess, NULL);
    upf_sess_set_ue_ipv6_framed_routes(b.sess, framed6_less);
    upf_bgp_sess_update(b.sess);
    ABTS_STR_EQUAL(tc, "10.45.0.2/32*1 2001:db8:f01::/48*1 ", routes());

    /* A subnet in another network namespace */
    c.pdr->dnn = ogs_strdup("ims");
    sess_set_ip(&c, "10.46.0.9", NULL);
    upf_sess_set_ue_ipv6_framed_routes(c.sess, framed6_less);
    upf_bgp_sess_update(c.sess);
    ABTS_STR_EQUAL(tc, "10.45.0.2/32*1 2001:db8:f01::/48*1 "
            "10.46.0.9/32*1@ims 2001:db8:f01::/48*1@ims ", routes());

    sess_free(&b);
    sess_free(&c);
    ABTS_STR_EQUAL(tc, "", routes());
    reset_bgp();
}

/******************************************************************************
 * A neighbor on the loopback interface
 */
typedef struct peer_s {
    int fd;
    uint8_t buf[UPF_BGP_MAX_MSG_LEN * 2];
    size_t len;
    uint8_t msg[UPF_BGP_MAX_MSG_LEN];   /* Last message */
    int msg_len;
} peer_t;

/* Run the event loop of the UPF for a moment. */
static void run_upf(void)
{
    ogs_pollset_poll(ogs_runtime()->pollset, ogs_time_from_msec(2));
    ogs_timer_mgr_expire(ogs_runtime()->timer_mgr);
}

/* Returns the type, 0 if the UPF closes the connection, or -1 for a timeout. */
static int peer_recv_within(peer_t *peer, int msec)
{
    ogs_time_t deadline = ogs_get_monotonic_time() + ogs_time_from_msec(msec);

    do {
        upf_bgp_error_t error;
        uint8_t type;
        ssize_t n;

        peer->msg_len = upf_bgp_parse_header(
                peer->buf, peer->len, &type, &error);
        ogs_assert(peer->msg_len >= 0);
        if (peer->msg_len) {
            memcpy(peer->msg, peer->buf, peer->msg_len);
            peer->len -= peer->msg_len;
            memmove(peer->buf, peer->buf + peer->msg_len, peer->len);
            return type;
        }

        run_upf();
        n = recv(peer->fd, peer->buf + peer->len,
                sizeof(peer->buf) - peer->len, MSG_DONTWAIT);
        if (n > 0)
            peer->len += n;
        else if (n == 0 || errno == ECONNRESET)
            return 0;
    } while (ogs_get_monotonic_time() < deadline);

    return -1;
}

static int peer_recv(peer_t *peer)
{
    return peer_recv_within(peer, 3000);
}

static void peer_send(peer_t *peer, const uint8_t *msg, int len)
{
    ogs_assert(send(peer->fd, msg, len, 0) == len);
}

static void peer_send_open(peer_t *peer, uint32_t asn, uint32_t router_id)
{
    uint8_t msg[UPF_BGP_MAX_MSG_LEN];
    upf_bgp_open_t open;

    memset(&open, 0, sizeof(open));
    open.asn = asn;
    open.hold_time = 30;
    open.router_id = htobe32(router_id);
    open.family[0] = open.family[1] = open.as4 = open.route_refresh = true;
    peer_send(peer, msg, upf_bgp_build_open(msg, &open));
}

static void peer_send_keepalive(peer_t *peer)
{
    uint8_t msg[UPF_BGP_MAX_MSG_LEN];

    peer_send(peer, msg, upf_bgp_build_keepalive(msg));
}

static int listen_any(uint16_t *port)
{
    struct sockaddr_in sin;
    socklen_t len = sizeof(sin);
    int fd = socket(AF_INET, SOCK_STREAM, 0);

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htobe32(INADDR_LOOPBACK);
    ogs_assert(fd >= 0);
    ogs_assert(bind(fd, (struct sockaddr *)&sin, sizeof(sin)) == 0);
    ogs_assert(listen(fd, 5) == 0);
    ogs_assert(getsockname(fd, (struct sockaddr *)&sin, &len) == 0);
    ogs_nonblocking(fd);
    *port = be16toh(sin.sin_port);

    return fd;
}

static void peer_accept(peer_t *peer, int listener)
{
    int i;

    memset(peer, 0, sizeof(*peer));
    for (i = 0; i < 1000; i++) {
        run_upf();
        peer->fd = accept(listener, NULL, NULL);
        if (peer->fd >= 0)
            return;
    }
    ogs_assert_if_reached();
}

static void peer_connect(peer_t *peer, uint16_t port)
{
    struct sockaddr_in sin;

    memset(peer, 0, sizeof(*peer));
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htobe32(INADDR_LOOPBACK);
    sin.sin_port = htobe16(port);
    peer->fd = socket(AF_INET, SOCK_STREAM, 0);
    ogs_assert(peer->fd >= 0);
    ogs_assert(connect(peer->fd, (struct sockaddr *)&sin, sizeof(sin)) == 0);
}

static void peer_establish(abts_case *tc, peer_t *peer)
{
    ABTS_INT_EQUAL(tc, UPF_BGP_OPEN, peer_recv(peer));
    peer_send_open(peer, PEER_ASN, 1);
    ABTS_INT_EQUAL(tc, UPF_BGP_KEEPALIVE, peer_recv(peer));
    peer_send_keepalive(peer);
}

static void check_notification(abts_case *tc,
        peer_t *peer, int code, int subcode)
{
    ABTS_INT_EQUAL(tc, UPF_BGP_NOTIFICATION, peer_recv(peer));
    ABTS_INT_EQUAL(tc, code, peer->msg[UPF_BGP_HEADER_LEN]);
    ABTS_INT_EQUAL(tc, subcode, peer->msg[UPF_BGP_HEADER_LEN + 1]);
    ABTS_INT_EQUAL(tc, 0, peer_recv(peer));
    close(peer->fd);
}

#define ATTRS4 "0014" "40010100" "40020602010000fde9" "4003047f000001"
#define ATTRS6 "002f" "40010100" "40020602010000fde9" "900e001e" \
    "00020110" "20010db8000000000000000000000002" "00"

/* Start with a neighbor at the returned listening socket. */
static int start_bgp(const char *options, uint16_t server_port)
{
    char yaml[1024], server[128] = "";
    uint16_t port;
    int listener = listen_any(&port);

    if (server_port)
        ogs_snprintf(server, sizeof(server),
                "server: { address: 127.0.0.1, port: %d }, ", server_port);
    ogs_snprintf(yaml, sizeof(yaml), "upf: { bgp: { " BASE "%s"
            "neighbor: { address: 127.0.0.1, port: %d, asn: %d, "
            "next_hop: '2001:db8::2', %s } } }",
            server, port, PEER_ASN, options);
    ogs_assert(OGS_OK == parse_config(yaml));
    ogs_assert(OGS_OK == upf_bgp_open());

    return listener;
}

static void test_session(abts_case *tc, void *data)
{
    upf_bgp_t *bgp = upf_bgp_self();
    test_sess_t a = sess_new(), b = sess_new();
    uint8_t refresh[] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0, 23, UPF_BGP_ROUTE_REFRESH, 0, 1, 0, 1 };
    peer_t peer;
    int i, listener = start_bgp("", 0);

    /* This route exists before the session with the neighbor. */
    sess_set_ip(&a, "10.45.0.2", NULL);
    upf_bgp_sess_update(a.sess);

    peer_accept(&peer, listener);
    peer_establish(tc, &peer);
    ABTS_INT_EQUAL(tc, UPF_BGP_UPDATE, peer_recv(&peer));
    check_bytes(tc, MARKER "0030" "02" "0000" ATTRS4 "200a2d0002",
            peer.msg, peer.msg_len);

    /* An address that is set twice, once per PDR, is announced once. */
    sess_set_ip(&b, NULL, "2001:db8:cafe:1::2");
    upf_bgp_sess_update(b.sess);
    sess_set_ip(&b, NULL, "2001:db8:cafe:1::2");
    upf_bgp_sess_update(b.sess);
    ABTS_INT_EQUAL(tc, UPF_BGP_UPDATE, peer_recv(&peer));
    check_bytes(tc, MARKER "0046" "02" "0000" ATTRS6 "4020010db8cafe0001",
            peer.msg, peer.msg_len);

    /* The same address again right after it was released */
    upf_bgp_sess_withdraw(a.sess);
    upf_bgp_sess_update(a.sess);
    ABTS_INT_EQUAL(tc, -1, peer_recv_within(&peer, 50));

    peer_send(&peer, refresh, sizeof(refresh));
    ABTS_INT_EQUAL(tc, UPF_BGP_UPDATE, peer_recv(&peer));
    check_bytes(tc, MARKER "0030" "02" "0000" ATTRS4 "200a2d0002",
            peer.msg, peer.msg_len);

    upf_bgp_sess_withdraw(a.sess);
    ABTS_INT_EQUAL(tc, UPF_BGP_UPDATE, peer_recv(&peer));
    check_bytes(tc, MARKER "001c" "02" "0005" "200a2d0002" "0000",
            peer.msg, peer.msg_len);
    ABTS_STR_EQUAL(tc, "2001:db8:cafe:1::/64*1 ", routes());

    /* Keepalive and hold timer */
    ABTS_TRUE(tc, bgp->neighbor[0]->established->hold_time ==
            ogs_time_from_sec(30));
    bgp->neighbor[0]->established->keepalive_at = 1;
    upf_bgp_sess_update(a.sess); /* Restarts the timer */
    ABTS_INT_EQUAL(tc, UPF_BGP_KEEPALIVE, peer_recv(&peer));
    ABTS_INT_EQUAL(tc, UPF_BGP_UPDATE, peer_recv(&peer));
    bgp->neighbor[0]->established->hold_at = 1;
    upf_bgp_sess_update(a.sess);
    check_notification(tc, &peer, UPF_BGP_ERR_HOLD_TIMER, 0);
    ABTS_PTR_EQUAL(tc, NULL, bgp->neighbor[0]->established);

    /* All routes are announced again after a reconnect. */
    ABTS_TRUE(tc, bgp->neighbor[0]->connect_at > 0);
    bgp->neighbor[0]->connect_at = 1;
    upf_bgp_sess_update(a.sess);
    peer_accept(&peer, listener);
    peer_establish(tc, &peer);
    for (i = 0; i < 2; i++)
        ABTS_INT_EQUAL(tc, UPF_BGP_UPDATE, peer_recv(&peer));
    ABTS_INT_EQUAL(tc, -1, peer_recv_within(&peer, 50));

    upf_bgp_close();
    check_notification(tc, &peer,
            UPF_BGP_ERR_CEASE, UPF_BGP_ERR_CEASE_SHUTDOWN);

    sess_free(&a);
    sess_free(&b);
    close(listener);
    reset_bgp();
}

static void test_session_errors(abts_case *tc, void *data)
{
    upf_bgp_neighbor_t *neighbor;
    uint8_t garbage[UPF_BGP_HEADER_LEN];
    peer_t peer;
    int listener = start_bgp("", 0);

    neighbor = upf_bgp_self()->neighbor[0];

    peer_accept(&peer, listener);
    ABTS_INT_EQUAL(tc, UPF_BGP_OPEN, peer_recv(&peer));
    peer_send_open(&peer, PEER_ASN + 1, 1);
    check_notification(tc, &peer, UPF_BGP_ERR_OPEN, UPF_BGP_ERR_OPEN_PEER_AS);

    /* Each failure doubles the time to the next attempt. */
    ABTS_TRUE(tc, neighbor->backoff == ogs_time_from_sec(10));

    neighbor->connect_at = 1;
    ogs_timer_start(upf_bgp_self()->timer, 1);
    peer_accept(&peer, listener);
    ABTS_INT_EQUAL(tc, UPF_BGP_OPEN, peer_recv(&peer));
    peer_send_keepalive(&peer);
    check_notification(tc, &peer, UPF_BGP_ERR_FSM, UPF_BGP_ERR_FSM_OPENSENT);

    neighbor->connect_at = 1;
    ogs_timer_start(upf_bgp_self()->timer, 1);
    peer_accept(&peer, listener);
    peer_establish(tc, &peer);
    memset(garbage, 0, sizeof(garbage));
    peer_send(&peer, garbage, sizeof(garbage));
    check_notification(tc, &peer,
            UPF_BGP_ERR_HEADER, UPF_BGP_ERR_HEADER_NOT_SYNC);
    ABTS_PTR_EQUAL(tc, NULL, neighbor->established);

    close(listener);
    reset_bgp();
}

/* Both sides connect at the same time. router_id 1 of the peer is lower than
 * the one of the UPF, and 0xffffffff is higher. */
static void test_collision(abts_case *tc, void *data)
{
    const uint32_t router_id = data ? 0xffffffff : 1;
    upf_bgp_neighbor_t *neighbor;
    peer_t out, in, *winner, *loser;
    uint16_t server_port;
    int listener, tmp = listen_any(&server_port);

    close(tmp);
    listener = start_bgp("", server_port);
    neighbor = upf_bgp_self()->neighbor[0];

    peer_accept(&out, listener);
    ABTS_INT_EQUAL(tc, UPF_BGP_OPEN, peer_recv(&out));
    peer_connect(&in, server_port);
    ABTS_INT_EQUAL(tc, UPF_BGP_OPEN, peer_recv(&in));

    peer_send_open(&out, PEER_ASN, router_id);
    ABTS_INT_EQUAL(tc, UPF_BGP_KEEPALIVE, peer_recv(&out));
    peer_send_open(&in, PEER_ASN, router_id);

    winner = data ? &in : &out;
    loser = data ? &out : &in;
    check_notification(tc, loser,
            UPF_BGP_ERR_CEASE, UPF_BGP_ERR_CEASE_COLLISION);
    if (data)
        ABTS_INT_EQUAL(tc, UPF_BGP_KEEPALIVE, peer_recv(winner));
    peer_send_keepalive(winner);
    ABTS_INT_EQUAL(tc, -1, peer_recv_within(winner, 50));
    ABTS_PTR_EQUAL(tc, data ? &neighbor->in : &neighbor->out,
            neighbor->established);
    ABTS_TRUE(tc, neighbor->connect_at == 0);

    /* Another connection does not disturb the established session. */
    peer_connect(&in, server_port);
    ABTS_INT_EQUAL(tc, 0, peer_recv(&in));
    close(in.fd);
    ABTS_PTR_NOTNULL(tc, neighbor->established);

    if (!data)
        close(out.fd);
    close(listener);
    reset_bgp();
}

/* A neighbor that does not read: the UPF waits for it, without losing or
 * repeating a route. */
static void test_slow_neighbor(abts_case *tc, void *data)
{
    enum { NUM = 40000 };
    upf_bgp_t *bgp = upf_bgp_self();
    static uint8_t seen[NUM];
    ogs_pfcp_ue_ip_t *ue_ip;
    int i, n = 0, size = 4096, listener;
    peer_t peer;

    listener = start_bgp("", 0);
    setsockopt(listener, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));

    /* Only the addresses matter for the routes. */
    memset(seen, 0, sizeof(seen));
    ue_ip = ogs_calloc(1, sizeof(*ue_ip));
    ogs_assert(ue_ip);

    peer_accept(&peer, listener);
    peer_establish(tc, &peer);
    ABTS_INT_EQUAL(tc, -1, peer_recv_within(&peer, 20));
    ABTS_PTR_NOTNULL(tc, bgp->neighbor[0]->established);
    setsockopt(bgp->neighbor[0]->established->fd,
            SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));

    {
        upf_sess_t *many = ogs_calloc(NUM, sizeof(*many));
        int stalled = 0;

        ogs_assert(many);
        for (i = 0; i < NUM; i++) {
            ue_ip->addr[0] = htobe32(0x0a000000 + i);
            many[i].ipv4 = ue_ip;
            upf_bgp_sess_update(&many[i]);
        }
        /* The neighbor does not read. */
        for (i = 0; i < 50; i++) {
            run_upf();
            if (bgp->neighbor[0]->established->sendlen)
                stalled = 1;
        }
        ABTS_INT_EQUAL(tc, 1, stalled);

        while (n < NUM && peer_recv(&peer) == UPF_BGP_UPDATE) {
            const uint8_t *p = peer.msg + UPF_BGP_HEADER_LEN + 4 + 20;

            for (; p < peer.msg + peer.msg_len; p += 5) {
                i = (p[2] << 16 | p[3] << 8 | p[4]);
                ogs_assert(p[0] == 32 && p[1] == 10 && i < NUM);
                ABTS_INT_EQUAL(tc, 0, seen[i]);
                seen[i] = 1;
                n++;
            }
        }
        ABTS_INT_EQUAL(tc, NUM, n);
        ABTS_PTR_EQUAL(tc, NULL, ogs_list_first(&bgp->dirty_list));

        /* Routes are freed although the neighbor is lost meanwhile. */
        for (i = 0; i < NUM; i++)
            upf_bgp_sess_withdraw(&many[i]);
        close(peer.fd);
        for (i = 0; i < 100 && bgp->neighbor[0]->established; i++)
            run_upf();
        ABTS_PTR_EQUAL(tc, NULL, bgp->neighbor[0]->established);
        ABTS_PTR_EQUAL(tc, NULL, ogs_list_first(&bgp->route_list));
        ogs_free(many);
    }

    ogs_free(ue_ip);
    close(listener);
    reset_bgp();
}

abts_suite *test_upf_bgp(abts_suite *suite)
{
    ogs_log_level_e pfcp_level = ogs_log_get_domain_level(__ogs_pfcp_domain);
    ogs_log_level_e upf_level = ogs_log_get_domain_level(__upf_log_domain);
    unsigned int i;

    /* No metrics: the library cannot be initialized again after
     * test_upf_context(), and nothing here uses it. */
    ogs_runtime_context_init();
    ogs_runtime()->pool.nf = 8;
    ogs_runtime()->pool.sess = 8;
    ogs_runtime()->timer_mgr = ogs_timer_mgr_create(16);
    ogs_runtime()->pollset = ogs_pollset_create(16);
    ogs_pfcp_context_init();
    ogs_log_set_domain_level(__ogs_pfcp_domain, pfcp_level);
    upf_context_init();
    ogs_log_set_domain_level(__upf_log_domain, upf_level);
    /* First, because a subnet without a DNN is used for all DNNs. */
    ogs_assert(ogs_pfcp_subnet_add(
                "10.46.0.0", "16", "10.46.0.1", "ims", "ogstun", "ims"));
    ogs_assert(ogs_pfcp_subnet_add(
                "10.45.0.0", "16", "10.45.0.1", NULL, "ogstun", NULL));
    ogs_assert(ogs_pfcp_subnet_add("2001:db8:cafe::", "48",
                "2001:db8:cafe::1", NULL, "ogstun", NULL));
    ogs_assert(OGS_OK == ogs_pfcp_ue_pool_generate());

    suite = ADD_SUITE(suite)

    abts_run_test(suite, test_build_open, NULL);
    abts_run_test(suite, test_build_update, NULL);
    abts_run_test(suite, test_build_update_full, NULL);
    abts_run_test(suite, test_parse_malformed, NULL);
    for (i = 0; i < OGS_ARRAY_SIZE(config_cases); i++)
        abts_run_test(suite, test_config, (void *)&config_cases[i]);
    abts_run_test(suite, test_config_ttl, NULL);
    abts_run_test(suite, test_routes, NULL);

    /* The sessions below are closed on purpose, which logs warnings. */
    ogs_log_set_domain_level(__upf_log_domain, OGS_LOG_FATAL);
    abts_run_test(suite, test_session, NULL);
    abts_run_test(suite, test_session_errors, NULL);
    abts_run_test(suite, test_collision, NULL);
    abts_run_test(suite, test_collision, (void *)1);
    abts_run_test(suite, test_slow_neighbor, NULL);
    ogs_log_set_domain_level(__upf_log_domain, upf_level);

    upf_context_final();
    ogs_pfcp_context_final();
    ogs_pollset_destroy(ogs_runtime()->pollset);
    ogs_runtime()->pollset = NULL;
    ogs_timer_mgr_destroy(ogs_runtime()->timer_mgr);
    ogs_runtime()->timer_mgr = NULL;
    ogs_runtime_context_final();

    return suite;
}
