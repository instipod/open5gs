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
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#include "upf/context.h"
#include "upf/rule-match.h"
#include "core/abts.h"

/* How many of the index's stored keys are the klen bytes at key. */
static int count_key(ogs_hash_t *hash, const void *key, int klen)
{
    ogs_hash_index_t *hi;
    int n = 0;

    for (hi = ogs_hash_first(hash); hi; hi = ogs_hash_next(hi))
        if (ogs_hash_this_key_len(hi) == klen &&
            !memcmp(ogs_hash_this_key(hi), key, klen))
            n++;

    return n;
}

static void set_ue_ipv4(abts_case *tc, upf_sess_t *sess,
        ogs_pfcp_pdr_t *pdr, uint32_t addr)
{
    memset(&pdr->ue_ip_addr, 0, sizeof(pdr->ue_ip_addr));
    pdr->ue_ip_addr.ipv4 = 1;
    pdr->ue_ip_addr.addr = addr;
    pdr->ue_ip_addr_len = OGS_IPV4_LEN + 1;
    ABTS_INT_EQUAL(tc, OGS_PFCP_CAUSE_REQUEST_ACCEPTED,
            upf_sess_set_ue_ip(sess, OGS_PDU_SESSION_TYPE_IPV4, pdr));
}

/*
 * A session of the same PFCP node may take over a UE address. When the
 * previous session moves away, the address must still find the new owner.
 */
static void test_ue_ip_takeover(abts_case *tc, void *data)
{
    ogs_pfcp_node_t node;
    upf_sess_t *a = NULL, *b = NULL;
    ogs_pfcp_pdr_t *pdr_a = NULL, *pdr_b = NULL;
    uint32_t x = htobe32(0x0a2d0010), y = htobe32(0x0a2d0020);

    memset(&node, 0, sizeof(node));
    a = ogs_calloc(1, sizeof(*a));
    b = ogs_calloc(1, sizeof(*b));
    ogs_assert(a && b);
    ogs_pfcp_pool_init(&a->pfcp);
    ogs_pfcp_pool_init(&b->pfcp);
    a->pfcp_node = b->pfcp_node = &node;
    pdr_a = ogs_pfcp_pdr_add(&a->pfcp);
    pdr_b = ogs_pfcp_pdr_add(&b->pfcp);

    set_ue_ipv4(tc, a, pdr_a, x);
    set_ue_ipv4(tc, b, pdr_b, x);
    ABTS_PTR_EQUAL(tc, b, upf_sess_find_by_ipv4(x));

    /* The index holds the address itself: its contents and length. */
    ABTS_INT_EQUAL(tc, 1, count_key(upf_self()->ipv4_hash, &x, OGS_IPV4_LEN));

    /* a moves to another address and frees the one it held. */
    set_ue_ipv4(tc, a, pdr_a, y);
    ABTS_PTR_EQUAL(tc, a, upf_sess_find_by_ipv4(y));
    ABTS_PTR_EQUAL(tc, b, upf_sess_find_by_ipv4(x));
    ABTS_INT_EQUAL(tc, 1, count_key(upf_self()->ipv4_hash, &x, OGS_IPV4_LEN));
    ABTS_INT_EQUAL(tc, 1, count_key(upf_self()->ipv4_hash, &y, OGS_IPV4_LEN));

    ogs_hash_set(upf_self()->ipv4_hash, &x, OGS_IPV4_LEN, NULL);
    ogs_hash_set(upf_self()->ipv4_hash, &y, OGS_IPV4_LEN, NULL);
    ogs_pfcp_ue_ip_free(a->ipv4);
    ogs_pfcp_ue_ip_free(b->ipv4);

    ogs_pfcp_sess_clear(&a->pfcp);
    ogs_pfcp_sess_clear(&b->pfcp);
    ogs_pfcp_pool_final(&a->pfcp);
    ogs_pfcp_pool_final(&b->pfcp);
    ogs_free(a);
    ogs_free(b);
}

/*
 * The buffers of the packet pool are reused, so the bytes past a packet
 * are the tail of an earlier one. A packet too short to hold a
 * destination address must not be matched against them.
 */
static void test_find_by_ue_ip_short_packet(abts_case *tc, void *data)
{
    ogs_pfcp_node_t node;
    upf_sess_t *sess = NULL;
    ogs_pfcp_pdr_t *pdr = NULL;
    ogs_pkbuf_t *pkbuf = NULL;
    uint32_t addr = htobe32(0x0a2d0030); /* 10.45.0.48 */
    uint8_t *p = NULL;
    ogs_log_level_e upf_level = ogs_log_get_domain_level(__upf_log_domain);

    memset(&node, 0, sizeof(node));
    sess = ogs_calloc(1, sizeof(*sess));
    ogs_assert(sess);
    ogs_pfcp_pool_init(&sess->pfcp);
    sess->pfcp_node = &node;
    pdr = ogs_pfcp_pdr_add(&sess->pfcp);
    set_ue_ipv4(tc, sess, pdr, addr);

    pkbuf = ogs_pkbuf_alloc(NULL, 20);
    ogs_assert(pkbuf);
    pkbuf->len = 20;
    p = (uint8_t *)pkbuf->data;
    memset(p, 0, 20);
    p[0] = 0x45; /* IPv4, five-word header */
    memcpy(p + 16, &addr, sizeof(addr)); /* Destination Address */

    /* A whole header: the destination address finds its session. */
    ABTS_PTR_EQUAL(tc, sess, upf_sess_find_by_ue_ip_address(pkbuf));

    /* One byte cannot carry a destination address. */
    ogs_log_set_domain_level(__upf_log_domain, OGS_LOG_FATAL);
    pkbuf->len = 1;
    ABTS_PTR_EQUAL(tc, NULL, upf_sess_find_by_ue_ip_address(pkbuf));
    ogs_log_set_domain_level(__upf_log_domain, upf_level);

    ogs_pkbuf_free(pkbuf);

    ogs_hash_set(upf_self()->ipv4_hash, &addr, OGS_IPV4_LEN, NULL);
    ogs_pfcp_ue_ip_free(sess->ipv4);
    ogs_pfcp_sess_clear(&sess->pfcp);
    ogs_pfcp_pool_final(&sess->pfcp);
    ogs_free(sess);
}

static void set_cp_f_seid(ogs_pfcp_session_establishment_request_t *req,
        uint8_t *buf, uint8_t flags, uint64_t seid, int len)
{
    uint64_t be = htobe64(seid);
    uint32_t addr = htobe32(0x7f000005); /* 127.0.0.5 */

    buf[0] = flags;
    memcpy(buf + 1, &be, sizeof(be));
    memcpy(buf + 1 + sizeof(be), &addr, sizeof(addr));
    req->cp_f_seid.presence = 1;
    req->cp_f_seid.data = buf;
    req->cp_f_seid.len = len;
}

/*
 * TS 29.244 8.2.1, 7.6: when no session can be used, the cause tells why.
 * A missing CP F-SEID is "Mandatory IE missing", a malformed one is
 * "Mandatory IE incorrect", and a full session pool is "No resources
 * available".
 */
static void test_sess_add_cause(abts_case *tc, void *data)
{
    ogs_pfcp_message_t message;
    ogs_pfcp_session_establishment_request_t *req =
        &message.pfcp_session_establishment_request;
    uint8_t buf[1 + 8 + OGS_IPV4_LEN];
    upf_sess_t *sess[9];
    bool created = true;
    uint8_t cause = 0;
    int i, n;
    ogs_log_level_e pfcp_level = ogs_log_get_domain_level(__ogs_pfcp_domain);
    ogs_log_level_e upf_level = ogs_log_get_domain_level(__upf_log_domain);

    /* Every rejection below deliberately logs an error. */
    ogs_log_set_domain_level(__ogs_pfcp_domain, OGS_LOG_FATAL);
    ogs_log_set_domain_level(__upf_log_domain, OGS_LOG_FATAL);

    memset(&message, 0, sizeof(message));

    /* No CP F-SEID */
    ABTS_PTR_EQUAL(tc, NULL,
            upf_sess_add_by_message(&message, &created, &cause));
    ABTS_INT_EQUAL(tc, OGS_PFCP_CAUSE_MANDATORY_IE_MISSING, cause);
    ABTS_INT_EQUAL(tc, false, created);

    /* Neither V4 nor V6 */
    set_cp_f_seid(req, buf, 0x00, 1, 9);
    ABTS_PTR_EQUAL(tc, NULL,
            upf_sess_add_by_message(&message, &created, &cause));
    ABTS_INT_EQUAL(tc, OGS_PFCP_CAUSE_MANDATORY_IE_INCORRECT, cause);

    /* V4 without the address */
    set_cp_f_seid(req, buf, 0x02, 1, 9);
    ABTS_PTR_EQUAL(tc, NULL,
            upf_sess_add_by_message(&message, &created, &cause));
    ABTS_INT_EQUAL(tc, OGS_PFCP_CAUSE_MANDATORY_IE_INCORRECT, cause);

    /* Fill the pool (ogs_runtime()->pool.sess = 8) */
    for (n = 0; n < (int)OGS_ARRAY_SIZE(sess); n++) {
        set_cp_f_seid(req, buf, 0x02, n + 1, sizeof(buf));
        sess[n] = upf_sess_add_by_message(&message, &created, &cause);
        if (!sess[n])
            break;
        ABTS_INT_EQUAL(tc, true, created);
        ABTS_INT_EQUAL(tc, OGS_PFCP_CAUSE_REQUEST_ACCEPTED, cause);
    }
    ABTS_INT_EQUAL(tc, 8, n);
    ABTS_INT_EQUAL(tc, OGS_PFCP_CAUSE_NO_RESOURCES_AVAILABLE, cause);
    ABTS_INT_EQUAL(tc, false, created);

    /* A known CP F-SEID still finds its session while the pool is full */
    set_cp_f_seid(req, buf, 0x02, 1, sizeof(buf));
    ABTS_PTR_EQUAL(tc, sess[0],
            upf_sess_add_by_message(&message, &created, &cause));
    ABTS_INT_EQUAL(tc, OGS_PFCP_CAUSE_REQUEST_ACCEPTED, cause);
    ABTS_INT_EQUAL(tc, false, created);

    for (i = 0; i < n; i++)
        upf_sess_remove(sess[i]);

    ogs_log_set_domain_level(__upf_log_domain, upf_level);
    ogs_log_set_domain_level(__ogs_pfcp_domain, pfcp_level);
}

/* A device is identified by its name and its network namespace. */
static void test_dev_netns(abts_case *tc, void *data)
{
    ogs_pfcp_subnet_t *a = NULL, *b = NULL, *c = NULL;
    ogs_pfcp_dev_t *dev = ogs_pfcp_dev_find("ogstun", NULL);

    ABTS_PTR_NOTNULL(tc, dev);
    ABTS_STR_EQUAL(tc, "", dev->netns);

    a = ogs_pfcp_subnet_add(
            "10.46.0.0", "16", "10.46.0.1", "ims", "ogstun", "ims");
    b = ogs_pfcp_subnet_add(
            "2001:db8:babe::", "48", NULL, "ims", "ogstun", "ims");
    c = ogs_pfcp_subnet_add(
            "10.47.0.0", "16", "10.47.0.1", "iot", "ogstun", "iot");
    ogs_assert(a && b && c);

    ABTS_STR_EQUAL(tc, "ims", a->dev->netns);
    ABTS_STR_EQUAL(tc, "iot", c->dev->netns);
    ABTS_TRUE(tc, a->dev != dev);
    ABTS_TRUE(tc, a->dev != c->dev);
    ABTS_PTR_EQUAL(tc, a->dev, b->dev);
    ABTS_PTR_EQUAL(tc, dev, ogs_pfcp_dev_find("ogstun", NULL));

    ogs_pfcp_dev_remove(a->dev);
    ogs_pfcp_dev_remove(c->dev);
    ogs_pfcp_subnet_remove(a);
    ogs_pfcp_subnet_remove(b);
    ogs_pfcp_subnet_remove(c);
}

typedef struct server_netns_case_s {
    const char *yaml;
    int result;
    const char *netns[2];   /* Of each server. NULL : Current netns */
} server_netns_case_t;

static const server_netns_case_t pfcp_netns_cases[] = {
    { "upf: { pfcp: { server: [{ address: 127.0.0.7 }] } }",
        OGS_OK, { NULL } },
    { "upf: { pfcp: { server: [{ address: 127.0.0.7, netns: epc }] } }",
        OGS_OK, { "epc" } },
    { "upf: { pfcp: { server: [{ address: 127.0.0.7, netns: epc }, "
        "{ address: 127.0.0.8, netns: epc }] } }",
        OGS_OK, { "epc", "epc" } },
    /* There is only one socket to send from. */
    { "upf: { pfcp: { server: [{ address: 127.0.0.7, netns: epc }, "
        "{ address: 127.0.0.8 }] } }", OGS_ERROR, { NULL } },
    { "upf: { pfcp: { server: [{ address: 127.0.0.7 }, "
        "{ address: '::1', netns: epc }] } }", OGS_ERROR, { NULL } },
    { "upf: { pfcp: { server: [{ address: 127.0.0.7, netns: '' }] } }",
        OGS_ERROR, { NULL } },
    { "upf: { pfcp: { server: [{ address: 127.0.0.7, netns: [epc] }] } }",
        OGS_ERROR, { NULL } },
    /* Must not fall back to the devices of the current namespace. */
    { "upf: { pfcp: { server: [{ dev: lo, netns: /nonexistent/ns }] } }",
        OGS_ERROR, { NULL } },
    { "upf: { pfcp: { server: [{ address: 127.0.0.7 }], "
        "client: { smf: [{ address: 127.0.0.4, netns: epc }] } } }",
        OGS_ERROR, { NULL } },
};

static const server_netns_case_t gtpu_netns_cases[] = {
    { "upf: { gtpu: { server: [{ address: 127.0.0.7 }] } }",
        OGS_OK, { NULL } },
    /* N3 and N9 have their own sockets. */
    { "upf: { gtpu: { server: ["
        "{ address: 127.0.0.7, interface: n3, netns: ran }, "
        "{ address: 127.0.0.8, interface: n9 }] } }",
        OGS_OK, { "ran", NULL } },
    { "upf: { gtpu: { server: [{ address: 127.0.0.7, netns: '' }] } }",
        OGS_ERROR, { NULL } },
    { "upf: { gtpu: { server: [{ dev: lo, netns: /nonexistent/ns }] } }",
        OGS_ERROR, { NULL } },
};

static void check_server_netns(abts_case *tc,
        const server_netns_case_t *test, ogs_list_t *list,
        int (*parse)(const char *local, const char *remote))
{
    yaml_parser_t parser;
    yaml_document_t document;
    void *saved_document = ogs_config()->document;
    ogs_socknode_t *node = NULL;
    int *domain[] = {
        &__ogs_config_domain, &__ogs_sock_domain,
        &__ogs_gtp_domain, &__ogs_pfcp_domain
    };
    ogs_log_level_e level[OGS_ARRAY_SIZE(domain)];
    int i, rv;

    rv = yaml_parser_initialize(&parser);
    ogs_assert(rv);
    yaml_parser_set_input_string(&parser,
            (const unsigned char *)test->yaml, strlen(test->yaml));
    rv = yaml_parser_load(&parser, &document);
    yaml_parser_delete(&parser);
    ogs_assert(rv);
    ogs_config()->document = &document;

    for (i = 0; i < OGS_ARRAY_SIZE(domain); i++) {
        level[i] = ogs_log_get_domain_level(*domain[i]);
        if (test->result == OGS_ERROR)
            ogs_log_set_domain_level(*domain[i], OGS_LOG_FATAL);
    }
    rv = parse("upf", "smf");
    for (i = 0; i < OGS_ARRAY_SIZE(domain); i++)
        ogs_log_set_domain_level(*domain[i], level[i]);

    ABTS_INT_EQUAL(tc, test->result, rv);

    if (rv == OGS_OK) {
        i = 0;
        ogs_list_for_each(list, node) {
            ogs_assert(i < OGS_ARRAY_SIZE(test->netns));
            ABTS_STR_EQUAL(tc, test->netns[i] ? test->netns[i] : "",
                    node->netns ? node->netns : "");
            i++;
        }
        ABTS_TRUE(tc, i > 0);
    }

    ogs_config()->document = saved_document;
    yaml_document_delete(&document);
}

static void test_pfcp_server_netns(abts_case *tc, void *data)
{
    check_server_netns(tc, data,
            &ogs_pfcp_self()->pfcp_list, ogs_pfcp_context_parse_config);

    ogs_socknode_remove_all(&ogs_pfcp_self()->pfcp_list);
    ogs_socknode_remove_all(&ogs_pfcp_self()->pfcp_list6);
}

static void test_gtpu_server_netns(abts_case *tc, void *data)
{
    ogs_log_level_e gtp_level = ogs_log_get_domain_level(__ogs_gtp_domain);

    ogs_gtp_context_init(OGS_MAX_NUM_OF_GTPU_RESOURCE);
    ogs_log_set_domain_level(__ogs_gtp_domain, gtp_level);

    check_server_netns(tc, data,
            &ogs_gtp_self()->gtpu_list, ogs_gtp_context_parse_config);

    ogs_socknode_remove_all(&ogs_gtp_self()->gtpu_list);
    ogs_gtp_context_final();
}

typedef struct hairpin_case_s {
    const char *yaml;
    int result;
    bool expected;
} hairpin_case_t;

static const hairpin_case_t hairpin_cases[] = {
    { "upf: { gtpu: }", OGS_OK, true },
    { "upf: { ue_to_ue_hairpin: true }", OGS_OK, true },
    { "upf: { ue_to_ue_hairpin: false }", OGS_OK, false },
    { "upf: { ue_to_ue_hairpin: [false] }", OGS_ERROR, true },
};

/* The hairpin is on by default, and an invalid value is an error. */
static void test_ue_to_ue_hairpin_config(abts_case *tc, void *data)
{
    const hairpin_case_t *test = data;
    yaml_parser_t parser;
    yaml_document_t document;
    void *saved_document = ogs_config()->document;
    ogs_socknode_t node;
    ogs_log_level_e config_level =
        ogs_log_get_domain_level(__ogs_config_domain);
    ogs_log_level_e upf_level = ogs_log_get_domain_level(__upf_log_domain);
    int rv;

    rv = yaml_parser_initialize(&parser);
    ogs_assert(rv);
    yaml_parser_set_input_string(&parser,
            (const unsigned char *)test->yaml, strlen(test->yaml));
    rv = yaml_parser_load(&parser, &document);
    yaml_parser_delete(&parser);
    ogs_assert(rv);

    /* The configuration is only valid with a GTP-U server. */
    memset(&node, 0, sizeof(node));
    ogs_list_add(&ogs_gtp_self()->gtpu_list, &node);
    ogs_config()->document = &document;

    ABTS_TRUE(tc, upf_self()->ue_to_ue_hairpin);

    if (test->result == OGS_ERROR) {
        ogs_log_set_domain_level(__ogs_config_domain, OGS_LOG_FATAL);
        ogs_log_set_domain_level(__upf_log_domain, OGS_LOG_FATAL);
    }
    ABTS_INT_EQUAL(tc, test->result, upf_context_parse_config());
    ogs_log_set_domain_level(__upf_log_domain, upf_level);
    ogs_log_set_domain_level(__ogs_config_domain, config_level);

    ABTS_INT_EQUAL(tc, test->expected, upf_self()->ue_to_ue_hairpin);

    upf_self()->ue_to_ue_hairpin = true;
    ogs_config()->document = saved_document;
    ogs_list_remove(&ogs_gtp_self()->gtpu_list, &node);
    yaml_document_delete(&document);
}

abts_suite *test_upf_context(abts_suite *suite)
{
    ogs_log_level_e pfcp_level = ogs_log_get_domain_level(__ogs_pfcp_domain);
    ogs_log_level_e upf_level = ogs_log_get_domain_level(__upf_log_domain);
    unsigned int i;

    ogs_runtime_context_init();
    ogs_config()->metrics.max_specs = 512;
    upf_metrics_init();
    ogs_runtime()->pool.nf = 8;
    ogs_runtime()->pool.sess = 8;
    ogs_runtime()->timer_mgr = ogs_timer_mgr_create(16);
    ogs_pfcp_context_init();
    ogs_log_set_domain_level(__ogs_pfcp_domain, pfcp_level);
    upf_context_init();
    ogs_log_set_domain_level(__upf_log_domain, upf_level);
    ogs_assert(ogs_pfcp_subnet_add(
                "10.45.0.0", "16", "10.45.0.1", NULL, "ogstun", NULL));
    ogs_assert(OGS_OK == ogs_pfcp_ue_pool_generate());

    suite = ADD_SUITE(suite)

    abts_run_test(suite, test_ue_ip_takeover, NULL);
    abts_run_test(suite, test_find_by_ue_ip_short_packet, NULL);
    abts_run_test(suite, test_sess_add_cause, NULL);
    abts_run_test(suite, test_dev_netns, NULL);
    for (i = 0; i < OGS_ARRAY_SIZE(pfcp_netns_cases); i++)
        abts_run_test(suite, test_pfcp_server_netns,
                (void *)&pfcp_netns_cases[i]);
    for (i = 0; i < OGS_ARRAY_SIZE(gtpu_netns_cases); i++)
        abts_run_test(suite, test_gtpu_server_netns,
                (void *)&gtpu_netns_cases[i]);
    for (i = 0; i < OGS_ARRAY_SIZE(hairpin_cases); i++)
        abts_run_test(suite, test_ue_to_ue_hairpin_config,
                (void *)&hairpin_cases[i]);

    upf_context_final();
    ogs_pfcp_context_final();
    ogs_timer_mgr_destroy(ogs_runtime()->timer_mgr);
    ogs_runtime()->timer_mgr = NULL;
    upf_metrics_final();
    ogs_runtime_context_final();

    return suite;
}
