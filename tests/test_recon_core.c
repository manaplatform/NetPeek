#include "test.h"

#include "recon/context.h"
#include "recon/submodules/os_detect/os_pipeline_priv.h"
#include "recon/evidence.h"
#include "recon/graph.h"
#include "recon/module.h"
#include "recon/query.h"
#include "recon/recon.h"

static void test_recon_context_lifecycle(void)
{
    np_config_t *cfg = np_config_create();
    ASSERT_TRUE(cfg != NULL);

    np_recon_context_t *ctx = np_recon_create(cfg);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_TRUE(ctx->run_id != 0);
    ASSERT_EQ_INT(0, (int)np_graph_node_count(ctx));
    ASSERT_EQ_INT(0, (int)np_evidence_count(ctx));

    np_recon_destroy(ctx);
    np_config_destroy(cfg);
}

static void test_recon_graph_and_evidence(void)
{
    np_config_t *cfg = np_config_create();
    ASSERT_TRUE(cfg != NULL);

    np_recon_context_t *ctx = np_recon_create(cfg);
    ASSERT_TRUE(ctx != NULL);

    np_target_t target;
    memset(&target, 0, sizeof(target));
    strncpy(target.ip, "127.0.0.1", sizeof(target.ip) - 1);

    np_port_result_t port;
    memset(&port, 0, sizeof(port));
    port.port = 80;
    strncpy(port.proto, "tcp", sizeof(port.proto) - 1);
    port.state = NP_PORT_OPEN;
    strncpy(port.service, "http", sizeof(port.service) - 1);

    uint64_t host_id = np_graph_add_host(ctx, &target);
    uint64_t svc_id = np_graph_add_service(ctx, &port);
    ASSERT_TRUE(host_id > 0);
    ASSERT_TRUE(svc_id > 0);

    np_graph_link(ctx, host_id, svc_id, "host_has_service");

    np_evidence_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.source_module = "test";
    ev.description = "service banner";
    ev.confidence = 0.90;

    uint64_t ev_id = np_evidence_add(ctx, svc_id, &ev);
    ASSERT_TRUE(ev_id > 0);

    ASSERT_EQ_INT(2, (int)np_graph_node_count(ctx));
    ASSERT_EQ_INT(1, (int)np_graph_edge_count(ctx));
    ASSERT_EQ_INT(1, (int)np_evidence_count(ctx));

    np_recon_destroy(ctx);
    np_config_destroy(cfg);
}

static void test_recon_graph_service_sync_from_targets(void)
{
    np_config_t *cfg = np_config_create();
    ASSERT_TRUE(cfg != NULL);

    cfg->target_count = 1;
    cfg->targets = calloc(1, sizeof(np_target_t));
    ASSERT_TRUE(cfg->targets != NULL);

    np_target_t *target = &cfg->targets[0];
    strncpy(target->ip, "127.0.0.1", sizeof(target->ip) - 1);
    strncpy(target->hostname, "localhost", sizeof(target->hostname) - 1);

    target->port_count = 1;
    target->results = calloc(1, sizeof(np_port_result_t));
    ASSERT_TRUE(target->results != NULL);

    target->results[0].port = 443;
    strncpy(target->results[0].proto, "tcp", sizeof(target->results[0].proto) - 1);
    target->results[0].state = NP_PORT_OPEN;
    strncpy(target->results[0].service, "https", sizeof(target->results[0].service) - 1);

    np_recon_context_t *ctx = np_recon_create(cfg);
    ASSERT_TRUE(ctx != NULL);

    uint64_t host_id = np_graph_add_host(ctx, target);
    uint64_t svc_id = np_graph_add_service(ctx, &target->results[0]);
    ASSERT_TRUE(host_id > 0);
    ASSERT_TRUE(svc_id > 0);
    np_graph_link(ctx, host_id, svc_id, NP_RECON_REL_EXPOSES);

    strncpy(target->results[0].product, "nginx", sizeof(target->results[0].product) - 1);
    strncpy(target->results[0].version, "1.27.4", sizeof(target->results[0].version) - 1);

    ASSERT_EQ_INT(NP_OK, np_graph_sync_services_from_targets(ctx));

    np_service_view_t *services = NULL;
    uint32_t service_count = np_query_services(ctx, host_id, &services);
    ASSERT_EQ_INT(1, (int)service_count);
    ASSERT_TRUE(services != NULL);
    ASSERT_EQ_STR("tcp", services[0].proto);
    ASSERT_EQ_STR("nginx", services[0].product);
    ASSERT_EQ_STR("1.27.4", services[0].version);
    np_query_free(services);

    np_recon_destroy(ctx);
    np_config_destroy(cfg);
}

NP_TEST(test_recon_query_services_uses_per_service_proto)
{
    np_config_t *cfg = np_config_create();
    ASSERT_TRUE(cfg != NULL);
    cfg->scan_type = NP_SCAN_TCP_CONNECT;

    np_recon_context_t *ctx = np_recon_create(cfg);
    ASSERT_TRUE(ctx != NULL);

    np_target_t target;
    memset(&target, 0, sizeof(target));
    strncpy(target.ip, "127.0.0.1", sizeof(target.ip) - 1);

    np_port_result_t tcp_svc;
    memset(&tcp_svc, 0, sizeof(tcp_svc));
    tcp_svc.port = 80;
    strncpy(tcp_svc.proto, "tcp", sizeof(tcp_svc.proto) - 1);
    tcp_svc.state = NP_PORT_OPEN;
    strncpy(tcp_svc.service, "http", sizeof(tcp_svc.service) - 1);

    np_port_result_t udp_svc;
    memset(&udp_svc, 0, sizeof(udp_svc));
    udp_svc.port = 53;
    strncpy(udp_svc.proto, "udp", sizeof(udp_svc.proto) - 1);
    udp_svc.state = NP_PORT_OPEN;
    strncpy(udp_svc.service, "domain", sizeof(udp_svc.service) - 1);

    uint64_t host_id = np_graph_add_host(ctx, &target);
    uint64_t tcp_id = np_graph_add_service(ctx, &tcp_svc);
    uint64_t udp_id = np_graph_add_service(ctx, &udp_svc);
    ASSERT_TRUE(host_id > 0);
    ASSERT_TRUE(tcp_id > 0);
    ASSERT_TRUE(udp_id > 0);

    np_graph_link(ctx, host_id, tcp_id, NP_RECON_REL_EXPOSES);
    np_graph_link(ctx, host_id, udp_id, NP_RECON_REL_EXPOSES);

    np_service_view_t *services = NULL;
    uint32_t service_count = np_query_services(ctx, host_id, &services);
    ASSERT_EQ_INT(2, (int)service_count);
    ASSERT_TRUE(services != NULL);

    bool saw_tcp = false;
    bool saw_udp = false;
    for (uint32_t i = 0; i < service_count; i++)
    {
        if (services[i].port == 80)
        {
            ASSERT_EQ_STR("tcp", services[i].proto);
            saw_tcp = true;
        }
        if (services[i].port == 53)
        {
            ASSERT_EQ_STR("udp", services[i].proto);
            saw_udp = true;
        }
    }
    ASSERT_TRUE(saw_tcp);
    ASSERT_TRUE(saw_udp);

    np_query_free(services);
    np_recon_destroy(ctx);
    np_config_destroy(cfg);
}

static void test_os_detect_port_discovery_stats_ingest(void)
{
    np_config_t *cfg = np_config_create();
    ASSERT_TRUE(cfg != NULL);

    cfg->target_count = 1;
    cfg->targets = calloc(1, sizeof(np_target_t));
    ASSERT_TRUE(cfg->targets != NULL);

    np_target_t *tgt = &cfg->targets[0];
    strncpy(tgt->hostname, "manadev.net", sizeof(tgt->hostname) - 1);
    strncpy(tgt->ip, "194.146.123.183", sizeof(tgt->ip) - 1);
    tgt->host_discovered = true;
    tgt->host_up = true;

    /* Simulate port discovery finding 3 open ports */
    uint16_t open_ports[] = {22, 80, 443};
    tgt->port_count = 3;
    tgt->results = calloc(3, sizeof(np_port_result_t));
    ASSERT_TRUE(tgt->results != NULL);
    for (int i = 0; i < 3; i++)
    {
        tgt->results[i].port = open_ports[i];
        tgt->results[i].state = NP_PORT_OPEN;
        strncpy(tgt->results[i].proto, "tcp", sizeof(tgt->results[i].proto) - 1);
    }

    tgt->os_result_valid = true;
    strncpy(tgt->os_result.best_os, "Linux 5.4", sizeof(tgt->os_result.best_os) - 1);
    tgt->os_result.best_confidence = 95.0;

    np_recon_context_t *ctx = np_recon_create(cfg);
    ASSERT_TRUE(ctx != NULL);

    /* Graph ingest: host, services, OS */
    uint64_t host_node = np_graph_get_or_add_host(ctx, tgt);
    ASSERT_TRUE(host_node > 0);
    ctx->hosts_seen = 1;

    for (uint32_t i = 0; i < tgt->port_count; i++)
    {
        uint64_t svc_node = np_graph_add_service(ctx, &tgt->results[i]);
        ASSERT_TRUE(svc_node > 0);
        np_graph_link(ctx, host_node, svc_node, NP_RECON_REL_EXPOSES);
        ctx->services_seen++;
    }

    uint64_t os_node = np_graph_add_os(ctx, &tgt->os_result);
    ASSERT_TRUE(os_node > 0);
    np_graph_link(ctx, host_node, os_node, NP_RECON_REL_RUNS);

    /* Verify host view */
    np_host_view_t *hosts = NULL;
    uint32_t host_cnt = np_query_hosts(ctx, &hosts);
    ASSERT_EQ_INT(1, (int)host_cnt);
    ASSERT_TRUE(hosts != NULL);
    ASSERT_EQ_STR("194.146.123.183", hosts[0].ip);

    /* Verify service view */
    np_service_view_t *services = NULL;
    uint32_t svc_cnt = np_query_services(ctx, hosts[0].id, &services);
    ASSERT_EQ_INT(3, (int)svc_cnt);
    ASSERT_TRUE(services != NULL);

    /* Verify OS view */
    np_os_view_t *oses = NULL;
    uint32_t os_cnt = np_query_host_os(ctx, hosts[0].id, &oses);
    ASSERT_EQ_INT(1, (int)os_cnt);
    ASSERT_TRUE(oses != NULL);
    ASSERT_EQ_STR("Linux 5.4", oses[0].name);

    ASSERT_EQ_INT(1, (int)ctx->hosts_seen);
    ASSERT_EQ_INT(3, (int)ctx->services_seen);

    np_query_free(oses);
    np_query_free(services);
    np_query_free(hosts);
    np_recon_destroy(ctx);
    np_config_destroy(cfg);
}

/* Defined in src/recon/submodules/os_detect/os_from_recon.c */
np_status_t np_scan_os_detect_run_target(np_config_t *cfg, uint32_t target_idx);

/* Defined in src/recon/submodules/os_detect/os_stages.c */
void np_os_pipeline_load_recon_ports(np_pipeline_ctx_t *ctx,
                                     const np_target_t *target);
int stage_port_discovery(np_pipeline_ctx_t *ctx);

/*
 * Regression: the OS pipeline must project the recon module's scan results
 * into its own inputs instead of re-probing the target. Open, open-filtered
 * and closed states all carry information the pipeline previously obtained by
 * scanning a second time.
 */
NP_TEST(test_os_pipeline_loads_recon_scan_state)
{
    np_target_t target;
    memset(&target, 0, sizeof(target));
    strncpy(target.ip, "192.0.2.1", sizeof(target.ip) - 1);

    np_port_result_t ports[] = {
        {0}, {0}, {0}, {0},
    };
    ports[0].port = 80;
    ports[0].state = NP_PORT_CLOSED;
    ports[1].port = 22;
    ports[1].state = NP_PORT_OPEN;
    ports[2].port = 443;
    ports[2].state = NP_PORT_OPEN_FILTERED;
    ports[3].port = 8080;
    ports[3].state = NP_PORT_FILTERED;

    target.results = ports;
    target.port_count = 4;

    np_pipeline_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    strncpy(ctx.target_ip, target.ip, sizeof(ctx.target_ip) - 1);

    np_os_pipeline_load_recon_ports(&ctx, &target);

    /* Open and open-filtered are probe candidates; filtered is not. */
    ASSERT_EQ_INT(2, (int)ctx.open_port_count);
    ASSERT_EQ_INT(22, (int)ctx.open_ports[0]);
    ASSERT_EQ_INT(443, (int)ctx.open_ports[1]);

    /* Primary chosen from the recon-discovered set, not an arbitrary port. */
    ASSERT_TRUE(ctx.primary_open_port == 22 || ctx.primary_open_port == 443);

    /* The closed port recon already proved is reused as the RST baseline,
       which is what removes the extra serial closed-port probes. */
    ASSERT_EQ_INT(80, (int)ctx.closed_port);
    ASSERT_TRUE(ctx.ports_from_recon);
}

/*
 * Regression for the dominant full-scan cost: when the recon scan enumerated a
 * target but found no usable open port, stage_port_discovery used to launch its
 * own sweep of the top-1000 ports (NUM_SCAN_THREADS blocking connects) on work
 * recon had just finished. That must now be skipped.
 */
NP_TEST(test_os_detect_skips_duplicate_sweep_after_recon)
{
    np_pipeline_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    strncpy(ctx.target_ip, "192.0.2.1", sizeof(ctx.target_ip) - 1);

    /* Recon enumerated this target and found nothing open. */
    ctx.ports_from_recon = true;
    ctx.open_port_count = 0;

    struct timespec start;
    struct timespec end;
    clock_gettime(CLOCK_MONOTONIC, &start);
    int rc = stage_port_discovery(&ctx);
    clock_gettime(CLOCK_MONOTONIC, &end);

    /* No ports discovered and, crucially, no second scan performed. */
    ASSERT_EQ_INT(-1, rc);
    ASSERT_EQ_INT(0, (int)ctx.open_port_count);

    long elapsed_ms = (end.tv_sec - start.tv_sec) * 1000L +
                      (end.tv_nsec - start.tv_nsec) / 1000000L;

    /* The suppressed sweep blocked on ~1s of connect timeouts per target. */
    ASSERT_TRUE(elapsed_ms < 200);
}

/*
 * Regression: the OS-detect pipeline must reuse the ports the recon module
 * already enumerated instead of running its own top-1000 sweep. Before the
 * fix, the os-detect full-scan path called stage_port_discovery with no
 * pre-discovered ports, which spawned NUM_SCAN_THREADS blocking connects per
 * target and dominated scan time.
 */
static void test_os_detect_full_scan_reuses_recon_ports(void)
{
    np_config_t *cfg = np_config_create();
    ASSERT_TRUE(cfg != NULL);

    cfg->os_detect = true;
    cfg->recon_subcommand = "os-detect";
    cfg->target_count = 1;
    cfg->targets = calloc(1, sizeof(np_target_t));
    ASSERT_TRUE(cfg->targets != NULL);

    np_target_t *tgt = &cfg->targets[0];
    strncpy(tgt->hostname, "localhost", sizeof(tgt->hostname) - 1);
    strncpy(tgt->ip, "127.0.0.1", sizeof(tgt->ip) - 1);
    tgt->host_discovered = true;
    tgt->host_up = true;

    /* Ports as the recon ENUM stage would leave them. */
    uint16_t open_ports[] = {22, 80, 443};
    tgt->port_count = 3;
    tgt->results = calloc(3, sizeof(np_port_result_t));
    ASSERT_TRUE(tgt->results != NULL);
    for (int i = 0; i < 3; i++)
    {
        tgt->results[i].port = open_ports[i];
        tgt->results[i].state = NP_PORT_OPEN;
        strncpy(tgt->results[i].proto, "tcp", sizeof(tgt->results[i].proto) - 1);
    }

    np_recon_context_t *ctx = np_recon_create(cfg);
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ_INT(NP_OK, (int)np_recon_register_builtin_modules(ctx));
    ASSERT_EQ_INT(NP_OK, (int)np_module_run_stage(ctx, NP_STAGE_FINGERPRINT));

    /*
     * The fingerprint stage must report the recon-discovered ports rather than
     * an empty set, proving the OS pipeline consumed them instead of running
     * its own port sweep.
     */
    ASSERT_EQ_INT(3, (int)tgt->os_result.open_port_count);
    ASSERT_EQ_INT(22, (int)tgt->os_result.open_ports[0]);
    ASSERT_EQ_INT(80, (int)tgt->os_result.open_ports[1]);
    ASSERT_EQ_INT(443, (int)tgt->os_result.open_ports[2]);
    ASSERT_EQ_INT(22, (int)tgt->os_result.port_used);

    /* The reused enumeration must reach the recon graph as services. */
    np_host_view_t *hosts = NULL;
    uint32_t host_cnt = np_query_hosts(ctx, &hosts);
    ASSERT_EQ_INT(1, (int)host_cnt);
    ASSERT_TRUE(hosts != NULL);

    np_service_view_t *services = NULL;
    uint32_t svc_cnt = np_query_services(ctx, hosts[0].id, &services);
    ASSERT_EQ_INT(3, (int)svc_cnt);

    np_query_free(services);
    np_query_free(hosts);
    np_recon_destroy(ctx);
    np_config_destroy(cfg);
}

/*
 * A default scan does not run OS detection. The os_detect module is invoked
 * only when the caller asks for it; the scan pipeline must leave OS results
 * empty when os_detect, service versioning, and TLS enrichment are off.
 */
static void test_default_scan_skips_os_detect(void)
{
    np_config_t *cfg = np_config_create();
    ASSERT_TRUE(cfg != NULL);
    ASSERT_TRUE(!cfg->os_detect);
    ASSERT_TRUE(!cfg->service_version_detect);
    ASSERT_TRUE(!cfg->tls_info);

    cfg->recon_subcommand = "scan";
    cfg->target_count = 1;
    cfg->targets = calloc(1, sizeof(np_target_t));
    ASSERT_TRUE(cfg->targets != NULL);

    np_target_t *tgt = &cfg->targets[0];
    strncpy(tgt->hostname, "localhost", sizeof(tgt->hostname) - 1);
    strncpy(tgt->ip, "127.0.0.1", sizeof(tgt->ip) - 1);
    tgt->host_discovered = true;
    tgt->host_up = true;
    tgt->port_count = 1;
    tgt->results = calloc(1, sizeof(np_port_result_t));
    ASSERT_TRUE(tgt->results != NULL);
    tgt->results[0].port = 22;
    tgt->results[0].state = NP_PORT_OPEN;
    strncpy(tgt->results[0].proto, "tcp", sizeof(tgt->results[0].proto) - 1);

    np_recon_context_t *ctx = np_recon_create(cfg);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ_INT(NP_OK, (int)np_recon_register_builtin_modules(ctx));
    ASSERT_EQ_INT(NP_OK, (int)np_module_run_stage(ctx, NP_STAGE_FINGERPRINT));
    ASSERT_EQ_INT(NP_OK, (int)np_module_run_stage(ctx, NP_STAGE_ENRICH));

    ASSERT_TRUE(!tgt->os_result_valid);
    ASSERT_EQ_INT(0, (int)tgt->os_result.open_port_count);
    ASSERT_TRUE(tgt->os_result.best_os[0] == '\0');

    np_recon_destroy(ctx);
    np_config_destroy(cfg);
}

/* Explicit OS detection, not the default scan, consumes ports the scan
 * already classified. Previously the handoff passed NULL ports, so the
 * pipeline logged open_ports=0 and the OS result carried no open-port data. */
static void test_os_detect_open_port_handoff_from_scan_results(void)
{
    np_config_t *cfg = np_config_create();
    ASSERT_TRUE(cfg != NULL);

    cfg->os_detect = true;
    cfg->target_count = 1;
    cfg->targets = calloc(1, sizeof(np_target_t));
    ASSERT_TRUE(cfg->targets != NULL);

    /* Localhost takes the pipeline fast path, avoiding live network probes. */
    np_target_t *tgt = &cfg->targets[0];
    strncpy(tgt->hostname, "localhost", sizeof(tgt->hostname) - 1);
    strncpy(tgt->ip, "127.0.0.1", sizeof(tgt->ip) - 1);
    tgt->host_discovered = true;
    tgt->host_up = true;

    uint16_t open_ports[] = {22, 80, 443};
    tgt->port_count = 3;
    tgt->results = calloc(3, sizeof(np_port_result_t));
    ASSERT_TRUE(tgt->results != NULL);
    for (int i = 0; i < 3; i++)
    {
        tgt->results[i].port = open_ports[i];
        tgt->results[i].state = NP_PORT_OPEN;
        strncpy(tgt->results[i].proto, "tcp", sizeof(tgt->results[i].proto) - 1);
    }

    (void)np_scan_os_detect_run_target(cfg, 0);

    /* The three open ports must be visible to the separate os_detect module. */
    ASSERT_EQ_INT(3, tgt->os_result.open_port_count);
    ASSERT_EQ_INT(22, (int)tgt->os_result.open_ports[0]);
    ASSERT_EQ_INT(80, (int)tgt->os_result.open_ports[1]);
    ASSERT_EQ_INT(443, (int)tgt->os_result.open_ports[2]);

    np_config_destroy(cfg);
}

void register_recon_core_tests(void)
{
    NP_REGISTER(test_recon_context_lifecycle);
    NP_REGISTER(test_recon_graph_and_evidence);
    NP_REGISTER(test_recon_graph_service_sync_from_targets);
    NP_REGISTER(test_recon_query_services_uses_per_service_proto);
    NP_REGISTER(test_os_detect_port_discovery_stats_ingest);
    NP_REGISTER(test_default_scan_skips_os_detect);
    NP_REGISTER(test_os_detect_open_port_handoff_from_scan_results);
    NP_REGISTER(test_os_detect_full_scan_reuses_recon_ports);
    NP_REGISTER(test_os_pipeline_loads_recon_scan_state);
    NP_REGISTER(test_os_detect_skips_duplicate_sweep_after_recon);
}
