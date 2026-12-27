#include <arpa/inet.h>
#include <getopt.h>
#include <netdb.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include "cli.h"
#include "cli_privilege.h"
#include "help.h"
#include "logger.h"
#include "ports.h"
#include "recon/recon.h"
#include "recon/output.h"

static volatile sig_atomic_t interrupted = 0;

static void handle_sigint(int sig)
{
    (void)sig;
    interrupted = 1;
}

static void os_detect_usage(const char *prog)
{
    np_help_print_os_detect_usage(prog, stderr);
}

/*
 * Default port list for the recon enumeration stage. Kept in sync with the
 * other CLI entry points (args.c / cli_route.c) so `os-detect` scans the same
 * service set the recon pipeline uses.
 */
static void os_detect_set_default_ports(np_port_spec_t *ports)
{
    if (!ports)
        return;

    ports->count = 0;
    for (uint32_t i = 0; i < np_top_ports_count; i++)
    {
        if (ports->count >= NP_MAX_PORT_RANGES)
            break;

        ports->ranges[ports->count].start = np_top_ports_top_1000[i];
        ports->ranges[ports->count].end = np_top_ports_top_1000[i];
        ports->count++;
    }
}

/*
 * Pick the primary OS-probe port from the ports the recon scanner already
 * enumerated, preferring well-known services for fingerprint quality.
 */
static uint16_t os_detect_pick_open_port(const np_target_t *target)
{
    if (!target || !target->results)
        return 0;

    static const uint16_t preferred[] = {80, 443, 22, 8080, 25, 21};
    const size_t preferred_count = sizeof(preferred) / sizeof(preferred[0]);

    for (size_t p = 0; p < preferred_count; p++)
    {
        for (uint32_t i = 0; i < target->port_count; i++)
        {
            const np_port_result_t *res = &target->results[i];
            if (res->port == preferred[p] &&
                (res->state == NP_PORT_OPEN || res->state == NP_PORT_OPEN_FILTERED))
                return res->port;
        }
    }

    for (uint32_t i = 0; i < target->port_count; i++)
    {
        const np_port_result_t *res = &target->results[i];
        if (res->state == NP_PORT_OPEN || res->state == NP_PORT_OPEN_FILTERED)
            return res->port;
    }

    return 0;
}

static int resolve_target(const char *host, char *out_ip, size_t out_ip_len)
{
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    struct addrinfo *it = NULL;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(host, NULL, &hints, &res) != 0)
        return -1;

    int rc = -1;
    for (it = res; it; it = it->ai_next)
    {
        if (it->ai_family == AF_INET)
        {
            struct sockaddr_in *addr = (struct sockaddr_in *)it->ai_addr;
            if (inet_ntop(AF_INET, &addr->sin_addr, out_ip, out_ip_len))
            {
                rc = 0;
                break;
            }
        }
        else if (it->ai_family == AF_INET6)
        {
            struct sockaddr_in6 *addr6 = (struct sockaddr_in6 *)it->ai_addr;
            if (inet_ntop(AF_INET6, &addr6->sin6_addr, out_ip, out_ip_len))
            {
                rc = 0;
                break;
            }
        }
    }

    freeaddrinfo(res);
    return rc;
}

int cmd_os_detect(int argc, char **argv)
{
    signal(SIGINT, handle_sigint);
    np_logger_init(NP_LOG_WARN, stderr);

    np_config_t *cfg = np_config_create();
    if (!cfg)
        return 1;

    const char *target = NULL;
    const char *sigfile = NULL;
    uint16_t port = 0;
    bool verbose = false;
    bool builtin_only = false;

    cfg->output_fmt = NP_OUTPUT_PLAIN;
    cfg->recon_cli_mode = true;
    cfg->recon_style = NP_RECON_STYLE_MODERN;
    cfg->recon_subcommand = "os-detect";

    static struct option long_opts[] = {
        {"target", required_argument, NULL, 't'},
        {"port", required_argument, NULL, 'p'},
        {"sigfile", required_argument, NULL, 's'},
        {"output", required_argument, NULL, 'o'},
        {"builtin", no_argument, NULL, 'B'},
        {"verbose", no_argument, NULL, 'v'},
        {"json", no_argument, NULL, 1000},
        {"csv", no_argument, NULL, 1001},
        {"osscan-guess", no_argument, NULL, 1002},
        {"osscan-limit", no_argument, NULL, 1003},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0}
    };

    optind = 1;
    int ch;

    while ((ch = getopt_long(argc, argv, "t:p:s:o:Bvh", long_opts, NULL)) != -1)
    {
        switch (ch)
        {
        case 't':
            target = optarg;
            break;
        case 'p':
            port = (uint16_t)atoi(optarg);
            break;
        case 's':
            sigfile = optarg;
            break;
        case 'o':
            cfg->output_file = optarg;
            break;
        case 'B':
            builtin_only = true;
            break;
        case 'v':
            verbose = true;
            break;
        case 1000:
            cfg->output_fmt = NP_OUTPUT_JSON;
            break;
        case 1001:
            cfg->output_fmt = NP_OUTPUT_CSV;
            break;
        case 1002:
            cfg->osscan_guess = true;
            break;
        case 1003:
            cfg->osscan_limit = true;
            break;
        case 'h':
            os_detect_usage(argv[0]);
            np_config_destroy(cfg);
            return 0;
        default:
            os_detect_usage(argv[0]);
            np_config_destroy(cfg);
            return 1;
        }
    }

    if (!target && optind < argc)
        target = argv[optind];

    if (!target)
    {
        os_detect_usage(argv[0]);
        np_config_destroy(cfg);
        return 1;
    }

    if (!np_cli_require_root("os-detect command",
                             "Run with sudo: sudo netpeek os-detect -t <target>"))
    {
        np_config_destroy(cfg);
        return 1;
    }

    np_logger_set_verbose(verbose);
    np_logger_set_level(verbose ? NP_LOG_DEBUG : NP_LOG_WARN);

    char ip[INET6_ADDRSTRLEN];
    if (resolve_target(target, ip, sizeof(ip)) != 0)
    {
        np_error(NP_ERR_RUNTIME, "[!] Failed to resolve target: %s\n", target);
        np_config_destroy(cfg);
        return 1;
    }

    cfg->verbose = verbose;
    cfg->recon_verbose_detail = verbose;
    cfg->show_evidence = verbose;
    cfg->os_detect = true;
    cfg->os_builtin_only = builtin_only;
    cfg->os_target_port = port;
    cfg->os_target_input = target;
    cfg->os_sigfile_path = sigfile;

    np_status_t rc = np_recon_apply_legacy_output_mapping(cfg);
    if (rc != NP_OK)
    {
        np_config_destroy(cfg);
        return 1;
    }

    cfg->target_count = 1;
    cfg->targets = calloc(1, sizeof(np_target_t));
    if (!cfg->targets)
    {
        np_config_destroy(cfg);
        return 1;
    }

    np_target_t *tgt = &cfg->targets[0];
    strncpy(tgt->hostname, target, sizeof(tgt->hostname) - 1);
    strncpy(tgt->ip, ip, sizeof(tgt->ip) - 1);

    /*
     * The recon scanner connects through the resolved sockaddr (not the ip
     * string), so populate it here. Without this the reused ENUM stage would
     * scan 0.0.0.0 and no host would ever be fingerprinted.
     */
    struct in_addr addr4;
    struct in6_addr addr6;
    if (inet_pton(AF_INET, ip, &addr4) == 1)
    {
        tgt->is_ipv6 = false;
        tgt->addr4.sin_family = AF_INET;
        tgt->addr4.sin_addr = addr4;
    }
    else if (inet_pton(AF_INET6, ip, &addr6) == 1)
    {
        tgt->is_ipv6 = true;
        tgt->addr6.sin6_family = AF_INET6;
        tgt->addr6.sin6_addr = addr6;
    }

    tgt->host_discovered = true;
    tgt->host_up = true;
    strncpy(tgt->host_reason, "os-detect", sizeof(tgt->host_reason) - 1);

    np_recon_context_t *ctx = np_recon_create(cfg);
    if (!ctx)
    {
        np_config_destroy(cfg);
        return 1;
    }

    rc = np_recon_register_builtin_modules(ctx);
    if (rc != NP_OK)
    {
        np_recon_destroy(ctx);
        np_config_destroy(cfg);
        return 1;
    }

    /* Ingest host discovery into graph and stats */
    (void)np_recon_graph_ingest_discovery(ctx);
    ctx->hosts_seen = 1;

    /*
     * Step 1: Enumerate open ports through the recon module.
     *
     * The os-detect path used to run its own port sweep here
     * (stage_port_discovery), which spawned NUM_SCAN_THREADS blocking
     * connects per target on top of the port scan the recon scanner
     * already performs. Reusing the recon ENUM stage removes that
     * duplicated probing; the OS pipeline then consumes the ports the
     * scanner discovered instead of rediscovering them.
     */
    if (cfg->ports.count == 0)
    {
        if (port != 0)
        {
            /* User named the probe port explicitly; nothing else to scan. */
            cfg->ports.ranges[0].start = port;
            cfg->ports.ranges[0].end = port;
            cfg->ports.count = 1;
        }
        else
        {
            os_detect_set_default_ports(&cfg->ports);
        }
    }

    rc = np_module_run_stage(ctx, NP_STAGE_ENUM);
    if (rc != NP_OK)
    {
        np_recon_destroy(ctx);
        np_config_destroy(cfg);
        return 1;
    }

    /* Step 2: Hand the recon-discovered primary port to the OS pipeline. */
    uint16_t primary_open_port = port;
    if (primary_open_port == 0)
        primary_open_port = os_detect_pick_open_port(tgt);

    if (primary_open_port == 0)
    {
        np_error(NP_ERR_RUNTIME,
                 "[!] No open ports discovered for %s; OS fingerprint quality will be limited\n",
                 tgt->ip);
    }

    /* Step 3: Run OS detection with the recon-discovered primary open port. */
    cfg->os_target_port = primary_open_port;
    rc = np_module_run_stage(ctx, NP_STAGE_FINGERPRINT);
    if (rc == NP_OK)
        rc = np_output_stage_run(ctx);

    np_recon_destroy(ctx);
    np_config_destroy(cfg);

    if (rc != NP_OK)
    {
        if (interrupted)
            np_error(NP_ERR_RUNTIME, "\n[!] OS detect interrupted by user\n");
        return 1;
    }

    return 0;
}
