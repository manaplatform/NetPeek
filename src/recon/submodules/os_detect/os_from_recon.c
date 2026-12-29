/*
 * OS detection entry that consumes ports a scan already classified.
 * This lives in the os_detect module. The scanner does not call it.
 */

#include "recon/submodules/os_detect/os_detect.h"
#include "recon/submodules/os_detect/os_detect_pipeline.h"
#include "logger.h"
#include "thread_pool.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>

static bool os_target_skipped(const np_config_t *cfg, const np_target_t *target)
{
    if (!cfg || !target)
        return true;

    if (target->is_ipv6)
        return true;

    if (cfg->host_discovery_mode == NP_HOST_DISCOVERY_DEFAULT &&
        cfg->host_discovery_done &&
        !target->host_up)
        return true;

    return false;
}

static void os_target_ip_string(const np_target_t *target, char *out, size_t out_len)
{
    if (!target || !out || out_len == 0)
        return;

    out[0] = 0;

    if (target->ip[0])
    {
        strncpy(out, target->ip, out_len - 1);
        out[out_len - 1] = 0;
        return;
    }

    if (target->is_ipv6)
        inet_ntop(AF_INET6, &target->addr6.sin6_addr, out, (socklen_t)out_len);
    else
        inet_ntop(AF_INET, &target->addr4.sin_addr, out, (socklen_t)out_len);
}

static uint16_t os_pick_probe_port(const np_target_t *target)
{
    if (!target || !target->results)
        return 0;

    for (uint32_t i = 0; i < target->port_count; i++)
    {
        np_port_state_t state = target->results[i].state;
        if (state == NP_PORT_OPEN || state == NP_PORT_OPEN_FILTERED)
            return target->results[i].port;
    }

    return 0;
}

np_status_t np_scan_os_detect_run_target(np_config_t *cfg, uint32_t target_idx)
{
    if (!cfg || target_idx >= cfg->target_count)
        return NP_ERR_ARGS;

    np_target_t *target = &cfg->targets[target_idx];
    if (os_target_skipped(cfg, target))
        return NP_OK;

    char ip[INET6_ADDRSTRLEN];
    os_target_ip_string(target, ip, sizeof(ip));
    if (ip[0] == 0)
        return NP_OK;

    uint16_t port = os_pick_probe_port(target);

    np_os_result_t previous = target->os_result;
    np_os_result_t active;
    memset(&active, 0, sizeof(active));

    /* Reuse open ports and a confirmed closed port from the completed scan
     * instead of launching another port sweep for the same target. */
    np_status_t st = np_os_detect_pipeline_run_from_recon(target, port, NULL,
                                                          cfg, &active);
    if (st != NP_OK)
    {
        LOGW("OS detection failed for %s: %s", ip, np_status_str(st));
        return NP_OK;
    }

    if (previous.os_guess_passive[0])
    {
        strncpy(active.os_guess_passive,
                previous.os_guess_passive,
                sizeof(active.os_guess_passive) - 1);
        active.os_guess_passive[sizeof(active.os_guess_passive) - 1] = 0;
        active.passive_confidence = previous.passive_confidence;
        active.passive_evidence_count = previous.passive_evidence_count;
        active.passive_low_confidence = previous.passive_low_confidence;
    }

    if (active.best_os[0] == 0 && previous.best_os[0] != 0)
    {
        strncpy(active.best_os, previous.best_os, sizeof(active.best_os) - 1);
        active.best_os[sizeof(active.best_os) - 1] = 0;

        strncpy(active.best_family,
                previous.best_family,
                sizeof(active.best_family) - 1);
        active.best_family[sizeof(active.best_family) - 1] = 0;

        strncpy(active.best_cpe, previous.best_cpe, sizeof(active.best_cpe) - 1);
        active.best_cpe[sizeof(active.best_cpe) - 1] = 0;
        active.best_confidence = previous.best_confidence;
    }

    target->os_result = active;
    target->os_result_valid =
        target->os_result.best_confidence > 0 ||
        target->os_result.os_guess_passive[0] != 0;

    return NP_OK;
}

typedef struct
{
    np_config_t *cfg;
    uint32_t target_idx;
    volatile sig_atomic_t *interrupted;
} np_os_detect_task_t;

static void np_os_detect_task_worker(void *arg)
{
    np_os_detect_task_t *task = (np_os_detect_task_t *)arg;
    if (!task)
        return;

    if (!task->interrupted || !*task->interrupted)
        (void)np_scan_os_detect_run_target(task->cfg, task->target_idx);

    free(task);
}

np_status_t np_scan_os_detect_run(np_config_t *cfg,
                                  volatile sig_atomic_t *interrupted)
{
    if (!cfg)
        return NP_ERR_ARGS;

    if (cfg->target_count == 0)
        return NP_OK;

    uint32_t workers = cfg->threads ? cfg->threads : NP_DEFAULT_THREADS;
    if (workers < 1)
        workers = 1;
    if (workers > cfg->target_count)
        workers = cfg->target_count;
    if (workers > 64)
        workers = 64;

    np_pool_t *pool = np_pool_create(workers, cfg->target_count);
    if (!pool)
    {
        for (uint32_t i = 0; i < cfg->target_count; i++)
        {
            if (interrupted && *interrupted)
                break;
            (void)np_scan_os_detect_run_target(cfg, i);
        }
        return NP_OK;
    }

    for (uint32_t i = 0; i < cfg->target_count; i++)
    {
        if (interrupted && *interrupted)
            break;

        np_os_detect_task_t *task = calloc(1, sizeof(*task));
        if (!task)
        {
            np_pool_wait(pool);
            np_pool_destroy(pool, true);
            return NP_ERR_MEMORY;
        }

        task->cfg = cfg;
        task->target_idx = i;
        task->interrupted = interrupted;

        if (np_pool_submit_bounded(pool, np_os_detect_task_worker, task) != 0)
        {
            free(task);
            np_pool_wait(pool);
            np_pool_destroy(pool, true);
            return NP_ERR_SYSTEM;
        }
    }

    np_pool_wait(pool);
    np_pool_destroy(pool, true);

    return NP_OK;
}
