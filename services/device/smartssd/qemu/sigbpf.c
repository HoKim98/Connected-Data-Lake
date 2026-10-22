/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include <gmodule.h>
#include "qapi/error.h"
#include "migration/blocker.h"
#include "system/hostmem.h"
#include "nvme.h"

typedef struct NvmeSigbpfMapping {
    uint32_t nsid;
    uint32_t group;
    uint8_t *data;
    size_t length;
    uint64_t generation;
} NvmeSigbpfMapping;

typedef struct NvmeSigbpf {
    GModule *library;
    void *endpoint;
    Error *migration;
    MemoryRegion *memory;
    uint64_t generation;
    void *(*open)(uint32_t, uint8_t);
    void (*close)(void *);
    void (*reset)(void *);
    uint16_t (*command)(void *, bool, const uint8_t *, uint8_t *, size_t,
                        const NvmeSigbpfMapping *, size_t, uint32_t, uint64_t *);
} NvmeSigbpf;

static uint64_t sigbpf_generation;

void nvme_sigbpf_close(NvmeNamespace *ns)
{
    NvmeSigbpf *s = ns->sigbpf;

    if (s) {
        if (s->endpoint) {
            s->close(s->endpoint);
        }
        if (s->memory) {
            host_memory_backend_set_mapped(ns->sigbpf_memory, false);
        }
        migrate_del_blocker(&s->migration);
        if (s->library) {
            g_module_close(s->library);
        }
        g_free(s);
        ns->sigbpf = NULL;
    }
}

bool nvme_sigbpf_open(NvmeNamespace *ns, Error **errp)
{
    NvmeSigbpf *s;

    if (!ns->sigbpf_path) {
        if (ns->sigbpf_memory) {
            error_setg(errp, "sigbpf-memory requires the sigbpf library");
            return false;
        }
        return true;
    }
    if (!ns->params.nsid || ns->params.zoned || ns->params.shared ||
        ns->params.ms || ns->params.pi || !ns->sigbpf_group) {
        error_setg(errp, "sigBPF requires an explicit private compute namespace");
        return false;
    }
    s = ns->sigbpf = g_new0(NvmeSigbpf, 1);
    if (ns->sigbpf_memory) {
        if (host_memory_backend_is_mapped(ns->sigbpf_memory)) {
            error_setg(errp, "sigBPF memory backend already belongs to a device");
            goto fail;
        }
        s->memory = host_memory_backend_get_memory(ns->sigbpf_memory);
        if (!memory_region_is_ram(s->memory) ||
            !memory_region_size(s->memory) ||
            memory_region_size(s->memory) > SIZE_MAX ||
            memory_region_size(s->memory) & 3) {
            s->memory = NULL;
            error_setg(errp, "sigBPF memory requires dword-sized RAM storage");
            goto fail;
        }
        host_memory_backend_set_mapped(ns->sigbpf_memory, true);
    }
    s->library = g_module_open(ns->sigbpf_path, G_MODULE_BIND_LOCAL);
    if (!s->library) {
        error_setg(errp, "sigBPF library: %s", g_module_error());
        goto fail;
    }
#define ENTRY(name) \
    if (!g_module_symbol(s->library, "sigbpf_nvme_" #name, \
                         (gpointer *)&s->name)) { \
        error_setg(errp, "sigBPF entry: %s", g_module_error()); \
        goto fail; \
    }
    ENTRY(open);
    ENTRY(close);
    ENTRY(reset);
    ENTRY(command);
#undef ENTRY
    ns->csi = s->memory ? 3 : 4;
    s->endpoint = s->open(ns->params.nsid, ns->csi);
    if (!s->endpoint) {
        error_setg(errp, "sigBPF namespace initialization failed");
        goto fail;
    }
    error_setg(&s->migration, "sigBPF kernel programs belong to this VM host");
    if (migrate_add_blocker(&s->migration, errp)) {
        goto fail;
    }
    s->generation = ++sigbpf_generation;
    ns->id_ns_ind.nstat = NVME_ID_NS_IND_NSTAT_NRDY;
    return true;
fail:
    nvme_sigbpf_close(ns);
    return false;
}

void nvme_sigbpf_reset(NvmeNamespace *ns)
{
    NvmeSigbpf *s = ns->sigbpf;

    if (s) {
        s->reset(s->endpoint);
    }
}

uint16_t nvme_sigbpf_call(NvmeCtrl *n, NvmeNamespace *ns, bool admin, NvmeCmd *cmd,
                          uint8_t *data, size_t len, uint64_t *result)
{
    NvmeSigbpf *s = ns->sigbpf;
    NvmeSigbpfMapping mappings[NVME_MAX_NAMESPACES];
    size_t count = 0;

    for (int i = 1; i <= NVME_MAX_NAMESPACES; i++) {
        NvmeNamespace *peer = nvme_ns(n, i);
        NvmeSigbpf *state = peer ? peer->sigbpf : NULL;

        if (state && state->memory) {
            mappings[count++] = (NvmeSigbpfMapping) {
                .nsid = i, .group = peer->sigbpf_group,
                .data = memory_region_get_ram_ptr(state->memory),
                .length = memory_region_size(state->memory),
                .generation = state->generation,
            };
        }
    }

    return s->command(s->endpoint, admin, (const uint8_t *)cmd, data,
                      len, mappings, count, ns->sigbpf_group, result);
}

bool nvme_sigbpf_present(NvmeCtrl *n)
{
    for (int i = 1; i <= NVME_MAX_NAMESPACES; i++) {
        NvmeNamespace *ns = nvme_ns(n, i);
        if (ns && ns->sigbpf) {
            return true;
        }
    }
    return false;
}

static int sigbpf_group_compare(const void *a, const void *b)
{
    uint32_t left = *(const uint32_t *)a, right = *(const uint32_t *)b;

    return (left > right) - (left < right);
}

uint8_t *nvme_sigbpf_reachability(NvmeCtrl *n, bool associations,
                                 bool identifiers, size_t *length)
{
    uint32_t groups[NVME_MAX_NAMESPACES];
    size_t count = 0, unique = 0, offset = 16;
    uint8_t *data = g_malloc0(16 + NVME_MAX_NAMESPACES * 40);

    for (int i = 1; i <= NVME_MAX_NAMESPACES; i++) {
        NvmeNamespace *ns = nvme_ns(n, i);
        if (ns) {
            groups[count++] = ns->sigbpf_group;
        }
    }
    qsort(groups, count, sizeof(groups[0]), sigbpf_group_compare);
    for (size_t i = 0; i < count; i++) {
        if (!unique || groups[i] != groups[unique - 1]) {
            groups[unique++] = groups[i];
        }
    }
    stq_le_p(data, n->sigbpf_change_count);
    stw_le_p(data + 8, unique);
    for (size_t i = 0; i < unique; i++) {
        size_t header = offset;
        uint32_t members = 0;

        stl_le_p(data + header, groups[i]);
        offset += 32;
        if (associations) {
            data[header + 16] = 1;
            if (!identifiers) {
                stl_le_p(data + offset, groups[i]);
                offset += 4;
                members++;
            }
        } else if (!identifiers) {
            for (int j = 1; j <= NVME_MAX_NAMESPACES; j++) {
                NvmeNamespace *ns = nvme_ns(n, j);
                if (ns && ns->sigbpf_group == groups[i]) {
                    stl_le_p(data + offset, j);
                    offset += 4;
                    members++;
                }
            }
        }
        stl_le_p(data + header + 4, members);
    }
    *length = offset;
    return data;
}
