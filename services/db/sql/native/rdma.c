#define _POSIX_C_SOURCE 200809L
#include <infiniband/verbs.h>
#include <errno.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct cdl_rdma {
    struct ibv_context *context;
    struct ibv_pd *pd;
    struct ibv_cq *cq;
    struct ibv_qp *qp[2];
    struct ibv_mr *mr;
    uintptr_t base;
    size_t length;
    unsigned atomic_credit;
    uint64_t physical_completions, published;
};

struct cdl_input {
    void *address;
    size_t length;
    uint64_t expected, request, wide;
};

void cdl_rdma_completion_counts(const struct cdl_rdma *session, uint64_t *counts)
{
    counts[0] = session->physical_completions;
    counts[1] = 0;
    counts[2] = sizeof(*session) - offsetof(struct cdl_rdma, physical_completions);
}

static void stop_access(struct cdl_rdma *session)
{
    for (unsigned i = 0; i != 2; ++i) {
        if (session->qp[i]) {
            /* QP destruction completes before any backing reference returns. */
            if (ibv_destroy_qp(session->qp[i])) abort();
            session->qp[i] = NULL;
        }
    }
}

void cdl_rdma_close(struct cdl_rdma *session)
{
    if (!session) return;
    stop_access(session);
    if (session->mr && ibv_dereg_mr(session->mr)) abort();
    if (session->cq && ibv_destroy_cq(session->cq)) abort();
    if (session->pd && ibv_dealloc_pd(session->pd)) abort();
    if (session->context && ibv_close_device(session->context)) abort();
    free(session);
}

static int connect_pair(struct cdl_rdma *session, unsigned port, int gid_index,
                        const struct ibv_port_attr *port_attr)
{
    union ibv_gid gid;
    int result = ibv_query_gid(session->context, port, gid_index, &gid);
    if (result) return result;
    for (unsigned i = 0; i != 2; ++i) {
        struct ibv_qp_init_attr init = {
            .send_cq = session->cq, .recv_cq = session->cq, .qp_type = IBV_QPT_RC,
            .cap = { .max_send_wr = 768, .max_recv_wr = 1,
                     .max_send_sge = 1, .max_recv_sge = 1 }
        };
        session->qp[i] = ibv_create_qp(session->pd, &init);
        if (!session->qp[i]) {
            fprintf(stderr, "RNIC queue creation: %s\n", strerror(errno));
            return errno ? errno : EIO;
        }
        fprintf(stderr, "RNIC queue %u: qpn=%u send_wr=%u recv_wr=%u send_sge=%u recv_sge=%u inline_bytes=%u\n",
            i, session->qp[i]->qp_num, init.cap.max_send_wr, init.cap.max_recv_wr, init.cap.max_send_sge,
            init.cap.max_recv_sge, init.cap.max_inline_data);
        struct ibv_qp_attr attr = {
            .qp_state = IBV_QPS_INIT, .port_num = port, .pkey_index = 0,
            .qp_access_flags = IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_ATOMIC
        };
        result = ibv_modify_qp(session->qp[i], &attr,
            IBV_QP_STATE | IBV_QP_PORT | IBV_QP_PKEY_INDEX | IBV_QP_ACCESS_FLAGS);
        if (result) { fprintf(stderr, "RNIC queue INIT: %s\n", strerror(result)); return result; }
    }
    for (unsigned i = 0; i != 2; ++i) {
        struct ibv_qp_attr attr = {
            .qp_state = IBV_QPS_RTR, .path_mtu = port_attr->active_mtu,
            .dest_qp_num = session->qp[1 - i]->qp_num, .rq_psn = 2 - i,
            .max_dest_rd_atomic = session->atomic_credit, .min_rnr_timer = 12,
            .ah_attr = { .is_global = 1, .port_num = port, .dlid = port_attr->lid,
                .grh = { .dgid = gid, .sgid_index = gid_index, .hop_limit = 1 } }
        };
        result = ibv_modify_qp(session->qp[i], &attr,
            IBV_QP_STATE | IBV_QP_AV | IBV_QP_PATH_MTU | IBV_QP_DEST_QPN |
            IBV_QP_RQ_PSN | IBV_QP_MAX_DEST_RD_ATOMIC | IBV_QP_MIN_RNR_TIMER);
        if (result) { fprintf(stderr, "RNIC queue RTR: %s\n", strerror(result)); return result; }
        attr.qp_state = IBV_QPS_RTS;
        attr.sq_psn = i + 1;
        attr.timeout = 14;
        attr.retry_cnt = 3;
        attr.rnr_retry = 3;
        attr.max_rd_atomic = session->atomic_credit;
        result = ibv_modify_qp(session->qp[i], &attr,
            IBV_QP_STATE | IBV_QP_SQ_PSN | IBV_QP_TIMEOUT | IBV_QP_RETRY_CNT |
            IBV_QP_RNR_RETRY | IBV_QP_MAX_QP_RD_ATOMIC);
        if (result) { fprintf(stderr, "RNIC queue RTS: %s\n", strerror(result)); return result; }
        struct ibv_qp_init_attr actual_init = {0};
        struct ibv_qp_attr actual = {0};
        result = ibv_query_qp(session->qp[i], &actual,
            IBV_QP_MAX_QP_RD_ATOMIC | IBV_QP_MAX_DEST_RD_ATOMIC, &actual_init);
        if (result) return result;
        fprintf(stderr, "RNIC atomic credit %u: requested=%u initiator=%u responder=%u\n",
            i, session->atomic_credit, actual.max_rd_atomic, actual.max_dest_rd_atomic);
    }
    return 0;
}

struct cdl_rdma *cdl_rdma_open(const char *device, unsigned port, int gid_index,
                             void *base, size_t length, int *error)
{
    struct cdl_rdma *session = calloc(1, sizeof(*session));
    struct ibv_device **devices = NULL;
    int count = 0, result = ENODEV;
    const char *operation = "device open";
    if (!session) { *error = ENOMEM; return NULL; }
    devices = ibv_get_device_list(&count);
    if (!devices) { result = errno; goto fail; }
    for (int i = 0; i < count; ++i) {
        if (!strcmp(ibv_get_device_name(devices[i]), device)) {
            session->context = ibv_open_device(devices[i]);
            if (!session->context) result = errno;
            break;
        }
    }
    ibv_free_device_list(devices);
    if (!session->context) goto fail;
    struct ibv_device_attr device_attr;
    struct ibv_port_attr port_attr;
    operation = "device attributes";
    result = ibv_query_device(session->context, &device_attr);
    if (result) goto fail;
    unsigned requested = 1;
    const char *credit = getenv("CDL_SUBRING_ATOMIC_CREDIT");
    if (credit) {
        char *end = NULL;
        unsigned long value = strtoul(credit, &end, 10);
        if (!*credit || *end || value == 0 || value > 128) { result = EINVAL; goto fail; }
        requested = (unsigned)value;
    }
    unsigned bound = device_attr.max_qp_rd_atom < device_attr.max_qp_init_rd_atom
        ? device_attr.max_qp_rd_atom : device_attr.max_qp_init_rd_atom;
    if (!bound) { result = EOPNOTSUPP; goto fail; }
    session->atomic_credit = 1;
    while (session->atomic_credit * 2 <= requested && session->atomic_credit * 2 <= bound)
        session->atomic_credit *= 2;
    fprintf(stderr, "RNIC atomic capability: initiator=%d responder=%d selected=%u\n",
        device_attr.max_qp_init_rd_atom, device_attr.max_qp_rd_atom, session->atomic_credit);
    operation = "port attributes";
    result = ibv_query_port(session->context, port, &port_attr);
    if (result) goto fail;
    if (device_attr.atomic_cap == IBV_ATOMIC_NONE || port_attr.state != IBV_PORT_ACTIVE ||
        port == 0 || port > UINT8_MAX || gid_index < 0 || gid_index >= port_attr.gid_tbl_len ||
        !base || length < 32 || (uintptr_t)base > UINTPTR_MAX - length) {
        result = EINVAL;
        goto fail;
    }
    operation = "protection domain";
    session->pd = ibv_alloc_pd(session->context);
    if (!session->pd) { result = errno; goto fail; }
    operation = "completion queue";
    session->cq = ibv_create_cq(session->context, 1024, NULL, NULL, 0);
    if (!session->cq) { result = errno; goto fail; }
    operation = "shared arena registration";
    session->mr = ibv_reg_mr(session->pd, base, length,
        IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_ATOMIC);
    if (!session->mr) { result = errno; goto fail; }
    session->base = (uintptr_t)base;
    session->length = length;
    operation = "native queue connection";
    result = connect_pair(session, port, gid_index, &port_attr);
    if (result) goto fail;
    fprintf(stderr, "RNIC resources: registered_bytes=%zu cq_entries=%d session_bytes=%zu\n",
        length, session->cq->cqe, sizeof(*session));
    *error = 0;
    return session;
fail:
    fprintf(stderr, "RNIC %s: %s\n", operation, strerror(result ? result : EIO));
    cdl_rdma_close(session);
    *error = result ? result : EIO;
    return NULL;
}

int cdl_rdma_submit(struct cdl_rdma *session, void *address, size_t length,
                     uint64_t expected, uint64_t request, int wide, char *message, size_t message_size)
{
    uintptr_t cell = (uintptr_t)address;
    if (!session->qp[0]) return ENOTCONN;
    if (cell < session->base || cell - session->base > session->length ||
        length < 32 || length > session->length - (cell - session->base) ||
        cell % 8 || (wide && length < 48) || (!wide && expected >= (UINT64_C(1) << 56))) return EINVAL;

    struct ibv_sge sources[3] = {
        { .addr = cell + 16, .length = 8, .lkey = session->mr->lkey },
        { .addr = cell + 7, .length = 8, .lkey = session->mr->lkey },
        { .addr = cell + 24, .length = 8, .lkey = session->mr->lkey }
    };
    struct ibv_send_wr high = {
        .wr_id = request, .next = NULL, .sg_list = &sources[2], .num_sge = 1,
        .opcode = IBV_WR_ATOMIC_CMP_AND_SWP, .send_flags = IBV_SEND_FENCE | IBV_SEND_SIGNALED,
        .wr.atomic = { .remote_addr = cell, .rkey = session->mr->rkey,
            .compare_add = (UINT64_C(1) << 55) | (expected >> 55), .swap = UINT64_C(1) << 56 }
    };
    struct ibv_send_wr compare = {
        .wr_id = request, .next = NULL, .sg_list = &sources[0], .num_sge = 1,
        .opcode = IBV_WR_ATOMIC_CMP_AND_SWP, .send_flags = wide ? 0 : IBV_SEND_SIGNALED,
        .wr.atomic = { .remote_addr = cell, .rkey = session->mr->rkey,
            .compare_add = expected, .swap = UINT64_C(1) << 56 }
    };
    if (wide) {
        uint64_t original = 0;
        const unsigned char *bytes = (const unsigned char *)address + 40;
        for (unsigned i = 0; i < 8; ++i) original |= (uint64_t)bytes[i] << (i * 8);
        compare.next = &high;
        compare.wr.atomic.compare_add = (expected & ((UINT64_C(1) << 55) - 1));
        compare.wr.atomic.swap = (UINT64_C(1) << 55) | (original >> 55);
    }
    uint64_t terminal = session->published + UINT64_C(1);
    (wide ? &high : &compare)->wr_id = terminal;
    struct ibv_send_wr *bad = NULL;
    atomic_thread_fence(memory_order_seq_cst);
    int result = ibv_post_send(session->qp[0], &compare, &bad);
    if (result) {
        snprintf(message, message_size, "RDMA submission: %s", strerror(result));
        stop_access(session);
        return result;
    }
    session->published = terminal;
    return 0;
}

void cdl_rdma_stop(struct cdl_rdma *session)
{
    stop_access(session);
}

int cdl_rdma_poll(struct cdl_rdma *session, uint64_t *request,
                  char *message, size_t message_size)
{
    if (!session->qp[0]) return -ENOTCONN;
    struct ibv_wc completion = {0};
    int count = ibv_poll_cq(session->cq, 1, &completion);
    if (!count) return 0;
    if (count < 0) {
        snprintf(message, message_size, "RDMA completion queue access failed");
        stop_access(session);
        return -EIO;
    }
    if (completion.status != IBV_WC_SUCCESS || completion.opcode != IBV_WC_COMP_SWAP) {
        snprintf(message, message_size, "RDMA completion: %s, vendor=%u, operation=%u",
            ibv_wc_status_str(completion.status), completion.vendor_err, completion.opcode);
        stop_access(session);
        return -EIO;
    }
    atomic_thread_fence(memory_order_seq_cst);
    session->physical_completions++;
    *request = completion.wr_id;
    return 1;
}

struct cdl_packet {
    struct ibv_sge sources[3];
    struct ibv_send_wr requests[3];
};

size_t cdl_rdma_packet_bytes(void) { return sizeof(struct cdl_packet); }

int cdl_rdma_prepare(struct cdl_rdma *session, struct cdl_packet *packet,
                    void *address, size_t length, uint64_t expected, uint64_t request, int wide)
{
    uintptr_t cell = (uintptr_t)address;
    if (!session->qp[0]) return ENOTCONN;
    if (session->length < 48 || cell < session->base ||
        cell - session->base > session->length - 48 || length != 48 || cell % 8 ||
        (!wide && expected >= (UINT64_C(1) << 56))) return EINVAL;
    *packet = (struct cdl_packet){
        .sources = {
            { .addr = cell + 16, .length = 8, .lkey = session->mr->lkey },
            { .addr = cell + 7, .length = 8, .lkey = session->mr->lkey },
            { .addr = cell + 24, .length = 8, .lkey = session->mr->lkey }
        },
        .requests = {
            { .wr_id = request, .next = wide ? &packet->requests[1] : NULL,
              .sg_list = &packet->sources[0], .num_sge = 1, .opcode = IBV_WR_ATOMIC_CMP_AND_SWP,
              .send_flags = wide ? 0 : IBV_SEND_SIGNALED,
              .wr.atomic = { .remote_addr = cell, .rkey = session->mr->rkey,
                  .compare_add = expected, .swap = UINT64_C(1) << 56 } },
            { .wr_id = request, .next = NULL,
              .sg_list = &packet->sources[2], .num_sge = 1, .opcode = IBV_WR_ATOMIC_CMP_AND_SWP,
              .send_flags = IBV_SEND_FENCE | IBV_SEND_SIGNALED,
              .wr.atomic = { .remote_addr = cell, .rkey = session->mr->rkey,
                  .compare_add = (UINT64_C(1) << 55) | (expected >> 55), .swap = UINT64_C(1) << 56 } },
            {0}
        }
    };
    if (wide) {
        uint64_t original = 0;
        const unsigned char *bytes = (const unsigned char *)address + 40;
        for (unsigned i = 0; i < 8; ++i) original |= (uint64_t)bytes[i] << (i * 8);
        packet->requests[0].wr.atomic.compare_add = (expected & ((UINT64_C(1) << 55) - 1));
        packet->requests[0].wr.atomic.swap = (UINT64_C(1) << 55) | (original >> 55);
    }
    return 0;
}

static int address_order(const void *left, const void *right)
{
    uintptr_t a = *(const uintptr_t *)left, b = *(const uintptr_t *)right;
    return (a > b) - (a < b);
}

int cdl_rdma_post_graph(struct cdl_rdma *session, struct cdl_packet *packet,
                        const struct cdl_input *inputs, size_t count, struct ibv_send_wr *terminal);

int cdl_rdma_post_cohort(struct cdl_rdma *session, unsigned char *packets, size_t stride,
                        const struct cdl_input *inputs, size_t count)
{
    if (!session->qp[0]) return ENOTCONN;
    if (!count || count > 256 || stride < sizeof(struct cdl_packet) || stride % 8) return EINVAL;
    uintptr_t spans[256];
    for (size_t i = 0; i < count; ++i) spans[i] = (uintptr_t)inputs[i].address;
    qsort(spans, count, sizeof(spans[0]), address_order);
    for (size_t i = 1; i < count; ++i) if (spans[i] - spans[i - 1] < 48) return EINVAL;
    struct ibv_send_wr *head = NULL, **tail = &head, *last = NULL;
    for (size_t i = 0; i < count; ++i) {
        struct cdl_packet *packet = (struct cdl_packet *)(packets + i * stride);
        packet->requests[0].send_flags = 0;
        last = &packet->requests[0];
        *tail = &packet->requests[0];
        tail = &packet->requests[0].next;
    }
    unsigned first = 1;
    for (size_t i = 0; i < count; ++i) if (inputs[i].wide) {
        struct cdl_packet *packet = (struct cdl_packet *)(packets + i * stride);
        packet->requests[1].send_flags = first ? IBV_SEND_FENCE : 0;
        first = 0;
        last = &packet->requests[1];
        *tail = &packet->requests[1];
        tail = &packet->requests[1].next;
    }
    *tail = NULL;
    last->send_flags |= IBV_SEND_FENCE | IBV_SEND_SIGNALED;
    return cdl_rdma_post_graph(session, (struct cdl_packet *)packets, inputs, count, last);
}

struct cdl_patch { uint32_t offset, source; uint64_t add; };
struct cdl_shape {
    uint64_t base, length;
    uint32_t packet_bytes, patch_count;
    uint64_t active[2];
    unsigned char image[1024];
    struct cdl_patch patches[32];
};

/* Sources: cell address, packet address, request, expected, expected low,
   expected high with phase, original input high with phase. */
int cdl_rdma_shape(struct cdl_rdma *session, int wide, struct cdl_shape *shape)
{
    _Static_assert(sizeof(struct cdl_packet) <= 1024, "native packet fits its staging extent");
    _Static_assert(sizeof(struct cdl_packet) % 8 == 0, "native packet uses complete words");
    if (!session->qp[0] || (wide != 0 && wide != 1)) return EINVAL;
    memset(shape, 0, sizeof(*shape));
    shape->base = session->base;
    shape->length = session->length;
    shape->packet_bytes = sizeof(struct cdl_packet);
    struct cdl_packet packet = {
        .sources = {
            { .length = 8, .lkey = session->mr->lkey },
            { .length = 8, .lkey = session->mr->lkey },
            { .length = 8, .lkey = session->mr->lkey }
        },
        .requests = {
            { .num_sge = 1, .opcode = IBV_WR_ATOMIC_CMP_AND_SWP,
              .send_flags = wide ? 0 : IBV_SEND_SIGNALED,
              .wr.atomic = { .rkey = session->mr->rkey, .swap = UINT64_C(1) << 56 } },
            { .num_sge = 1, .opcode = IBV_WR_ATOMIC_CMP_AND_SWP, .send_flags = IBV_SEND_FENCE | IBV_SEND_SIGNALED,
              .wr.atomic = { .rkey = session->mr->rkey, .swap = UINT64_C(1) << 56 } },
            {0}
        }
    };
    memcpy(shape->image, &packet, sizeof(packet));
#define LIVE(field) for (size_t word = offsetof(struct cdl_packet, field) / 8; word < (offsetof(struct cdl_packet, field) + sizeof(packet.field)) / 8; ++word) shape->active[word / 64] |= UINT64_C(1) << (word % 64)
    LIVE(sources[0]);
    LIVE(requests[0]);
    if (wide) { LIVE(sources[2]); LIVE(requests[1]); }
#undef LIVE
#define FIELD(field, kind, amount) shape->patches[shape->patch_count++] = (struct cdl_patch){ offsetof(struct cdl_packet, field), kind, amount }
    FIELD(sources[0].addr, 1, 16);
    FIELD(requests[0].wr_id, 3, 0);
    FIELD(requests[0].sg_list, 2, offsetof(struct cdl_packet, sources[0]));
    if (wide) FIELD(requests[0].next, 2, offsetof(struct cdl_packet, requests[1]));
    FIELD(requests[0].wr.atomic.remote_addr, 1, 0);
    FIELD(requests[0].wr.atomic.compare_add, wide ? 5 : 4, 0);
    if (wide) {
        FIELD(sources[2].addr, 1, 24);
        FIELD(requests[0].wr.atomic.swap, 7, 0);
        FIELD(requests[1].wr_id, 3, 0);
        FIELD(requests[1].sg_list, 2, offsetof(struct cdl_packet, sources[2]));
        FIELD(requests[1].wr.atomic.remote_addr, 1, 0);
        FIELD(requests[1].wr.atomic.compare_add, 6, 0);
    }
#undef FIELD
    return 0;
}

int cdl_rdma_post_graph(struct cdl_rdma *session, struct cdl_packet *packet,
                        const struct cdl_input *inputs, size_t count, struct ibv_send_wr *terminal)
{
    if (!session->qp[0]) return ENOTCONN;
    if (!inputs || !count || count > 256 || !terminal) return EINVAL;
    uint64_t published = session->published + (uint64_t)count;
    terminal->wr_id = published;
    struct ibv_send_wr *bad = NULL;
    atomic_thread_fence(memory_order_seq_cst);
    int result = ibv_post_send(session->qp[0], &packet->requests[0], &bad);
    if (result) stop_access(session);
    else session->published = published;
    return result;
}

int cdl_rdma_post_program(struct cdl_rdma *session, struct cdl_packet *packet)
{
    const struct cdl_input input = { .request = packet->requests[0].wr_id };
    struct ibv_send_wr *terminal = packet->requests[0].next ? packet->requests[0].next : &packet->requests[0];
    return cdl_rdma_post_graph(session, packet, &input, 1, terminal);
}

struct cdl_graph_shape {
    struct cdl_shape shape;
    uint32_t next[3], flags[3], requests[3], fence, signaled;
};

int cdl_rdma_graph_shape(struct cdl_rdma *session, int wide, struct cdl_graph_shape *graph)
{
    int result = cdl_rdma_shape(session, wide, &graph->shape);
    if (result) return result;
    for (unsigned i = 0; i != 3; ++i) {
        graph->requests[i] = offsetof(struct cdl_packet, requests) + i * sizeof(struct ibv_send_wr);
        graph->next[i] = graph->requests[i] + offsetof(struct ibv_send_wr, next);
        graph->flags[i] = graph->requests[i] + offsetof(struct ibv_send_wr, send_flags);
    }
    graph->fence = IBV_SEND_FENCE;
    graph->signaled = IBV_SEND_SIGNALED;
    return 0;
}

void cdl_rdma_code_ready(void *base, size_t length)
{
    __builtin___clear_cache((char *)base, (char *)base + length);
}
