#define _POSIX_C_SOURCE 200809L
#include <infiniband/verbs.h>
#include <errno.h>
#include <stdatomic.h>
#include <stdint.h>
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
};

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
            .max_dest_rd_atomic = 1, .min_rnr_timer = 12,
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
        attr.max_rd_atomic = 1;
        result = ibv_modify_qp(session->qp[i], &attr,
            IBV_QP_STATE | IBV_QP_SQ_PSN | IBV_QP_TIMEOUT | IBV_QP_RETRY_CNT |
            IBV_QP_RNR_RETRY | IBV_QP_MAX_QP_RD_ATOMIC);
        if (result) { fprintf(stderr, "RNIC queue RTS: %s\n", strerror(result)); return result; }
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
    struct ibv_send_wr response = {
        .wr_id = request, .sg_list = &sources[1], .num_sge = 1,
        .opcode = IBV_WR_RDMA_WRITE, .send_flags = IBV_SEND_FENCE | IBV_SEND_SIGNALED,
        .wr.rdma = { .remote_addr = cell + (length >= 48 ? 32 : 24), .rkey = session->mr->rkey }
    };
    struct ibv_send_wr high = {
        .wr_id = request, .next = &response, .sg_list = &sources[2], .num_sge = 1,
        .opcode = IBV_WR_ATOMIC_CMP_AND_SWP, .send_flags = IBV_SEND_FENCE,
        .wr.atomic = { .remote_addr = cell, .rkey = session->mr->rkey,
            .compare_add = (UINT64_C(1) << 55) | (expected >> 55), .swap = UINT64_C(1) << 56 }
    };
    struct ibv_send_wr compare = {
        .wr_id = request, .next = &response, .sg_list = &sources[0], .num_sge = 1,
        .opcode = IBV_WR_ATOMIC_CMP_AND_SWP,
        .wr.atomic = { .remote_addr = cell, .rkey = session->mr->rkey,
            .compare_add = expected, .swap = UINT64_C(1) << 56 }
    };
    if (wide) {
        uint64_t original = 0;
        const unsigned char *bytes = (const unsigned char *)address + 40;
        for (unsigned i = 0; i < 8; ++i) original |= (uint64_t)bytes[i] << (i * 8);
        compare.next = &high;
        compare.wr.atomic.compare_add = expected & ((UINT64_C(1) << 55) - 1);
        compare.wr.atomic.swap = (UINT64_C(1) << 55) | (original >> 55);
    }
    struct ibv_send_wr *bad = NULL;
    atomic_thread_fence(memory_order_seq_cst);
    int result = ibv_post_send(session->qp[0], &compare, &bad);
    if (result) {
        snprintf(message, message_size, "RDMA submission: %s", strerror(result));
        stop_access(session);
        return result;
    }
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
    *request = completion.wr_id;
    if (completion.status != IBV_WC_SUCCESS || completion.opcode != IBV_WC_RDMA_WRITE) {
        snprintf(message, message_size, "RDMA completion: %s, vendor=%u, operation=%u",
            ibv_wc_status_str(completion.status), completion.vendor_err, completion.opcode);
        stop_access(session);
        return -EIO;
    }
    /* A fenced RC write completes after the CAS and its source access. */
    atomic_thread_fence(memory_order_seq_cst);
    return 1;
}
