/* Raw libibverbs RDMA_WRITE_WITH_IMM file transfer over RoCEv2.
 * Mirrors perftest's proven-working primitive (explicit device + GID index),
 * avoiding rdma_cm/rsocket version skew between the two nodes.
 * OOB QP-parameter exchange is done out of band (via files shuttled over SSH):
 * each side writes its params to <selfparams> and blocks reading <peerparams>.
 *
 *   receiver: rdma_xfer recv <dev> <gididx> <bytes> <outfile>  <selfparams> <peerparams>
 *   sender:   rdma_xfer send <dev> <gididx> <bytes> <infile>   <selfparams> <peerparams>
 *
 * Params line format: "<qpn> <psn> <gid32hex> <raddr> <rkey>"
 * (sender writes raddr=0 rkey=0; only the receiver exports a writable region).
 *
 * gcc -O2 rdma_xfer.c -o rdma_xfer -libverbs
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <infiniband/verbs.h>

#define PORT_NUM 1

static void die(const char *m) { fprintf(stderr, "ERR %s\n", m); exit(1); }

static void gid_to_hex(const union ibv_gid *g, char *out) {
    for (int i = 0; i < 16; i++) sprintf(out + 2 * i, "%02x", g->raw[i]);
    out[32] = 0;
}
static void hex_to_gid(const char *hex, union ibv_gid *g) {
    for (int i = 0; i < 16; i++) { unsigned v; sscanf(hex + 2 * i, "%2x", &v); g->raw[i] = (unsigned char)v; }
}

/* poll a file until it contains a full 5-field params line */
static void read_peer(const char *path, unsigned *qpn, unsigned *psn, union ibv_gid *gid,
                      unsigned long long *raddr, unsigned *rkey) {
    char hex[64];
    for (;;) {
        FILE *f = fopen(path, "r");
        if (f) {
            int n = fscanf(f, "%u %u %63s %llu %u", qpn, psn, hex, raddr, rkey);
            fclose(f);
            if (n == 5) { hex_to_gid(hex, gid); return; }
        }
        usleep(100000);
    }
}

static long long read_full(int fd, char *buf, long long len) {
    long long off = 0;
    while (off < len) { ssize_t r = read(fd, buf + off, len - off); if (r < 0) die("read"); if (r == 0) break; off += r; }
    return off;
}
static void write_full(int fd, const char *buf, long long len) {
    long long off = 0;
    while (off < len) { ssize_t w = write(fd, buf + off, len - off); if (w < 0) die("write"); off += w; }
}

int main(int argc, char **argv) {
    if (argc < 8) { fprintf(stderr, "usage: see header\n"); return 2; }
    const char *mode = argv[1];
    const char *devname = argv[2];
    int gididx = atoi(argv[3]);
    long long nbytes = atoll(argv[4]);
    const char *file = argv[5];
    const char *selfp = argv[6];
    const char *peerp = argv[7];
    int is_send = (strcmp(mode, "send") == 0);

    struct ibv_device **devs = ibv_get_device_list(NULL);
    if (!devs) die("get_device_list");
    struct ibv_device *dev = NULL;
    for (int i = 0; devs[i]; i++) if (!strcmp(ibv_get_device_name(devs[i]), devname)) { dev = devs[i]; break; }
    if (!dev) die("device not found");
    struct ibv_context *ctx = ibv_open_device(dev);
    if (!ctx) die("open_device");
    struct ibv_pd *pd = ibv_alloc_pd(ctx);
    if (!pd) die("alloc_pd");
    struct ibv_cq *cq = ibv_create_cq(ctx, 16, NULL, NULL, 0);
    if (!cq) die("create_cq");

    char *buf = malloc(nbytes);
    if (!buf) die("malloc");
    if (is_send) { int fd = open(file, O_RDONLY); if (fd < 0) die("open in"); read_full(fd, buf, nbytes); close(fd); }
    else memset(buf, 0, nbytes);

    int acc = IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE;
    struct ibv_mr *mr = ibv_reg_mr(pd, buf, nbytes, acc);
    if (!mr) die("reg_mr");

    struct ibv_qp_init_attr qia; memset(&qia, 0, sizeof(qia));
    qia.send_cq = cq; qia.recv_cq = cq; qia.qp_type = IBV_QPT_RC;
    qia.cap.max_send_wr = 4; qia.cap.max_recv_wr = 4;
    qia.cap.max_send_sge = 1; qia.cap.max_recv_sge = 1;
    struct ibv_qp *qp = ibv_create_qp(pd, &qia);
    if (!qp) die("create_qp");

    /* INIT */
    struct ibv_qp_attr a; memset(&a, 0, sizeof(a));
    a.qp_state = IBV_QPS_INIT; a.pkey_index = 0; a.port_num = PORT_NUM;
    a.qp_access_flags = acc;
    if (ibv_modify_qp(qp, &a, IBV_QP_STATE | IBV_QP_PKEY_INDEX | IBV_QP_PORT | IBV_QP_ACCESS_FLAGS)) die("modify INIT");

    union ibv_gid mygid;
    if (ibv_query_gid(ctx, PORT_NUM, gididx, &mygid)) die("query_gid");
    srand48(time(NULL) ^ getpid());
    unsigned mypsn = lrand48() & 0xffffff;

    /* publish self params */
    char gidhex[33]; gid_to_hex(&mygid, gidhex);
    FILE *sf = fopen(selfp, "w");
    if (!sf) die("open selfparams");
    fprintf(sf, "%u %u %s %llu %u\n", qp->qp_num, mypsn, gidhex,
            is_send ? 0ULL : (unsigned long long)(uintptr_t)buf,
            is_send ? 0u : mr->rkey);
    fclose(sf);

    /* read peer params */
    unsigned pqpn, ppsn, prkey; unsigned long long praddr; union ibv_gid pgid;
    read_peer(peerp, &pqpn, &ppsn, &pgid, &praddr, &prkey);

    /* RTR */
    memset(&a, 0, sizeof(a));
    a.qp_state = IBV_QPS_RTR; a.path_mtu = IBV_MTU_1024;
    a.dest_qp_num = pqpn; a.rq_psn = ppsn;
    a.max_dest_rd_atomic = 1; a.min_rnr_timer = 12;
    a.ah_attr.is_global = 1; a.ah_attr.port_num = PORT_NUM;
    a.ah_attr.grh.dgid = pgid; a.ah_attr.grh.sgid_index = gididx;
    a.ah_attr.grh.hop_limit = 1; a.ah_attr.grh.traffic_class = 0;
    if (ibv_modify_qp(qp, &a, IBV_QP_STATE | IBV_QP_AV | IBV_QP_PATH_MTU |
                      IBV_QP_DEST_QPN | IBV_QP_RQ_PSN | IBV_QP_MAX_DEST_RD_ATOMIC | IBV_QP_MIN_RNR_TIMER)) die("modify RTR");

    /* receiver: pre-post a RECV to catch the WRITE_WITH_IMM completion */
    if (!is_send) {
        struct ibv_sge rsge; memset(&rsge, 0, sizeof(rsge));
        rsge.addr = (uintptr_t)buf; rsge.length = 1; rsge.lkey = mr->lkey;
        struct ibv_recv_wr rwr; memset(&rwr, 0, sizeof(rwr));
        rwr.wr_id = 1; rwr.sg_list = &rsge; rwr.num_sge = 1;
        struct ibv_recv_wr *bad;
        if (ibv_post_recv(qp, &rwr, &bad)) die("post_recv");
    }

    /* RTS */
    memset(&a, 0, sizeof(a));
    a.qp_state = IBV_QPS_RTS; a.sq_psn = mypsn;
    a.timeout = 14; a.retry_cnt = 7; a.rnr_retry = 7; a.max_rd_atomic = 1;
    if (ibv_modify_qp(qp, &a, IBV_QP_STATE | IBV_QP_SQ_PSN | IBV_QP_TIMEOUT |
                      IBV_QP_RETRY_CNT | IBV_QP_RNR_RETRY | IBV_QP_MAX_QP_RD_ATOMIC)) die("modify RTS");

    struct ibv_wc wc;
    if (is_send) {
        struct ibv_sge sge; memset(&sge, 0, sizeof(sge));
        sge.addr = (uintptr_t)buf; sge.length = nbytes; sge.lkey = mr->lkey;
        struct ibv_send_wr wr; memset(&wr, 0, sizeof(wr));
        wr.wr_id = 2; wr.sg_list = &sge; wr.num_sge = 1;
        wr.opcode = IBV_WR_RDMA_WRITE_WITH_IMM; wr.send_flags = IBV_SEND_SIGNALED;
        wr.imm_data = htonl(0xC0DE);
        wr.wr.rdma.remote_addr = praddr; wr.wr.rdma.rkey = prkey;
        struct ibv_send_wr *bad;
        struct timespec t0, t1; clock_gettime(CLOCK_MONOTONIC, &t0);
        if (ibv_post_send(qp, &wr, &bad)) die("post_send");
        int done = 0; while (!done) { int n = ibv_poll_cq(cq, 1, &wc); if (n < 0) die("poll"); if (n > 0) { if (wc.status != IBV_WC_SUCCESS) { fprintf(stderr, "ERR send wc status %d\n", wc.status); exit(1);} done = 1; } }
        clock_gettime(CLOCK_MONOTONIC, &t1);
        double dt = (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9;
        fprintf(stderr, "SENDDONE %lld bytes in %.4f s = %.2f MB/s (%.2f Gb/s)\n",
                nbytes, dt, nbytes / dt / 1e6, nbytes * 8.0 / dt / 1e9);
        printf("SENDDONE %lld %.6f\n", nbytes, dt);
    } else {
        int done = 0; while (!done) { int n = ibv_poll_cq(cq, 1, &wc); if (n < 0) die("poll"); if (n > 0) { if (wc.status != IBV_WC_SUCCESS) { fprintf(stderr, "ERR recv wc status %d\n", wc.status); exit(1);} done = 1; } }
        int fd = open(file, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) die("open out");
        write_full(fd, buf, nbytes); fsync(fd); close(fd);
        fprintf(stderr, "RECVDONE %lld bytes (imm=0x%x) -> %s\n", nbytes, ntohl(wc.imm_data), file);
        printf("RECVDONE %lld\n", nbytes);
    }
    return 0;
}
