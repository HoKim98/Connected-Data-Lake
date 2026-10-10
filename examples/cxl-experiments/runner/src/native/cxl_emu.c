/* Network-backed CXL region emulation (software/RDMA DSM).
 *
 * Emulates the shared CXL region across two physical nodes: the producer OWNS the
 * region in its RAM and EXPORTS it; the consumer materializes the region by fetching
 * it PAGE-BY-PAGE (a sequential eager walk; each 4 KiB page is a distinct wire fetch
 * the walk issues itself, ahead of any CPU fault) over the fabric — modelling "a consumer
 * load served from remote memory". Two fabrics:
 *   - RDMA:  each page = one one-sided RDMA_READ from the producer's MR (RoCEv2).
 *   - TCP :  each page = one request/response (offset,len -> bytes) over a socket.
 * This is exactly software-DSM / RDMA-DSM: the interface looks shared, but every
 * access COPIES the page over the wire => a copying transport (the honest label).
 *
 *   producer-rdma <dev> <gididx> <regionfile> <nbytes> <selfp> <peerp>
 *   consumer-rdma <dev> <gididx> <nbytes> <selfp> <peerp> <outfile>
 *   producer-tcp  <regionfile> <nbytes> <tcpport>
 *   consumer-tcp  <producer_ip> <tcpport> <nbytes> <outfile>
 *
 * gcc -O2 cxl_emu.c -o cxl_emu -libverbs -lpthread
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <errno.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <infiniband/verbs.h>

#define PORT_NUM 1
#define PAGE 4096

static void die(const char *m) { fprintf(stderr, "ERR %s (%s)\n", m, strerror(errno)); exit(1); }
static double now(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec + t.tv_nsec/1e9; }

static void gid_to_hex(const union ibv_gid *g, char *o){ for(int i=0;i<16;i++) sprintf(o+2*i,"%02x",g->raw[i]); o[32]=0; }
static void hex_to_gid(const char *h, union ibv_gid *g){ for(int i=0;i<16;i++){unsigned v; sscanf(h+2*i,"%2x",&v); g->raw[i]=(unsigned char)v;} }

static long long read_full(int fd,char*b,long long n){long long o=0;while(o<n){ssize_t r=read(fd,b+o,n-o);if(r<0)die("read");if(r==0)break;o+=r;}return o;}
static void write_full(int fd,const char*b,long long n){long long o=0;while(o<n){ssize_t w=write(fd,b+o,n-o);if(w<0)die("write");o+=w;}}
static void sock_send_all(int s,const void*b,size_t n){size_t o=0;while(o<n){ssize_t w=send(s,(const char*)b+o,n-o,0);if(w<=0)die("send");o+=w;}}
static void sock_recv_all(int s,void*b,size_t n){size_t o=0;while(o<n){ssize_t r=recv(s,(char*)b+o,n-o,0);if(r<=0)die("recv");o+=r;}}

static void publish(const char*p,unsigned qpn,unsigned psn,union ibv_gid*g,unsigned long long raddr,unsigned rkey){
    char h[33]; gid_to_hex(g,h);
    FILE*f=fopen(p,"w"); if(!f)die("selfp"); fprintf(f,"%u %u %s %llu %u\n",qpn,psn,h,raddr,rkey); fclose(f);
}
static void read_peer(const char*p,unsigned*qpn,unsigned*psn,union ibv_gid*g,unsigned long long*raddr,unsigned*rkey){
    char h[64];
    for(;;){ FILE*f=fopen(p,"r"); if(f){ int n=fscanf(f,"%u %u %63s %llu %u",qpn,psn,h,raddr,rkey); fclose(f); if(n==5){hex_to_gid(h,g);return;} } usleep(100000); }
}

struct rc { struct ibv_context*ctx; struct ibv_pd*pd; struct ibv_cq*cq; struct ibv_qp*qp; };

static struct rc rc_setup(const char*dev,int gididx,char*buf,long long nbytes,int access,
                          const char*selfp,const char*peerp,int export_ra,
                          unsigned*out_pqpn){
    struct rc r; struct ibv_device**devs=ibv_get_device_list(NULL); if(!devs)die("devlist");
    struct ibv_device*d=NULL; for(int i=0;devs[i];i++) if(!strcmp(ibv_get_device_name(devs[i]),dev)){d=devs[i];break;}
    if(!d)die("dev absent");
    r.ctx=ibv_open_device(d); if(!r.ctx)die("open"); r.pd=ibv_alloc_pd(r.ctx); if(!r.pd)die("pd");
    r.cq=ibv_create_cq(r.ctx,64,NULL,NULL,0); if(!r.cq)die("cq");
    struct ibv_mr*mr=ibv_reg_mr(r.pd,buf,nbytes,access); if(!mr)die("reg_mr");
    struct ibv_qp_init_attr qia; memset(&qia,0,sizeof(qia));
    qia.send_cq=r.cq; qia.recv_cq=r.cq; qia.qp_type=IBV_QPT_RC;
    qia.cap.max_send_wr=64; qia.cap.max_recv_wr=4; qia.cap.max_send_sge=1; qia.cap.max_recv_sge=1;
    r.qp=ibv_create_qp(r.pd,&qia); if(!r.qp)die("qp");
    struct ibv_qp_attr a; memset(&a,0,sizeof(a));
    a.qp_state=IBV_QPS_INIT; a.pkey_index=0; a.port_num=PORT_NUM; a.qp_access_flags=access;
    if(ibv_modify_qp(r.qp,&a,IBV_QP_STATE|IBV_QP_PKEY_INDEX|IBV_QP_PORT|IBV_QP_ACCESS_FLAGS))die("INIT");
    union ibv_gid gid; if(ibv_query_gid(r.ctx,PORT_NUM,gididx,&gid))die("gid");
    srand48(time(NULL)^getpid()); unsigned psn=lrand48()&0xffffff;
    publish(selfp,r.qp->qp_num,psn,&gid, export_ra?(unsigned long long)(uintptr_t)buf:0ULL, export_ra?mr->rkey:0u);
    unsigned pqpn,ppsn,prkey; unsigned long long praddr; union ibv_gid pgid;
    read_peer(peerp,&pqpn,&ppsn,&pgid,&praddr,&prkey);
    if(out_pqpn)*out_pqpn=pqpn;
    /* stash peer raddr/rkey in globals via return through statics */
    extern unsigned long long g_praddr; extern unsigned g_prkey; g_praddr=praddr; g_prkey=prkey;
    memset(&a,0,sizeof(a));
    a.qp_state=IBV_QPS_RTR; a.path_mtu=IBV_MTU_1024; a.dest_qp_num=pqpn; a.rq_psn=ppsn;
    a.max_dest_rd_atomic=16; a.min_rnr_timer=12;
    a.ah_attr.is_global=1; a.ah_attr.port_num=PORT_NUM; a.ah_attr.grh.dgid=pgid;
    a.ah_attr.grh.sgid_index=gididx; a.ah_attr.grh.hop_limit=64;
    if(ibv_modify_qp(r.qp,&a,IBV_QP_STATE|IBV_QP_AV|IBV_QP_PATH_MTU|IBV_QP_DEST_QPN|IBV_QP_RQ_PSN|IBV_QP_MAX_DEST_RD_ATOMIC|IBV_QP_MIN_RNR_TIMER))die("RTR");
    memset(&a,0,sizeof(a));
    a.qp_state=IBV_QPS_RTS; a.sq_psn=psn; a.timeout=14; a.retry_cnt=7; a.rnr_retry=7; a.max_rd_atomic=16;
    if(ibv_modify_qp(r.qp,&a,IBV_QP_STATE|IBV_QP_SQ_PSN|IBV_QP_TIMEOUT|IBV_QP_RETRY_CNT|IBV_QP_RNR_RETRY|IBV_QP_MAX_QP_RD_ATOMIC))die("RTS");
    r.qp->qp_context=(void*)mr; /* keep mr */
    return r;
}
unsigned long long g_praddr; unsigned g_prkey;

int main(int argc,char**argv){
    if(argc<2){fprintf(stderr,"usage: see header\n");return 2;}
    const char*mode=argv[1];

    if(!strcmp(mode,"producer-rdma")){
        const char*dev=argv[2]; int gi=atoi(argv[3]); const char*rf=argv[4];
        long long n=atoll(argv[5]); const char*sp=argv[6]; const char*pp=argv[7];
        char*buf=malloc(n); if(!buf)die("malloc"); int fd=open(rf,O_RDONLY); if(fd<0)die("open rf"); read_full(fd,buf,n); close(fd);
        rc_setup(dev,gi,buf,n,IBV_ACCESS_LOCAL_WRITE|IBV_ACCESS_REMOTE_READ,sp,pp,1,NULL);
        fprintf(stderr,"producer-rdma: region exported (REMOTE_READ), QP RTS; serving passively.\n");
        printf("READY\n"); fflush(stdout);
        for(;;) pause(); /* HCA serves RDMA_READs CPU-free; the orchestrator kills this */
    }
    else if(!strcmp(mode,"consumer-rdma")){
        const char*dev=argv[2]; int gi=atoi(argv[3]); long long n=atoll(argv[4]);
        const char*sp=argv[5]; const char*pp=argv[6]; const char*out=argv[7];
        char*buf=malloc(n); if(!buf)die("malloc"); memset(buf,0,n);
        struct rc r=rc_setup(dev,gi,buf,n,IBV_ACCESS_LOCAL_WRITE,sp,pp,0,NULL);
        struct ibv_mr*mr=(struct ibv_mr*)r.qp->qp_context;
        long long pages=(n+PAGE-1)/PAGE; struct ibv_wc wc;
        usleep(500000); /* settle: let the responder QP reach RTS before the first read */
        double t0=now();
        for(long long i=0;i<pages;i++){
            long long off=i*PAGE; unsigned len=(off+PAGE<=n)?PAGE:(unsigned)(n-off);
            struct ibv_sge sge; memset(&sge,0,sizeof(sge)); sge.addr=(uintptr_t)(buf+off); sge.length=len; sge.lkey=mr->lkey;
            struct ibv_send_wr wr,*bad; memset(&wr,0,sizeof(wr));
            wr.wr_id=i; wr.sg_list=&sge; wr.num_sge=1; wr.opcode=IBV_WR_RDMA_READ; wr.send_flags=IBV_SEND_SIGNALED;
            wr.wr.rdma.remote_addr=g_praddr+off; wr.wr.rdma.rkey=g_prkey;
            if(ibv_post_send(r.qp,&wr,&bad))die("post read");
            int done=0; while(!done){int c=ibv_poll_cq(r.cq,1,&wc);if(c<0)die("poll");if(c>0){if(wc.status!=IBV_WC_SUCCESS){fprintf(stderr,"ERR read wc %d page %lld\n",wc.status,i);exit(1);}done=1;}}
        }
        double dt=now()-t0;
        int fd=open(out,O_WRONLY|O_CREAT|O_TRUNC,0644); if(fd<0)die("open out"); write_full(fd,buf,n); fsync(fd); close(fd);
        fprintf(stderr,"consumer-rdma: %lld pages fetched by per-page RDMA_READ in %.4f s = %.1f MB/s (%.1f us/page)\n",
                pages,dt,n/dt/1e6,dt/pages*1e6);
        printf("RDMA %lld %.6f %.1f\n",pages,dt,dt/pages*1e6);
    }
    else if(!strcmp(mode,"producer-tcp")){
        const char*rf=argv[2]; long long n=atoll(argv[3]); int port=atoi(argv[4]);
        char*buf=malloc(n); if(!buf)die("malloc"); int fd=open(rf,O_RDONLY); if(fd<0)die("open rf"); read_full(fd,buf,n); close(fd);
        int ls=socket(AF_INET,SOCK_STREAM,0); int one=1; setsockopt(ls,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one));
        struct sockaddr_in sa; memset(&sa,0,sizeof(sa)); sa.sin_family=AF_INET; sa.sin_addr.s_addr=htonl(INADDR_ANY); sa.sin_port=htons(port);
        if(bind(ls,(struct sockaddr*)&sa,sizeof(sa)))die("bind"); if(listen(ls,1))die("listen");
        fprintf(stderr,"producer-tcp: serving region on :%d\n",port); printf("READY\n"); fflush(stdout);
        int cs=accept(ls,NULL,NULL); if(cs<0)die("accept"); setsockopt(cs,IPPROTO_TCP,TCP_NODELAY,&one,sizeof(one));
        for(;;){ unsigned long long off; unsigned len;
            ssize_t r=recv(cs,&off,sizeof(off),MSG_WAITALL); if(r<=0)break;
            sock_recv_all(cs,&len,sizeof(len));
            if(off==0xFFFFFFFFFFFFFFFFULL)break;
            sock_send_all(cs,buf+off,len);
        }
        fprintf(stderr,"producer-tcp: done\n");
    }
    else if(!strcmp(mode,"consumer-tcp")){
        const char*ip=argv[2]; int port=atoi(argv[3]); long long n=atoll(argv[4]); const char*out=argv[5];
        char*buf=malloc(n); if(!buf)die("malloc");
        int s=socket(AF_INET,SOCK_STREAM,0); int one=1; setsockopt(s,IPPROTO_TCP,TCP_NODELAY,&one,sizeof(one));
        struct sockaddr_in sa; memset(&sa,0,sizeof(sa)); sa.sin_family=AF_INET; sa.sin_port=htons(port);
        if(inet_pton(AF_INET,ip,&sa.sin_addr)!=1)die("pton"); if(connect(s,(struct sockaddr*)&sa,sizeof(sa)))die("connect");
        long long pages=(n+PAGE-1)/PAGE; double t0=now();
        for(long long i=0;i<pages;i++){
            unsigned long long off=(unsigned long long)i*PAGE; unsigned len=(off+PAGE<=n)?PAGE:(unsigned)(n-off);
            sock_send_all(s,&off,sizeof(off)); sock_send_all(s,&len,sizeof(len));
            sock_recv_all(s,buf+off,len);
        }
        double dt=now()-t0;
        unsigned long long done=0xFFFFFFFFFFFFFFFFULL; unsigned z=0; sock_send_all(s,&done,sizeof(done)); sock_send_all(s,&z,sizeof(z));
        int fd=open(out,O_WRONLY|O_CREAT|O_TRUNC,0644); if(fd<0)die("open out"); write_full(fd,buf,n); fsync(fd); close(fd);
        fprintf(stderr,"consumer-tcp: %lld pages fetched by per-page TCP req/resp in %.4f s = %.1f MB/s (%.1f us/page)\n",
                pages,dt,n/dt/1e6,dt/pages*1e6);
        printf("TCP %lld %.6f %.1f\n",pages,dt,dt/pages*1e6);
    }
    else { fprintf(stderr,"unknown mode %s\n",mode); return 2; }
    return 0;
}
