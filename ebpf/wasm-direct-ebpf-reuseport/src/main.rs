#![no_main]
#![no_std]

use aya_ebpf::{
    EbpfContext,
    helpers::generated::bpf_sk_select_reuseport,
    macros::{map, sk_reuseport},
    maps::ReusePortSockArray,
    programs::{SK_DROP, SK_PASS, SkReuseportContext},
};

const IPPROTO_TCP: u32 = 6;

// #[map(name = "socket_map")]
// static SOCKET_MAP: ReusePortSockArray =
// ReusePortSockArray::with_max_entries(10, 0);

#[sk_reuseport]
pub fn wasm_direct_ebpf_reuseport(ctx: SkReuseportContext) -> u32 {
    // Allow TCP sockets
    if ctx.ip_protocol() != IPPROTO_TCP {
        return SK_DROP;
    }

    SK_PASS
    // // Custom logic to determine worker index
    // let worker_id: u32 = 2;

    // // Select specific socket using helper
    // let ret = unsafe {
    //     let reuse = ctx.as_ptr() as *mut _;
    //     let map = SOCKET_MAP.as_ptr();
    //     let key = &worker_id as *const _ as *mut _;
    //     let flags = 0;
    //     bpf_sk_select_reuseport(reuse, map, key, flags)
    // };

    // if ret == 0 { SK_PASS } else { SK_DROP }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &::core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 4] = *b"GPL\0";
