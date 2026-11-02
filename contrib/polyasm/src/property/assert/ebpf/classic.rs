//! Classic BPF: the programs of the classic instruction set (`struct
//! sock_filter`), which the kernel checks through `bpf_check_classic`
//! before it converts them into eBPF (`bpf_convert_filter`) and runs them:
//! the encodings the set admits, a constant divisor of 0, a constant shift of
//! 32 or more, the 16 scratch slots of `BPF_MEMWORDS`, a jump that stays
//! inside the program (every jump goes forward), the ancillary offsets past
//! `SKF_AD_OFF`, a last instruction of `ret`, a count of 1 to `BPF_MAXINSNS`
//! (4096) instructions, and a load of a scratch slot past a store on every
//! path that reaches it (`check_load_and_stores`). The conversion ends a
//! program whose converted jump passes the 16-bit offset of an eBPF jump.
//!
//! The family gathers, below the kernel tree:
//!
//! - `lib/test_bpf.c`: the 134 programs of `tests[]` marked `CLASSIC`, which
//!   `test_bpf` creates through `bpf_prog_create` and states as loading, or as
//!   ending with `.expected_errcode = -EINVAL` under `FLAG_EXPECTED_FAIL`, each
//!   under its description in snake case.
//! - `tools/testing/selftests/seccomp/seccomp_bpf.c`,
//!   `tools/testing/selftests/seccomp/seccomp_benchmark.c`,
//!   `tools/testing/selftests/arm64/abi/seccomp_ptrace_x0_bypass.c` and
//!   `tools/testing/selftests/arm64/abi/seccomp_ret_trace_x0_bypass.c`: every
//!   `struct sock_filter` array the runners install as a seccomp filter (the
//!   `ERRNO_FILTER` arrays included), under the name of its `TEST` or
//!   `FIXTURE_SETUP` case joined with the name of the array, and the two
//!   filters of `TEST(filter_size_limits)` the runner fills with 4097 and 4096
//!   copies.
//! - the socket filters of `tools/testing/selftests/net/psock_lib.h`,
//!   `net/psock_fanout.c`, `net/reuseport_bpf.c`, `net/reuseport_bpf_cpu.c`,
//!   `net/skf_net_off.c`, `net/lib/csum.c`, `net/lib/gro.c`,
//!   `drivers/net/hw/toeplitz.c` and the bytecode of `net/bpf_offload.py`,
//!   under the name of the file joined with the name of the function that
//!   attaches it.
//!
//! The eBPF programs of `lib/test_bpf.c` (the `INTERNAL` programs of
//! `tests[]`, its eBPF `.fill_helper` programs and the programs of
//! `tail_call_tests[]`), which `test_bpf` creates through `bpf_prog_alloc`
//! and `bpf_prog_select_runtime` with `bpf_check` uncalled, stand in the
//! families of their instructions, each with the verdict `bpf_check` gives
//! the same instructions as a socket filter of the privileged loader and the
//! verdict of uBPF `validate`, as the module doc of the eBPF checks reads
//! them.
//!
//! A classic program reads as Rust in one fixed way:
//!
//! - The accumulator `A` and the index register `X` read as the `u32` locals
//!   `a` and `x`, zero at entry (the conversion clears both before the first
//!   instruction), and every operation wraps on 32 bits.
//! - The scratch memory `M[]` reads as a local `[MaybeUninit<u32>; 16]`: `ST`
//!   and `STX` write a slot, and `LD MEM` and `LDX MEM` read it through
//!   `assume_init`, so a path that reads a slot it leaves unwritten reads
//!   uninitialized memory, the read `check_load_and_stores` ends.
//! - A packet load (`BPF_ABS`, `BPF_IND` at `X + k`, `LDX MSH`) reads
//!   [`classic_load`], which answers `None` where the packet ends before the
//!   bytes, the exit with `A = 0` the conversion places there; an offset from
//!   `SKF_NET_OFF` reads the slice from the network header (`net: &[u8]`), an
//!   offset from `SKF_LL_OFF` the slice from the link-layer header, and
//!   `BPF_LEN` reads [`packet_len`].
//! - A division or a remainder by `X` returns 0 where `X` holds 0, the check
//!   the conversion places before it; a shift by `X` reads `wrapping_shl` or
//!   `wrapping_shr`.
//! - An ancillary load (`SKF_AD_OFF + SKF_AD_*`) reads the field of the socket
//!   buffer it converts to as an argument of the body under the name of the
//!   field (`protocol`, `pkt_type`, `ifindex`, `mark`, `queue_mapping`,
//!   `hatype`, `hash`, `vlan_tci`, `vlan_present`, `vlan_proto`), `A ^= X` for
//!   `SKF_AD_ALU_XOR_X`, and the call of the kernel function it converts to for
//!   `SKF_AD_NLATTR`, `SKF_AD_NLATTR_NEST` and `SKF_AD_PAY_OFFSET` (on the
//!   socket buffer `skb`) and `SKF_AD_CPU`.
//! - Every jump goes forward, so a jump reads as a `break` out of a labeled
//!   block that ends at its target (`'insn22`), and `ret` returns its value;
//!   instructions no path reaches stay out of the body.
//! - A program the checker or the conversion ends before any run reads as a
//!   body of [`ended`] alone.
//! - A program a `.fill_helper` fills reads as the loop of the helper, one turn
//!   per instruction it repeats; an instruction no path reaches stays out of
//!   the body, and a run of jumps that lands on the next jump reads as the
//!   instruction the run ends at.
//! - A seccomp filter reads `struct seccomp_data` (`nr` 0, `arch` 4,
//!   `instruction_pointer` 8, `args[n]` at `16 + 8 * n`, 64 bytes) as `data:
//!   &[u8; 64]`: `ld [k]`, which `seccomp_check_filter` admits for an aligned
//!   `k` below 64, reads the 4 bytes at `k`, and `BPF_LEN` reads 64. The
//!   `__NR_*` numbers stand as the x86-64 kernel numbers them (the arm64 files
//!   as arm64 numbers them), and a value the runner computes before the install
//!   (`sysno`, the address of `fatal_address`, the `kill` and `nr` parameters
//!   of the function that builds the filter, the offsets and ports of a socket
//!   filter) reads as an argument of the body.

use core::mem::MaybeUninit;

use super::*;

const SKF_AD_OFF: i32 = -0x1000;
const SKF_NET_OFF: i32 = -0x100000;
const SKF_LL_OFF: i32 = -0x200000;
const SECCOMP_RET_KILL_THREAD: u32 = 0x00000000;
const SECCOMP_RET_KILL: u32 = SECCOMP_RET_KILL_THREAD;
const SECCOMP_RET_TRAP: u32 = 0x00030000;
const SECCOMP_RET_ERRNO: u32 = 0x00050000;
const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc00000;
const SECCOMP_RET_TRACE: u32 = 0x7ff00000;
const SECCOMP_RET_LOG: u32 = 0x7ffc0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff0000;
const SECCOMP_RET_DATA: u32 = 0x0000ffff;
const EPERM: u32 = 1;
const E2BIG: u32 = 7;
const EINVAL: u32 = 22;

/// The 4095 immediates `bpf_fill_maxinsns3` draws through
/// `prandom_u32_state` after `prandom_seed_state(&rnd,
/// 3141592653589793238ULL)` (`include/linux/prandom.h`, `lib/random32.c`).
const MAXINSNS3_K: [u32; 4095] = {
    const fn tausworthe(s: u32, a: u32, b: u32, c: u32, d: u32) -> u32 {
        ((s & c) << d) ^ (((s << a) ^ s) >> b)
    }
    const fn seed(x: u32, m: u32) -> u32 {
        if x < m { x + m } else { x }
    }
    let seed64: u64 = 3141592653589793238;
    let [b0, b1, b2, b3, ..] =
        ((seed64 >> 32) ^ (seed64 << 10) ^ seed64).to_le_bytes();
    let i = u32::from_le_bytes([b0, b1, b2, b3]);
    let mut s1 = seed(i, 2);
    let mut s2 = seed(i, 8);
    let mut s3 = seed(i, 16);
    let mut s4 = seed(i, 128);
    let mut k = [0_u32; 4095];
    let mut n = 0;
    while n < 4095 {
        s1 = tausworthe(s1, 6, 13, 4294967294, 18);
        s2 = tausworthe(s2, 2, 27, 4294967288, 2);
        s3 = tausworthe(s3, 13, 21, 4294967280, 7);
        s4 = tausworthe(s4, 3, 12, 4294967168, 13);
        k[n] = s1 ^ s2 ^ s3 ^ s4;
        n += 1;
    }
    k
};

/// `A = *(uN *)pkt[off]` of a classic load: the `N` bytes at `off` in
/// network order, `None` where the packet ends before them.
#[inline(always)]
fn classic_load<const N: usize>(packet: &[u8], off: i32) -> Option<u32> {
    legacy_load::<N>(packet, off).map(low32)
}

/// `BPF_LEN`: the length of the packet.
#[inline(always)]
fn packet_len(packet: &[u8]) -> u32 {
    u32::try_from(packet.len()).unwrap_or(u32::MAX)
}

/// `lib/test_bpf.c:3179` to `:3351`, "TAX", "TXA", "ADD_SUB_MUL_K",
/// "DIV_MOD_KX", "AND_OR_LSH_K", "LD_IMM_0", "LD_IND", "LD_ABS", "LD_ABS_LL",
/// "LD_IND_LL", "LD_ABS_NET", "LD_IND_NET": the classic programs of `tests[]`
/// that `test_bpf` creates through `bpf_prog_create` (`bpf_check_classic`) and
/// runs over their data. Each takes the success `test_bpf` checks by default:
/// the kernel loads the 12 programs.
const _: () = {
    #[allow(unused_assignments)]
    #[inline(never)]
    fn tax(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        a = 1;
        x = a;
        a = 2;
        a = a.wrapping_add(x);
        a = a.wrapping_neg();
        x = a;
        a = packet_len(packet);
        a = a.wrapping_add(x);
        x = a;
        let Some(value) =
            classic_load::<1>(packet, x.wrapping_add(1).cast_signed())
        else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn txa(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        x = packet_len(packet);
        a = x;
        a = a.wrapping_add(x);
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn add_sub_mul_k() -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        a = 1;
        a = a.wrapping_add(2);
        x = 3;
        a = a.wrapping_sub(x);
        a = a.wrapping_add(0xffffffff);
        a = a.wrapping_mul(3);
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn div_mod_kx() -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        a = 8;
        a /= 2;
        x = a;
        a = 0xffffffff;
        if x == 0 {
            return 0;
        }
        a /= x;
        x = a;
        a = 0xffffffff;
        a /= 0x70000000;
        x = a;
        a = 0xffffffff;
        if x == 0 {
            return 0;
        }
        a %= x;
        x = a;
        a = 0xffffffff;
        a %= 0x70000000;
        a = a.wrapping_add(x);
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn and_or_lsh_k() -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        a = 0xff;
        a &= 0xf0;
        a <<= 27;
        x = a;
        a = 0xf;
        a |= 0xf0;
        a = a.wrapping_add(x);
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_imm_0() -> u64 {
        let mut a: u32 = 0;
        'insn3: {
            a = 0;
            if a == 0 {
                break 'insn3;
            }
            return 0;
        }
        1
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind(packet: &[u8]) -> u64 {
        let mut _a: u32 = 0;
        let mut x: u32 = 0;
        x = packet_len(packet);
        let Some(value) =
            classic_load::<2>(packet, x.wrapping_add(0xffffffff).cast_signed())
        else {
            return 0;
        };
        _a = value;
        1
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs(packet: &[u8]) -> u64 {
        let mut _a: u32 = 0;
        let Some(value) = classic_load::<4>(packet, 1000) else {
            return 0;
        };
        _a = value;
        1
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs_ll(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        let Some(value) = classic_load::<1>(packet, SKF_LL_OFF) else {
            return 0;
        };
        a = value;
        x = a;
        let Some(value) = classic_load::<1>(packet, SKF_LL_OFF + 1) else {
            return 0;
        };
        a = value;
        a = a.wrapping_add(x);
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_ll(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        a = (SKF_LL_OFF - 1).cast_unsigned();
        x = packet_len(packet);
        a = a.wrapping_add(x);
        x = a;
        let Some(value) =
            classic_load::<1>(packet, x.wrapping_add(0).cast_signed())
        else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs_net(net: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        let Some(value) =
            classic_load::<1>(net, SKF_NET_OFF.wrapping_sub(SKF_NET_OFF))
        else {
            return 0;
        };
        a = value;
        x = a;
        let Some(value) =
            classic_load::<1>(net, (SKF_NET_OFF + 1).wrapping_sub(SKF_NET_OFF))
        else {
            return 0;
        };
        a = value;
        a = a.wrapping_add(x);
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_net(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        a = (SKF_NET_OFF - 15).cast_unsigned();
        x = packet_len(packet);
        a = a.wrapping_add(x);
        x = a;
        let Some(value) =
            classic_load::<1>(packet, x.wrapping_add(0).cast_signed())
        else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    holds!(
        txa,
        add_sub_mul_k,
        div_mod_kx,
        and_or_lsh_k,
        ld_imm_0,
        => [LinuxSafe, XDP]
    );
    pending!(
        tax,
        ld_ind,
        ld_abs,
        ld_abs_ll,
        ld_ind_ll,
        ld_abs_net,
        ld_ind_net,
        => [LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:3352` to `:3545`, "LD_PKTTYPE", "LD_MARK", "LD_RXHASH",
/// "LD_QUEUE", "LD_PROTOCOL", "LD_VLAN_TAG", "LD_VLAN_TAG_PRESENT",
/// "LD_IFINDEX", "LD_HATYPE", "LD_CPU", "LD_NLATTR", "LD_NLATTR_NEST": the
/// classic programs of `tests[]` that `test_bpf` creates through
/// `bpf_prog_create` (`bpf_check_classic`) and runs over their data. Each takes
/// the success `test_bpf` checks by default: the kernel loads the 12 programs.
const _: () = {
    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_pkttype(pkt_type: u32) -> u64 {
        let mut a: u32 = 0;
        'insn9: {
            'insn6: {
                'insn3: {
                    a = pkt_type;
                    if a == 3 {
                        break 'insn3;
                    }
                    return 1;
                }
                a = pkt_type;
                if a == 3 {
                    break 'insn6;
                }
                return 1;
            }
            a = pkt_type;
            if a == 3 {
                break 'insn9;
            }
            return 1;
        }
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_mark(mark: u32) -> u64 {
        let mut a: u32 = 0;
        a = mark;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_rxhash(hash: u32) -> u64 {
        let mut a: u32 = 0;
        a = hash;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_queue(queue_mapping: u32) -> u64 {
        let mut a: u32 = 0;
        a = queue_mapping;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_protocol(packet: &[u8], protocol: u32) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        'insn8: {
            'insn3: {
                let Some(value) = classic_load::<1>(packet, 1) else {
                    return 0;
                };
                a = value;
                if a == 20 {
                    break 'insn3;
                }
                return 0;
            }
            a = protocol;
            x = a;
            let Some(value) = classic_load::<1>(packet, 2) else {
                return 0;
            };
            a = value;
            if a == 30 {
                break 'insn8;
            }
            return 0;
        }
        a = x;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_vlan_tag(vlan_tci: u32) -> u64 {
        let mut a: u32 = 0;
        a = vlan_tci;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_vlan_tag_present(vlan_present: u32) -> u64 {
        let mut a: u32 = 0;
        a = vlan_present;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ifindex(ifindex: u32) -> u64 {
        let mut a: u32 = 0;
        a = ifindex;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_hatype(hatype: u32) -> u64 {
        let mut a: u32 = 0;
        a = hatype;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_cpu() -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        a = low32(bpf_get_raw_cpu_id());
        x = a;
        a = low32(bpf_get_raw_cpu_id());
        a = a.wrapping_sub(x);
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_nlattr(skb: *const u8) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        x = 2;
        a = x;
        x = 3;
        a = low32(bpf_skb_get_nlattr(skb, u64::from(a), u64::from(x)));
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_nlattr_nest(skb: *const u8) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        a = 2;
        x = 3;
        a = low32(bpf_skb_get_nlattr_nest(skb, u64::from(a), u64::from(x)));
        a = 2;
        a = low32(bpf_skb_get_nlattr_nest(skb, u64::from(a), u64::from(x)));
        a = 2;
        a = low32(bpf_skb_get_nlattr_nest(skb, u64::from(a), u64::from(x)));
        a = 2;
        a = low32(bpf_skb_get_nlattr_nest(skb, u64::from(a), u64::from(x)));
        a = 2;
        a = low32(bpf_skb_get_nlattr_nest(skb, u64::from(a), u64::from(x)));
        a = 2;
        a = low32(bpf_skb_get_nlattr_nest(skb, u64::from(a), u64::from(x)));
        a = 2;
        a = low32(bpf_skb_get_nlattr_nest(skb, u64::from(a), u64::from(x)));
        a = 2;
        a = low32(bpf_skb_get_nlattr_nest(skb, u64::from(a), u64::from(x)));
        u64::from(a)
    }

    holds!(
        ld_pkttype,
        ld_mark,
        ld_rxhash,
        ld_queue,
        ld_vlan_tag,
        ld_vlan_tag_present,
        ld_ifindex,
        ld_hatype,
        => [LinuxSafe, XDP]
    );
    pending!(
        ld_protocol,
        ld_cpu,
        ld_nlattr,
        ld_nlattr_nest,
        => [LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:3546` to `:3819`, "LD_PAYLOAD_OFF", "LD_ANC_XOR",
/// "SPILL_FILL", "JEQ", "JGT", "JGE (jt 0), test 1", "JGE (jt 0), test 2",
/// "JGE", "JSET", "tcpdump port 22", "tcpdump complex", "RET_A": the classic
/// programs of `tests[]` that `test_bpf` creates through `bpf_prog_create`
/// (`bpf_check_classic`) and runs over their data. Each takes the success
/// `test_bpf` checks by default: the kernel loads the 12 programs.
const _: () = {
    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_payload_off(skb: *const u8) -> u64 {
        let mut a: u32 = 0;
        a = low32(bpf_skb_get_pay_offset(skb));
        a = low32(bpf_skb_get_pay_offset(skb));
        a = low32(bpf_skb_get_pay_offset(skb));
        a = low32(bpf_skb_get_pay_offset(skb));
        a = low32(bpf_skb_get_pay_offset(skb));
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_anc_xor() -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        a = 10;
        x = 300;
        a ^= x;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn spill_fill(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        let mut mem = [MaybeUninit::<u32>::uninit(); 16];
        x = packet_len(packet);
        a = 2;
        a >>= 1;
        a ^= x;
        mem[1].write(a);
        a ^= 0x80000000;
        mem[2].write(a);
        mem[15].write(x);
        // SAFETY: the load reads the scratch slot `M[1]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[1].assume_init() };
        // SAFETY: the load reads the scratch slot `M[2]`, which
        // `check_load_and_stores` holds written on every path to it.
        a = unsafe { mem[2].assume_init() };
        a ^= x;
        // SAFETY: the load reads the scratch slot `M[15]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[15].assume_init() };
        a ^= x;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn jeq(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        'insn4: {
            x = packet_len(packet);
            let Some(value) = classic_load::<1>(packet, 2) else {
                return 0;
            };
            a = value;
            if !(a == x) {
                break 'insn4;
            }
            return 1;
        }
        0xffffffff
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn jgt(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        'insn4: {
            x = packet_len(packet);
            let Some(value) = classic_load::<1>(packet, 2) else {
                return 0;
            };
            a = value;
            if !(a > x) {
                break 'insn4;
            }
            return 1;
        }
        0xffffffff
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn jge_jt_0_test_1(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        'insn4: {
            x = packet_len(packet);
            let Some(value) = classic_load::<1>(packet, 2) else {
                return 0;
            };
            a = value;
            if !(a >= x) {
                break 'insn4;
            }
            return 1;
        }
        0xffffffff
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn jge_jt_0_test_2(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        'insn4: {
            x = packet_len(packet);
            let Some(value) = classic_load::<1>(packet, 2) else {
                return 0;
            };
            a = value;
            if !(a >= x) {
                break 'insn4;
            }
            return 1;
        }
        0xffffffff
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn jge(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        'insn10: {
            'insn8: {
                'insn6: {
                    'insn4: {
                        x = packet_len(packet);
                        let Some(value) = classic_load::<1>(
                            packet,
                            x.wrapping_add(0xffffffff).cast_signed(),
                        ) else {
                            return 0;
                        };
                        a = value;
                        if a >= 1 {
                            break 'insn4;
                        }
                        return 10;
                    }
                    if a >= 2 {
                        break 'insn6;
                    }
                    return 20;
                }
                if a >= 3 {
                    break 'insn8;
                }
                return 30;
            }
            if a >= 4 {
                break 'insn10;
            }
            return 40;
        }
        0xffffffff
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn jset(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        'insn23: {
            'insn21: {
                'insn19: {
                    'insn17: {
                        'insn15: {
                            'insn13: {
                                'insn11: {
                                    'insn3: {
                                        break 'insn3;
                                    }
                                    x = packet_len(packet);
                                    a = x;
                                    a = a.wrapping_sub(4);
                                    x = a;
                                    let Some(value) = classic_load::<4>(
                                        packet,
                                        x.wrapping_add(0).cast_signed(),
                                    ) else {
                                        return 0;
                                    };
                                    a = value;
                                    if !(a & 1 != 0) {
                                        break 'insn11;
                                    }
                                    return 10;
                                }
                                if !(a & 0x80000000 != 0) {
                                    break 'insn13;
                                }
                                return 20;
                            }
                            if a & 0xffffff != 0 {
                                break 'insn15;
                            }
                            return 30;
                        }
                        if a & 0xffffff != 0 {
                            break 'insn17;
                        }
                        return 30;
                    }
                    if a & 0xffffff != 0 {
                        break 'insn19;
                    }
                    return 30;
                }
                if a & 0xffffff != 0 {
                    break 'insn21;
                }
                return 30;
            }
            if a & 0xffffff != 0 {
                break 'insn23;
            }
            return 30;
        }
        0xffffffff
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn tcpdump_port_22(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        'insn23: {
            'insn22: {
                'insn15: {
                    'insn10: {
                        'insn6: {
                            let Some(value) = classic_load::<2>(packet, 12)
                            else {
                                return 0;
                            };
                            a = value;
                            if !(a == 0x86dd) {
                                break 'insn10;
                            }
                            let Some(value) = classic_load::<1>(packet, 20)
                            else {
                                return 0;
                            };
                            a = value;
                            if a == 0x84 {
                                break 'insn6;
                            }
                            if a == 0x6 {
                                break 'insn6;
                            }
                            if !(a == 0x11) {
                                break 'insn23;
                            }
                        }
                        let Some(value) = classic_load::<2>(packet, 54) else {
                            return 0;
                        };
                        a = value;
                        if a == 22 {
                            break 'insn22;
                        }
                        let Some(value) = classic_load::<2>(packet, 56) else {
                            return 0;
                        };
                        a = value;
                        if a == 22 {
                            break 'insn22;
                        }
                        break 'insn23;
                    }
                    if !(a == 0x0800) {
                        break 'insn23;
                    }
                    let Some(value) = classic_load::<1>(packet, 23) else {
                        return 0;
                    };
                    a = value;
                    if a == 0x84 {
                        break 'insn15;
                    }
                    if a == 0x6 {
                        break 'insn15;
                    }
                    if !(a == 0x11) {
                        break 'insn23;
                    }
                }
                let Some(value) = classic_load::<2>(packet, 20) else {
                    return 0;
                };
                a = value;
                if a & 0x1fff != 0 {
                    break 'insn23;
                }
                let Some(value) = classic_load::<1>(packet, 14) else {
                    return 0;
                };
                x = (value & 0xf) << 2;
                let Some(value) =
                    classic_load::<2>(packet, x.wrapping_add(14).cast_signed())
                else {
                    return 0;
                };
                a = value;
                if a == 22 {
                    break 'insn22;
                }
                let Some(value) =
                    classic_load::<2>(packet, x.wrapping_add(16).cast_signed())
                else {
                    return 0;
                };
                a = value;
                if !(a == 22) {
                    break 'insn23;
                }
            }
            return 0xffff;
        }
        0
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn tcpdump_complex(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        let mut mem = [MaybeUninit::<u32>::uninit(); 16];
        'insn32: {
            'insn31: {
                'insn12: {
                    let Some(value) = classic_load::<2>(packet, 12) else {
                        return 0;
                    };
                    a = value;
                    if a == 0x86dd {
                        break 'insn32;
                    }
                    if !(a == 0x800) {
                        break 'insn32;
                    }
                    let Some(value) = classic_load::<1>(packet, 23) else {
                        return 0;
                    };
                    a = value;
                    if !(a == 0x6) {
                        break 'insn32;
                    }
                    let Some(value) = classic_load::<2>(packet, 20) else {
                        return 0;
                    };
                    a = value;
                    if a & 0x1fff != 0 {
                        break 'insn32;
                    }
                    let Some(value) = classic_load::<1>(packet, 14) else {
                        return 0;
                    };
                    x = (value & 0xf) << 2;
                    let Some(value) = classic_load::<2>(
                        packet,
                        x.wrapping_add(14).cast_signed(),
                    ) else {
                        return 0;
                    };
                    a = value;
                    if a == 22 {
                        break 'insn12;
                    }
                    let Some(value) = classic_load::<2>(
                        packet,
                        x.wrapping_add(16).cast_signed(),
                    ) else {
                        return 0;
                    };
                    a = value;
                    if !(a == 22) {
                        break 'insn32;
                    }
                }
                let Some(value) = classic_load::<2>(packet, 16) else {
                    return 0;
                };
                a = value;
                mem[1].write(a);
                let Some(value) = classic_load::<1>(packet, 14) else {
                    return 0;
                };
                a = value;
                a &= 0xf;
                a <<= 2;
                x = a;
                // SAFETY: the load reads the scratch slot `M[1]`, which
                // `check_load_and_stores` holds written on every path to it.
                a = unsafe { mem[1].assume_init() };
                a = a.wrapping_sub(x);
                mem[5].write(a);
                let Some(value) = classic_load::<1>(packet, 14) else {
                    return 0;
                };
                x = (value & 0xf) << 2;
                let Some(value) =
                    classic_load::<1>(packet, x.wrapping_add(26).cast_signed())
                else {
                    return 0;
                };
                a = value;
                a &= 0xf0;
                a >>= 2;
                x = a;
                // SAFETY: the load reads the scratch slot `M[5]`, which
                // `check_load_and_stores` holds written on every path to it.
                a = unsafe { mem[5].assume_init() };
                if a == x {
                    break 'insn32;
                }
                a = packet_len(packet);
                if a > 0x73 {
                    break 'insn31;
                }
                if a >= 0xfc23ac00 {
                    break 'insn32;
                }
            }
            return 0xffff;
        }
        0
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ret_a() -> u64 {
        let mut a: u32 = 0;
        let x: u32 = 0;
        a = x;
        u64::from(a)
    }

    holds!(ld_anc_xor, ret_a => [LinuxSafe, XDP]);
    pending!(
        ld_payload_off,
        spill_fill,
        jeq,
        jgt,
        jge_jt_0_test_1,
        jge_jt_0_test_2,
        jge,
        jset,
        tcpdump_port_22,
        tcpdump_complex,
        => [LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:4649` to `:10889`, "check: missing ret", "check: div_k_0",
/// "check: unknown insn", "check: out of range spill/fill", "JUMPS + HOLES",
/// "check: RET X", "check: LDX + RET X", "M[]: alt STX + LDX", "M[]: full STX +
/// full LDX", "check: SKF_AD_MAX", "LD [SKF_AD_OFF-1]", "LD_IND byte frag": the
/// classic programs of `tests[]` that `test_bpf` creates through
/// `bpf_prog_create` (`bpf_check_classic`) and runs over their data. "check:
/// missing ret" ends with an instruction other than `ret`. "check: div_k_0"
/// divides by the constant 0. "check: unknown insn" carries an encoding outside
/// the classic instruction set. "check: out of range spill/fill" addresses a
/// scratch slot past `BPF_MEMWORDS` (16). "check: RET X" carries an encoding
/// outside the classic instruction set. "check: LDX + RET X" carries an
/// encoding outside the classic instruction set. "check: SKF_AD_MAX" loads at
/// an offset at or past `SKF_AD_OFF` outside the ancillary set.
/// `FLAG_EXPECTED_FAIL` with `.expected_errcode = -EINVAL` marks "check:
/// missing ret", "check: div_k_0", "check: unknown insn", "check: out of range
/// spill/fill", "check: RET X", "check: LDX + RET X", "check: SKF_AD_MAX", and
/// the others take the success `test_bpf` checks by default: the kernel loads 5
/// programs and ends the load of 7.
const _: () = {
    #[inline(never)]
    fn check_missing_ret() -> u64 {
        ended()
    }

    #[inline(never)]
    fn check_div_k_0() -> u64 {
        ended()
    }

    #[inline(never)]
    fn check_unknown_insn() -> u64 {
        ended()
    }

    #[inline(never)]
    fn check_out_of_range_spill_fill() -> u64 {
        ended()
    }

    #[allow(unused_assignments)]
    #[allow(
        unused_comparisons,
        reason = "the classic program spells `jge #0` on the 32 bits of `A`"
    )]
    #[inline(never)]
    fn jumps_holes(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        'insn56: {
            'insn55: {
                'insn53: {
                    'insn52: {
                        'insn38: {
                            'insn37: {
                                'insn35: {
                                    'insn34: {
                                        'insn20: {
                                            'insn19: {
                                                'insn17: {
                                                    'insn15: {
                                                        let Some(value) =
                                                            classic_load::<2>(
                                                                packet, 0,
                                                            )
                                                        else {
                                                            return 0;
                                                        };
                                                        a = value;
                                                        if a >= 0 {
                                                            break 'insn15;
                                                        }
                                                        break 'insn17;
                                                    }
                                                    if a == 0x90c2894d {
                                                        break 'insn19;
                                                    }
                                                    break 'insn20;
                                                }
                                                if a == 0x90c2894d {
                                                    break 'insn19;
                                                }
                                                break 'insn20;
                                            }
                                            if a >= 0 {
                                                break 'insn34;
                                            }
                                            break 'insn35;
                                        }
                                        if a >= 0 {
                                            break 'insn34;
                                        }
                                        break 'insn35;
                                    }
                                    if a == 0x2ac28349 {
                                        break 'insn37;
                                    }
                                    break 'insn38;
                                }
                                if a == 0x2ac28349 {
                                    break 'insn37;
                                }
                                break 'insn38;
                            }
                            if a >= 0 {
                                break 'insn52;
                            }
                            break 'insn53;
                        }
                        if a >= 0 {
                            break 'insn52;
                        }
                        break 'insn53;
                    }
                    if a == 0x90d2ff41 {
                        break 'insn55;
                    }
                    break 'insn56;
                }
                if a == 0x90d2ff41 {
                    break 'insn55;
                }
                break 'insn56;
            }
            return u64::from(a);
        }
        u64::from(a)
    }

    #[inline(never)]
    fn check_ret_x() -> u64 {
        ended()
    }

    #[inline(never)]
    fn check_ldx_ret_x() -> u64 {
        ended()
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn m_alt_stx_ldx() -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        let mut mem = [MaybeUninit::<u32>::uninit(); 16];
        x = 100;
        mem[0].write(x);
        // SAFETY: the load reads the scratch slot `M[0]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[0].assume_init() };
        a = x;
        a = a.wrapping_add(1);
        x = a;
        mem[1].write(x);
        // SAFETY: the load reads the scratch slot `M[1]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[1].assume_init() };
        a = x;
        a = a.wrapping_add(1);
        x = a;
        mem[2].write(x);
        // SAFETY: the load reads the scratch slot `M[2]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[2].assume_init() };
        a = x;
        a = a.wrapping_add(1);
        x = a;
        mem[3].write(x);
        // SAFETY: the load reads the scratch slot `M[3]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[3].assume_init() };
        a = x;
        a = a.wrapping_add(1);
        x = a;
        mem[4].write(x);
        // SAFETY: the load reads the scratch slot `M[4]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[4].assume_init() };
        a = x;
        a = a.wrapping_add(1);
        x = a;
        mem[5].write(x);
        // SAFETY: the load reads the scratch slot `M[5]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[5].assume_init() };
        a = x;
        a = a.wrapping_add(1);
        x = a;
        mem[6].write(x);
        // SAFETY: the load reads the scratch slot `M[6]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[6].assume_init() };
        a = x;
        a = a.wrapping_add(1);
        x = a;
        mem[7].write(x);
        // SAFETY: the load reads the scratch slot `M[7]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[7].assume_init() };
        a = x;
        a = a.wrapping_add(1);
        x = a;
        mem[8].write(x);
        // SAFETY: the load reads the scratch slot `M[8]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[8].assume_init() };
        a = x;
        a = a.wrapping_add(1);
        x = a;
        mem[9].write(x);
        // SAFETY: the load reads the scratch slot `M[9]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[9].assume_init() };
        a = x;
        a = a.wrapping_add(1);
        x = a;
        mem[10].write(x);
        // SAFETY: the load reads the scratch slot `M[10]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[10].assume_init() };
        a = x;
        a = a.wrapping_add(1);
        x = a;
        mem[11].write(x);
        // SAFETY: the load reads the scratch slot `M[11]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[11].assume_init() };
        a = x;
        a = a.wrapping_add(1);
        x = a;
        mem[12].write(x);
        // SAFETY: the load reads the scratch slot `M[12]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[12].assume_init() };
        a = x;
        a = a.wrapping_add(1);
        x = a;
        mem[13].write(x);
        // SAFETY: the load reads the scratch slot `M[13]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[13].assume_init() };
        a = x;
        a = a.wrapping_add(1);
        x = a;
        mem[14].write(x);
        // SAFETY: the load reads the scratch slot `M[14]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[14].assume_init() };
        a = x;
        a = a.wrapping_add(1);
        x = a;
        mem[15].write(x);
        // SAFETY: the load reads the scratch slot `M[15]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[15].assume_init() };
        a = x;
        a = a.wrapping_add(1);
        x = a;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn m_full_stx_full_ldx() -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        let mut mem = [MaybeUninit::<u32>::uninit(); 16];
        x = 0xbadfeedb;
        mem[0].write(x);
        x = 0xecabedae;
        mem[1].write(x);
        x = 0xafccfeaf;
        mem[2].write(x);
        x = 0xbffdcedc;
        mem[3].write(x);
        x = 0xfbbbdccb;
        mem[4].write(x);
        x = 0xfbabcbda;
        mem[5].write(x);
        x = 0xaedecbdb;
        mem[6].write(x);
        x = 0xadebbade;
        mem[7].write(x);
        x = 0xfcfcfaec;
        mem[8].write(x);
        x = 0xbcdddbdc;
        mem[9].write(x);
        x = 0xfeefdfac;
        mem[10].write(x);
        x = 0xcddcdeea;
        mem[11].write(x);
        x = 0xaccfaebb;
        mem[12].write(x);
        x = 0xbdcccdcf;
        mem[13].write(x);
        x = 0xaaedecde;
        mem[14].write(x);
        x = 0xfaeacdad;
        mem[15].write(x);
        // SAFETY: the load reads the scratch slot `M[0]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[0].assume_init() };
        a = x;
        // SAFETY: the load reads the scratch slot `M[1]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[1].assume_init() };
        a = a.wrapping_add(x);
        // SAFETY: the load reads the scratch slot `M[2]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[2].assume_init() };
        a = a.wrapping_add(x);
        // SAFETY: the load reads the scratch slot `M[3]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[3].assume_init() };
        a = a.wrapping_add(x);
        // SAFETY: the load reads the scratch slot `M[4]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[4].assume_init() };
        a = a.wrapping_add(x);
        // SAFETY: the load reads the scratch slot `M[5]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[5].assume_init() };
        a = a.wrapping_add(x);
        // SAFETY: the load reads the scratch slot `M[6]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[6].assume_init() };
        a = a.wrapping_add(x);
        // SAFETY: the load reads the scratch slot `M[7]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[7].assume_init() };
        a = a.wrapping_add(x);
        // SAFETY: the load reads the scratch slot `M[8]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[8].assume_init() };
        a = a.wrapping_add(x);
        // SAFETY: the load reads the scratch slot `M[9]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[9].assume_init() };
        a = a.wrapping_add(x);
        // SAFETY: the load reads the scratch slot `M[10]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[10].assume_init() };
        a = a.wrapping_add(x);
        // SAFETY: the load reads the scratch slot `M[11]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[11].assume_init() };
        a = a.wrapping_add(x);
        // SAFETY: the load reads the scratch slot `M[12]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[12].assume_init() };
        a = a.wrapping_add(x);
        // SAFETY: the load reads the scratch slot `M[13]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[13].assume_init() };
        a = a.wrapping_add(x);
        // SAFETY: the load reads the scratch slot `M[14]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[14].assume_init() };
        a = a.wrapping_add(x);
        // SAFETY: the load reads the scratch slot `M[15]`, which
        // `check_load_and_stores` holds written on every path to it.
        x = unsafe { mem[15].assume_init() };
        a = a.wrapping_add(x);
        u64::from(a)
    }

    #[inline(never)]
    fn check_skf_ad_max() -> u64 {
        ended()
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_skf_ad_off_1(net: &[u8]) -> u64 {
        let mut _a: u32 = 0;
        let Some(value) =
            classic_load::<4>(net, (SKF_AD_OFF - 1).wrapping_sub(SKF_NET_OFF))
        else {
            return 0;
        };
        _a = value;
        1
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_byte_frag(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        x = 0x40;
        let Some(value) =
            classic_load::<1>(packet, x.wrapping_add(0x0).cast_signed())
        else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    pending!(
        jumps_holes,
        m_alt_stx_ldx,
        m_full_stx_full_ldx,
        ld_skf_ad_off_1,
        ld_ind_byte_frag,
        => [LinuxSafe, XDP]
    );
    breaks!(
        check_missing_ret,
        check_div_k_0,
        check_unknown_insn,
        check_out_of_range_spill_fill,
        check_ret_x,
        check_ldx_ret_x,
        check_skf_ad_max,
        => [LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:10890` to `:11051`, "LD_IND halfword frag", "LD_IND word
/// frag", "LD_IND halfword mixed head/frag", "LD_IND word mixed head/frag",
/// "LD_ABS byte frag", "LD_ABS halfword frag", "LD_ABS word frag", "LD_ABS
/// halfword mixed head/frag", "LD_ABS word mixed head/frag", "LD_IND byte
/// default X", "LD_IND byte positive offset", "LD_IND byte negative offset":
/// the classic programs of `tests[]` that `test_bpf` creates through
/// `bpf_prog_create` (`bpf_check_classic`) and runs over their data. Each takes
/// the success `test_bpf` checks by default: the kernel loads the 12 programs.
const _: () = {
    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_halfword_frag(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        x = 0x40;
        let Some(value) =
            classic_load::<2>(packet, x.wrapping_add(0x4).cast_signed())
        else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_word_frag(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        x = 0x40;
        let Some(value) =
            classic_load::<4>(packet, x.wrapping_add(0x8).cast_signed())
        else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_halfword_mixed_head_frag(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        x = 0x40;
        let Some(value) = classic_load::<2>(
            packet,
            x.wrapping_add((-0x1_i32).cast_unsigned()).cast_signed(),
        ) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_word_mixed_head_frag(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        x = 0x40;
        let Some(value) = classic_load::<4>(
            packet,
            x.wrapping_add((-0x2_i32).cast_unsigned()).cast_signed(),
        ) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs_byte_frag(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let Some(value) = classic_load::<1>(packet, 0x40) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs_halfword_frag(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let Some(value) = classic_load::<2>(packet, 0x44) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs_word_frag(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let Some(value) = classic_load::<4>(packet, 0x48) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs_halfword_mixed_head_frag(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let Some(value) = classic_load::<2>(packet, 0x3f) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs_word_mixed_head_frag(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let Some(value) = classic_load::<4>(packet, 0x3e) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_byte_default_x(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let x: u32 = 0;
        let Some(value) =
            classic_load::<1>(packet, x.wrapping_add(0x1).cast_signed())
        else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_byte_positive_offset(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        x = 0x3e;
        let Some(value) =
            classic_load::<1>(packet, x.wrapping_add(0x1).cast_signed())
        else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_byte_negative_offset(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        x = 0x3e;
        let Some(value) = classic_load::<1>(
            packet,
            x.wrapping_add((-0x1_i32).cast_unsigned()).cast_signed(),
        ) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    pending!(
        ld_ind_halfword_frag,
        ld_ind_word_frag,
        ld_ind_halfword_mixed_head_frag,
        ld_ind_word_mixed_head_frag,
        ld_abs_byte_frag,
        ld_abs_halfword_frag,
        ld_abs_word_frag,
        ld_abs_halfword_mixed_head_frag,
        ld_abs_word_mixed_head_frag,
        ld_ind_byte_default_x,
        ld_ind_byte_positive_offset,
        ld_ind_byte_negative_offset,
        => [LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:11052` to `:11215`, "LD_IND byte positive offset, all ff",
/// "LD_IND byte positive offset, out of bounds", "LD_IND byte negative offset,
/// out of bounds", "LD_IND byte negative offset, multiple calls", "LD_IND
/// halfword positive offset", "LD_IND halfword negative offset", "LD_IND
/// halfword unaligned", "LD_IND halfword positive offset, all ff", "LD_IND
/// halfword positive offset, out of bounds", "LD_IND halfword negative offset,
/// out of bounds", "LD_IND word positive offset", "LD_IND word negative
/// offset": the classic programs of `tests[]` that `test_bpf` creates through
/// `bpf_prog_create` (`bpf_check_classic`) and runs over their data. Each takes
/// the success `test_bpf` checks by default: the kernel loads the 12 programs.
const _: () = {
    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_byte_positive_offset_all_ff(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        x = 0x3e;
        let Some(value) =
            classic_load::<1>(packet, x.wrapping_add(0x1).cast_signed())
        else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_byte_positive_offset_out_of_bounds(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        x = 0x3e;
        let Some(value) =
            classic_load::<1>(packet, x.wrapping_add(0x1).cast_signed())
        else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_byte_negative_offset_out_of_bounds(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        x = 0x3e;
        let Some(value) = classic_load::<1>(
            packet,
            x.wrapping_add((-0x3f_i32).cast_unsigned()).cast_signed(),
        ) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_byte_negative_offset_multiple_calls(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        x = 0x3b;
        let Some(value) = classic_load::<1>(
            packet,
            x.wrapping_add((SKF_LL_OFF + 1).cast_unsigned())
                .cast_signed(),
        ) else {
            return 0;
        };
        a = value;
        let Some(value) = classic_load::<1>(
            packet,
            x.wrapping_add((SKF_LL_OFF + 2).cast_unsigned())
                .cast_signed(),
        ) else {
            return 0;
        };
        a = value;
        let Some(value) = classic_load::<1>(
            packet,
            x.wrapping_add((SKF_LL_OFF + 3).cast_unsigned())
                .cast_signed(),
        ) else {
            return 0;
        };
        a = value;
        let Some(value) = classic_load::<1>(
            packet,
            x.wrapping_add((SKF_LL_OFF + 4).cast_unsigned())
                .cast_signed(),
        ) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_halfword_positive_offset(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        x = 0x20;
        let Some(value) =
            classic_load::<2>(packet, x.wrapping_add(0x2).cast_signed())
        else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_halfword_negative_offset(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        x = 0x20;
        let Some(value) = classic_load::<2>(
            packet,
            x.wrapping_add((-0x2_i32).cast_unsigned()).cast_signed(),
        ) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_halfword_unaligned(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        x = 0x20;
        let Some(value) = classic_load::<2>(
            packet,
            x.wrapping_add((-0x1_i32).cast_unsigned()).cast_signed(),
        ) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_halfword_positive_offset_all_ff(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        x = 0x3d;
        let Some(value) =
            classic_load::<2>(packet, x.wrapping_add(0x1).cast_signed())
        else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_halfword_positive_offset_out_of_bounds(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        x = 0x3e;
        let Some(value) =
            classic_load::<2>(packet, x.wrapping_add(0x1).cast_signed())
        else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_halfword_negative_offset_out_of_bounds(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        x = 0x3e;
        let Some(value) = classic_load::<2>(
            packet,
            x.wrapping_add((-0x3f_i32).cast_unsigned()).cast_signed(),
        ) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_word_positive_offset(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        x = 0x20;
        let Some(value) =
            classic_load::<4>(packet, x.wrapping_add(0x4).cast_signed())
        else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_word_negative_offset(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        x = 0x20;
        let Some(value) = classic_load::<4>(
            packet,
            x.wrapping_add((-0x4_i32).cast_unsigned()).cast_signed(),
        ) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    pending!(
        ld_ind_byte_positive_offset_all_ff,
        ld_ind_byte_positive_offset_out_of_bounds,
        ld_ind_byte_negative_offset_out_of_bounds,
        ld_ind_byte_negative_offset_multiple_calls,
        ld_ind_halfword_positive_offset,
        ld_ind_halfword_negative_offset,
        ld_ind_halfword_unaligned,
        ld_ind_halfword_positive_offset_all_ff,
        ld_ind_halfword_positive_offset_out_of_bounds,
        ld_ind_halfword_negative_offset_out_of_bounds,
        ld_ind_word_positive_offset,
        ld_ind_word_negative_offset,
        => [LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:11216` to `:11368`, "LD_IND word unaligned (addr & 3 == 2)",
/// "LD_IND word unaligned (addr & 3 == 1)", "LD_IND word unaligned (addr & 3 ==
/// 3)", "LD_IND word positive offset, all ff", "LD_IND word positive offset,
/// out of bounds", "LD_IND word negative offset, out of bounds", "LD_ABS byte",
/// "LD_ABS byte positive offset, all ff", "LD_ABS byte positive offset, out of
/// bounds", "LD_ABS byte negative offset, out of bounds load", "LD_ABS byte
/// negative offset, in bounds", "LD_ABS byte negative offset, out of bounds":
/// the classic programs of `tests[]` that `test_bpf` creates through
/// `bpf_prog_create` (`bpf_check_classic`) and runs over their data. "LD_ABS
/// byte negative offset, out of bounds load" loads at an offset at or past
/// `SKF_AD_OFF` outside the ancillary set. `FLAG_EXPECTED_FAIL` with
/// `.expected_errcode = -EINVAL` marks "LD_ABS byte negative offset, out of
/// bounds load", and the others take the success `test_bpf` checks by default:
/// the kernel loads 11 programs and ends the load of 1.
const _: () = {
    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_word_unaligned_addr_3_2(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        x = 0x20;
        let Some(value) = classic_load::<4>(
            packet,
            x.wrapping_add((-0x2_i32).cast_unsigned()).cast_signed(),
        ) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_word_unaligned_addr_3_1(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        x = 0x20;
        let Some(value) = classic_load::<4>(
            packet,
            x.wrapping_add((-0x3_i32).cast_unsigned()).cast_signed(),
        ) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_word_unaligned_addr_3_3(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        x = 0x20;
        let Some(value) = classic_load::<4>(
            packet,
            x.wrapping_add((-0x1_i32).cast_unsigned()).cast_signed(),
        ) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_word_positive_offset_all_ff(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        x = 0x3b;
        let Some(value) =
            classic_load::<4>(packet, x.wrapping_add(0x1).cast_signed())
        else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_word_positive_offset_out_of_bounds(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        x = 0x3e;
        let Some(value) =
            classic_load::<4>(packet, x.wrapping_add(0x1).cast_signed())
        else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_ind_word_negative_offset_out_of_bounds(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        x = 0x3e;
        let Some(value) = classic_load::<4>(
            packet,
            x.wrapping_add((-0x3f_i32).cast_unsigned()).cast_signed(),
        ) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs_byte(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let Some(value) = classic_load::<1>(packet, 0x20) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs_byte_positive_offset_all_ff(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let Some(value) = classic_load::<1>(packet, 0x3f) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs_byte_positive_offset_out_of_bounds(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let Some(value) = classic_load::<1>(packet, 0x3f) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[inline(never)]
    fn ld_abs_byte_negative_offset_out_of_bounds_load() -> u64 {
        ended()
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs_byte_negative_offset_in_bounds(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let Some(value) = classic_load::<1>(packet, SKF_LL_OFF + 0x3f) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs_byte_negative_offset_out_of_bounds(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let Some(value) = classic_load::<1>(packet, SKF_LL_OFF + 0x3f) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    pending!(
        ld_ind_word_unaligned_addr_3_2,
        ld_ind_word_unaligned_addr_3_1,
        ld_ind_word_unaligned_addr_3_3,
        ld_ind_word_positive_offset_all_ff,
        ld_ind_word_positive_offset_out_of_bounds,
        ld_ind_word_negative_offset_out_of_bounds,
        ld_abs_byte,
        ld_abs_byte_positive_offset_all_ff,
        ld_abs_byte_positive_offset_out_of_bounds,
        ld_abs_byte_negative_offset_in_bounds,
        ld_abs_byte_negative_offset_out_of_bounds,
        => [LinuxSafe, XDP]
    );
    breaks!(ld_abs_byte_negative_offset_out_of_bounds_load => [LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:11369` to `:11532`, "LD_ABS byte negative offset, multiple
/// calls", "LD_ABS halfword", "LD_ABS halfword unaligned", "LD_ABS halfword
/// positive offset, all ff", "LD_ABS halfword positive offset, out of bounds",
/// "LD_ABS halfword negative offset, out of bounds load", "LD_ABS halfword
/// negative offset, in bounds", "LD_ABS halfword negative offset, out of
/// bounds", "LD_ABS word", "LD_ABS word unaligned (addr & 3 == 2)", "LD_ABS
/// word unaligned (addr & 3 == 1)", "LD_ABS word unaligned (addr & 3 == 3)":
/// the classic programs of `tests[]` that `test_bpf` creates through
/// `bpf_prog_create` (`bpf_check_classic`) and runs over their data. "LD_ABS
/// halfword negative offset, out of bounds load" loads at an offset at or past
/// `SKF_AD_OFF` outside the ancillary set. `FLAG_EXPECTED_FAIL` with
/// `.expected_errcode = -EINVAL` marks "LD_ABS halfword negative offset, out of
/// bounds load", and the others take the success `test_bpf` checks by default:
/// the kernel loads 11 programs and ends the load of 1.
const _: () = {
    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs_byte_negative_offset_multiple_calls(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let Some(value) = classic_load::<1>(packet, SKF_LL_OFF + 0x3c) else {
            return 0;
        };
        a = value;
        let Some(value) = classic_load::<1>(packet, SKF_LL_OFF + 0x3d) else {
            return 0;
        };
        a = value;
        let Some(value) = classic_load::<1>(packet, SKF_LL_OFF + 0x3e) else {
            return 0;
        };
        a = value;
        let Some(value) = classic_load::<1>(packet, SKF_LL_OFF + 0x3f) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs_halfword(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let Some(value) = classic_load::<2>(packet, 0x22) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs_halfword_unaligned(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let Some(value) = classic_load::<2>(packet, 0x25) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs_halfword_positive_offset_all_ff(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let Some(value) = classic_load::<2>(packet, 0x3e) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs_halfword_positive_offset_out_of_bounds(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let Some(value) = classic_load::<2>(packet, 0x3f) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[inline(never)]
    fn ld_abs_halfword_negative_offset_out_of_bounds_load() -> u64 {
        ended()
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs_halfword_negative_offset_in_bounds(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let Some(value) = classic_load::<2>(packet, SKF_LL_OFF + 0x3e) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs_halfword_negative_offset_out_of_bounds(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let Some(value) = classic_load::<2>(packet, SKF_LL_OFF + 0x3e) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs_word(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let Some(value) = classic_load::<4>(packet, 0x1c) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs_word_unaligned_addr_3_2(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let Some(value) = classic_load::<4>(packet, 0x22) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs_word_unaligned_addr_3_1(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let Some(value) = classic_load::<4>(packet, 0x21) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs_word_unaligned_addr_3_3(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let Some(value) = classic_load::<4>(packet, 0x23) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    pending!(
        ld_abs_byte_negative_offset_multiple_calls,
        ld_abs_halfword,
        ld_abs_halfword_unaligned,
        ld_abs_halfword_positive_offset_all_ff,
        ld_abs_halfword_positive_offset_out_of_bounds,
        ld_abs_halfword_negative_offset_in_bounds,
        ld_abs_halfword_negative_offset_out_of_bounds,
        ld_abs_word,
        ld_abs_word_unaligned_addr_3_2,
        ld_abs_word_unaligned_addr_3_1,
        ld_abs_word_unaligned_addr_3_3,
        => [LinuxSafe, XDP]
    );
    breaks!(
        ld_abs_halfword_negative_offset_out_of_bounds_load,
        => [LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:11533` to `:11666`, "LD_ABS word positive offset, all ff",
/// "LD_ABS word positive offset, out of bounds", "LD_ABS word negative offset,
/// out of bounds load", "LD_ABS word negative offset, in bounds", "LD_ABS word
/// negative offset, out of bounds", "LDX_MSH standalone, preserved A", "LDX_MSH
/// standalone, preserved A 2", "LDX_MSH standalone, test result 1", "LDX_MSH
/// standalone, test result 2", "LDX_MSH standalone, negative offset", "LDX_MSH
/// standalone, negative offset 2", "LDX_MSH standalone, out of bounds": the
/// classic programs of `tests[]` that `test_bpf` creates through
/// `bpf_prog_create` (`bpf_check_classic`) and runs over their data. "LD_ABS
/// word negative offset, out of bounds load" loads at an offset at or past
/// `SKF_AD_OFF` outside the ancillary set. `FLAG_EXPECTED_FAIL` with
/// `.expected_errcode = -EINVAL` marks "LD_ABS word negative offset, out of
/// bounds load", and the others take the success `test_bpf` checks by default:
/// the kernel loads 11 programs and ends the load of 1.
const _: () = {
    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs_word_positive_offset_all_ff(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let Some(value) = classic_load::<4>(packet, 0x3c) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs_word_positive_offset_out_of_bounds(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let Some(value) = classic_load::<4>(packet, 0x3f) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[inline(never)]
    fn ld_abs_word_negative_offset_out_of_bounds_load() -> u64 {
        ended()
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs_word_negative_offset_in_bounds(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let Some(value) = classic_load::<4>(packet, SKF_LL_OFF + 0x3c) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ld_abs_word_negative_offset_out_of_bounds(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let Some(value) = classic_load::<4>(packet, SKF_LL_OFF + 0x3c) else {
            return 0;
        };
        a = value;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ldx_msh_standalone_preserved_a(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut _x: u32 = 0;
        a = 0xffeebbaa;
        let Some(value) = classic_load::<1>(packet, 0x3c) else {
            return 0;
        };
        _x = (value & 0xf) << 2;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ldx_msh_standalone_preserved_a_2(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut _x: u32 = 0;
        a = 0x175e9d63;
        let Some(value) = classic_load::<1>(packet, 0x3c) else {
            return 0;
        };
        _x = (value & 0xf) << 2;
        let Some(value) = classic_load::<1>(packet, 0x3d) else {
            return 0;
        };
        _x = (value & 0xf) << 2;
        let Some(value) = classic_load::<1>(packet, 0x3e) else {
            return 0;
        };
        _x = (value & 0xf) << 2;
        let Some(value) = classic_load::<1>(packet, 0x3f) else {
            return 0;
        };
        _x = (value & 0xf) << 2;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ldx_msh_standalone_test_result_1(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        a = 0xffeebbaa;
        let Some(value) = classic_load::<1>(packet, 0x3c) else {
            return 0;
        };
        x = (value & 0xf) << 2;
        a = x;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ldx_msh_standalone_test_result_2(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        a = 0xffeebbaa;
        let Some(value) = classic_load::<1>(packet, 0x3e) else {
            return 0;
        };
        x = (value & 0xf) << 2;
        a = x;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ldx_msh_standalone_negative_offset(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        a = 0xffeebbaa;
        let Some(value) = classic_load::<1>(packet, -1) else {
            return 0;
        };
        x = (value & 0xf) << 2;
        a = x;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ldx_msh_standalone_negative_offset_2(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        a = 0xffeebbaa;
        let Some(value) = classic_load::<1>(packet, SKF_LL_OFF + 0x3e) else {
            return 0;
        };
        x = (value & 0xf) << 2;
        a = x;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ldx_msh_standalone_out_of_bounds(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        a = 0xffeebbaa;
        let Some(value) = classic_load::<1>(packet, 0x40) else {
            return 0;
        };
        x = (value & 0xf) << 2;
        a = x;
        u64::from(a)
    }

    pending!(
        ld_abs_word_positive_offset_all_ff,
        ld_abs_word_positive_offset_out_of_bounds,
        ld_abs_word_negative_offset_in_bounds,
        ld_abs_word_negative_offset_out_of_bounds,
        ldx_msh_standalone_preserved_a,
        ldx_msh_standalone_preserved_a_2,
        ldx_msh_standalone_test_result_1,
        ldx_msh_standalone_test_result_2,
        ldx_msh_standalone_negative_offset,
        ldx_msh_standalone_negative_offset_2,
        ldx_msh_standalone_out_of_bounds,
        => [LinuxSafe, XDP]
    );
    breaks!(ld_abs_word_negative_offset_out_of_bounds_load => [LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:11671` to `:11854`, "ADD default X", "ADD default A", "SUB
/// default X", "SUB default A", "MUL default X", "MUL default A", "DIV default
/// X", "DIV default A", "MOD default X", "MOD default A", "JMP EQ default A",
/// "JMP EQ default X": the classic programs of `tests[]` that `test_bpf`
/// creates through `bpf_prog_create` (`bpf_check_classic`) and runs over their
/// data. Each takes the success `test_bpf` checks by default: the kernel loads
/// the 12 programs.
const _: () = {
    #[allow(unused_assignments)]
    #[inline(never)]
    fn add_default_x() -> u64 {
        let mut a: u32 = 0;
        let x: u32 = 0;
        a = 0x42;
        a = a.wrapping_add(x);
        u64::from(a)
    }

    #[inline(never)]
    fn add_default_a() -> u64 {
        let mut a: u32 = 0;
        a = a.wrapping_add(0x42);
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn sub_default_x() -> u64 {
        let mut a: u32 = 0;
        let x: u32 = 0;
        a = 0x66;
        a = a.wrapping_sub(x);
        u64::from(a)
    }

    #[inline(never)]
    fn sub_default_a() -> u64 {
        let mut a: u32 = 0;
        a = a.wrapping_sub((-0x66_i32).cast_unsigned());
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn mul_default_x() -> u64 {
        let mut a: u32 = 0;
        let x: u32 = 0;
        a = 0x42;
        a = a.wrapping_mul(x);
        u64::from(a)
    }

    #[inline(never)]
    fn mul_default_a() -> u64 {
        let mut a: u32 = 0;
        a = a.wrapping_mul(0x66);
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn div_default_x() -> u64 {
        let mut _a: u32 = 0;
        let x: u32 = 0;
        _a = 0x42;
        if x == 0 {
            return 0;
        }
        _a /= x;
        0x42
    }

    #[inline(never)]
    fn div_default_a() -> u64 {
        let mut a: u32 = 0;
        a /= 0x1;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn mod_default_x() -> u64 {
        let mut _a: u32 = 0;
        let x: u32 = 0;
        _a = 0x42;
        if x == 0 {
            return 0;
        }
        _a %= x;
        0x42
    }

    #[inline(never)]
    fn mod_default_a() -> u64 {
        let mut a: u32 = 0;
        a %= 0x1;
        u64::from(a)
    }

    #[inline(never)]
    fn jmp_eq_default_a() -> u64 {
        let a: u32 = 0;
        'insn2: {
            if !(a == 0x0) {
                break 'insn2;
            }
            return 0x42;
        }
        0x66
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn jmp_eq_default_x() -> u64 {
        let mut a: u32 = 0;
        let x: u32 = 0;
        'insn3: {
            a = 0x0;
            if !(a == x) {
                break 'insn3;
            }
            return 0x42;
        }
        0x66
    }

    holds!(
        add_default_x,
        add_default_a,
        sub_default_x,
        sub_default_a,
        mul_default_x,
        mul_default_a,
        div_default_x,
        div_default_a,
        mod_default_x,
        mod_default_a,
        jmp_eq_default_a,
        jmp_eq_default_x,
        => [LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:11944` to `:11958`, "JNE signed compare, test 7": the
/// classic programs of `tests[]` that `test_bpf` creates through
/// `bpf_prog_create` (`bpf_check_classic`) and runs over their data. Each takes
/// the success `test_bpf` checks by default: the kernel loads the 1 programs.
const _: () = {
    #[allow(unused_assignments)]
    #[inline(never)]
    fn jne_signed_compare_test_7() -> u64 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        'insn6: {
            a = 0xffff0000;
            x = a;
            a = 0xfefbbc12;
            a &= x;
            if a == 0xfefb0000 {
                break 'insn6;
            }
            return 1;
        }
        2
    }

    holds!(jne_signed_compare_test_7 => [LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:10746` to `:10870`, the classic programs the
/// `.fill_helper`s of `tests[]` fill: "JMP_JA: Jump, gap, jump, ..."
/// (`bpf_fill_ja`, 12 instructions of `__bpf_fill_ja(self, 12, 9)`, whose
/// jumps run 0, 9, 11 to `ret #0xababcbac`); "BPF_MAXINSNS: Maximum possible
/// literals" (4096 `ret #k` from `k = ~0` down), "BPF_MAXINSNS: Single
/// literal" (4096 `ret #0xfefefefe`); "BPF_MAXINSNS: Run/add until end"
/// (4095 `A += k` over [`MAXINSNS3_K`] and `ret A`); "BPF_MAXINSNS: Too many
/// instructions" (4097 `ret`, past `BPF_MAXINSNS`); "BPF_MAXINSNS: Very long
/// jump" (`ja 4094` over 4094 `ret #0xfefefefe` to `ret #0xabababab`);
/// "BPF_MAXINSNS: Ctx heavy transformations" (4095 loads of `SKF_AD_OFF +
/// SKF_AD_VLAN_TAG_PRESENT` and `ret A`); "BPF_MAXINSNS: Call heavy
/// transformations" (4092 loads of `SKF_AD_OFF + SKF_AD_CPU`, `tax`, one
/// more, `A -= X` and `ret A`); "BPF_MAXINSNS: Jump heavy test" (`A =
/// 0xffffffff`, then 4094 `jgt #0xffffffff` whose taken side lands on the
/// final `ret A`); "BPF_MAXINSNS: Jump, gap, jump, ..." (`__bpf_fill_ja(self,
/// BPF_MAXINSNS, 68)`, chunks of 68 jumps that each land on the next chunk,
/// then 15 jumps to `ret #0xababcbac`); "BPF_MAXINSNS: jump over MSH" (`ja
/// 4094` over 4094 `ldx 4*([0]&0xf)` to `ret #0xabababab`, whose converted
/// jump passes the 16-bit offset of an eBPF jump, the load
/// `bpf_convert_filter` ends with `-EINVAL`); "BPF_MAXINSNS: exec all MSH"
/// (4093 `ldx 4*([0]&0xf)`, `A = 0xabababab`, `A ^= X`, `ret A`); and
/// "BPF_MAXINSNS: ld_abs+get_processor_id" (2047 pairs of `ldb [0]` and
/// `SKF_AD_OFF + SKF_AD_CPU`, one more `ldb [0]` and `ret #0xbee`).
/// `FLAG_EXPECTED_FAIL` with `.expected_errcode = -EINVAL` marks "Too many
/// instructions" and "jump over MSH", and the others take the success
/// `test_bpf` checks by default: the kernel loads 11 programs and ends the
/// load of 2.
const _: () = {
    #[inline(never)]
    fn jmp_ja_jump_gap_jump() -> u64 {
        0xababcbac
    }

    #[inline(never)]
    fn bpf_maxinsns_maximum_possible_literals() -> u64 {
        u64::from(!0_u32)
    }

    #[inline(never)]
    fn bpf_maxinsns_single_literal() -> u64 {
        0xfefefefe
    }

    #[inline(never)]
    fn bpf_maxinsns_run_add_until_end() -> u64 {
        let mut a: u32 = 0;
        for k in MAXINSNS3_K {
            a = a.wrapping_add(k);
        }
        u64::from(a)
    }

    #[inline(never)]
    fn bpf_maxinsns_too_many_instructions() -> u64 {
        ended()
    }

    #[inline(never)]
    fn bpf_maxinsns_very_long_jump() -> u64 {
        0xabababab
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn bpf_maxinsns_ctx_heavy_transformations(vlan_present: u32) -> u64 {
        let mut a: u32 = 0;
        for _ in 0..4095 {
            a = vlan_present;
        }
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn bpf_maxinsns_call_heavy_transformations() -> u64 {
        let mut a: u32 = 0;
        for _ in 0..4092 {
            a = low32(bpf_get_raw_cpu_id());
        }
        let x = a;
        a = low32(bpf_get_raw_cpu_id());
        a = a.wrapping_sub(x);
        u64::from(a)
    }

    #[allow(unused_comparisons)]
    #[inline(never)]
    fn bpf_maxinsns_jump_heavy_test() -> u64 {
        let a: u32 = 0xffffffff;
        for _ in 1..4095 {
            if a > 0xffffffff {
                break;
            }
        }
        u64::from(a)
    }

    #[inline(never)]
    fn bpf_maxinsns_jump_gap_jump() -> u64 {
        0xababcbac
    }

    #[inline(never)]
    fn bpf_maxinsns_jump_over_msh() -> u64 {
        ended()
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn bpf_maxinsns_exec_all_msh(packet: &[u8]) -> u64 {
        let mut x: u32 = 0;
        for _ in 0..4093 {
            let Some(value) = classic_load::<1>(packet, 0) else {
                return 0;
            };
            x = (value & 0xf) << 2;
        }
        let mut a: u32 = 0xabababab;
        a ^= x;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn bpf_maxinsns_ld_abs_get_processor_id(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        for _ in 0..2047 {
            let Some(value) = classic_load::<1>(packet, 0) else {
                return 0;
            };
            a = value;
            a = low32(bpf_get_raw_cpu_id());
        }
        let Some(value) = classic_load::<1>(packet, 0) else {
            return 0;
        };
        a = value;
        let _ = a;
        0xbee
    }

    holds!(
        jmp_ja_jump_gap_jump,
        bpf_maxinsns_maximum_possible_literals,
        bpf_maxinsns_single_literal,
        bpf_maxinsns_very_long_jump,
        bpf_maxinsns_ctx_heavy_transformations,
        bpf_maxinsns_jump_heavy_test,
        bpf_maxinsns_jump_gap_jump,
        => [LinuxSafe, XDP]
    );
    pending!(
        bpf_maxinsns_run_add_until_end,
        bpf_maxinsns_call_heavy_transformations,
        bpf_maxinsns_exec_all_msh,
        bpf_maxinsns_ld_abs_get_processor_id,
        => [LinuxSafe, XDP]
    );
    breaks!(
        bpf_maxinsns_too_many_instructions,
        bpf_maxinsns_jump_over_msh,
        => [LinuxSafe, XDP]
    );
};

/// The seccomp filters of `tools/testing/selftests/seccomp/seccomp_bpf.c`:
/// `filter` of `TEST(mode_filter_without_nnp)` (`:419`,
/// `mode_filter_without_nnp_filter`); `allow` of `TEST(filter_size_limits)`
/// (`:452`, `filter_size_limits_allow`); `allow` of `TEST(filter_chain_limits)`
/// (`:489`, `filter_chain_limits_allow`); `filter` of
/// `TEST(mode_filter_cannot_move_to_strict)` (`:527`,
/// `mode_filter_cannot_move_to_strict_filter`); `filter` of
/// `TEST(mode_filter_get_seccomp)` (`:550`, `mode_filter_get_seccomp_filter`);
/// `filter` of `TEST(ALLOW_all)` (`:575`, `allow_all_filter`); `filter` of
/// `TEST(log_all)` (`:611`, `log_all_filter`); `filter` of
/// `TEST(unknown_ret_is_kill_inside,SIGSYS)` (`:633`,
/// `unknown_ret_is_kill_inside_sigsys_filter`); `filter` of
/// `TEST(unknown_ret_is_kill_above_allow,SIGSYS)` (`:655`,
/// `unknown_ret_is_kill_above_allow_sigsys_filter`); `filter` of
/// `TEST(KILL_all,SIGSYS)` (`:676`, `kill_all_sigsys_filter`). Each runner
/// installs its filters through `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER,
/// &prog)` or `seccomp(SECCOMP_SET_MODE_FILTER, flags, &prog)` and states the
/// install as succeeding (`ASSERT_EQ(0, ret)`, the signal or the errno the
/// filter returns, or `ksft_exit_fail_perror` otherwise), past
/// `bpf_check_classic` and `seccomp_check_filter`: the kernel loads the 10
/// filters.
const _: () = {
    #[inline(never)]
    fn mode_filter_without_nnp_filter(_data: &[u8; 64]) -> u64 {
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[inline(never)]
    fn filter_size_limits_allow(_data: &[u8; 64]) -> u64 {
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[inline(never)]
    fn filter_chain_limits_allow(_data: &[u8; 64]) -> u64 {
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[inline(never)]
    fn mode_filter_cannot_move_to_strict_filter(_data: &[u8; 64]) -> u64 {
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[inline(never)]
    fn mode_filter_get_seccomp_filter(_data: &[u8; 64]) -> u64 {
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[inline(never)]
    fn allow_all_filter(_data: &[u8; 64]) -> u64 {
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[inline(never)]
    fn log_all_filter(_data: &[u8; 64]) -> u64 {
        u64::from(SECCOMP_RET_LOG)
    }

    #[inline(never)]
    fn unknown_ret_is_kill_inside_sigsys_filter(_data: &[u8; 64]) -> u64 {
        u64::from(0x10000000_u32)
    }

    #[inline(never)]
    fn unknown_ret_is_kill_above_allow_sigsys_filter(_data: &[u8; 64]) -> u64 {
        u64::from(0x90000000_u32)
    }

    #[inline(never)]
    fn kill_all_sigsys_filter(_data: &[u8; 64]) -> u64 {
        u64::from(SECCOMP_RET_KILL)
    }

    holds!(
        mode_filter_without_nnp_filter,
        filter_size_limits_allow,
        filter_chain_limits_allow,
        mode_filter_cannot_move_to_strict_filter,
        mode_filter_get_seccomp_filter,
        allow_all_filter,
        log_all_filter,
        unknown_ret_is_kill_inside_sigsys_filter,
        unknown_ret_is_kill_above_allow_sigsys_filter,
        kill_all_sigsys_filter,
        => [LinuxSafe, XDP]
    );
};

/// The seccomp filters of `tools/testing/selftests/seccomp/seccomp_bpf.c`:
/// `filter` of `TEST(KILL_one,SIGSYS)` (`:694`, `kill_one_sigsys_filter`);
/// `filter` of `TEST(KILL_one_arg_one,SIGSYS)` (`:722`,
/// `kill_one_arg_one_sigsys_filter`); `filter` of
/// `TEST(KILL_one_arg_six,SIGSYS)` (`:762`, `kill_one_arg_six_sigsys_filter`);
/// `filter_thread` of `TEST(kill_thread_or_group)` (`:835`,
/// `kill_thread_or_group_filter_thread`); `filter_process` of
/// `TEST(kill_thread_or_group)` (`:847`,
/// `kill_thread_or_group_filter_process`); `_read_filter_valid` of
/// `TEST(ERRNO_valid)` (`:988`, `errno_valid_read_filter_valid`);
/// `_read_filter_zero` of `TEST(ERRNO_zero)` (`:1006`,
/// `errno_zero_read_filter_zero`); `_read_filter_capped` of
/// `TEST(ERRNO_capped)` (`:1028`, `errno_capped_read_filter_capped`);
/// `_read_filter_first` of `TEST(ERRNO_order)` (`:1051`,
/// `errno_order_read_filter_first`); `_read_filter_second` of
/// `TEST(ERRNO_order)` (`:1052`, `errno_order_read_filter_second`). Each runner
/// installs its filters through `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER,
/// &prog)` or `seccomp(SECCOMP_SET_MODE_FILTER, flags, &prog)` and states the
/// install as succeeding (`ASSERT_EQ(0, ret)`, the signal or the errno the
/// filter returns, or `ksft_exit_fail_perror` otherwise), past
/// `bpf_check_classic` and `seccomp_check_filter`: the kernel loads the 10
/// filters.
const _: () = {
    #[allow(unused_assignments)]
    #[inline(never)]
    fn kill_one_sigsys_filter(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn3: {
            a = low32(load32(data.as_ptr(), 0));
            if !(a == 39) {
                break 'insn3;
            }
            return u64::from(SECCOMP_RET_KILL);
        }
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn kill_one_arg_one_sigsys_filter(
        data: &[u8; 64],
        fatal_address: u32,
    ) -> u64 {
        let mut a: u32 = 0;
        'insn6: {
            'insn3: {
                a = low32(load32(data.as_ptr(), 0));
                if a == 100 {
                    break 'insn3;
                }
                return u64::from(SECCOMP_RET_ALLOW);
            }
            a = low32(load32(data.as_ptr(), 16));
            if !(a == fatal_address) {
                break 'insn6;
            }
            return u64::from(SECCOMP_RET_KILL);
        }
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn kill_one_arg_six_sigsys_filter(data: &[u8; 64], sysno: u32) -> u64 {
        let mut a: u32 = 0;
        'insn6: {
            'insn3: {
                a = low32(load32(data.as_ptr(), 0));
                if a == sysno {
                    break 'insn3;
                }
                return u64::from(SECCOMP_RET_ALLOW);
            }
            a = low32(load32(data.as_ptr(), 56));
            if !(a == 0x0C0FFEE) {
                break 'insn6;
            }
            return u64::from(SECCOMP_RET_KILL);
        }
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn kill_thread_or_group_filter_thread(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn3: {
            a = low32(load32(data.as_ptr(), 0));
            if !(a == 39) {
                break 'insn3;
            }
            return u64::from(SECCOMP_RET_KILL_THREAD);
        }
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn kill_thread_or_group_filter_process(data: &[u8; 64], kill: u32) -> u64 {
        let mut a: u32 = 0;
        'insn3: {
            a = low32(load32(data.as_ptr(), 0));
            if !(a == 39) {
                break 'insn3;
            }
            return u64::from(kill);
        }
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn errno_valid_read_filter_valid(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn3: {
            a = low32(load32(data.as_ptr(), 0));
            if !(a == 0) {
                break 'insn3;
            }
            return u64::from(SECCOMP_RET_ERRNO | E2BIG);
        }
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn errno_zero_read_filter_zero(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn3: {
            a = low32(load32(data.as_ptr(), 0));
            if !(a == 0) {
                break 'insn3;
            }
            return u64::from(SECCOMP_RET_ERRNO | 0);
        }
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn errno_capped_read_filter_capped(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn3: {
            a = low32(load32(data.as_ptr(), 0));
            if !(a == 0) {
                break 'insn3;
            }
            return u64::from(SECCOMP_RET_ERRNO | 4096);
        }
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn errno_order_read_filter_first(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn3: {
            a = low32(load32(data.as_ptr(), 0));
            if !(a == 0) {
                break 'insn3;
            }
            return u64::from(SECCOMP_RET_ERRNO | 11);
        }
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn errno_order_read_filter_second(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn3: {
            a = low32(load32(data.as_ptr(), 0));
            if !(a == 0) {
                break 'insn3;
            }
            return u64::from(SECCOMP_RET_ERRNO | 13);
        }
        u64::from(SECCOMP_RET_ALLOW)
    }

    holds!(
        kill_one_sigsys_filter,
        kill_one_arg_one_sigsys_filter,
        kill_one_arg_six_sigsys_filter,
        kill_thread_or_group_filter_thread,
        kill_thread_or_group_filter_process,
        errno_valid_read_filter_valid,
        errno_zero_read_filter_zero,
        errno_capped_read_filter_capped,
        errno_order_read_filter_first,
        errno_order_read_filter_second,
        => [LinuxSafe, XDP]
    );
};

/// The seccomp filters of `tools/testing/selftests/seccomp/seccomp_bpf.c`:
/// `_read_filter_third` of `TEST(ERRNO_order)` (`:1053`,
/// `errno_order_read_filter_third`); `filter` of `FIXTURE_SETUP(TRAP)`
/// (`:1080`, `trap_filter`); `allow_insns` of `FIXTURE_SETUP(precedence)`
/// (`:1196`, `precedence_allow_insns`); `log_insns` of
/// `FIXTURE_SETUP(precedence)` (`:1199`, `precedence_log_insns`); `trace_insns`
/// of `FIXTURE_SETUP(precedence)` (`:1206`, `precedence_trace_insns`);
/// `error_insns` of `FIXTURE_SETUP(precedence)` (`:1213`,
/// `precedence_error_insns`); `trap_insns` of `FIXTURE_SETUP(precedence)`
/// (`:1220`, `precedence_trap_insns`); `kill_insns` of
/// `FIXTURE_SETUP(precedence)` (`:1227`, `precedence_kill_insns`); `filter` of
/// `FIXTURE_SETUP(TRACE_poke)` (`:1688`, `trace_poke_filter`); `filter` of
/// `FIXTURE_SETUP(TRACE_syscall)` (`:2151`, `trace_syscall_filter`). Each
/// runner installs its filters through `prctl(PR_SET_SECCOMP,
/// SECCOMP_MODE_FILTER, &prog)` or `seccomp(SECCOMP_SET_MODE_FILTER, flags,
/// &prog)` and states the install as succeeding (`ASSERT_EQ(0, ret)`, the
/// signal or the errno the filter returns, or `ksft_exit_fail_perror`
/// otherwise), past `bpf_check_classic` and `seccomp_check_filter`: the kernel
/// loads the 10 filters.
const _: () = {
    #[allow(unused_assignments)]
    #[inline(never)]
    fn errno_order_read_filter_third(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn3: {
            a = low32(load32(data.as_ptr(), 0));
            if !(a == 0) {
                break 'insn3;
            }
            return u64::from(SECCOMP_RET_ERRNO | 12);
        }
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn trap_filter(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn3: {
            a = low32(load32(data.as_ptr(), 0));
            if !(a == 39) {
                break 'insn3;
            }
            return u64::from(SECCOMP_RET_TRAP);
        }
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[inline(never)]
    fn precedence_allow_insns(_data: &[u8; 64]) -> u64 {
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn precedence_log_insns(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn3: {
            a = low32(load32(data.as_ptr(), 0));
            if a == 39 {
                break 'insn3;
            }
            return u64::from(SECCOMP_RET_ALLOW);
        }
        u64::from(SECCOMP_RET_LOG)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn precedence_trace_insns(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn3: {
            a = low32(load32(data.as_ptr(), 0));
            if a == 39 {
                break 'insn3;
            }
            return u64::from(SECCOMP_RET_ALLOW);
        }
        u64::from(SECCOMP_RET_TRACE)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn precedence_error_insns(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn3: {
            a = low32(load32(data.as_ptr(), 0));
            if a == 39 {
                break 'insn3;
            }
            return u64::from(SECCOMP_RET_ALLOW);
        }
        u64::from(SECCOMP_RET_ERRNO)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn precedence_trap_insns(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn3: {
            a = low32(load32(data.as_ptr(), 0));
            if a == 39 {
                break 'insn3;
            }
            return u64::from(SECCOMP_RET_ALLOW);
        }
        u64::from(SECCOMP_RET_TRAP)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn precedence_kill_insns(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn3: {
            a = low32(load32(data.as_ptr(), 0));
            if a == 39 {
                break 'insn3;
            }
            return u64::from(SECCOMP_RET_ALLOW);
        }
        u64::from(SECCOMP_RET_KILL)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn trace_poke_filter(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn3: {
            a = low32(load32(data.as_ptr(), 0));
            if !(a == 0) {
                break 'insn3;
            }
            return u64::from(SECCOMP_RET_TRACE | 0x1001);
        }
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn trace_syscall_filter(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn9: {
            'insn7: {
                'insn5: {
                    'insn3: {
                        a = low32(load32(data.as_ptr(), 0));
                        if !(a == 39) {
                            break 'insn3;
                        }
                        return u64::from(SECCOMP_RET_TRACE | 0x1002);
                    }
                    if !(a == 186) {
                        break 'insn5;
                    }
                    return u64::from(SECCOMP_RET_TRACE | 0x1003);
                }
                if !(a == 257) {
                    break 'insn7;
                }
                return u64::from(SECCOMP_RET_TRACE | 0x1004);
            }
            if !(a == 110) {
                break 'insn9;
            }
            return u64::from(SECCOMP_RET_TRACE | 0x1005);
        }
        u64::from(SECCOMP_RET_ALLOW)
    }

    holds!(
        errno_order_read_filter_third,
        trap_filter,
        precedence_allow_insns,
        precedence_log_insns,
        precedence_trace_insns,
        precedence_error_insns,
        precedence_trap_insns,
        precedence_kill_insns,
        trace_poke_filter,
        trace_syscall_filter,
        => [LinuxSafe, XDP]
    );
};

/// The seccomp filters of `tools/testing/selftests/seccomp/seccomp_bpf.c`:
/// `filter` of `TEST(TRACE_syscall,kill_immediate)` (`:2258`,
/// `trace_syscall_kill_immediate_filter`); `filter` of
/// `TEST(TRACE_syscall,skip_after)` (`:2281`,
/// `trace_syscall_skip_after_filter`); `filter` of
/// `TEST(TRACE_syscall,kill_after)` (`:2306`,
/// `trace_syscall_kill_after_filter`); `filter` of `TEST(seccomp_syscall)`
/// (`:2329`, `seccomp_syscall_filter`); `filter` of
/// `TEST(seccomp_syscall_mode_lock)` (`:2381`,
/// `seccomp_syscall_mode_lock_filter`); `filter` of `TEST(TSYNC_first)`
/// (`:2508`, `tsync_first_filter`); `root_filter` of `FIXTURE_SETUP(TSYNC)`
/// (`:2573`, `tsync_root_filter`); `apply_filter` of `FIXTURE_SETUP(TSYNC)`
/// (`:2576`, `tsync_apply_filter`); `filter` of
/// `TEST(TSYNC,siblings_fail_prctl)` (`:2685`,
/// `tsync_siblings_fail_prctl_filter`); `filter` of `TEST(syscall_restart)`
/// (`:3034`, `syscall_restart_filter`). Each runner installs its filters
/// through `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)` or
/// `seccomp(SECCOMP_SET_MODE_FILTER, flags, &prog)` and states the install as
/// succeeding (`ASSERT_EQ(0, ret)`, the signal or the errno the filter returns,
/// or `ksft_exit_fail_perror` otherwise), past `bpf_check_classic` and
/// `seccomp_check_filter`: the kernel loads the 10 filters.
const _: () = {
    #[allow(unused_assignments)]
    #[inline(never)]
    fn trace_syscall_kill_immediate_filter(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn3: {
            a = low32(load32(data.as_ptr(), 0));
            if !(a == 259) {
                break 'insn3;
            }
            return u64::from(SECCOMP_RET_KILL_THREAD);
        }
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn trace_syscall_skip_after_filter(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn3: {
            a = low32(load32(data.as_ptr(), 0));
            if !(a == 110) {
                break 'insn3;
            }
            return u64::from(SECCOMP_RET_ERRNO | EPERM);
        }
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn trace_syscall_kill_after_filter(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn3: {
            a = low32(load32(data.as_ptr(), 0));
            if !(a == 110) {
                break 'insn3;
            }
            return u64::from(SECCOMP_RET_KILL);
        }
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[inline(never)]
    fn seccomp_syscall_filter(_data: &[u8; 64]) -> u64 {
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[inline(never)]
    fn seccomp_syscall_mode_lock_filter(_data: &[u8; 64]) -> u64 {
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[inline(never)]
    fn tsync_first_filter(_data: &[u8; 64]) -> u64 {
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[inline(never)]
    fn tsync_root_filter(_data: &[u8; 64]) -> u64 {
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn tsync_apply_filter(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn3: {
            a = low32(load32(data.as_ptr(), 0));
            if !(a == 0) {
                break 'insn3;
            }
            return u64::from(SECCOMP_RET_KILL);
        }
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn tsync_siblings_fail_prctl_filter(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn3: {
            a = low32(load32(data.as_ptr(), 0));
            if !(a == 157) {
                break 'insn3;
            }
            return u64::from(SECCOMP_RET_ERRNO | EINVAL);
        }
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn syscall_restart_filter(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn11: {
            'insn10: {
                'insn9: {
                    'insn8: {
                        a = low32(load32(data.as_ptr(), 0));
                        if a == 0 {
                            break 'insn8;
                        }
                        if a == 60 {
                            break 'insn8;
                        }
                        if a == 15 {
                            break 'insn8;
                        }
                        if a == 35 {
                            break 'insn10;
                        }
                        if a == 230 {
                            break 'insn10;
                        }
                        if a == 219 {
                            break 'insn11;
                        }
                        if !(a == 1) {
                            break 'insn9;
                        }
                    }
                    return u64::from(SECCOMP_RET_ALLOW);
                }
                return u64::from(SECCOMP_RET_KILL);
            }
            return u64::from(SECCOMP_RET_TRACE | 0x100);
        }
        u64::from(SECCOMP_RET_TRACE | 0x200)
    }

    holds!(
        trace_syscall_kill_immediate_filter,
        trace_syscall_skip_after_filter,
        trace_syscall_kill_after_filter,
        seccomp_syscall_filter,
        seccomp_syscall_mode_lock_filter,
        tsync_first_filter,
        tsync_root_filter,
        tsync_apply_filter,
        tsync_siblings_fail_prctl_filter,
        syscall_restart_filter,
        => [LinuxSafe, XDP]
    );
};

/// The seccomp filters of `tools/testing/selftests/seccomp/seccomp_bpf.c`:
/// `allow_filter` of `TEST(filter_flag_log,SIGSYS)` (`:3206`,
/// `filter_flag_log_sigsys_allow_filter`); `kill_filter` of
/// `TEST(filter_flag_log,SIGSYS)` (`:3209`,
/// `filter_flag_log_sigsys_kill_filter`); `filter` of `TEST(get_metadata)`
/// (`:3316`, `get_metadata_filter`); `filter` of `TEST(user_notif_syscall)`
/// (`:3368`, `user_notif_syscall_filter`); `filter` of
/// `TEST(user_notification_basic)` (`:3394`, `user_notification_basic_filter`);
/// `_read_filter_block_read` of `FIXTURE_SETUP(O_SUSPEND_SECCOMP)` (`:4433`,
/// `o_suspend_seccomp_read_filter_block_read`); `allow_filter` of
/// `TEST(tsync_vs_dead_thread_leader_sibling)` (`:4973`,
/// `tsync_vs_dead_thread_leader_sibling_allow_filter`); `allow_filter` of
/// `TEST(tsync_vs_dead_thread_leader)` (`:5015`,
/// `tsync_vs_dead_thread_leader_allow_filter`); `filter` of
/// `TEST(UPROBE,uprobe_default_allow)` (`:5223`,
/// `uprobe_uprobe_default_allow_filter`); `filter` of
/// `TEST(UPROBE,uprobe_default_block)` (`:5236`,
/// `uprobe_uprobe_default_block_filter`). Each runner installs its filters
/// through `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)` or
/// `seccomp(SECCOMP_SET_MODE_FILTER, flags, &prog)` and states the install as
/// succeeding (`ASSERT_EQ(0, ret)`, the signal or the errno the filter returns,
/// or `ksft_exit_fail_perror` otherwise), past `bpf_check_classic` and
/// `seccomp_check_filter`: the kernel loads the 10 filters.
const _: () = {
    #[inline(never)]
    fn filter_flag_log_sigsys_allow_filter(_data: &[u8; 64]) -> u64 {
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn filter_flag_log_sigsys_kill_filter(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn3: {
            a = low32(load32(data.as_ptr(), 0));
            if !(a == 39) {
                break 'insn3;
            }
            return u64::from(SECCOMP_RET_KILL);
        }
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[inline(never)]
    fn get_metadata_filter(_data: &[u8; 64]) -> u64 {
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn user_notif_syscall_filter(data: &[u8; 64], nr: u32) -> u64 {
        let mut a: u32 = 0;
        'insn3: {
            a = low32(load32(data.as_ptr(), 0));
            if !(a == nr) {
                break 'insn3;
            }
            return u64::from(SECCOMP_RET_USER_NOTIF);
        }
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[inline(never)]
    fn user_notification_basic_filter(_data: &[u8; 64]) -> u64 {
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn o_suspend_seccomp_read_filter_block_read(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn3: {
            a = low32(load32(data.as_ptr(), 0));
            if !(a == 0) {
                break 'insn3;
            }
            return u64::from(SECCOMP_RET_ERRNO | E2BIG);
        }
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[inline(never)]
    fn tsync_vs_dead_thread_leader_sibling_allow_filter(
        _data: &[u8; 64],
    ) -> u64 {
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[inline(never)]
    fn tsync_vs_dead_thread_leader_allow_filter(_data: &[u8; 64]) -> u64 {
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[inline(never)]
    fn uprobe_uprobe_default_allow_filter(_data: &[u8; 64]) -> u64 {
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn uprobe_uprobe_default_block_filter(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn3: {
            a = low32(load32(data.as_ptr(), 0));
            if a == 231 {
                break 'insn3;
            }
            return u64::from(SECCOMP_RET_KILL);
        }
        u64::from(SECCOMP_RET_ALLOW)
    }

    holds!(
        filter_flag_log_sigsys_allow_filter,
        filter_flag_log_sigsys_kill_filter,
        get_metadata_filter,
        user_notif_syscall_filter,
        user_notification_basic_filter,
        o_suspend_seccomp_read_filter_block_read,
        tsync_vs_dead_thread_leader_sibling_allow_filter,
        tsync_vs_dead_thread_leader_allow_filter,
        uprobe_uprobe_default_allow_filter,
        uprobe_uprobe_default_block_filter,
        => [LinuxSafe, XDP]
    );
};

/// The seccomp filters of
/// `tools/testing/selftests/arm64/abi/seccomp_ptrace_x0_bypass.c` and
/// `tools/testing/selftests/arm64/abi/seccomp_ret_trace_x0_bypass.c` and
/// `tools/testing/selftests/seccomp/seccomp_benchmark.c` and
/// `tools/testing/selftests/seccomp/seccomp_bpf.c`: `filter` of
/// `TEST(UPROBE,uprobe_block_syscall)` (`:5253`,
/// `uprobe_uprobe_block_syscall_filter`); `filter` of
/// `TEST(UPROBE,uprobe_default_block_with_syscall)` (`:5275`,
/// `uprobe_uprobe_default_block_with_syscall_filter`); `bitmap_filter` of
/// `main` (`:168`, `seccomp_benchmark_main_bitmap_filter`); `filter` of `main`
/// (`:176`, `seccomp_benchmark_main_filter`); `filter` of `do_child` (`:64`,
/// `ptrace_x0_do_child_filter`); `filter` of `do_child` (`:76`,
/// `ret_trace_x0_do_child_filter`). Each runner installs its filters through
/// `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)` or
/// `seccomp(SECCOMP_SET_MODE_FILTER, flags, &prog)` and states the install as
/// succeeding (`ASSERT_EQ(0, ret)`, the signal or the errno the filter returns,
/// or `ksft_exit_fail_perror` otherwise), past `bpf_check_classic` and
/// `seccomp_check_filter`: the kernel loads the 6 filters.
const _: () = {
    #[allow(unused_assignments)]
    #[inline(never)]
    fn uprobe_uprobe_block_syscall_filter(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn4: {
            'insn3: {
                a = low32(load32(data.as_ptr(), 0));
                if a == 336 {
                    break 'insn3;
                }
                break 'insn4;
            }
            return u64::from(SECCOMP_RET_KILL);
        }
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn uprobe_uprobe_default_block_with_syscall_filter(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn5: {
            a = low32(load32(data.as_ptr(), 0));
            if a == 336 {
                break 'insn5;
            }
            if a == 335 {
                break 'insn5;
            }
            if a == 231 {
                break 'insn5;
            }
            return u64::from(SECCOMP_RET_KILL);
        }
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn seccomp_benchmark_main_bitmap_filter(data: &[u8; 64]) -> u64 {
        let mut _a: u32 = 0;
        _a = low32(load32(data.as_ptr(), 0));
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn seccomp_benchmark_main_filter(data: &[u8; 64]) -> u64 {
        let mut _a: u32 = 0;
        _a = low32(load32(data.as_ptr(), 16));
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ptrace_x0_do_child_filter(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn5: {
            a = low32(load32(data.as_ptr(), 0));
            if !(a == 64) {
                break 'insn5;
            }
            a = low32(load32(data.as_ptr(), 16));
            if a == 2 {
                break 'insn5;
            }
            return u64::from(SECCOMP_RET_KILL);
        }
        u64::from(SECCOMP_RET_ALLOW)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn ret_trace_x0_do_child_filter(data: &[u8; 64]) -> u64 {
        let mut a: u32 = 0;
        'insn7: {
            'insn5: {
                a = low32(load32(data.as_ptr(), 0));
                if !(a == 64) {
                    break 'insn7;
                }
                a = low32(load32(data.as_ptr(), 16));
                if !(a == 2) {
                    break 'insn5;
                }
                return u64::from(SECCOMP_RET_TRACE);
            }
            if !(a == 1) {
                break 'insn7;
            }
            return u64::from(SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA));
        }
        u64::from(SECCOMP_RET_ALLOW)
    }

    holds!(
        uprobe_uprobe_block_syscall_filter,
        uprobe_uprobe_default_block_with_syscall_filter,
        seccomp_benchmark_main_bitmap_filter,
        seccomp_benchmark_main_filter,
        ptrace_x0_do_child_filter,
        ret_trace_x0_do_child_filter,
        => [LinuxSafe, XDP]
    );
};

/// `tools/testing/selftests/seccomp/seccomp_bpf.c:591` to `:607` and `:952` to
/// `:970`, `TEST(empty_prog)` and `TEST(arg_out_of_range)`: the empty filter
/// `filter[]` (`.len` 0, below the one instruction `bpf_check_basics_ok`
/// admits) and the filter `ld [syscall_arg(6)]; ret #SECCOMP_RET_ALLOW`, whose
/// load at 64 passes the 64 bytes of `struct seccomp_data`
/// (`seccomp_check_filter`). Both state `EXPECT_EQ(-1, ret)` and
/// `EXPECT_EQ(EINVAL, errno)` on `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER,
/// &prog)`: the kernel ends both installs, which read as bodies of [`ended`]
/// alone.
const _: () = {
    #[inline(never)]
    fn empty_prog_filter() -> u64 {
        ended()
    }

    #[inline(never)]
    fn arg_out_of_range_filter() -> u64 {
        ended()
    }

    breaks!(
        empty_prog_filter,
        arg_out_of_range_filter,
        => [LinuxSafe, XDP]
    );
};

/// `tools/testing/selftests/seccomp/seccomp_bpf.c:448` to `:483`,
/// `TEST(filter_size_limits)`: `BPF_MAXINSNS + 1` (4097) copies of `allow[0]`
/// (`ret #SECCOMP_RET_ALLOW`), past the 4096 instructions
/// `seccomp_prepare_filter` and `bpf_check_basics_ok` admit, and then the
/// same filter one instruction shorter (4096 copies). `ASSERT_NE(0, ret)`
/// ("Installing %d insn filter was allowed") and `ASSERT_EQ(0, ret)`
/// ("Installing %d insn filter wasn't allowed"): the kernel ends the first
/// install and loads the second, whose first `ret` returns and leaves the
/// other 4095 copies unreached.
const _: () = {
    #[inline(never)]
    fn filter_size_limits_4097_insns() -> u64 {
        ended()
    }

    #[inline(never)]
    fn filter_size_limits_4096_insns(_data: &[u8; 64]) -> u64 {
        u64::from(SECCOMP_RET_ALLOW)
    }

    holds!(filter_size_limits_4096_insns => [LinuxSafe, XDP]);
    breaks!(filter_size_limits_4097_insns => [LinuxSafe, XDP]);
};

/// The socket filters of `tools/testing/selftests/net` and
/// `tools/testing/selftests/drivers/net`, each attached through `setsockopt`
/// (`SO_ATTACH_FILTER`, `SO_ATTACH_REUSEPORT_CBPF`, `PACKET_FANOUT_DATA`) or
/// `tc filter add ... bpf bytecode`, which runs `bpf_check_classic` on it:
/// `pair_udp_setfilter` of `net/psock_lib.h:25` (`ldh [12]; jeq #0x800`,
/// `ldb [23]; jeq #17`, `ld len; jge #100`, `ldb [80]; jeq #97` or `jeq #98`
/// to `ret #-1`, `ret #0` on every other side); `sock_fanout_set_cbpf` of
/// `net/psock_fanout.c:140` (`ldb [80]; ret A`); `attach_cbpf(fd, mod)` of
/// `net/reuseport_bpf.c:132` (`ld [0]; A %= mod; ret A`) with `mod` 5, 10 and
/// 20, and the `ccode` of `test_filter_no_reuseport` at `:345` (`ret A`), which
/// `__get_filter` admits before `reuseport_attach_prog` ends the attach to a
/// socket without `SO_REUSEPORT`; `attach_bpf` of `net/reuseport_bpf_cpu.c:77`
/// (`ld #cpu; ret A`); `sk_set_filter` of `net/skf_net_off.c:77`, which reads
/// `ip6_nxt` (6) and the UDP destination port (42) from `SKF_NET_OFF`;
/// `__recv_prepare_packet_filter` of `net/lib/csum.c:495`, `setup_sock_filter`
/// of `net/lib/gro.c:196` and `__set_filter` and `set_filter_null` of
/// `drivers/net/hw/toeplitz.c:317` and `:353`, whose offsets, protocols and
/// ports the runner computes from its configuration before the attach (read as
/// arguments); and the bytecode `1,6 0 0 4294967295,` (`ret #4294967295`) of
/// "Test TC cBPF bytcode tries offload by default..." in
/// `net/bpf_offload.py:751`. Each runner fails the run where the attach ends
/// (`error(1, errno, ...)`, `exit(1)`, `fail(ret != 0, "Software TC filter
/// did not load")`), and `reuseport_bpf.c` states `EINVAL` for the attach of
/// `ccode`: the kernel admits the 14 filters.
const _: () = {
    #[allow(unused_assignments)]
    #[inline(never)]
    fn psock_lib_pair_udp_setfilter(packet: &[u8]) -> u64 {
        let mut a: u32 = 0;
        'insn10: {
            'insn9: {
                let Some(value) = classic_load::<2>(packet, 0x0000000c) else {
                    return 0;
                };
                a = value;
                if !(a == 0x00000800) {
                    break 'insn10;
                }
                let Some(value) = classic_load::<1>(packet, 0x00000017) else {
                    return 0;
                };
                a = value;
                if !(a == 0x00000011) {
                    break 'insn10;
                }
                a = packet_len(packet);
                if !(a >= 0x00000064) {
                    break 'insn10;
                }
                let Some(value) = classic_load::<1>(packet, 0x00000050) else {
                    return 0;
                };
                a = value;
                if a == 0x00000061 {
                    break 'insn9;
                }
                if !(a == 0x00000062) {
                    break 'insn10;
                }
            }
            return 0xffffffff;
        }
        0
    }

    #[inline(never)]
    fn psock_fanout_sock_fanout_set_cbpf(packet: &[u8]) -> u64 {
        let Some(value) = classic_load::<1>(packet, 80) else {
            return 0;
        };
        let a = value;
        u64::from(a)
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro attach_cbpf($($name:ident: $mod:literal;)+) {
        $(
            #[inline(never)]
            fn $name(packet: &[u8]) -> u64 {
                let Some(value) = classic_load::<4>(packet, 0) else {
                    return 0;
                };
                let mut a = value;
                a %= $mod;
                u64::from(a)
            }
        )+
    }

    attach_cbpf! {
        reuseport_bpf_attach_cbpf_5: 5;
        reuseport_bpf_attach_cbpf_10: 10;
        reuseport_bpf_attach_cbpf_20: 20;
    }

    #[inline(never)]
    fn reuseport_bpf_test_filter_no_reuseport_ccode() -> u64 {
        let a: u32 = 0;
        u64::from(a)
    }

    #[inline(never)]
    fn reuseport_bpf_cpu_attach_bpf() -> u64 {
        let a = low32(bpf_get_raw_cpu_id());
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn skf_net_off_sk_set_filter(
        net: &[u8],
        pkt_type: u32,
        cfg_dst_port: u32,
    ) -> u64 {
        let mut a: u32 = pkt_type;
        'insn6: {
            'insn7: {
                if !(a == 0) {
                    break 'insn6;
                }
                let Some(value) = classic_load::<1>(
                    net,
                    (SKF_NET_OFF + 6).wrapping_sub(SKF_NET_OFF),
                ) else {
                    return 0;
                };
                a = value;
                if !(a == 17) {
                    break 'insn6;
                }
                let Some(value) = classic_load::<2>(
                    net,
                    (SKF_NET_OFF + 42).wrapping_sub(SKF_NET_OFF),
                ) else {
                    return 0;
                };
                a = value;
                if a == cfg_dst_port {
                    break 'insn7;
                }
                break 'insn6;
            }
            return 0xFFFF;
        }
        0
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn csum_recv_prepare_packet_filter(
        packet: &[u8],
        pkt_type: u32,
        off_nexthdr: i32,
        proto: u32,
        off_dport: i32,
        cfg_port_dst: u32,
    ) -> u64 {
        let mut a: u32 = pkt_type;
        'insn6: {
            'insn7: {
                if !(a == 0) {
                    break 'insn6;
                }
                let Some(value) = classic_load::<1>(packet, off_nexthdr) else {
                    return 0;
                };
                a = value;
                if !(a == proto) {
                    break 'insn6;
                }
                let Some(value) = classic_load::<2>(packet, off_dport) else {
                    return 0;
                };
                a = value;
                if a == cfg_port_dst {
                    break 'insn7;
                }
                break 'insn6;
            }
            return 0xFFFF;
        }
        0
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn gro_setup_sock_filter(
        packet: &[u8],
        ethproto_off: i32,
        ethhdr_proto: u16,
        ipproto_off: i32,
        opt_ipproto_off: i32,
        dport_off: i32,
        optlen: i32,
    ) -> u64 {
        let mut a: u32 = 0;
        'insn11: {
            'insn10: {
                'insn6: {
                    let Some(value) = classic_load::<2>(packet, ethproto_off)
                    else {
                        return 0;
                    };
                    a = value;
                    if !(a == u32::from(u16::from_be(ethhdr_proto))) {
                        break 'insn11;
                    }
                    let Some(value) = classic_load::<1>(packet, ipproto_off)
                    else {
                        return 0;
                    };
                    a = value;
                    if a == 6 {
                        break 'insn6;
                    }
                    let Some(value) =
                        classic_load::<1>(packet, opt_ipproto_off)
                    else {
                        return 0;
                    };
                    a = value;
                    if !(a == 6) {
                        break 'insn11;
                    }
                }
                let Some(value) = classic_load::<2>(packet, dport_off) else {
                    return 0;
                };
                a = value;
                if a == 8000 {
                    break 'insn10;
                }
                let Some(value) =
                    classic_load::<2>(packet, dport_off.wrapping_add(optlen))
                else {
                    return 0;
                };
                a = value;
                if !(a == 8000) {
                    break 'insn11;
                }
            }
            return 0xFFFFFFFF;
        }
        0
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn toeplitz_set_filter(
        packet: &[u8],
        pkt_type: u32,
        off_proto: i32,
        proto: u8,
        off_dport: i32,
        cfg_dport: u32,
    ) -> u64 {
        let mut a: u32 = pkt_type;
        'insn6: {
            'insn7: {
                if !(a == 0) {
                    break 'insn6;
                }
                let Some(value) = classic_load::<1>(packet, off_proto) else {
                    return 0;
                };
                a = value;
                if !(a == u32::from(proto)) {
                    break 'insn6;
                }
                let Some(value) = classic_load::<2>(packet, off_dport) else {
                    return 0;
                };
                a = value;
                if a == cfg_dport {
                    break 'insn7;
                }
                break 'insn6;
            }
            return 0xFFFF;
        }
        0
    }

    #[inline(never)]
    fn toeplitz_set_filter_null() -> u64 {
        0
    }

    #[inline(never)]
    fn bpf_offload_tc_cbpf_bytecode() -> u64 {
        4294967295
    }

    holds!(
        reuseport_bpf_test_filter_no_reuseport_ccode,
        toeplitz_set_filter_null,
        bpf_offload_tc_cbpf_bytecode,
        => [LinuxSafe, XDP]
    );
    pending!(
        psock_lib_pair_udp_setfilter,
        psock_fanout_sock_fanout_set_cbpf,
        reuseport_bpf_attach_cbpf_5,
        reuseport_bpf_attach_cbpf_10,
        reuseport_bpf_attach_cbpf_20,
        reuseport_bpf_cpu_attach_bpf,
        skf_net_off_sk_set_filter,
        csum_recv_prepare_packet_filter,
        gro_setup_sock_filter,
        toeplitz_set_filter,
        => [LinuxSafe, XDP]
    );
};
