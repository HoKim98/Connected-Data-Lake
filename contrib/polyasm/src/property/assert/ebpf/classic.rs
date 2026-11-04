use core::mem::MaybeUninit;

use super::*;

const SKF_AD_OFF: i32 = -0x1000;
const SKF_NET_OFF: i32 = -0x100000;
const SKF_LL_OFF: i32 = -0x200000;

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
        ld_imm_0     => [LinuxSafe, XDP]
    );
    holds!(
        tax,
        ld_ind,
        ld_abs,
        ld_abs_ll,
        ld_ind_ll,
        ld_abs_net,
        ld_ind_net     => [LinuxSafe, XDP]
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

    holds!(
        ld_pkttype,
        ld_mark,
        ld_rxhash,
        ld_queue,
        ld_vlan_tag,
        ld_vlan_tag_present,
        ld_ifindex,
        ld_hatype     => [LinuxSafe, XDP]
    );
    holds!(
        ld_protocol     => [LinuxSafe, XDP]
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

    holds!(ld_anc_xor, ret_a      => [LinuxSafe, XDP]);
    holds!(
        spill_fill,
        jeq,
        jgt,
        jge_jt_0_test_1,
        jge_jt_0_test_2,
        jge,
        jset,
        tcpdump_port_22,
        tcpdump_complex     => [LinuxSafe, XDP]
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

    holds!(
        jumps_holes,
        m_alt_stx_ldx,
        m_full_stx_full_ldx,
        ld_skf_ad_off_1,
        ld_ind_byte_frag     => [LinuxSafe, XDP]
    );
    breaks!(
        check_missing_ret,
        check_div_k_0,
        check_unknown_insn,
        check_out_of_range_spill_fill,
        check_ret_x,
        check_ldx_ret_x,
        check_skf_ad_max     => [LinuxSafe, XDP]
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

    holds!(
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
        ld_ind_byte_negative_offset     => [LinuxSafe, XDP]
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

    holds!(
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
        ld_ind_word_negative_offset     => [LinuxSafe, XDP]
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

    holds!(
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
        ld_abs_byte_negative_offset_out_of_bounds     => [LinuxSafe, XDP]
    );
    breaks!(ld_abs_byte_negative_offset_out_of_bounds_load      => [LinuxSafe, XDP]);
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

    holds!(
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
        ld_abs_word_unaligned_addr_3_3     => [LinuxSafe, XDP]
    );
    breaks!(
        ld_abs_halfword_negative_offset_out_of_bounds_load     => [LinuxSafe, XDP]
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

    holds!(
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
        ldx_msh_standalone_out_of_bounds     => [LinuxSafe, XDP]
    );
    breaks!(ld_abs_word_negative_offset_out_of_bounds_load      => [LinuxSafe, XDP]);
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
        jmp_eq_default_x     => [LinuxSafe, XDP]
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

    holds!(jne_signed_compare_test_7      => [LinuxSafe, XDP]);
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
        use core::polyasm::ebpf::{execute, instruction};

        // cBPF has 4095 ADD32 instructions and RET A: 4096 slots.
        // MOV32 R0,0 supplies its implicit A=0 in this 4097-slot eBPF stream.
        const PROGRAM: [u64; 4097] = {
            let mut program = [0; 4097];
            program[0] = instruction(0xb4, 0, 0, 0, 0);
            let mut index = 0;
            while index < MAXINSNS3_K.len() {
                program[index + 1] =
                    instruction(0x04, 0, 0, 0, MAXINSNS3_K[index] as i32);
                index += 1;
            }
            program[4096] = instruction(0x95, 0, 0, 0, 0);
            program
        };
        let result = execute(&PROGRAM);
        assert!(result == 0x947bf368);
        result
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

    holds!(
        jmp_ja_jump_gap_jump,
        bpf_maxinsns_maximum_possible_literals,
        bpf_maxinsns_single_literal,
        bpf_maxinsns_very_long_jump,
        bpf_maxinsns_ctx_heavy_transformations,
        bpf_maxinsns_jump_heavy_test,
        bpf_maxinsns_jump_gap_jump     => [LinuxSafe, XDP]
    );
    holds!(
        bpf_maxinsns_run_add_until_end,
        bpf_maxinsns_exec_all_msh     => [LinuxSafe, XDP]
    );
    breaks!(
        bpf_maxinsns_too_many_instructions,
        bpf_maxinsns_jump_over_msh     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `tools/testing/selftests/net`,
/// `tools/testing/selftests/drivers/net`.
const _: () = {
    #[allow(unused_assignments)]
    #[inline(never)]
    fn filter_udp_bytes(packet: &[u8]) -> u64 {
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
    fn load_buffer_byte_at_80(packet: &[u8]) -> u64 {
        let Some(value) = classic_load::<1>(packet, 80) else {
            return 0;
        };
        let a = value;
        u64::from(a)
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro word_remainders($($name:ident: $mod:literal;)+) {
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

    word_remainders! {
        word_remainder_5: 5;
        word_remainder_10: 10;
        word_remainder_20: 20;
    }

    #[inline(never)]
    fn reuseport_bpf_test_filter_no_reuseport_ccode() -> u64 {
        let a: u32 = 0;
        u64::from(a)
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn filter_transport_bytes(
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
    fn filter_header_offsets(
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
        bpf_offload_tc_cbpf_bytecode     => [LinuxSafe, XDP]
    );
    holds!(
        filter_udp_bytes,
        load_buffer_byte_at_80,
        word_remainder_5,
        word_remainder_10,
        word_remainder_20,
        filter_transport_bytes,
        csum_recv_prepare_packet_filter,
        filter_header_offsets,
        toeplitz_set_filter     => [LinuxSafe, XDP]
    );
};
