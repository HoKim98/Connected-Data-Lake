pub struct Controller;
pub struct Command;

#[cfg_attr(target_abi = "polyasm", gist::channel = "spsc")]
pub struct Pipe {
    senders: Controller,
    receivers: Command,
}

impl Pipe {
    #[cfg_attr(
        target_abi = "polyasm",
        gist::purpose = "@controller::Command::meaning"
    )]
    #[inline(always)]
    fn transfer(state: [u64; 96]) -> [u64; 96] {
        Command::issue(state)
    }
}

impl Controller {
    #[cfg_attr(
        target_abi = "polyasm",
        gist::purpose = "@controller::Controller::meaning"
    )]
    #[inline(always)]
    pub fn step(mut state: [u64; 96]) -> [u64; 96] {
        let mut word = 72;
        while word < 96 {
            state[word] = 0;
            word += 1;
        }
        if state[7] != 0 || state[6] == 3 {
            state[7] = 1;
            state[73] = 125;
            return state;
        }
        if state[0] > 1
            || state[1] == 0
            || state[1] >= 1 << 32
            || state[2] == 0
            || state[2] > 0x7f_ffff
            || state[5] > 8
            || state[6] > 2
            || state[56] >= 8
        {
            state[7] = 1;
            state[73] = 22;
            return state;
        }
        let lane = (state[56] & 7) as usize;
        let at = 8 + lane * 6;
        let extent = state[at];
        let phase = state[at + 1];
        if extent >= state[1] || state[3] > state[1] || state[4] > state[1] {
            state[7] = 1;
            state[73] = 22;
            return state;
        }
        if state[6] == 0 {
            if phase != 0 || state[at + 2] != 0 {
                state[7] = 1;
                state[73] = 22;
                return state;
            }
            state[at + 4] = state[60];
            state[at + 5] = state[61];
            state[at + 1] = 1;
            state[at + 3] = 1;
            return Pipe::transfer(state);
        }
        let ticket = (state[2] << 32) | (extent + 1);
        let request = (ticket << 6) | (phase << 3) | lane as u64;
        let offset = (4096_u64.wrapping_sub(state[61] & 4095)) & 4095;
        let expected = if phase == 5 {
            8
        } else if state[0] == 1 && phase == 1 {
            state[66]
        } else {
            state[67]
        };
        if (phase != 1 && phase != 3 && phase != 5)
            || state[at + 2] != u64::from(state[6] == 1)
            || state[57] != request
            || state[58] != 0
            || state[59] != expected
            || state[60] != state[at + 4]
            || state[61] != state[at + 5]
            || state[67] < 8
            || state[67] > 1 << 20
            || offset + state[67] > state[62]
            || state[0] == 1 && phase == 5 && state[63] != ticket
        {
            state[7] = 1;
            state[73] = 22;
            return state;
        }
        state[at + 2] = 0;
        if phase == 5 {
            state[at + 3] = 0;
        }
        if state[0] == 0 && phase == 3 && extent != state[3] {
            return state;
        }
        let next_extent = extent + 8;
        if state[0] == 1 && phase == 5 && next_extent < state[1] {
            let mut index = 0;
            let mut active = 0;
            while index < 8 {
                let other = 8 + index * 6;
                active += u64::from(state[other + 3] != 0);
                index += 1;
            }
            if next_extent != state[3] || active >= state[5] {
                return state;
            }
        }
        if phase == 5 {
            if state[4] >= state[1] {
                state[7] = 1;
                state[73] = 22;
                return state;
            }
            state[4] += 1;
            state[at] = next_extent;
            if next_extent >= state[1] {
                state[at + 1] = 7;
                state[84] = 1;
                return state;
            }
            state[at + 1] = 1;
            state[at + 3] = 1;
            state[85] = 1;
            if state[0] == 1 {
                state[3] += 1;
            }
        } else if phase == 1 {
            state[at + 1] = 3;
            if state[0] == 1 && state[66] < state[67] {
                state[80] = offset + state[66];
                state[81] = offset + state[67];
            }
        } else {
            state[at + 1] = 5;
            if state[0] == 0 {
                state[3] += 1;
                state[82] = state[66];
                state[83] = ticket;
            }
        }
        Pipe::transfer(state)
    }

    #[cfg_attr(target_abi = "polyasm", gist::relation)]
    pub fn meaning(words: [u64; 192]) -> u64 {
        let mut same = true;
        let mut index = 0;
        while index < 8 {
            if index != 3 && index != 4 && index != 7 {
                same &= words[index] == words[96 + index];
            }
            index += 1;
        }
        index = 56;
        while index < 72 {
            same &= words[index] == words[96 + index];
            index += 1;
        }
        index = 8;
        while index < 56 {
            if (index - 8) / 6 != (words[56] & 7) as usize || words[56] >= 8 {
                same &= words[index] == words[96 + index];
            }
            index += 1;
        }
        index = 86;
        while index < 96 {
            same &= words[96 + index] == 0;
            index += 1;
        }
        if !same {
            return 0;
        }
        let stopped = words[103] == 1 && words[168] == 0;
        if words[7] != 0 || words[6] == 3 {
            return u64::from(stopped && words[169] == 125);
        }
        if words[0] > 1
            || words[1] == 0
            || words[1] >= 1 << 32
            || words[2] == 0
            || words[2] > 0x7f_ffff
            || words[5] > 8
            || words[6] > 2
            || words[56] >= 8
        {
            return u64::from(stopped && words[169] == 22);
        }
        let lane = (words[56] & 7) as usize;
        let at = 8 + lane * 6;
        let next = 96 + at;
        let extent = words[at];
        let phase = words[at + 1];
        let beginning = words[6] == 0;
        let sending = words[0] == 1;
        let start = (4096_u64.wrapping_sub(words[61] & 4095)) & 4095;
        if extent >= words[1] || words[3] > words[1] || words[4] > words[1] {
            return u64::from(stopped && words[169] == 22);
        }
        let ticket = (words[2] << 32) | (extent + 1);
        let receipt = (phase == 1 || phase == 3 || phase == 5)
            && words[at + 2] == u64::from(words[6] == 1)
            && words[57] == (ticket << 6) | (phase << 3) | lane as u64
            && words[58] == 0
            && words[60] == words[at + 4]
            && words[61] == words[at + 5]
            && words[59]
                == if phase == 5 {
                    8
                } else if sending && phase == 1 {
                    words[66]
                } else {
                    words[67]
                }
            && words[67] >= 8
            && words[67] <= 1 << 20
            && start + words[67] <= words[62]
            && (!sending || phase != 5 || words[63] == ticket);
        if if beginning {
            phase != 0 || words[at + 2] != 0
        } else {
            !receipt
        } {
            return u64::from(stopped && words[169] == 22);
        }
        let another = extent + 8 < words[1];
        let mut active = 0;
        if sending && phase == 5 && !beginning && another {
            index = 0;
            while index < 8 {
                if index != lane {
                    active += u64::from(words[11 + index * 6] != 0);
                }
                index += 1;
            }
        }
        let held = !beginning
            && ((!sending && phase == 3 && extent != words[3])
                || (sending
                    && phase == 5
                    && another
                    && (extent + 8 != words[3] || active >= words[5])));
        let finished = !beginning && phase == 5 && !held;
        if finished && words[4] == words[1] {
            return u64::from(stopped && words[169] == 22);
        }
        let released = finished && !another;
        let issue = !held && !released;
        let next_extent = if finished { extent + 8 } else { extent };
        let next_phase = if held {
            phase
        } else if released {
            7
        } else if beginning || finished {
            1
        } else {
            phase + 2
        };
        let descriptor = if finished && another { 68 } else { 64 };
        let valid_command = words[descriptor] > 0
            && words[descriptor] < 10_000
            && words[descriptor + 2] > 0
            && words[descriptor + 2] <= words[descriptor + 3]
            && words[descriptor + 3] <= 1 << 20
            && words[descriptor + 3] & 4095 == 0
            && start + words[descriptor + 3] <= words[62];
        if issue && !valid_command {
            return u64::from(stopped && words[169] == 22);
        }
        let committed = !beginning && !held && !sending && phase == 3;
        let issued = (words[2] << 32) | (next_extent + 1);
        let disk = if sending {
            next_phase == 1
        } else {
            next_phase == 3
        };
        let clearing =
            !beginning && sending && phase == 1 && words[66] < words[67];
        let flight = if beginning || finished && another {
            1
        } else if phase == 5 {
            0
        } else {
            words[at + 3]
        };
        u64::from(
            words[103] == 0
                && words[169] == 0
                && words[99]
                    == words[3]
                        + u64::from(
                            committed || sending && finished && another,
                        )
                && words[100] == words[4] + u64::from(finished)
                && words[next] == next_extent
                && words[next + 1] == next_phase
                && words[next + 2] == u64::from(issue)
                && words[next + 3] == flight
                && words[next + 4]
                    == if beginning { words[60] } else { words[at + 4] }
                && words[next + 5]
                    == if beginning { words[61] } else { words[at + 5] }
                && words[168] == u64::from(issue)
                && words[170]
                    == if issue {
                        (issued << 6) | (next_phase << 3) | lane as u64
                    } else {
                        0
                    }
                && words[171]
                    == if !issue {
                        0
                    } else if sending {
                        if next_phase == 3 { 1 } else { 2 }
                    } else if next_phase == 1 {
                        2
                    } else {
                        1
                    }
                && words[172]
                    == if !issue {
                        0
                    } else if disk {
                        words[descriptor]
                    } else {
                        10_000 + lane as u64
                    }
                && words[173] == if issue { start } else { 0 }
                && words[174]
                    == if !issue {
                        0
                    } else if next_phase == 5 {
                        8
                    } else {
                        words[descriptor + 3]
                    }
                && words[175]
                    == if issue && disk {
                        words[descriptor + 1]
                    } else {
                        0
                    }
                && words[176] == if clearing { start + words[66] } else { 0 }
                && words[177] == if clearing { start + words[67] } else { 0 }
                && words[178] == if committed { words[66] } else { 0 }
                && words[179] == if committed { ticket } else { 0 }
                && words[180] == u64::from(released)
                && words[181] == u64::from(finished && another),
        )
    }
}

impl Command {
    #[cfg_attr(
        target_abi = "polyasm",
        gist::purpose = "@controller::Command::meaning"
    )]
    #[inline(always)]
    fn issue(mut state: [u64; 96]) -> [u64; 96] {
        if state[56] >= 8 {
            state[7] = 1;
            state[72] = 0;
            state[73] = 22;
            return state;
        }
        let lane = (state[56] & 7) as usize;
        let at = 8 + lane * 6;
        let phase = state[at + 1];
        let descriptor = if state[85] == 1 { 68 } else { 64 };
        let file = state[descriptor];
        let logical = state[descriptor + 2];
        let padded = state[descriptor + 3];
        let offset = (4096_u64.wrapping_sub(state[61] & 4095)) & 4095;
        if state[0] > 1
            || (phase != 1 && phase != 3 && phase != 5)
            || state[at] >= state[1]
            || state[1] >= 1 << 32
            || state[2] == 0
            || state[2] > 0x7f_ffff
            || logical == 0
            || logical > padded
            || padded > 1 << 20
            || padded & 4095 != 0
            || file == 0
            || file >= 10_000
            || offset + padded > state[62]
        {
            state[7] = 1;
            state[72] = 0;
            state[73] = 22;
            return state;
        }
        let disk = if state[0] == 1 {
            phase == 1
        } else {
            phase == 3
        };
        state[72] = 1;
        state[74] = ((((state[2] << 32) | (state[at] + 1)) << 6)
            | (phase << 3))
            | lane as u64;
        state[75] = if state[0] == 1 {
            if phase == 3 { 1 } else { 2 }
        } else if phase == 1 {
            2
        } else {
            1
        };
        state[76] = if disk { file } else { 10_000 + lane as u64 };
        state[77] = offset;
        state[78] = if phase == 5 { 8 } else { padded };
        state[79] = if disk { state[descriptor + 1] } else { 0 };
        state[at + 2] = 1;
        state
    }

    #[cfg_attr(target_abi = "polyasm", gist::relation)]
    fn meaning(words: [u64; 192]) -> u64 {
        let mut index = 0;
        let mut unchanged = true;
        while index < 96 {
            let pending = words[56] < 8 && index == 10 + words[56] as usize * 6;
            if index != 7 && (index < 72 || index >= 80) && !pending {
                unchanged &= words[index] == words[index + 96];
            }
            index += 1;
        }
        if !unchanged {
            return 0;
        }
        if words[56] >= 8 {
            return u64::from(
                words[103] == 1 && words[168] == 0 && words[169] == 22,
            );
        }
        let lane = (words[56] & 7) as usize;
        let at = 8 + lane * 6;
        let phase = words[at + 1];
        let disk = if words[0] == 1 {
            phase == 1
        } else {
            phase == 3
        };
        let descriptor = if words[85] == 1 { 68 } else { 64 };
        let offset = words[173];
        let start = (4096_u64.wrapping_sub(words[61] & 4095)) & 4095;
        let eligible = words[0] <= 1
            && (phase == 1 || phase == 3 || phase == 5)
            && words[at] < words[1]
            && words[1] < 1 << 32
            && words[2] > 0
            && words[2] <= 0x7f_ffff
            && words[descriptor + 2] > 0
            && words[descriptor + 2] <= words[descriptor + 3]
            && words[descriptor + 3] <= 1 << 20
            && words[descriptor + 3] & 4095 == 0
            && words[descriptor] > 0
            && words[descriptor] < 10_000
            && start + words[descriptor + 3] <= words[62];
        if !eligible {
            return u64::from(
                words[103] == 1 && words[168] == 0 && words[169] == 22,
            );
        }
        u64::from(
            words[168] == 1
                && words[96 + at + 2] == 1
                && words[103] == words[7]
                && words[169] == words[73]
                && words[170] >> 6 == (words[2] << 32) | (words[at] + 1)
                && words[170] & 63 == (phase << 3) | lane as u64
                && offset < 4096
                && (words[61].wrapping_add(offset) & 4095) == 0
                && words[174] <= words[62]
                && offset <= words[62] - words[174]
                && words[174]
                    == if phase == 5 { 8 } else { words[descriptor + 3] }
                && words[172]
                    == if disk {
                        words[descriptor]
                    } else {
                        10_000 + lane as u64
                    }
                && words[175] == if disk { words[descriptor + 1] } else { 0 }
                && words[171]
                    == if words[0] == 1 {
                        if phase == 3 { 1 } else { 2 }
                    } else if phase == 1 {
                        2
                    } else {
                        1
                    },
        )
    }
}
