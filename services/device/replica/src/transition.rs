pub fn transition<const CAP: u64>(
    [state, ready, bytes, expected, ticket]: [u64; 5],
) -> u64 {
    if state & 1 != 0 && ready & 1 == 0 {
        return state;
    }
    let phase = state & 7;
    if ready & 1 == 0
        || ready >> 56 != 0
        || bytes != expected
        || state & !7 != ticket
        || !matches!(phase, 1 | 3 | 5)
    {
        return state | (1u64 << 63);
    }
    if phase == 5 && ready & 2 != 0 {
        let credit = (ready >> 8) & 15;
        let active = (ready >> 16) & 15;
        if active >= credit
            || active >= CAP
            || (credit < 8 || CAP < 8) && ready & 4 == 0
        {
            return state;
        }
    }
    (state & !7)
        | match phase {
            1 => 3,
            3 => 5,
            _ => 1,
        }
}
