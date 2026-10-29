pub fn transition([state, ready, bytes, expected, ticket]: [u64; 5]) -> u64 {
    if state & 7 == 1 && ready & (15 << 8) == 0 {
        return state;
    }
    super::transition::transition::<4>([state, ready, bytes, expected, ticket])
}
