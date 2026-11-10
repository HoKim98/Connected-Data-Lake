pub fn declarations(cap: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut append = |conditions: &[(u32, u64, u64)],
                      projections: &[(u32, u64, u32)],
                      expected: u64| {
        let mut row = [0u8; 176];
        for (i, &(input, mask, value)) in conditions.iter().enumerate() {
            let at = i * 24;
            row[at..at + 8].copy_from_slice(&mask.to_le_bytes());
            row[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
            row[at + 16..at + 20].copy_from_slice(&input.to_le_bytes());
        }
        for (i, &(input, mask, shift)) in projections.iter().enumerate() {
            let at = 96 + i * 16;
            row[at..at + 8].copy_from_slice(&mask.to_le_bytes());
            row[at + 8..at + 12].copy_from_slice(&input.to_le_bytes());
            row[at + 12..at + 16].copy_from_slice(&shift.to_le_bytes());
        }
        row[160..168].copy_from_slice(&expected.to_le_bytes());
        row[168..172].copy_from_slice(&(conditions.len() as u32).to_le_bytes());
        row[172..176]
            .copy_from_slice(&(projections.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&row);
    };
    let error = 1u64 << 63;
    // Holding preserves the full borrowed signal, including its extent ticket.
    append(
        &[(0, 1, 1), (1, 1, 0)],
        &[(5, u64::MAX, 0), (0, u64::MAX, 0)],
        0,
    );
    // Every successful outcome preserves the allocation's ticket bits.
    append(&[(5, error, 0)], &[(5, !7, 0), (0, !7, 0)], 0);
    // Legal phases choose exactly HOLD or the next operation in their cycle.
    append(&[(0, 7, 1), (5, error, 0)], &[(5, 5, 0)], 1);
    append(&[(0, 7, 3), (5, error, 0)], &[(5, 1, 0)], 1);
    append(&[(0, 7, 3), (5, error, 0)], &[(5, 1, 1), (5, 1, 2)], 1);
    append(&[(0, 7, 5), (5, error, 0)], &[(5, 3, 0)], 1);
    for (phase, next) in [(1, 3), (3, 5), (5, 1)] {
        let conditions = [(0, 7, phase), (5, error | 7, next)];
        // A new I/O action requires the entire completed extent and its ticket.
        append(&conditions, &[(2, u64::MAX, 0), (3, u64::MAX, 0)], 0);
        append(&conditions, &[(0, !7, 0), (4, u64::MAX, 0)], 0);
        append(&conditions, &[(1, 0xff00_0000_0000_0000, 0)], 0);
        append(&conditions, &[(1, 1, 0)], 1);
    }
    let advancing = [(0, 7, 5), (5, error | 7, 1), (1, 2, 2)];
    append(&advancing, &[(1, 15 & !(cap - 1), 16)], 0);
    // Cover active >= credit as aligned blocks of the four-bit count space.
    for credit in 0..8u64 {
        let mut lower = credit;
        while lower < 8 {
            let width = if lower == 0 {
                8
            } else {
                1u64 << lower.trailing_zeros().min(3)
            };
            let mask = 15 & !(width - 1);
            let condition = (
                1,
                2 | (15 << 8) | (mask << 16),
                2 | (credit << 8) | (lower << 16),
            );
            append(&[advancing[0], advancing[1], condition], &[(5, 0, 0)], 1);
            lower += width;
        }
    }
    if cap < 8 {
        append(&advancing, &[(1, 1, 2)], 1);
    } else {
        append(
            &[advancing[0], advancing[1], (1, 2 | (8 << 8), 2)],
            &[(1, 1, 2)],
            1,
        );
    }
    bytes
}

pub fn quiescent() -> Vec<u8> {
    let mut bytes = declarations(4);
    let mut row = [0u8; 176];
    for (i, (input, mask, value)) in [(0u32, 7u64, 1u64), (1, 15 << 8, 0)]
        .into_iter()
        .enumerate()
    {
        let at = i * 24;
        row[at..at + 8].copy_from_slice(&mask.to_le_bytes());
        row[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
        row[at + 16..at + 20].copy_from_slice(&input.to_le_bytes());
    }
    for (i, input) in [5u32, 0].into_iter().enumerate() {
        let at = 96 + i * 16;
        row[at..at + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        row[at + 8..at + 12].copy_from_slice(&input.to_le_bytes());
    }
    row[168..172].copy_from_slice(&2u32.to_le_bytes());
    row[172..176].copy_from_slice(&2u32.to_le_bytes());
    bytes.extend_from_slice(&row);
    bytes
}

pub struct Runtime(Vec<Row>);
struct Row {
    conditions: Vec<(usize, u64, u64)>,
    projections: Vec<(usize, u64, u32)>,
    expected: u64,
}

impl Runtime {
    pub fn new(bytes: &[u8]) -> Self {
        let u32_at = |row: &[u8], at| {
            u32::from_le_bytes(row[at..at + 4].try_into().unwrap())
        };
        let u64_at = |row: &[u8], at| {
            u64::from_le_bytes(row[at..at + 8].try_into().unwrap())
        };
        Self(
            bytes
                .chunks_exact(176)
                .map(|row| Row {
                    conditions: (0..u32_at(row, 168) as usize)
                        .map(|i| {
                            let at = i * 24;
                            (
                                u32_at(row, at + 16) as usize,
                                u64_at(row, at),
                                u64_at(row, at + 8),
                            )
                        })
                        .collect(),
                    projections: (0..u32_at(row, 172) as usize)
                        .map(|i| {
                            let at = 96 + i * 16;
                            (
                                u32_at(row, at + 8) as usize,
                                u64_at(row, at),
                                u32_at(row, at + 12),
                            )
                        })
                        .collect(),
                    expected: u64_at(row, 160),
                })
                .collect(),
        )
    }

    pub fn allows(&self, input: [u64; 5], output: u64) -> bool {
        let words = [input[0], input[1], input[2], input[3], input[4], output];
        self.0.iter().all(|row| {
            !row.conditions
                .iter()
                .all(|&(input, mask, value)| words[input] & mask == value)
                || row.projections.iter().fold(
                    0,
                    |value, &(input, mask, shift)| {
                        value ^ ((words[input] >> shift) & mask)
                    },
                ) == row.expected
        })
    }
}
