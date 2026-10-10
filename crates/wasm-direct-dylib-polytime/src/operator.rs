//! The host entries of the operator rows.
//!
//! A compiled lane answers an operator row by entering
//! `wasm-direct::polytime::operator::<Row>` with the descriptor address the
//! row's register holds and the guest memory base. The entry reads the
//! descriptor out of the guest memory this thread maps and answers the
//! operator with [`::polytime_machine_host::kernels::execute`]: blocked,
//! vectorised and threaded host kernels whose every output bit equals the
//! bodies the guest's own record runs.

/// Lends one guest run out of the memory at `base`, within the reservation
/// this thread made.
fn lent(base: usize, address: u64, bytes: u64) -> Option<*mut u8> {
    let length = crate::global::guest_memory_bytes()?;
    let start = usize::try_from(address).ok()?;
    let end = start.checked_add(usize::try_from(bytes).ok()?)?;
    if end > length {
        return None;
    }
    Some(::core::ptr::with_exposed_provenance_mut(
        base.checked_add(start)?,
    ))
}

/// Answers one operator row over the descriptor at guest address
/// `descriptor`, with the guest memory standing at host address `memory`.
pub(crate) fn binary(
    _row: ::polyasm_format::executable::Opcode,
    descriptor: u64,
    memory: u64,
) -> Option<u64> {
    let base = match usize::try_from(memory) {
        Ok(0) | Err(_) => {
            ::polytime_machine_host::global::linear_memory_base()?
        }
        Ok(base) => base,
    };
    let mut lend =
        |address: u64, bytes: u64, _writes: bool| lent(base, address, bytes);
    #[cfg(all(feature = "npu", target_os = "linux"))]
    crate::offload::observe_row();
    #[cfg(feature = "std")]
    if let Some(began) = profile::began() {
        let word = ::polytime_core::operator::answer_with(
            descriptor,
            &mut lend,
            ::polytime_machine_host::kernels::execute,
        );
        profile::count(_row, began);
        return Some(word);
    }
    Some(::polytime_core::operator::answer_with(
        descriptor,
        &mut lend,
        ::polytime_machine_host::kernels::execute,
    ))
}

/// The operator rows a run answers, counted per row with the wall time
/// their host kernels take, where `--polytime-row-profile` names a file: the
/// process writes one JSON object of `row: [count, nanoseconds]` there when
/// it ends.
#[cfg(feature = "std")]
mod profile {
    use ::polyasm_format::{executable::Opcode, operator::ROWS};
    use ::std::{
        sync::{
            OnceLock,
            atomic::{AtomicU64, Ordering},
        },
        time::Instant,
    };

    struct Table {
        path: ::std::path::PathBuf,
        rows: [(AtomicU64, AtomicU64); ROWS.len()],
    }

    static TABLE: OnceLock<Option<Table>> = OnceLock::new();

    fn table() -> Option<&'static Table> {
        TABLE
            .get_or_init(|| {
                let path = crate::settings::settings().row_profile.clone()?;
                // SAFETY: `write` reads only the table, which lives for the
                // process.
                unsafe { ::libc::atexit(write) };
                Some(Table {
                    path,
                    rows: ::core::array::from_fn(|_| {
                        (AtomicU64::new(0), AtomicU64::new(0))
                    }),
                })
            })
            .as_ref()
    }

    pub(super) fn began() -> Option<Instant> {
        table().map(|_| Instant::now())
    }

    pub(super) fn count(row: Opcode, began: Instant) {
        let Some(table) = table() else { return };
        if let Some(at) = ROWS.iter().position(|known| *known == row) {
            table.rows[at].0.fetch_add(1, Ordering::Relaxed);
            table.rows[at].1.fetch_add(
                u64::try_from(began.elapsed().as_nanos()).unwrap_or(u64::MAX),
                Ordering::Relaxed,
            );
        }
    }

    extern "C" fn write() {
        let Some(Some(table)) = TABLE.get() else {
            return;
        };
        let mut text = ::std::string::String::from("{");
        for (row, (count, nanos)) in ROWS.iter().zip(&table.rows) {
            let count = count.load(Ordering::Relaxed);
            if count > 0 {
                if text.len() > 1 {
                    text.push(',');
                }
                text.push_str(&::std::format!(
                    "\"{row:?}\":[{count},{}]",
                    nanos.load(Ordering::Relaxed)
                ));
            }
        }
        text.push_str("}\n");
        let _ = ::std::fs::write(&table.path, text);
    }
}
