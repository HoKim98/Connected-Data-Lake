//! Host service of the calls a guest marks for `arch::Host`.
//!
//! `open` binds every call site whose hint names the host and starts the
//! admission of its callee on a thread of its own: probe calls with
//! pseudo-random arguments run on the PolyASM interpreter ([`CpuReference`])
//! and on each native kernel of [`Kernel`], and the callee's results must
//! equal the kernel's byte for byte. Until the admission ends, and for good
//! when every kernel disagrees, a bound call declines and runs the callee
//! body; an admitted callee's calls run the kernel over guest memory in place.

use alloc::{
    borrow::ToOwned, collections::BTreeSet, string::String, sync::Arc, vec,
    vec::Vec,
};
use std::sync::atomic::{AtomicU8, Ordering};

use polyasm_format::{
    executable::Opcode,
    ir::{Architecture, Program as _, Site},
    syscall::PointerWidth,
};
use polytime_machine_host::consts::HOST_CALL_WIDTH;
use wasm_direct_core::primitive::{
    ShortPrimitive, SplitPrimitive, U64Primitive,
};

use crate::consts::offload::native::{PENDING, SHA256_PROBES, STOPPED};
use crate::object::OffloadBinding;
use q6::{
    BOUNDS_BYTES as Q6_BOUNDS, Bounds as Q6Bounds, TOTAL_BYTES as Q6_TOTAL,
};
use reference::CpuReference;

pub(crate) mod q6;
mod reference;
/// The TPC-H Q6 scan over little-endian PLAIN columns: the sum of
/// `price × discount` (`i128` products, wrapping sum) over the rows whose
/// ship date lies in `[start_day, end_day)`, whose discount lies in
/// `[discount_low, discount_high]` and whose quantity stays below the
/// limit, each range one unsigned compare of wrapped differences; the
/// shortest column decides the rows. Answers the sum and whether it left
/// the `i128` range. A CPU with AVX2 runs the same rows on its vector
/// compares.
fn q6_scan(
    dates: &[u8],
    discounts: &[u8],
    quantities: &[u8],
    prices: &[u8],
    bounds: Q6Bounds,
) -> (i128, bool) {
    #[cfg(target_arch = "x86_64")]
    if std::is_x86_feature_detected!("avx2")
        && std::is_x86_feature_detected!("bmi1")
    {
        // SAFETY: the CPU carries AVX2 and BMI1.
        return unsafe {
            q6_scan_avx2(dates, discounts, quantities, prices, bounds)
        };
    }
    q6_rows(dates, discounts, quantities, prices, bounds)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,bmi1")]
unsafe fn q6_scan_avx2(
    dates: &[u8],
    discounts: &[u8],
    quantities: &[u8],
    prices: &[u8],
    bounds: Q6Bounds,
) -> (i128, bool) {
    q6_rows(dates, discounts, quantities, prices, bounds)
}

/// [`q6_scan`] in blocks of 64 rows: the ship dates of a block give one bit
/// per row inside their range, only those rows load the other three
/// columns, and the discount and quantity ranges mask the product.
#[inline(always)]
fn q6_rows(
    dates: &[u8],
    discounts: &[u8],
    quantities: &[u8],
    prices: &[u8],
    bounds: Q6Bounds,
) -> (i128, bool) {
    let rows = (dates.len() / 4)
        .min(discounts.len() / 8)
        .min(quantities.len() / 8)
        .min(prices.len() / 8);
    let days = bounds
        .end_day
        .wrapping_sub(bounds.start_day)
        .cast_unsigned();
    let span = bounds
        .discount_high
        .wrapping_sub(bounds.discount_low)
        .cast_unsigned();
    let word = |column: &[u8], at: usize| {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&column[at..at + 8]);
        i64::from_le_bytes(bytes)
    };
    let mut revenue = 0_i128;
    let mut overflow = false;
    let mut first = 0;
    while first < rows {
        let count = (rows - first).min(64);
        let mut inside = 0_u64;
        for (index, date) in dates[first * 4..(first + count) * 4]
            .as_chunks::<4>()
            .0
            .iter()
            .enumerate()
        {
            let date = i32::from_le_bytes(*date);
            inside |= u64::from(
                date.wrapping_sub(bounds.start_day).cast_unsigned() < days,
            ) << index;
        }
        while inside != 0 {
            let at = (first + inside.trailing_zeros().to_usize()) * 8;
            inside &= inside - 1;
            let discount = word(discounts, at);
            let kept =
                (discount.wrapping_sub(bounds.discount_low).cast_unsigned()
                    <= span)
                    & (word(quantities, at) < bounds.quantity_limit);
            let product = (i128::from(word(prices, at)) * i128::from(discount))
                & -i128::from(kept);
            let (sum, carried) = revenue.overflowing_add(product);
            revenue = sum;
            overflow |= carried;
        }
        first += count;
    }
    (revenue, overflow)
}

/// A native kernel a host-hinted callee stands for once admitted.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Kernel {
    /// The SHA-256 compression function over whole blocks
    /// (`sha2::compress256`): words `state` (eight `u32`), `blocks`, block
    /// count. The host build of `sha2` takes the CPU's SHA-256 extensions
    /// when present.
    Sha256,
    /// The TPC-H Q6 scan ([`q6_scan`]): words ship dates, their count,
    /// discounts, their count, quantities, their count, prices, their count
    /// (four slices of `[u8; 4]` and `[u8; 8]` values), the bounds
    /// ([`Q6_BOUNDS`] bytes) and the total ([`Q6_TOTAL`] bytes).
    Q6Scan,
}

impl Kernel {
    const ALL: [Self; 2] = [Self::Sha256, Self::Q6Scan];

    /// Argument words one call reads from the register file.
    const fn words(self) -> usize {
        match self {
            Self::Sha256 => 3,
            Self::Q6Scan => q6::WORDS,
        }
    }

    /// Serve one call over guest memory `[memory, memory + capacity)`.
    ///
    /// # Safety
    /// `memory` maps `capacity` guest bytes for the duration of the call.
    unsafe fn run(
        self,
        words: &[u64],
        memory: *mut u8,
        capacity: u64,
    ) -> Result<(), &'static str> {
        match self {
            Self::Sha256 => {
                let (state, blocks, count) = (words[0], words[1], words[2]);
                let bytes =
                    count.checked_mul(64).ok_or("block count overflows")?;
                if state.checked_add(32).is_none_or(|end| end > capacity)
                    || blocks
                        .checked_add(bytes)
                        .is_none_or(|end| end > capacity)
                {
                    return Err("SHA-256 arguments leave guest memory");
                }
                let place = |word: u64| {
                    usize::try_from(word)
                        .map_err(|_| "SHA-256 arguments pass this host's reach")
                };
                let (state, blocks, count) =
                    (place(state)?, place(blocks)?, place(count)?);
                // SAFETY: both ranges lie inside the mapped guest memory, and
                // the block type `compress256` names holds `[u8; 64]` with
                // alignment 1.
                unsafe {
                    let at = memory.add(state).cast::<[u32; 8]>();
                    let mut held = at.read_unaligned();
                    sha2::compress256(
                        &mut held,
                        core::slice::from_raw_parts(
                            memory.add(blocks).cast(),
                            count,
                        ),
                    );
                    at.write_unaligned(held);
                }
                Ok(())
            }
            Self::Q6Scan => {
                let rows = words[1].min(words[3]).min(words[5]).min(words[7]);
                let span = |at: u64, bytes: u64| {
                    at.checked_add(bytes).is_some_and(|end| end <= capacity)
                };
                let columns = [
                    (words[0], 4),
                    (words[2], 8),
                    (words[4], 8),
                    (words[6], 8),
                ];
                if columns.iter().any(|&(at, width)| {
                    rows.checked_mul(width).is_none_or(|bytes| !span(at, bytes))
                }) || !span(words[8], Q6_BOUNDS.to_u64())
                    || !span(words[9], Q6_TOTAL.to_u64())
                {
                    return Err("Q6 scan arguments leave guest memory");
                }
                let place = |word: u64| {
                    usize::try_from(word)
                        .map_err(|_| "Q6 scan arguments pass this host's reach")
                };
                let mut placed = [(0, 0); 4];
                for (slot, &(at, width)) in placed.iter_mut().zip(&columns) {
                    *slot = (place(at)?, place(rows * width)?);
                }
                let (bounds_at, total_at) =
                    (place(words[8])?, place(words[9])?);
                // SAFETY: every column, the bounds and the total lie inside
                // the mapped guest memory; the columns and the bounds are
                // read before the total is written.
                unsafe {
                    let column = |(at, bytes): (usize, usize)| {
                        core::slice::from_raw_parts(
                            memory.add(at).cast_const(),
                            bytes,
                        )
                    };
                    let bounds = Q6Bounds::decode(
                        &memory.add(bounds_at).cast::<[u8; Q6_BOUNDS]>().read(),
                    );
                    let (revenue, overflow) = q6_scan(
                        column(placed[0]),
                        column(placed[1]),
                        column(placed[2]),
                        column(placed[3]),
                        bounds,
                    );
                    let total = memory.add(total_at);
                    core::ptr::copy_nonoverlapping(
                        revenue.to_le_bytes().as_ptr(),
                        total,
                        16,
                    );
                    total.add(16).write(u8::from(overflow));
                }
                Ok(())
            }
        }
    }

    /// Run the probe calls of this kernel on `record` and on the kernel; the
    /// callee agrees when every result byte matches and its inputs stay.
    fn admit(
        self,
        reference: &mut CpuReference,
        record: u32,
    ) -> Result<usize, String> {
        match self {
            Self::Sha256 => {
                let widest = SHA256_PROBES.iter().copied().max().unwrap_or(0);
                let state_at = reference.allocate(32, 8)?;
                let blocks_at = reference.allocate(64 * widest.max(1), 8)?;
                let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
                let mut next = move || {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    seed
                };
                for count in SHA256_PROBES {
                    let mut state: [u32; 8] =
                        core::array::from_fn(|_| next().low_half());
                    let blocks = (0..64 * count)
                        .map(|_| next().to_le_bytes()[0])
                        .collect::<Vec<_>>();
                    let state_bytes = state
                        .iter()
                        .flat_map(|word| word.to_le_bytes())
                        .collect::<Vec<_>>();
                    reference.write(state_at, &state_bytes)?;
                    reference.write(blocks_at, &blocks)?;
                    reference.call_with(
                        record,
                        &[state_at, blocks_at, count.to_u64()],
                    )?;
                    let after = reference.read(state_at, 32)?;
                    if reference.read(blocks_at, blocks.len())? != blocks {
                        return Err(alloc::format!(
                            "the probe of {count} blocks writes its blocks"
                        ));
                    }
                    // SAFETY: the block type `compress256` names holds
                    // `[u8; 64]` with alignment 1.
                    sha2::compress256(&mut state, unsafe {
                        core::slice::from_raw_parts(
                            blocks.as_ptr().cast(),
                            count,
                        )
                    });
                    if after
                        != state
                            .iter()
                            .flat_map(|word| word.to_le_bytes())
                            .collect::<Vec<_>>()
                    {
                        return Err(alloc::format!(
                            "the probe of {count} blocks answers another state"
                        ));
                    }
                }
                Ok(SHA256_PROBES.len())
            }
            Self::Q6Scan => q6::admit(reference, record, q6_scan),
        }
    }
}

/// One host-hinted callee: its admission state and the guest word mask.
struct NativeContext {
    /// [`PENDING`], [`STOPPED`] or one plus the index of the agreeing kernel
    /// in [`Kernel::ALL`].
    kernel: AtomicU8,
    /// Mask of one guest word: guest addresses and sizes of a 32-bit image
    /// fill the low half of their registers.
    mask: u64,
}

/// The kernel bindings of one image.
pub(crate) struct NativeModule {
    _contexts: Vec<Arc<NativeContext>>,
    bindings: Vec<OffloadBinding>,
}

impl NativeModule {
    pub fn bindings(&self) -> &[OffloadBinding] {
        &self.bindings
    }
}

/// Every direct call site whose placement hint names `architecture`, as
/// (caller record, call PC, callee record) in that order.
fn hinted_calls(
    image: &polytime::core::ir::Image,
    architecture: Architecture,
) -> Result<BTreeSet<(u32, u32, u32)>, String> {
    let program = image.program();
    let mut hinted = BTreeSet::new();
    for record in program.records() {
        let function = program.function_by_record(record).ok_or_else(|| {
            alloc::format!("PolyASM record {record} is absent")
        })?;
        for index in 0..function.count {
            let step = function
                .first
                .checked_add(index)
                .and_then(|at| program.at(at))
                .ok_or_else(|| {
                    alloc::format!(
                        "PolyASM record {record} instruction {index} is absent"
                    )
                })?;
            if step.requested.architecture() != Some(architecture)
                || !matches!(
                    step.opcode,
                    Opcode::Call
                        | Opcode::Call1
                        | Opcode::Call2
                        | Opcode::Call3
                        | Opcode::Call4
                )
            {
                continue;
            }
            let callee_record =
                program.callee(Site { record, index }).ok_or_else(|| {
                    alloc::format!(
                        "PolyASM call {record}:{} has no callee",
                        step.pc
                    )
                })?;
            hinted.insert((record, step.pc, callee_record));
        }
    }
    Ok(hinted)
}

/// Bind the host-hinted call sites of one image and start the admission of
/// their callees; an image whose calls carry host hints answers a module.
pub(crate) fn open(
    bytes: &[u8],
    image: &polytime::core::ir::Image,
) -> Option<NativeModule> {
    let hinted = hinted_calls(image, Architecture::Host)
        .inspect_err(|error| {
            ::wasm_direct_core::tracing::warn!("Polytime host hints: {error}");
        })
        .ok()?;
    let mask = match image.pointer_width() {
        PointerWidth::Bits32 => u64::from(u32::MAX),
        PointerWidth::Bits64 => u64::MAX,
    };
    let mut contexts = Vec::new();
    let mut callees = Vec::new();
    let mut bindings = Vec::new();
    let roots = hinted
        .iter()
        .map(|&(_, _, callee_record)| callee_record)
        .collect::<BTreeSet<_>>();
    for record in roots {
        let context = Arc::new(NativeContext {
            kernel: AtomicU8::new(PENDING),
            mask,
        });
        for &(caller_record, call_pc, callee_record) in hinted
            .iter()
            .filter(|&&(_, _, callee_record)| callee_record == record)
        {
            // The linear call protocol hands every argument register the
            // callee reads to the entry.
            bindings.push(OffloadBinding {
                caller_record,
                call_pc,
                callee_record,
                entry: self::entry_word(),
                context: Arc::as_ptr(&context).expose_provenance().to_u64(),
                host_access_entry: 0,
                host_access_pages: 0,
                host_access_base: 0,
                host_access_page_count: 0,
                linear: true,
            });
        }
        callees.push((
            record,
            polyasm_format::ir::Program::record_name(image, record).to_owned(),
            context.clone(),
        ));
        contexts.push(context);
    }
    if bindings.is_empty() {
        return None;
    }
    let bytes = bytes.to_vec();
    if let Err(error) = std::thread::Builder::new()
        .name("polytime-host-admission".into())
        .spawn(move || admit(&bytes, &callees))
    {
        ::wasm_direct_core::tracing::warn!(
            "Polytime host admission thread: {error}; host-hinted calls run \
             their bodies"
        );
    }
    Some(NativeModule {
        _contexts: contexts,
        bindings,
    })
}

/// Hold every callee against the kernels on the interpreter and publish the
/// first kernel that agrees.
fn admit(bytes: &[u8], callees: &[(u32, String, Arc<NativeContext>)]) {
    let started = std::time::Instant::now();
    let mut reference = match CpuReference::open(bytes) {
        Ok(reference) => reference,
        Err(error) => {
            ::wasm_direct_core::tracing::warn!(
                "Polytime host admission: {error}; host-hinted calls run their \
                 bodies"
            );
            for (_, _, context) in callees {
                context.kernel.store(STOPPED, Ordering::Release);
            }
            return;
        }
    };
    for (record, name, context) in callees {
        let mut reasons = vec![];
        // A kernel whose words outnumber the register file a bound call
        // hands over stands for no callee.
        let agreed = Kernel::ALL
            .iter()
            .enumerate()
            .filter(|(_, kernel)| kernel.words() <= HOST_CALL_WIDTH)
            .find_map(|(index, &kernel)| {
                match kernel.admit(&mut reference, *record) {
                    Ok(probes) => Some((index, kernel, probes)),
                    Err(reason) => {
                        reasons.push((kernel, reason));
                        None
                    }
                }
            });
        match agreed {
            Some((index, kernel, probes)) => {
                context.kernel.store(
                    u8::try_from(index + 1).unwrap_or(STOPPED),
                    Ordering::Release,
                );
                ::wasm_direct_core::tracing::info!(
                    "Polytime host-hinted callee {record} ({name}) agrees with \
                     the native {kernel:?} kernel on {probes} interpreter \
                     probes after {:.3} s and runs it",
                    started.elapsed().as_secs_f64()
                );
            }
            None => {
                context.kernel.store(STOPPED, Ordering::Release);
                ::wasm_direct_core::tracing::info!(
                    "Polytime host-hinted callee {record} ({name}) keeps its \
                     body: {reasons:?}"
                );
            }
        }
    }
}

/// The address of [`native_call`], as the word a binding hands the emitted
/// image.
#[expect(
    clippy::as_conversions,
    reason = "a function item reaches its entry address through a pointer \
              cast alone"
)]
fn entry_word() -> u64 {
    (native_call as *const ()).addr().to_u64()
}

/// The entry a bound call site enters in place of its callee: the register
/// file, the guest memory base, the callee context and, under the linear
/// protocol, the guest stack pointer.
unsafe extern "C" fn native_call(
    file: *mut u64,
    memory: *mut u8,
    context: *const NativeContext,
    _stack: u64,
) -> u64 {
    let options = crate::global::machine_options();
    if file.is_null() || memory.is_null() || context.is_null() {
        return u64::from(options.status_trapped);
    }
    let Some(capacity) = crate::global::guest_memory_bytes() else {
        return u64::from(options.status_trapped);
    };
    // SAFETY: the context outlives the emitted image that enters it, and the
    // emitted call site enters with the register file and the guest memory
    // it runs on.
    match unsafe { (*context).serve(file, memory, capacity.to_u64()) } {
        None => polytime_machine_host::library::OFFLOAD_DECLINED,
        Some(Ok(())) => u64::from(options.status_returned),
        Some(Err(_)) => u64::from(options.status_trapped),
    }
}

impl NativeContext {
    /// The kernel the admission published.
    fn kernel(&self) -> Option<Kernel> {
        let admitted = self.kernel.load(Ordering::Acquire);
        admitted
            .checked_sub(1)
            .and_then(|index| Kernel::ALL.get(usize::from(index)))
            .copied()
    }

    /// The argument words of one call, masked to the guest width.
    ///
    /// # Safety
    /// `file` holds every argument register of the call.
    unsafe fn words(
        &self,
        kernel: Kernel,
        file: *const u64,
    ) -> [u64; HOST_CALL_WIDTH] {
        let mut words = [0u64; HOST_CALL_WIDTH];
        for (index, word) in words.iter_mut().enumerate().take(kernel.words()) {
            *word = unsafe { *file.add(index) } & self.mask;
        }
        words
    }

    /// Serve one call with the admitted kernel: `None` while no kernel
    /// agrees with the callee.
    ///
    /// # Safety
    /// `file` holds every argument register and `memory` maps `capacity`
    /// guest bytes for the duration of the call.
    unsafe fn serve(
        &self,
        file: *const u64,
        memory: *mut u8,
        capacity: u64,
    ) -> Option<Result<(), &'static str>> {
        let kernel = self.kernel()?;
        let words = unsafe { self.words(kernel, file) };
        Some(unsafe { kernel.run(&words, memory, capacity) }.inspect_err(
            |reason| {
                ::wasm_direct_core::tracing::info!(
                    "Polytime native {kernel:?} call: {reason}"
                );
            },
        ))
    }
}
