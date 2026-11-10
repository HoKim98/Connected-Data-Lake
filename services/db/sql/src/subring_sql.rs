use alloc::{borrow::Cow, format, rc::Rc, vec::Vec};
use core::any::Any;

use portable_atomic::{AtomicU64, Ordering};
use serde::{Deserialize, Serialize};
use wasm_direct_core::primitive::{Primitive, ShortPrimitive, U64Primitive};

pub(crate) use crate::consts::subring_sql::{
    ATTACHED, CLOSED, ENDPOINT_COUNT, ENDPOINT_ORDER, ENDPOINT_TABLE,
    ENDPOINT_WORDS, FILE_COUNT, FILE_TABLE, FILE_WORDS, MAGIC, MAX_ENDPOINTS,
    MAX_SPACES, PREFIX, READY, RESPONSE_ACK, RESPONSE_MORE, SIGNAL_MODE,
    SIGNAL_OFFER, SIGNAL_WORDS, SPACE_COUNT, SPACE_TABLE, SPACE_WORDS, SQL,
    STATE, STOP,
};
#[cfg(all(feature = "subring-native", target_os = "linux"))]
pub(crate) use crate::consts::subring_sql::{BELL, SIGNAL_ACK, SIGNAL_STATE};
#[cfg(all(feature = "subring-polytime", target_os = "linux"))]
pub(crate) use crate::consts::subring_sql::{
    SIGNAL_CALLS, SIGNAL_HOLDS, SIGNAL_PUBLISHED,
};
use crate::{Engine, SqlError, StatementResult, Value, query::RingContext};

pub(crate) fn signal_base(files: usize) -> usize {
    FILE_TABLE + files * FILE_WORDS
}
pub(crate) fn control_extent(files: usize) -> Option<usize> {
    FILE_TABLE
        .checked_add(files.checked_mul(FILE_WORDS)?)?
        .checked_add(SIGNAL_WORDS)?
        .checked_mul(core::mem::size_of::<AtomicU64>())?
        .checked_add(PREFIX - 1)
        .map(|bytes| bytes / PREFIX * PREFIX)
}

pub(crate) unsafe fn control_word<'a>(
    base: *mut u8,
    index: usize,
) -> &'a AtomicU64 {
    unsafe {
        crate::subring_carrier::word(
            base,
            index * core::mem::size_of::<AtomicU64>(),
        )
    }
}

/// The caller retains the published mapping throughout every arena use.
pub(crate) unsafe fn attach_spaces(
    base: *mut u8,
    length: usize,
    capacity: usize,
    owner: Rc<dyn Any>,
) -> Result<Vec<(crate::subring::Arena, usize)>, crate::subring::RingError> {
    use crate::subring::{Arena, RingError};
    let field =
        |index| unsafe { control_word(base, index) }.load(Ordering::Relaxed);
    if capacity > u32::MAX.to_usize() {
        return Err(RingError::Geometry);
    }
    let files =
        usize::try_from(field(FILE_COUNT)).map_err(|_| RingError::Geometry)?;
    let control = control_extent(files)
        .filter(|control| *control < length)
        .ok_or(RingError::Geometry)?;
    if field(3) != control.to_u64() {
        return Err(RingError::Geometry);
    }
    let count =
        usize::try_from(field(SPACE_COUNT)).map_err(|_| RingError::Geometry)?;
    if count == 0 {
        if field(4) != (length - control).to_u64() {
            return Err(RingError::Geometry);
        }
        let arena = unsafe {
            Arena::attach_region(
                field(2),
                base.add(control).cast(),
                length - control,
                capacity,
                usize::try_from(field(6)).map_err(|_| RingError::Geometry)?,
                owner,
            )
        }?;
        return Ok(alloc::vec![(arena, capacity)]);
    }
    if count > MAX_SPACES || count > capacity {
        return Err(RingError::Geometry);
    }
    let mut spaces = Vec::with_capacity(count);
    let mut end = control;
    let mut slots_total = 0usize;
    for index in 0..count {
        let row = SPACE_TABLE + index * SPACE_WORDS;
        let id = field(row);
        let offset =
            usize::try_from(field(row + 1)).map_err(|_| RingError::Geometry)?;
        let extent =
            usize::try_from(field(row + 2)).map_err(|_| RingError::Geometry)?;
        let reservations =
            usize::try_from(field(row + 3)).map_err(|_| RingError::Geometry)?;
        let slots =
            usize::try_from(field(row + 4)).map_err(|_| RingError::Geometry)?;
        if id != index.to_u64() + 1
            || offset < end
            || offset % PREFIX != 0
            || extent % PREFIX != 0
            || extent < PREFIX
            || slots == 0
            || !reservations.is_power_of_two()
        {
            return Err(RingError::Geometry);
        }
        end = offset
            .checked_add(extent)
            .filter(|end| *end <= length)
            .ok_or(RingError::Geometry)?;
        slots_total =
            slots_total.checked_add(slots).ok_or(RingError::Geometry)?;
        if index == 0
            && (field(2) != id
                || field(3) != offset.to_u64()
                || field(4) != extent.to_u64())
        {
            return Err(RingError::Geometry);
        }
        let arena = unsafe {
            Arena::attach_region(
                id,
                base.add(offset).cast(),
                extent,
                capacity,
                reservations,
                owner.clone(),
            )
        }?;
        spaces.push((arena, slots));
    }
    if slots_total != capacity {
        return Err(RingError::Geometry);
    }
    Ok(spaces)
}

pub(crate) unsafe fn attach_endpoints(
    base: *mut u8,
    spaces: usize,
) -> Result<Vec<crate::subring_device::Endpoint>, crate::subring::RingError> {
    use crate::{
        subring::RingError,
        subring_device::{DEVICE, Endpoint},
    };
    let field =
        |index| unsafe { control_word(base, index) }.load(Ordering::Relaxed);
    let count = usize::try_from(field(ENDPOINT_COUNT))
        .map_err(|_| RingError::Geometry)?;
    if count == 0 || count > MAX_ENDPOINTS || spaces == 0 || spaces > MAX_SPACES
    {
        return Err(RingError::Geometry);
    }
    let mask = (1u64 << spaces) - 1;
    let mut endpoints = Vec::with_capacity(count);
    for index in 0..count {
        let row = ENDPOINT_TABLE + index * ENDPOINT_WORDS;
        let device = field(row);
        let arenas = field(row + 1);
        let preferred =
            usize::try_from(field(row + 2)).map_err(|_| RingError::Geometry)?;
        if device != DEVICE + index.to_u64()
            || arenas == 0
            || arenas & !mask != 0
            || preferred >= spaces
            || arenas & (1u64 << preferred) == 0
        {
            return Err(RingError::Geometry);
        }
        let packed = field(ENDPOINT_ORDER + index);
        let mut order = Vec::with_capacity(arenas.count_ones().to_usize());
        let mut visited = 0u64;
        for rank in 0..arenas.count_ones().to_usize() {
            let arena = ((packed >> (rank * 4)) & 15).to_usize_or_max();
            if arena >= spaces
                || arenas & (1u64 << arena) == 0
                || visited & (1u64 << arena) != 0
            {
                return Err(RingError::Geometry);
            }
            visited |= 1u64 << arena;
            order.push(arena);
        }
        if visited != arenas || order[0] != preferred {
            return Err(RingError::Geometry);
        }
        endpoints.push(Endpoint { device, order });
    }
    Ok(endpoints)
}

pub(crate) unsafe fn publish_pools(
    base: *mut u8,
    comparison: &crate::subring_device::ComparisonDevice,
) {
    for (index, value) in comparison.stats().into_iter().enumerate() {
        unsafe {
            control_word(base, crate::subring_device::POOL_STATS + index)
        }
        .store(value, Ordering::Release);
    }
    for (space, stats) in comparison.space_stats().into_iter().enumerate() {
        for (index, value) in stats.into_iter().enumerate() {
            unsafe {
                control_word(
                    base,
                    SPACE_TABLE + space * SPACE_WORDS + 9 + index,
                )
            }
            .store(value, Ordering::Release);
        }
    }
}

pub(crate) unsafe fn attach_files(
    base: *mut u8,
    length: usize,
    spaces: usize,
) -> Result<Vec<crate::subring_device::FileEndpoint>, crate::subring::RingError>
{
    use crate::{
        subring::RingError,
        subring_device::{FILE_DEVICE, FileEndpoint},
    };
    let field =
        |index| unsafe { control_word(base, index) }.load(Ordering::Relaxed);
    let count =
        usize::try_from(field(FILE_COUNT)).map_err(|_| RingError::Geometry)?;
    let control = control_extent(count)
        .filter(|control| *control < length)
        .ok_or(RingError::Geometry)?;
    if field(3) != control.to_u64() || spaces == 0 || spaces > MAX_SPACES {
        return Err(RingError::Geometry);
    }
    let mut files = Vec::with_capacity(count);
    for index in 0..count {
        let row = FILE_TABLE + index * FILE_WORDS;
        let device = field(row);
        let mask = field(row + 1);
        let packed = field(row + 2);
        if device != FILE_DEVICE + index.to_u64()
            || mask == 0
            || mask >> spaces != 0
        {
            return Err(RingError::Geometry);
        }
        let mut order = Vec::with_capacity(mask.count_ones().to_usize());
        let mut visited = 0u64;
        for rank in 0..mask.count_ones().to_usize() {
            let arena = ((packed >> (rank * 4)) & 15).to_usize_or_max();
            if arena >= spaces
                || mask & (1u64 << arena) == 0
                || visited & (1u64 << arena) != 0
            {
                return Err(RingError::Geometry);
            }
            visited |= 1u64 << arena;
            order.push(arena);
        }
        if visited != mask {
            return Err(RingError::Geometry);
        }
        let mut name = Vec::with_capacity(32);
        for part in 0..4 {
            name.extend_from_slice(&field(row + 4 + part).to_le_bytes());
        }
        let end = name
            .iter()
            .position(|byte| *byte == 0)
            .ok_or(RingError::Format)?;
        if end == 0 {
            return Err(RingError::Format);
        }
        name.truncate(end);
        files.push(FileEndpoint {
            device,
            name: alloc::string::String::from_utf8(name)
                .map_err(|_| RingError::Format)?,
            length: field(row + 3),
            order,
        });
    }
    Ok(files)
}

#[derive(Deserialize)]
struct Request<'a> {
    #[serde(borrow)]
    sql: Cow<'a, str>,
    #[serde(default)]
    parameters: Vec<Value>,
    #[serde(default)]
    profile: bool,
    #[serde(default)]
    native_consumer_fusion: bool,
    #[serde(default)]
    native_submission_span: usize,
    #[serde(default)]
    native_index_specialization: Option<bool>,
    #[serde(default)]
    native_predicates: Option<bool>,
}

#[derive(Serialize)]
pub(crate) struct Response {
    results: Vec<StatementResult>,
    error: Option<SqlError>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_execution: Option<crate::subring_device::Execution>,
}

pub(crate) fn response_fragment(
    arena: &crate::subring::Arena,
    bytes: &[u8],
    request: crate::subring::Entry,
    ordinal: u64,
) -> core::result::Result<
    (crate::subring::Entry, usize),
    crate::subring::RingError,
> {
    let mut output = arena.allocate()?;
    let count = bytes.len().min(output.capacity());
    output.append(&bytes[..count])?;
    let output = output.freeze();
    let (index, length) = unsafe { output.handoff() }?;
    let more = if count < bytes.len() {
        RESPONSE_MORE
    } else {
        0
    };
    Ok((
        crate::subring::Entry {
            arguments: [index, length, more, ordinal],
            ..request
        },
        count,
    ))
}

pub(crate) fn execute(
    engine: &mut Engine,
    rings: &RingContext<'_>,
    bytes: &[u8],
) -> Response {
    let mut device_execution = None;
    let result = match serde_json::from_slice::<Request<'_>>(bytes) {
        Ok(request) => {
            if let Some(device) = rings.comparison {
                device.begin_execution(
                    request.profile,
                    request.native_consumer_fusion,
                    request.native_submission_span,
                    request.native_index_specialization.unwrap_or(true),
                    request.native_predicates.unwrap_or(true),
                );
            }
            let result = engine.execute_with_rings(
                &request.sql,
                &request.parameters,
                rings,
            );
            if let Some(device) = rings.comparison {
                device_execution = device.end_execution();
            }
            result
        }
        Err(error) => {
            Err(SqlError::new("22023", format!("SQL request: {error}")))
        }
    };
    match result {
        Ok(results) => Response {
            results,
            error: None,
            device_execution,
        },
        Err(error) => Response {
            results: Vec::new(),
            error: Some(error),
            device_execution,
        },
    }
}

#[cfg(feature = "guest")]
mod guest {
    use core::ptr;

    use portable_atomic::Ordering;
    use wasm_direct_core::{
        error::{bail, error},
        export,
        future::yield_now,
        result::Result,
    };

    use crate::{
        subring::{SubRing, Transfer},
        subring_device::{self as accelerator, ComparisonDevice},
    };

    use super::*;

    /// Executes SQL directly from a host-mapped arena in this guest's memory.
    /// The caller retains this exclusively allocated window through completion.
    #[export(namespace = "db", name = "subring")]
    pub async fn subring(region: u64, length: u64) -> Result<()> {
        let address = usize::try_from(region)
            .map_err(|_| error!(InvalidInput, "SQL arena address"))?;
        let length = usize::try_from(length)
            .map_err(|_| error!(InvalidInput, "SQL arena extent"))?;
        if address == 0
            || address % PREFIX != 0
            || length < PREFIX
            || length % PREFIX != 0
            || address.checked_add(length).is_none()
        {
            bail!(InvalidInput, "SQL arena requires an aligned guest extent");
        }
        // The host allocated and mapped this range in this work's memory.
        let base = ptr::with_exposed_provenance_mut::<u8>(address);
        let field = |index| unsafe { control_word(base, index) };
        while field(STATE).load(Ordering::Acquire) != READY {
            yield_now().await;
        }
        if field(0).load(Ordering::Relaxed) != MAGIC {
            bail!(InvalidData, "SQL arena requires matching geometry");
        }
        let capacity = usize::try_from(field(5).load(Ordering::Relaxed))
            .map_err(|_| error!(InvalidData, "SQL ring capacity"))?;
        let files = usize::try_from(field(FILE_COUNT).load(Ordering::Relaxed))
            .map_err(|_| error!(InvalidData, "SQL signal directory"))?;
        if control_extent(files)
            .filter(|extent| *extent < length)
            .is_none()
        {
            bail!(InvalidData, "SQL signal directory extent");
        }
        let signal = signal_base(files);
        let signal_enabled = matches!(
            field(signal + SIGNAL_MODE).load(Ordering::Acquire),
            1 | 2
        );
        let spaces =
            unsafe { attach_spaces(base, length, capacity, Rc::new(())) }
                .map_err(|_| {
                    error!(InvalidData, "SQL memory space attachment")
                })?;
        let arena = spaces[0].0.clone();
        let ring = unsafe {
            SubRing::attach(
                &arena,
                Transfer {
                    arena: arena.id(),
                    ring: field(7).load(Ordering::Relaxed),
                    index: field(9).load(Ordering::Relaxed),
                    offset: field(10).load(Ordering::Relaxed),
                    length: field(11).load(Ordering::Relaxed),
                },
            )
        }
        .map_err(|_| error!(InvalidData, "SQL ring attachment"))?;
        let comparison = if field(accelerator::KIND).load(Ordering::Relaxed)
            == 1
        {
            let device = unsafe {
                SubRing::attach(
                    &arena,
                    Transfer {
                        arena: arena.id(),
                        ring: field(accelerator::RING).load(Ordering::Relaxed),
                        index: field(accelerator::INDEX)
                            .load(Ordering::Relaxed),
                        offset: field(accelerator::OFFSET)
                            .load(Ordering::Relaxed),
                        length: field(accelerator::LENGTH)
                            .load(Ordering::Relaxed),
                    },
                )
            }
            .map_err(|_| {
                error!(InvalidData, "Native device ring attachment")
            })?;
            let endpoints = unsafe { attach_endpoints(base, spaces.len()) }
                .map_err(|_| {
                    error!(InvalidData, "Native device endpoint attachment")
                })?;
            let files = unsafe { attach_files(base, length, spaces.len()) }
                .map_err(|_| {
                    error!(InvalidData, "Storage endpoint attachment")
                })?;
            Some(ComparisonDevice::new(
                spaces.clone(),
                endpoints,
                files,
                device,
            ))
        } else {
            None
        };
        field(STATE).store(ATTACHED, Ordering::Release);
        let mut engine = Engine::default();
        loop {
            let Some(entry) = ring.take_submission() else {
                yield_now().await;
                continue;
            };
            if entry.device != 1 {
                bail!(InvalidData, "SQL endpoint requires device identity 1");
            }
            if entry.command == STOP {
                break;
            }
            if entry.command != SQL {
                bail!(
                    InvalidData,
                    "SQL endpoint requires a registered command"
                );
            }
            let input = unsafe {
                arena.attach_payload(entry.arguments[0], entry.arguments[1])
            }
            .map_err(|_| error!(InvalidData, "SQL request payload"))?;
            let response = execute(
                &mut engine,
                &RingContext {
                    arena: &spaces[spaces.len() - 1].0,
                    ring: entry.request,
                    capacity,
                    comparison: comparison.as_ref(),
                },
                input.bytes(),
            );
            if let Some(comparison) = &comparison {
                comparison.release_idle();
                unsafe {
                    publish_pools(base, comparison);
                }
            }
            let encoded = serde_json::to_vec(&response)?;
            drop(input);
            let mut offset = 0;
            let mut ordinal = 0;
            loop {
                let (completion, count) = response_fragment(
                    &arena,
                    &encoded[offset..],
                    entry,
                    ordinal,
                )
                .map_err(|_| error!(OutOfMemory, "SQL response reservation"))?;
                ring.complete(completion).map_err(|_| {
                    error!(OutOfMemory, "SQL completion credit")
                })?;
                if signal_enabled {
                    field(signal + SIGNAL_OFFER)
                        .fetch_add(1, Ordering::Release);
                }
                offset += count;
                if completion.arguments[2] == 0 {
                    break;
                }
                let acknowledgement = loop {
                    if let Some(acknowledgement) = ring.take_submission() {
                        break acknowledgement;
                    }
                    yield_now().await;
                };
                if acknowledgement.request != entry.request
                    || acknowledgement.device != entry.device
                    || acknowledgement.command != RESPONSE_ACK
                    || acknowledgement.arguments[0] != ordinal
                {
                    bail!(
                        InvalidData,
                        "SQL response acknowledgement requires its request and fragment identities"
                    );
                }
                ordinal += 1;
            }
            field(12).fetch_add(1, Ordering::Release);
            yield_now().await;
        }
        drop(comparison);
        drop(ring);
        drop(arena);
        drop(spaces);
        field(STATE).store(CLOSED, Ordering::Release);
        Ok(())
    }
}
