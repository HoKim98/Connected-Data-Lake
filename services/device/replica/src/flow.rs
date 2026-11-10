pub const LANES: usize = 8;
pub const CHUNK: u64 = 1 << 20;
const NETWORK: u32 = 10_000;

#[derive(Clone, Copy)]
pub struct Extent {
    pub file: u32,
    pub offset: u64,
    pub logical: u32,
    pub padded: u32,
}

pub trait Extents {
    fn len(&self) -> usize;
    fn at(&self, index: usize) -> Extent;
}

impl Extents for Vec<Extent> {
    fn len(&self) -> usize {
        self.len()
    }

    fn at(&self, index: usize) -> Extent {
        self[index]
    }
}

#[derive(Clone, Copy)]
pub struct Completion {
    pub request: u64,
    pub status: i32,
    pub bytes: u64,
    pub allocation: u64,
    pub address: usize,
}

pub trait Receipt {
    fn completion(&self) -> Completion;
    fn length(&self) -> usize;
    fn word(&self, offset: usize) -> u64;
    fn put_word(&mut self, offset: usize, value: u64);
    fn clear(&mut self, start: usize, end: usize);
}

pub trait Image {
    fn generation(&self) -> u64;
    fn whole(&self) -> bool {
        false
    }
    fn chained(&self) -> bool {
        false
    }
    fn state(&self, _input: [u64; 96]) -> Result<[u64; 96], i32> {
        Err(95)
    }
    fn states(
        &self,
        words: &mut [[u64; 96]],
        carried: usize,
    ) -> Result<(), i32> {
        if carried > 96 {
            return Err(22);
        }
        for row in 0..words.len() {
            if row > 0 {
                let (prior, pending) = words.split_at_mut(row);
                pending[0][..carried]
                    .copy_from_slice(&prior[row - 1][..carried]);
            }
            words[row] = self.state(words[row])?;
        }
        Ok(())
    }
    fn step(&self, input: [u64; 5]) -> Result<u64, i32>;
    fn steps(&self, rows: &mut [[u64; 6]]) -> Result<(), i32> {
        for row in rows {
            row[5] = self.step(row[..5].try_into().unwrap())?;
        }
        Ok(())
    }
}

pub trait Port<R> {
    fn forward(
        &mut self,
        owner: R,
        command: [u32; 16],
        request: u64,
    ) -> Result<(), (i32, R)>;
    fn record(
        &mut self,
        owner: &R,
        offset: usize,
        bytes: usize,
    ) -> Result<(), i32>;
    fn event(&mut self, kind: &'static str, amount: u64) -> Result<(), i32>;
}

struct Lane<R> {
    extent: usize,
    offset: u32,
    allocation: u64,
    address: usize,
    phase: u64,
    pending: bool,
    in_flight: bool,
    held: Option<R>,
    held_ready: Option<u64>,
    reported_hold: bool,
    reported_pause: bool,
}

struct Prepared {
    input: [u64; 5],
    extent: Extent,
    offset: usize,
    next_extent: usize,
    completed_ticket: u64,
    held_ready: Option<u64>,
}

struct Batch {
    extents: [usize; LANES],
    in_flight: [bool; LANES],
    committed: usize,
}

impl Batch {
    fn prepare(
        &self,
        lane: usize,
        sending: bool,
        count: usize,
        input: &mut [u64; 5],
    ) {
        let phase = input[0] & 7;
        if !sending && phase == 3 {
            input[1] = (input[1] & !1)
                | u64::from(self.extents[lane] == self.committed);
        }
        if sending
            && phase == 5
            && self.extents[lane].saturating_add(LANES) < count
        {
            let next = self.extents[lane].saturating_add(LANES);
            let earliest = self.extents.iter().all(|extent| {
                let next_other = extent.saturating_add(LANES);
                next_other >= count || next_other >= next
            });
            let active =
                self.in_flight.iter().filter(|active| **active).count();
            input[1] = (input[1] & !(4 | (15 << 16)))
                | (u64::from(earliest) << 2)
                | ((active as u64) << 16);
        }
    }

    fn advance(
        &mut self,
        lane: usize,
        sending: bool,
        count: usize,
        input: [u64; 5],
    ) {
        let phase = input[0] & 7;
        if !sending && phase == 3 && self.extents[lane] == self.committed {
            self.committed += 1;
        }
        if phase == 5 {
            self.extents[lane] = self.extents[lane].saturating_add(LANES);
            self.in_flight[lane] = self.extents[lane] < count;
        }
    }
}

pub struct Flow<R, P, E> {
    image: P,
    extents: E,
    lanes: [Lane<R>; LANES],
    sending: bool,
    closed: bool,
    committed: usize,
    completed: usize,
    words: [u64; 24],
    limited: u64,
    whole: Option<crate::whole::Whole<R>>,
}

impl<R: Receipt, P: Image, E: Extents> Flow<R, P, E> {
    pub fn new(image: P, extents: E, sending: bool) -> Option<Self> {
        if extents.len() == 0
            || extents.len() >= u32::MAX as usize
            || image.generation() == 0
            || image.generation() > 0x7f_ffff
        {
            return None;
        }
        let whole = image.whole().then(|| {
            crate::whole::Whole::new(extents.len(), image.generation(), sending)
        });
        Some(Self {
            image,
            extents,
            sending,
            closed: false,
            committed: 0,
            completed: 0,
            whole,
            words: [0; 24],
            limited: 0,
            lanes: std::array::from_fn(|extent| Lane {
                extent,
                offset: 0,
                allocation: 0,
                address: 0,
                phase: 0,
                pending: false,
                in_flight: false,
                held: None,
                held_ready: None,
                reported_hold: false,
                reported_pause: false,
            }),
        })
    }

    pub fn image(&self) -> &P {
        &self.image
    }

    pub fn count(&self) -> usize {
        self.extents.len()
    }

    pub fn completed(&self) -> usize {
        self.whole
            .as_ref()
            .map_or(self.completed, crate::whole::Whole::completed)
    }

    pub fn committed(&self) -> usize {
        self.whole
            .as_ref()
            .map_or(self.committed, crate::whole::Whole::committed)
    }

    pub fn words(&self) -> [u64; 24] {
        self.whole
            .as_ref()
            .map_or(self.words, crate::whole::Whole::words)
    }

    pub fn limited(&self) -> u64 {
        self.limited
    }

    pub fn reconsider(&mut self) {
        if let Some(whole) = self.whole.as_mut() {
            whole.reconsider();
        }
        for lane in &mut self.lanes {
            lane.held_ready = None;
        }
    }

    pub fn cancel(&mut self) {
        self.closed = true;
        if let Some(whole) = self.whole.as_mut() {
            whole.cancel(&self.image);
        }
    }

    pub fn take_retained(&mut self, lane: usize) -> Option<R> {
        if let Some(whole) = self.whole.as_mut() {
            return whole.take_retained(lane);
        }
        if self.closed {
            self.lanes.get_mut(lane)?.held.take()
        } else {
            None
        }
    }

    fn batch(&self) -> Batch {
        Batch {
            extents: std::array::from_fn(|lane| self.lanes[lane].extent),
            in_flight: std::array::from_fn(|lane| self.lanes[lane].in_flight),
            committed: self.committed,
        }
    }

    fn fail<T>(&mut self, code: i32, owner: R) -> Result<T, (i32, R)> {
        self.closed = true;
        Err((code, owner))
    }

    fn ticket(&self, lane: usize) -> u64 {
        (self.image.generation() << 32) | (self.lanes[lane].extent as u64 + 1)
    }

    fn issue(
        &mut self,
        lane: usize,
        phase: u64,
        owner: R,
        port: &mut impl Port<R>,
    ) -> Result<bool, (i32, R)> {
        let cursor = &self.lanes[lane];
        let extent = self.extents.at(cursor.extent);
        if extent.logical == 0
            || extent.logical > extent.padded
            || u64::from(extent.padded) > CHUNK
            || extent.padded & 4095 != 0
            || extent.file == 0
            || extent.file >= NETWORK
            || cursor.offset as usize + extent.padded as usize > owner.length()
        {
            return self.fail(22, owner);
        }
        let disk = if self.sending { phase == 1 } else { phase == 3 };
        let mut command = [0; 16];
        command[0] = if self.sending {
            if phase == 3 { 1 } else { 2 }
        } else if phase == 1 {
            2
        } else {
            1
        };
        command[1] = if disk {
            extent.file
        } else {
            NETWORK + lane as u32
        };
        command[2] = cursor.offset;
        command[3] = if phase == 5 { 8 } else { extent.padded };
        if disk {
            command[10] = extent.offset as u32;
            command[11] = (extent.offset >> 32) as u32;
        }
        let request = (self.ticket(lane) << 6) | (phase << 3) | lane as u64;
        match port.forward(owner, command, request) {
            Ok(()) => {
                self.lanes[lane].phase = phase;
                self.lanes[lane].pending = true;
                Ok(true)
            }
            Err((code, owner)) => self.fail(code, owner),
        }
    }

    pub fn start(
        &mut self,
        lane: usize,
        owner: R,
        port: &mut impl Port<R>,
    ) -> Result<bool, (i32, R)> {
        if let Some(whole) = self.whole.as_mut() {
            return whole.start(lane, owner, &self.image, &self.extents, port);
        }
        if self.closed
            || lane >= LANES
            || lane >= self.extents.len()
            || self.lanes[lane].phase != 0
        {
            return self.fail(22, owner);
        }
        let receipt = owner.completion();
        let slot = &mut self.lanes[lane];
        slot.allocation = receipt.allocation;
        slot.address = receipt.address;
        slot.offset = ((4096 - (receipt.address & 4095)) & 4095) as u32;
        slot.in_flight = true;
        self.issue(lane, 1, owner, port)
    }

    pub fn complete(
        &mut self,
        owner: R,
        credit: usize,
        port: &mut impl Port<R>,
    ) -> Result<bool, (i32, R)> {
        if let Some(whole) = self.whole.as_mut() {
            return whole.complete_batch(
                &mut vec![owner],
                credit,
                &self.image,
                &self.extents,
                port,
            );
        }
        match self.arrive(&owner) {
            Ok(lane) => self.apply(lane, owner, credit, port, None),
            Err(code) => self.fail(code, owner),
        }
    }

    pub fn complete_batch(
        &mut self,
        owners: &mut Vec<R>,
        credit: usize,
        port: &mut impl Port<R>,
    ) -> Result<bool, (i32, R)> {
        if let Some(whole) = self.whole.as_mut() {
            return whole.complete_batch(
                owners,
                credit,
                &self.image,
                &self.extents,
                port,
            );
        }
        if owners.is_empty() {
            return Ok(false);
        }
        if owners.len() == 1 {
            return self.complete(owners.pop().unwrap(), credit, port);
        }
        if owners.len() > LANES {
            return self.fail(22, owners.remove(0));
        }
        if !self.sending {
            owners.sort_by_key(|owner| {
                let lane = (owner.completion().request & 7) as usize;
                self.lanes[lane].extent
            });
        }
        let mut lanes = [0; LANES];
        for (index, owner) in owners.iter().enumerate() {
            match self.arrive(owner) {
                Ok(lane) => lanes[index] = lane,
                Err(code) => return self.fail(code, owners.remove(index)),
            }
        }
        let mut rows = [[0_u64; 6]; LANES];
        let mut batch = self.batch();
        for (index, owner) in owners.iter().enumerate() {
            match self.prepare(lanes[index], owner, credit) {
                Ok(mut prepared) => {
                    batch.prepare(
                        lanes[index],
                        self.sending,
                        self.extents.len(),
                        &mut prepared.input,
                    );
                    rows[index][..5].copy_from_slice(&prepared.input);
                    // The batch predicts progress; apply independently forms
                    // the live input and accepts this row only on full
                    // agreement.
                    batch.advance(
                        lanes[index],
                        self.sending,
                        self.extents.len(),
                        prepared.input,
                    );
                }
                Err(code) => return self.fail(code, owners.remove(index)),
            }
        }
        if let Err(code) = self.image.steps(&mut rows[..owners.len()]) {
            return self.fail(code, owners.remove(0));
        }
        self.words[10] = self.words[10].saturating_add(owners.len() as u64);
        let mut moved = false;
        for (index, owner) in owners.drain(..).enumerate() {
            moved |= self.apply(
                lanes[index],
                owner,
                credit,
                port,
                Some(rows[index]),
            )?;
        }
        Ok(moved)
    }

    fn arrive(&mut self, owner: &R) -> Result<usize, i32> {
        let receipt = owner.completion();
        let lane = (receipt.request & 7) as usize;
        let phase = (receipt.request >> 3) & 7;
        if self.closed {
            return Err(125);
        }
        if !self.lanes[lane].pending || self.lanes[lane].phase != phase {
            return Err(22);
        }
        self.lanes[lane].pending = false;
        if phase == 5 {
            self.lanes[lane].in_flight = false;
        }
        Ok(lane)
    }

    pub fn resume(
        &mut self,
        credit: usize,
        port: &mut impl Port<R>,
    ) -> Result<bool, (i32, R)> {
        if let Some(whole) = self.whole.as_mut() {
            return whole.resume(credit, &self.image, &self.extents, port);
        }
        if self.closed || self.lanes.iter().all(|lane| lane.held.is_none()) {
            return Ok(false);
        }
        let mut order: [usize; LANES] = std::array::from_fn(|lane| lane);
        if !self.sending {
            order.sort_unstable_by_key(|lane| self.lanes[*lane].extent);
        }
        let mut rows = [[0u64; 6]; LANES];
        let mut lanes = [0; LANES];
        let mut count = 0;
        let mut batch = self.batch();
        for lane in order {
            let Some(owner) = self.lanes[lane].held.as_ref() else {
                continue;
            };
            let mut prepared = match self.prepare(lane, owner, credit) {
                Ok(prepared) => prepared,
                Err(code) => {
                    let owner = self.lanes[lane].held.take().unwrap();
                    return self.fail(code, owner);
                }
            };
            batch.prepare(
                lane,
                self.sending,
                self.extents.len(),
                &mut prepared.input,
            );
            if prepared.held_ready == Some(prepared.input[1]) {
                continue;
            }
            lanes[count] = lane;
            rows[count][..5].copy_from_slice(&prepared.input);
            batch.advance(
                lane,
                self.sending,
                self.extents.len(),
                prepared.input,
            );
            count += 1;
        }
        if count == 0 {
            return Ok(false);
        }
        if let Err(code) = self.image.steps(&mut rows[..count]) {
            let owner = self.lanes[lanes[0]].held.take().unwrap();
            return self.fail(code, owner);
        }
        self.words[10] = self.words[10].saturating_add(count as u64);
        for (index, lane) in lanes[..count].iter().copied().enumerate() {
            let owner = self.lanes[lane].held.take().unwrap();
            // apply forms the live input again before using this row, including
            // changes caused by an earlier commit or a sender's next request.
            self.apply(lane, owner, credit, port, Some(rows[index]))?;
        }
        Ok(true)
    }

    fn prepare(
        &self,
        lane: usize,
        owner: &R,
        credit: usize,
    ) -> Result<Prepared, i32> {
        let receipt = owner.completion();
        let cursor = &self.lanes[lane];
        let phase = cursor.phase;
        let held_ready = cursor.held_ready;
        if receipt.status != 0 {
            return Err(receipt.status.checked_abs().unwrap_or(5));
        }
        if receipt.allocation != cursor.allocation
            || receipt.address != cursor.address
            || credit > LANES
            || cursor.extent >= self.extents.len()
        {
            return Err(22);
        }
        let extent = self.extents.at(cursor.extent);
        let offset = cursor.offset as usize;
        if offset + extent.padded as usize > owner.length() || extent.padded < 8
        {
            return Err(22);
        }
        let expected = if phase == 5 {
            8
        } else if self.sending && phase == 1 {
            u64::from(extent.logical)
        } else {
            u64::from(extent.padded)
        };
        let completed_ticket = if self.sending && phase == 5 {
            owner.word(offset)
        } else {
            receipt.request >> 6
        };
        let ordered =
            phase != 3 || self.sending || cursor.extent == self.committed;
        let next_extent = cursor.extent.saturating_add(LANES);
        let gated =
            phase == 5 && self.sending && next_extent < self.extents.len();
        let (earliest, active) = if gated {
            let earliest = self.lanes.iter().all(|slot| {
                let next = slot.extent.saturating_add(LANES);
                next >= self.extents.len() || next >= next_extent
            });
            (
                earliest,
                self.lanes.iter().filter(|slot| slot.in_flight).count(),
            )
        } else {
            (false, 0)
        };
        let ready = u64::from(ordered)
            | (u64::from(gated) << 1)
            | (u64::from(earliest) << 2)
            | ((credit as u64) << 8)
            | ((active as u64) << 16)
            | (completed_ticket & 0xff00_0000_0000_0000);
        let ticket = self.ticket(lane);
        let state = (ticket << 8) | phase;
        Ok(Prepared {
            input: [
                state,
                ready,
                receipt.bytes,
                expected,
                completed_ticket << 8,
            ],
            extent,
            offset,
            next_extent,
            completed_ticket,
            held_ready,
        })
    }

    fn apply(
        &mut self,
        lane: usize,
        mut owner: R,
        credit: usize,
        port: &mut impl Port<R>,
        calculated: Option<[u64; 6]>,
    ) -> Result<bool, (i32, R)> {
        let prepared = match self.prepare(lane, &owner, credit) {
            Ok(prepared) => prepared,
            Err(code) => return self.fail(code, owner),
        };
        let Prepared {
            input,
            extent,
            offset,
            next_extent,
            completed_ticket,
            held_ready,
        } = prepared;
        let [state, ready, _, _, _] = input;
        let ticket = state >> 8;
        let phase = state & 7;
        let ordered = ready & 1 != 0;
        let gated = ready & 2 != 0;
        let earliest = ready & 4 != 0;
        let active = ((ready >> 16) & 15) as usize;
        let next = if held_ready == Some(ready) {
            state
        } else {
            let decision =
                if let Some(row) = calculated.filter(|row| row[..5] == input) {
                    Ok(row[5])
                } else {
                    self.words[10] = self.words[10].saturating_add(1);
                    self.image.step(input)
                };
            match decision {
                Ok(next) => next,
                Err(code) => return self.fail(code, owner),
            }
        };
        if next == state {
            if self.sending
                && phase == 5
                && credit == 0
                && !self.lanes[lane].reported_pause
            {
                if let Err(code) = port.event("paused", lane as u64) {
                    return self.fail(code, owner);
                }
                self.lanes[lane].reported_pause = true;
            }
            if !self.lanes[lane].reported_hold {
                self.words[11] = self.words[11].saturating_add(1);
            }
            if held_ready != Some(ready)
                && gated
                && self.image.generation() >= 2
                && ordered
                && earliest
                && active >= 4
                && active < credit
            {
                if self.limited == 0 {
                    if let Err(code) = port.event("policy_limited_input", ready)
                    {
                        return self.fail(code, owner);
                    }
                }
                self.limited = self.limited.saturating_add(1);
            }
            let slot = &mut self.lanes[lane];
            slot.reported_hold = true;
            slot.held_ready = Some(ready);
            slot.held = Some(owner);
            return Ok(false);
        }
        let next_phase = next & 7;
        if next >> 63 != 0
            || next & !7 != ticket << 8
            || !matches!((phase, next_phase), (1, 3) | (3, 5) | (5, 1))
        {
            return self.fail(22, owner);
        }
        if self.lanes[lane].reported_hold {
            self.words[12] = self.words[12].saturating_add(1);
            if self.lanes[lane].reported_pause {
                if let Err(code) = port.event("resumed", lane as u64) {
                    return self.fail(code, owner);
                }
                self.lanes[lane].reported_pause = false;
            }
        }
        self.lanes[lane].reported_hold = false;
        self.lanes[lane].held_ready = None;
        match next_phase {
            1 => {
                if self.sending && completed_ticket != ticket {
                    return self.fail(22, owner);
                }
                self.completed += 1;
                self.lanes[lane].extent = next_extent;
                if next_extent >= self.extents.len() {
                    self.lanes[lane].phase = 7;
                    return Ok(true);
                }
                self.lanes[lane].in_flight = true;
            }
            3 => {
                if self.sending && extent.logical < extent.padded {
                    owner.clear(
                        offset + extent.logical as usize,
                        offset + extent.padded as usize,
                    );
                }
            }
            5 => {
                if !self.sending {
                    if let Err(code) =
                        port.record(&owner, offset, extent.logical as usize)
                    {
                        return self.fail(code, owner);
                    }
                    self.committed += 1;
                    owner.put_word(offset, ticket);
                }
            }
            _ => unreachable!(),
        }
        self.issue(lane, next_phase, owner, port)
    }
}
