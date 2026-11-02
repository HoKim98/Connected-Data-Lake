use crate::flow::{Extents, Port, Receipt, LANES};

pub trait Image {
    fn generation(&self) -> u64;
    fn chained(&self) -> bool;
    fn state(&self, words: [u64; 96]) -> Result<[u64; 96], i32>;
    fn states(&self, words: &mut [[u64; 96]], carried: usize) -> Result<(), i32>;
}

impl<P: crate::flow::Image> Image for P {
    fn generation(&self) -> u64 { crate::flow::Image::generation(self) }
    fn chained(&self) -> bool { crate::flow::Image::chained(self) }
    fn state(&self, words: [u64; 96]) -> Result<[u64; 96], i32> { crate::flow::Image::state(self, words) }
    fn states(&self, words: &mut [[u64; 96]], carried: usize) -> Result<(), i32> {
        crate::flow::Image::states(self, words, carried)
    }
}

pub struct Whole<R> {
    state: [u64; 96],
    held: [Option<R>; LANES],
    previous: [Option<[u64; 96]>; LANES],
    totals: [u64; 24],
}

impl<R: Receipt> Whole<R> {
    pub fn new(count: usize, generation: u64, sending: bool) -> Self {
        let mut state = [0; 96];
        state[0] = u64::from(sending);
        state[1] = count as u64;
        state[2] = generation;
        state[3] = if sending { count.min(LANES) as u64 } else { 0 };
        for lane in 0..LANES { state[8 + lane * 6] = lane as u64; }
        Self { state, held: std::array::from_fn(|_| None), previous: [None; LANES], totals: [0; 24] }
    }

    pub fn completed(&self) -> usize { self.state[4] as usize }
    pub fn committed(&self) -> usize { self.state[3] as usize }
    pub fn words(&self) -> [u64; 24] { self.totals }
    pub fn reconsider(&mut self) { self.previous.fill(None); }
    pub fn cancel(&mut self, image: &impl Image) {
        let mut words = self.state;
        words[6] = 3;
        if let Ok(closed) = image.state(words) { self.state = closed; }
        self.state[7] = 1;
    }
    pub fn take_retained(&mut self, lane: usize) -> Option<R> {
        if self.state[7] == 1 { self.held.get_mut(lane)?.take() } else { None }
    }

    fn input(&self, lane: usize, event: u64, credit: usize, owner: &R,
        extents: &impl Extents) -> [u64; 96] {
        let mut words = self.state;
        let receipt = owner.completion();
        words[5] = credit as u64;
        words[6] = event;
        words[56] = lane as u64;
        words[57] = receipt.request;
        words[58] = receipt.status as u64;
        words[59] = receipt.bytes;
        words[60] = receipt.allocation;
        words[61] = receipt.address as u64;
        words[62] = owner.length() as u64;
        let offset = (4096 - (receipt.address & 4095)) & 4095;
        words[63] = if words[0] == 1 && receipt.request >> 3 & 7 == 5
            && offset.checked_add(8).is_some_and(|end| end <= owner.length()) {
            owner.word(offset)
        } else { receipt.request >> 6 };
        words[64..96].fill(0);
        if lane < LANES {
            for (at, ordinal) in [(64, words[8 + lane * 6]),
                (68, words[8 + lane * 6].saturating_add(LANES as u64))] {
                if ordinal < extents.len() as u64 {
                    let extent = extents.at(ordinal as usize);
                    words[at..at + 4].copy_from_slice(&[u64::from(extent.file), extent.offset,
                        u64::from(extent.logical), u64::from(extent.padded)]);
                }
            }
        }
        words
    }

    fn apply(&mut self, lane: usize, input: [u64; 96], owner: R,
        image: &impl Image, port: &mut impl Port<R>) -> Result<bool, (i32, R)> {
        let output = match image.state(input) {
            Ok(output) => output,
            Err(code) => { self.state[7] = 1; return Err((code, owner)); }
        };
        self.apply_output(lane, input, output, owner, port)
    }

    fn apply_output(&mut self, lane: usize, input: [u64; 96], output: [u64; 96], mut owner: R,
        port: &mut impl Port<R>) -> Result<bool, (i32, R)> {
        self.totals[10] += 1;
        self.state = output;
        if output[7] != 0 || output[73] != 0 {
            self.state[7] = 1;
            return Err((i32::try_from(output[73]).unwrap_or(5).max(1), owner));
        }
        if output[72] == 0 && output[84] == 0 {
            self.held[lane] = Some(owner);
            self.previous[lane] = Some(input);
            self.totals[11] += 1;
            return Ok(false);
        }
        self.previous[lane] = None;
        if output[80] < output[81] { owner.clear(output[80] as usize, output[81] as usize); }
        if output[82] != 0 {
            if let Err(code) = port.record(&owner, output[77] as usize, output[82] as usize) {
                self.state[7] = 1;
                return Err((code, owner));
            }
            owner.put_word(output[77] as usize, output[83]);
        }
        if output[84] != 0 { return Ok(true); }
        let mut command = [0; 16];
        command[0] = output[75] as u32;
        command[1] = output[76] as u32;
        command[2] = output[77] as u32;
        command[3] = output[78] as u32;
        command[10] = output[79] as u32;
        command[11] = (output[79] >> 32) as u32;
        match port.forward(owner, command, output[74]) {
            Ok(()) => Ok(true),
            Err((code, owner)) => { self.state[7] = 1; Err((code, owner)) }
        }
    }

    pub fn start(&mut self, lane: usize, owner: R, image: &impl Image,
        extents: &impl Extents, port: &mut impl Port<R>) -> Result<bool, (i32, R)> {
        let input = self.input(lane, 0, LANES, &owner, extents);
        self.apply(lane, input, owner, image, port)
    }

    pub fn complete_batch(&mut self, owners: &mut Vec<R>, credit: usize,
        image: &impl Image, extents: &impl Extents, port: &mut impl Port<R>)
        -> Result<bool, (i32, R)> {
        if self.state[0] == 0 {
            owners.sort_by_key(|owner| self.state[8 + (owner.completion().request as usize & 7) * 6]);
        }
        if !image.chained() {
            let mut moved = false;
            for owner in owners.drain(..) {
                let lane = owner.completion().request as usize & 7;
                let input = self.input(lane, 1, credit, &owner, extents);
                moved |= self.apply(lane, input, owner, image, port)?;
            }
            return Ok(moved);
        }
        if owners.is_empty() { return Ok(false); }
        if owners.len() > LANES {
            self.state[7] = 1;
            return Err((22, owners.remove(0)));
        }
        let mut inputs = [[0; 96]; LANES];
        let mut lanes = 0_u16;
        for (index, owner) in owners.iter().enumerate() {
            let lane = owner.completion().request as usize & 7;
            if lanes & (1 << lane) != 0 {
                self.state[7] = 1;
                return Err((22, owners.remove(0)));
            }
            lanes |= 1 << lane;
            inputs[index] = self.input(lane, 1, credit, owner, extents);
        }
        let mut outputs = inputs;
        if let Err(code) = image.states(&mut outputs[..owners.len()], 56) {
            self.state[7] = 1;
            return Err((code, owners.remove(0)));
        }
        let mut moved = false;
        for (index, owner) in owners.drain(..).enumerate() {
            let lane = owner.completion().request as usize & 7;
            if index > 0 { inputs[index][..56].copy_from_slice(&outputs[index - 1][..56]); }
            moved |= self.apply_output(lane, inputs[index], outputs[index], owner, port)?;
        }
        Ok(moved)
    }

    pub fn resume(&mut self, credit: usize, image: &impl Image, extents: &impl Extents,
        port: &mut impl Port<R>) -> Result<bool, (i32, R)> {
        let mut order: [usize; LANES] = std::array::from_fn(|lane| lane);
        order.sort_unstable_by_key(|lane| self.state[8 + lane * 6]);
        if image.chained() {
            let mut inputs = [[0; 96]; LANES];
            let mut lanes = [0; LANES];
            let mut count = 0;
            for lane in order {
                let Some(owner) = self.held[lane].as_ref() else { continue; };
                let input = self.input(lane, 2, credit, owner, extents);
                // Each selected lane observes the preceding lane's returned
                // state, so every held successor joins the ordered invocation.
                if count == 0 && self.previous[lane] == Some(input) { continue; }
                lanes[count] = lane;
                inputs[count] = input;
                count += 1;
            }
            if count == 0 { return Ok(false); }
            let mut outputs = inputs;
            if let Err(code) = image.states(&mut outputs[..count], 56) {
                self.state[7] = 1;
                return Err((code, self.held[lanes[0]].take().unwrap()));
            }
            let mut moved = false;
            for index in 0..count {
                let lane = lanes[index];
                if index > 0 { inputs[index][..56].copy_from_slice(&outputs[index - 1][..56]); }
                let owner = self.held[lane].take().unwrap();
                moved |= self.apply_output(lane, inputs[index], outputs[index], owner, port)?;
            }
            return Ok(moved);
        }
        let mut moved = false;
        for lane in order {
            let Some(owner) = self.held[lane].as_ref() else { continue; };
            let input = self.input(lane, 2, credit, owner, extents);
            if self.previous[lane] == Some(input) { continue; }
            let owner = self.held[lane].take().unwrap();
            moved |= self.apply(lane, input, owner, image, port)?;
        }
        Ok(moved)
    }
}
