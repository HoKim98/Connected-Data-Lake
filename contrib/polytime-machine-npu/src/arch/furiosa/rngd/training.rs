//! Gradient and parameter-update schedules for RNGD training tasks.
//!
//! A training step reaches the accelerator through two established paths. The
//! DPE tile carries every matrix product: a forward dense layer, a transposed
//! backward product, and an outer product summed over a batch axis. Each tile
//! seeds its FP32 accumulator from the value its destination holds, so partial
//! sums stay in device memory across tiles. The FP32 vector cluster carries
//! the elementwise work: activation derivatives, bias gradients, and every
//! parameter-update rule.
//!
//! [`Schedule`] places each value in its own 32-byte slot of one 64-KiB device
//! window, appends the kernel that produces it, and links the kernels into
//! task chunks. One upload publishes the initial values and the packed weight
//! tiles, the chunks execute in order, and one readback carries every result.
//!
//! The vector cluster reads its second operand as one FP32 word broadcast over
//! the four lanes of a packet, so [`Schedule::combine`] takes the first lane of
//! its right operand and applies it to all four lanes of its left operand.
//! Schedules that combine two computed values therefore hold one tensor element
//! per slot, and schedules that scale a four-element vector by a constant use
//! [`Schedule::unary`] and reach four elements in one command.
//!
//! [`Loss`] carries the loss value and the gradient with respect to the layer
//! output, [`RateSchedule`] evaluates a step size on the device across steps,
//! and [`global_norm_clip`] bounds a whole gradient list by its Euclidean
//! norm. Together with [`ActivationDerivative`] and [`Update`] these reach
//! every nonlinear mode the FP32 cluster encodes and every device-resident
//! binary combination [`Combine`] names.

#[cfg(feature = "std")]
mod lowering {
    use crate::{
        Error, Result,
        arch::furiosa::rngd::{
            dot,
            float::{self, Operation},
            model,
        },
    };

    /// Device address of the 64-KiB window this module owns.
    pub const WINDOW: u64 = 0xc010_9400_00;
    /// Bytes the value region occupies at the head of the window.
    pub const VALUE_BYTES: usize = 0x4000;
    /// Device address of the packed DPE weight region.
    pub const WEIGHT_BASE: u64 = WINDOW + 0x4000;
    /// Bytes the packed DPE weight region occupies.
    pub const WEIGHT_BYTES: usize = 0xc000;
    /// Bytes one value slot occupies.
    pub const SLOT_BYTES: usize = 32;
    /// FP32 lanes one slot carries through the vector cluster.
    pub const LANES: usize = 4;
    /// Value slots the window holds.
    pub const SLOTS: usize = VALUE_BYTES / SLOT_BYTES;
    /// Packed 8x16 weight tiles the window holds.
    pub const TILES: usize = WEIGHT_BYTES / dot::PACKED_WEIGHT_BYTES;
    /// Bytes one linked task chunk holds.
    pub const CHUNK_BYTES: usize = 256 * 1024;
    /// Inputs one DPE tile consumes.
    pub const TILE_INPUTS: usize = 16;

    /// One 32-byte value slot inside the training window.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Slot(usize);

    impl Slot {
        /// Byte offset of this slot inside the uploaded value region.
        pub const fn offset(self) -> usize {
            self.0 * SLOT_BYTES
        }

        /// Index of this slot in allocation order.
        pub const fn index(self) -> usize {
            self.0
        }
    }

    /// Bit pattern of a value the BF16 significand represents exactly.
    ///
    /// # Errors
    /// Rejects a value outside the finite range and a value whose FP32 form
    /// carries significand bits below the BF16 width.
    pub fn bf16_bits(value: f32) -> Result<u16> {
        if !value.is_finite() {
            return Err(Error::Invalid("BF16 constant stays finite"));
        }
        let bits = value.to_bits();
        if bits & 0xffff != 0 {
            return Err(Error::Invalid(
                "BF16 constant keeps an exact eight-bit significand",
            ));
        }
        u16::try_from(bits >> 16)
            .map_err(|_| Error::Invalid("BF16 constant exceeds a halfword"))
    }

    /// Elementwise combination of a vector slot with a device-resident scalar.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Combine {
        /// Sum of the two operands.
        Add,
        /// Left operand less the right operand.
        Subtract,
        /// Product of the two operands.
        Multiply,
        /// Left operand divided by the right operand.
        Divide,
        /// Smaller of the two operands.
        Minimum,
        /// Larger of the two operands.
        Maximum,
    }

    impl Combine {
        /// Vector-cluster operation this combination selects. The immediate
        /// each operation carries yields to the device-resident right operand.
        pub const fn operation(self) -> Operation {
            match self {
                Self::Add => Operation::Add(0.0),
                Self::Subtract => Operation::Subtract(0.0),
                Self::Multiply => Operation::Multiply(0.0),
                Self::Divide => Operation::Divide(1.0),
                Self::Minimum => Operation::Minimum(0.0),
                Self::Maximum => Operation::Maximum(0.0),
            }
        }

        /// Name this combination carries in probe evidence.
        pub const fn name(self) -> &'static str {
            match self {
                Self::Add => "add",
                Self::Subtract => "subtract",
                Self::Multiply => "multiply",
                Self::Divide => "divide",
                Self::Minimum => "minimum",
                Self::Maximum => "maximum",
            }
        }
    }

    /// A linked sequence of RNGD kernels over one 64-KiB device window.
    #[derive(Debug, Default)]
    pub struct Schedule {
        values: Vec<u8>,
        weights: Vec<u8>,
        chunks: Vec<Vec<u8>>,
        previous: Option<(usize, usize, usize)>,
        operations: usize,
        tiles: usize,
    }

    impl Schedule {
        /// An empty schedule that owns the whole training window.
        pub fn new() -> Self {
            Self::default()
        }

        /// Device address of a slot this schedule allocates.
        ///
        /// # Errors
        /// Rejects a slot another schedule produces.
        pub fn address(&self, slot: Slot) -> Result<u64> {
            let offset = slot.offset();
            if offset + SLOT_BYTES > self.values.len() {
                return Err(Error::Invalid("training slot leaves the window"));
            }
            let offset = u64::try_from(offset)
                .map_err(|_| Error::Invalid("training slot offset"))?;
            Ok(WINDOW + offset)
        }

        fn allocate(&mut self, bytes: [u8; SLOT_BYTES]) -> Result<Slot> {
            let index = self.values.len() / SLOT_BYTES;
            if index >= SLOTS {
                return Err(Error::Invalid(
                    "training schedule fills its value region",
                ));
            }
            self.values.extend_from_slice(&bytes);
            Ok(Slot(index))
        }

        /// Place four FP32 lanes in a fresh slot.
        ///
        /// # Errors
        /// Rejects a nonfinite lane and a schedule whose value region is full.
        pub fn vector(&mut self, lanes: [f32; LANES]) -> Result<Slot> {
            if lanes.iter().any(|lane| !lane.is_finite()) {
                return Err(Error::Invalid("training constant stays finite"));
            }
            let mut bytes = [0; SLOT_BYTES];
            for (word, lane) in
                bytes.as_chunks_mut::<4>().0.iter_mut().zip(lanes)
            {
                word.copy_from_slice(&lane.to_le_bytes());
            }
            self.allocate(bytes)
        }

        /// Place one FP32 value in every lane of a fresh slot, which makes the
        /// slot a valid right operand for [`Schedule::combine`].
        ///
        /// # Errors
        /// Rejects a nonfinite value and a schedule whose value region is full.
        pub fn scalar(&mut self, value: f32) -> Result<Slot> {
            self.vector([value; LANES])
        }

        /// Place sixteen BF16 bit patterns in a fresh slot, which makes the
        /// slot a valid DPE tile input.
        ///
        /// # Errors
        /// Rejects a schedule whose value region is full.
        pub fn bf16_input(
            &mut self,
            values: &[u16; TILE_INPUTS],
        ) -> Result<Slot> {
            let mut bytes = [0; SLOT_BYTES];
            for (pair, value) in
                bytes.as_chunks_mut::<2>().0.iter_mut().zip(values)
            {
                pair.copy_from_slice(&value.to_le_bytes());
            }
            self.allocate(bytes)
        }

        /// Pack one sixteen-wide BF16 weight row over the eight DPE rows and
        /// publish it in the weight region.
        ///
        /// # Errors
        /// Rejects a schedule whose weight region is full.
        pub fn tile(&mut self, weights: &[u16; TILE_INPUTS]) -> Result<u64> {
            if self.tiles >= TILES {
                return Err(Error::Invalid(
                    "training schedule fills its weight region",
                ));
            }
            let offset = u64::try_from(self.weights.len())
                .map_err(|_| Error::Invalid("training tile offset"))?;
            self.weights
                .extend_from_slice(&dot::pack_weights(&[*weights; 8]));
            self.tiles += 1;
            Ok(WEIGHT_BASE + offset)
        }

        fn append(&mut self, code: &[u8], exit: usize) -> Result<()> {
            if self
                .chunks
                .last()
                .is_none_or(|chunk| chunk.len() + code.len() > CHUNK_BYTES)
            {
                self.chunks.push(Vec::new());
                self.previous = None;
            }
            let chunk = self.chunks.last_mut().ok_or(Error::Invalid(
                "training schedule keeps one open chunk",
            ))?;
            if let Some((start, length, offset)) = self.previous {
                let length_word = u32::try_from(length)
                    .map_err(|_| Error::Invalid("training kernel length"))?;
                model::link(
                    &mut chunk[start..start + length],
                    offset,
                    length_word,
                );
            }
            self.previous = Some((chunk.len(), code.len(), exit));
            chunk.extend_from_slice(code);
            self.operations += 1;
            Ok(())
        }

        /// Apply one vector-cluster operation to all four lanes of a slot and
        /// return the slot that receives the result.
        ///
        /// # Errors
        /// Rejects an unknown slot, a nonfinite immediate, and a schedule whose
        /// value region is full.
        pub fn unary(
            &mut self,
            source: Slot,
            operation: Operation,
        ) -> Result<Slot> {
            let from = self.address(source)?;
            let into = self.vector([0.0; LANES])?;
            let code = float::task_4(from, self.address(into)?, operation)?;
            self.append(&code, 0x1e0)?;
            Ok(into)
        }

        /// Combine all four lanes of `left` with the first lane of `right` and
        /// return the slot that receives the result.
        ///
        /// # Errors
        /// Rejects an unknown slot and a schedule whose value region is full.
        pub fn combine(
            &mut self,
            left: Slot,
            right: Slot,
            operation: Combine,
        ) -> Result<Slot> {
            let from = self.address(left)?;
            let rhs = self.address(right)?;
            let into = self.vector([0.0; LANES])?;
            let code = float::scalar_rhs_task(
                from,
                rhs,
                self.address(into)?,
                operation.operation(),
            )?;
            self.append(&code, 0x1e0)?;
            Ok(into)
        }

        /// Append one DPE tile that writes `seed + sum(weights[j] * input[j])`
        /// into a fresh slot. The tile duplicates the weight row over the eight
        /// DPE rows, so every output lane carries the same FP32 sum.
        ///
        /// # Errors
        /// Rejects an unknown slot, a nonfinite seed, and a schedule whose
        /// value or weight region is full.
        pub fn tile_product(
            &mut self,
            input: Slot,
            weights: &[u16; TILE_INPUTS],
            seed: f32,
        ) -> Result<Slot> {
            let into = self.scalar(seed)?;
            self.accumulate_tile(input, weights, into)?;
            Ok(into)
        }

        /// Append one DPE tile that adds `sum(weights[j] * input[j])` to the
        /// FP32 value `into` holds, which keeps a running sum in device memory
        /// across tiles and across launches.
        ///
        /// # Errors
        /// Rejects an unknown slot and a schedule whose weight region is full.
        pub fn accumulate_tile(
            &mut self,
            input: Slot,
            weights: &[u16; TILE_INPUTS],
            into: Slot,
        ) -> Result<()> {
            let from = self.address(input)?;
            let destination = self.address(into)?;
            let tile = self.tile(weights)?;
            let code = dot::scalar_task(from, tile, destination)?;
            self.append(&code, dot::EXIT_OFFSET)
        }

        /// Initial bytes of the value region, uploaded at [`WINDOW`].
        pub fn values(&self) -> &[u8] {
            &self.values
        }

        /// Packed weight bytes, uploaded at [`WEIGHT_BASE`].
        pub fn weight_image(&self) -> &[u8] {
            &self.weights
        }

        /// Linked task chunks, launched in order.
        pub fn chunks(&self) -> impl ExactSizeIterator<Item = &[u8]> {
            self.chunks.iter().map(Vec::as_slice)
        }

        /// Kernels this schedule emits.
        pub const fn operations(&self) -> usize {
            self.operations
        }

        /// Weight tiles this schedule publishes.
        pub const fn tiles(&self) -> usize {
            self.tiles
        }

        /// Four FP32 lanes a readback of the value region carries for a slot.
        ///
        /// # Errors
        /// Rejects a readback shorter than the value region and an unknown slot.
        pub fn lanes(
            &self,
            readback: &[u8],
            slot: Slot,
        ) -> Result<[f32; LANES]> {
            let offset = slot.offset();
            if offset + SLOT_BYTES > readback.len()
                || offset + SLOT_BYTES > self.values.len()
            {
                return Err(Error::Invalid("training readback is short"));
            }
            let mut lanes = [0.0; LANES];
            for (lane, word) in lanes
                .iter_mut()
                .zip(readback[offset..offset + 16].as_chunks::<4>().0)
            {
                *lane = f32::from_le_bytes(*word);
            }
            Ok(lanes)
        }

        /// First FP32 lane a readback of the value region carries for a slot.
        ///
        /// # Errors
        /// Rejects a readback shorter than the value region and an unknown slot.
        pub fn value(&self, readback: &[u8], slot: Slot) -> Result<f32> {
            self.lanes(readback, slot).map(|lanes| lanes[0])
        }

        /// Append the kernels that reduce a slot list to one slot through a
        /// device-resident binary combination, left to right. A one-element
        /// list reduces to its own slot.
        ///
        /// # Errors
        /// Rejects an empty list, an unknown slot, and a schedule whose value
        /// region is full.
        pub fn reduce(
            &mut self,
            slots: &[Slot],
            operation: Combine,
        ) -> Result<Slot> {
            let (head, tail) = slots
                .split_first()
                .ok_or(Error::Invalid("a reduction reads one slot"))?;
            let mut total = *head;
            for slot in tail {
                total = self.combine(total, *slot, operation)?;
            }
            Ok(total)
        }

        /// Append the kernels that sum a slot list on the device.
        ///
        /// # Errors
        /// Rejects an empty list, an unknown slot, and a schedule whose value
        /// region is full.
        pub fn sum(&mut self, slots: &[Slot]) -> Result<Slot> {
            self.reduce(slots, Combine::Add)
        }

        /// Append the kernels that produce the magnitude of a slot as
        /// `max(x, -x)`, which reaches the sign-free value on the device.
        ///
        /// # Errors
        /// Rejects an unknown slot and a schedule whose value region is full.
        pub fn magnitude(&mut self, slot: Slot) -> Result<Slot> {
            let negated = self.unary(slot, Operation::Multiply(-1.0))?;
            self.combine(slot, negated, Combine::Maximum)
        }
    }

    /// Gain that saturates a residual into a unit sign on the device.
    /// The sign holds for residuals whose magnitude exceeds `2^-20`.
    pub const SIGN_GAIN: f32 = 1_048_576.0;

    /// Loss whose value and gradient with respect to the layer output the
    /// device evaluates from resident outputs and targets.
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub enum Loss {
        /// Mean squared error `sum((y - t)^2) / n` with gradient
        /// `2 * (y - t) / n`.
        SquaredError,
        /// Mean absolute error `sum(|y - t|) / n` with gradient
        /// `sign(y - t) / n`.
        AbsoluteError,
        /// Mean Huber loss, quadratic inside `delta` and linear beyond it,
        /// with gradient `clamp(y - t, -delta, delta) / n`.
        Huber {
            /// Residual magnitude where the quadratic region ends.
            delta: f32,
        },
        /// Cross entropy over a softmax of the outputs, with loss
        /// `-sum(t * log(p))` and gradient `p - t`. The softmax subtracts the
        /// largest output, so every exponent stays at or below zero.
        SoftmaxCrossEntropy,
    }

    impl Loss {
        /// Every loss this module lowers, at the probed Huber knee.
        pub const ALL: [Self; 4] = [
            Self::SquaredError,
            Self::AbsoluteError,
            Self::Huber { delta: 1.0 },
            Self::SoftmaxCrossEntropy,
        ];

        /// Name this loss carries in probe evidence.
        pub const fn name(self) -> &'static str {
            match self {
                Self::SquaredError => "loss-squared-error",
                Self::AbsoluteError => "loss-absolute-error",
                Self::Huber { .. } => "loss-huber",
                Self::SoftmaxCrossEntropy => "loss-softmax-cross-entropy",
            }
        }

        /// Append the kernels that produce the loss value and one gradient
        /// slot for each output element, and return both.
        ///
        /// # Errors
        /// Rejects an empty output list, a target list of another length, a
        /// nonpositive or nonfinite Huber knee, an unknown slot, and a
        /// schedule whose value region is full.
        pub fn gradient(
            self,
            schedule: &mut Schedule,
            outputs: &[Slot],
            targets: &[Slot],
        ) -> Result<(Slot, Vec<Slot>)> {
            if outputs.is_empty() || outputs.len() != targets.len() {
                return Err(Error::Invalid(
                    "a loss reads one target for each output",
                ));
            }
            let width = u8::try_from(outputs.len())
                .map_err(|_| Error::Invalid("loss width fits a byte"))?;
            let count = f32::from(width);
            match self {
                Self::SquaredError => {
                    let residuals =
                        Self::residuals(schedule, outputs, targets)?;
                    let mut squares = Vec::with_capacity(residuals.len());
                    for residual in &residuals {
                        squares.push(schedule.combine(
                            *residual,
                            *residual,
                            Combine::Multiply,
                        )?);
                    }
                    let total = schedule.sum(&squares)?;
                    let loss = schedule.unary(total, Operation::Divide(count))?;
                    let mut gradients = Vec::with_capacity(residuals.len());
                    for residual in &residuals {
                        gradients.push(schedule.unary(
                            *residual,
                            Operation::Multiply(2.0 / count),
                        )?);
                    }
                    Ok((loss, gradients))
                }
                Self::AbsoluteError => {
                    let residuals =
                        Self::residuals(schedule, outputs, targets)?;
                    let mut magnitudes = Vec::with_capacity(residuals.len());
                    for residual in &residuals {
                        magnitudes.push(schedule.magnitude(*residual)?);
                    }
                    let total = schedule.sum(&magnitudes)?;
                    let loss = schedule.unary(total, Operation::Divide(count))?;
                    let ceiling = schedule.scalar(1.0)?;
                    let floor = schedule.scalar(-1.0)?;
                    let mut gradients = Vec::with_capacity(residuals.len());
                    for residual in &residuals {
                        let gained = schedule
                            .unary(*residual, Operation::Multiply(SIGN_GAIN))?;
                        let capped = schedule.combine(
                            gained,
                            ceiling,
                            Combine::Minimum,
                        )?;
                        let sign = schedule.combine(
                            capped,
                            floor,
                            Combine::Maximum,
                        )?;
                        gradients.push(schedule.unary(
                            sign,
                            Operation::Multiply(1.0 / count),
                        )?);
                    }
                    Ok((loss, gradients))
                }
                Self::Huber { delta } => {
                    if !delta.is_finite() || delta <= 0.0 {
                        return Err(Error::Invalid(
                            "the Huber knee stays positive and finite",
                        ));
                    }
                    let residuals =
                        Self::residuals(schedule, outputs, targets)?;
                    let knee = schedule.scalar(delta)?;
                    let valley = schedule.scalar(-delta)?;
                    let mut terms = Vec::with_capacity(residuals.len());
                    let mut gradients = Vec::with_capacity(residuals.len());
                    for residual in &residuals {
                        let magnitude = schedule.magnitude(*residual)?;
                        let inside = schedule.combine(
                            magnitude,
                            knee,
                            Combine::Minimum,
                        )?;
                        let square = schedule.combine(
                            inside,
                            inside,
                            Combine::Multiply,
                        )?;
                        let quadratic =
                            schedule.unary(square, Operation::Multiply(0.5))?;
                        let excess = schedule.combine(
                            magnitude,
                            inside,
                            Combine::Subtract,
                        )?;
                        let linear = schedule
                            .unary(excess, Operation::Multiply(delta))?;
                        terms.push(schedule.combine(
                            quadratic,
                            linear,
                            Combine::Add,
                        )?);
                        let capped = schedule.combine(
                            *residual,
                            knee,
                            Combine::Minimum,
                        )?;
                        let clipped = schedule.combine(
                            capped,
                            valley,
                            Combine::Maximum,
                        )?;
                        gradients.push(schedule.unary(
                            clipped,
                            Operation::Multiply(1.0 / count),
                        )?);
                    }
                    let total = schedule.sum(&terms)?;
                    let loss = schedule.unary(total, Operation::Divide(count))?;
                    Ok((loss, gradients))
                }
                Self::SoftmaxCrossEntropy => {
                    let peak = schedule.reduce(outputs, Combine::Maximum)?;
                    let mut exponentials = Vec::with_capacity(outputs.len());
                    for output in outputs {
                        let shifted = schedule.combine(
                            *output,
                            peak,
                            Combine::Subtract,
                        )?;
                        exponentials
                            .push(schedule.unary(shifted, Operation::Exp)?);
                    }
                    let total = schedule.sum(&exponentials)?;
                    let mut weighted = Vec::with_capacity(outputs.len());
                    let mut gradients = Vec::with_capacity(outputs.len());
                    for (exponential, target) in
                        exponentials.iter().zip(targets)
                    {
                        let probability = schedule.combine(
                            *exponential,
                            total,
                            Combine::Divide,
                        )?;
                        let logarithm =
                            schedule.unary(probability, Operation::Log)?;
                        weighted.push(schedule.combine(
                            *target,
                            logarithm,
                            Combine::Multiply,
                        )?);
                        gradients.push(schedule.combine(
                            probability,
                            *target,
                            Combine::Subtract,
                        )?);
                    }
                    let entropy = schedule.sum(&weighted)?;
                    let loss = schedule
                        .unary(entropy, Operation::Multiply(-1.0))?;
                    Ok((loss, gradients))
                }
            }
        }

        fn residuals(
            schedule: &mut Schedule,
            outputs: &[Slot],
            targets: &[Slot],
        ) -> Result<Vec<Slot>> {
            let mut residuals = Vec::with_capacity(outputs.len());
            for (output, target) in outputs.iter().zip(targets) {
                residuals.push(schedule.combine(
                    *output,
                    *target,
                    Combine::Subtract,
                )?);
            }
            Ok(residuals)
        }
    }

    /// Learning-rate schedule the device evaluates from a resident base rate.
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub enum RateSchedule {
        /// `base * gamma^step`, one device multiplication for each step.
        StepDecay {
            /// Factor each step applies.
            gamma: f32,
        },
        /// `base * exp(-lambda)^step`, with the factor evaluated on device by
        /// the exponential unit.
        ExponentialDecay {
            /// Decay constant the exponential unit reads.
            lambda: f32,
        },
        /// `base * 0.5 * (1 + cos(pi * step / period))`, with the cosine
        /// evaluated on device by the multifunction unit.
        CosineDecay {
            /// Step count that carries the rate to zero.
            period: f32,
        },
    }

    impl RateSchedule {
        /// Every schedule this module lowers, at the probed constants.
        pub const ALL: [Self; 3] = [
            Self::StepDecay { gamma: 0.5 },
            Self::ExponentialDecay { lambda: 1.0 },
            Self::CosineDecay { period: 2.0 },
        ];

        /// Name this schedule carries in probe evidence.
        pub const fn name(self) -> &'static str {
            match self {
                Self::StepDecay { .. } => "rate-step-decay",
                Self::ExponentialDecay { .. } => "rate-exponential-decay",
                Self::CosineDecay { .. } => "rate-cosine-decay",
            }
        }

        /// Append the kernels that produce the rate this schedule reaches at
        /// `step`, starting from the resident base rate.
        ///
        /// # Errors
        /// Rejects a nonfinite constant, a nonpositive cosine period, a step
        /// index beyond a halfword, an unknown slot, and a schedule whose
        /// value region is full.
        pub fn rate(
            self,
            schedule: &mut Schedule,
            base: Slot,
            step: u32,
        ) -> Result<Slot> {
            let index = u16::try_from(step)
                .map_err(|_| Error::Invalid("rate step index"))?;
            match self {
                Self::StepDecay { gamma } => {
                    if !gamma.is_finite() {
                        return Err(Error::Invalid(
                            "a decay factor stays finite",
                        ));
                    }
                    let mut current = base;
                    for _ in 0..index {
                        current = schedule
                            .unary(current, Operation::Multiply(gamma))?;
                    }
                    Ok(current)
                }
                Self::ExponentialDecay { lambda } => {
                    if !lambda.is_finite() {
                        return Err(Error::Invalid(
                            "a decay constant stays finite",
                        ));
                    }
                    let mut current = base;
                    if index > 0 {
                        let constant = schedule.scalar(lambda)?;
                        let factor =
                            schedule.unary(constant, Operation::NegExp)?;
                        for _ in 0..index {
                            current = schedule.combine(
                                current,
                                factor,
                                Combine::Multiply,
                            )?;
                        }
                    }
                    Ok(current)
                }
                Self::CosineDecay { period } => {
                    if !period.is_finite() || period <= 0.0 {
                        return Err(Error::Invalid(
                            "a cosine period stays positive and finite",
                        ));
                    }
                    let angle = schedule.scalar(
                        core::f32::consts::PI * f32::from(index) / period,
                    )?;
                    let cosine = schedule.unary(angle, Operation::Cos)?;
                    let shifted =
                        schedule.unary(cosine, Operation::Add(1.0))?;
                    let factor =
                        schedule.unary(shifted, Operation::Multiply(0.5))?;
                    schedule.combine(base, factor, Combine::Multiply)
                }
            }
        }
    }

    /// Norm, applied scale and scaled gradients of one global-norm clip.
    #[derive(Debug)]
    pub struct NormClip {
        /// Euclidean norm of the incoming gradient list.
        pub norm: Slot,
        /// Factor the clip applies, which stays at or below one.
        pub scale: Slot,
        /// Gradient slots the clip leaves behind.
        pub gradients: Vec<Slot>,
    }

    /// Append the kernels that scale a gradient list so its Euclidean norm
    /// stays at or below `limit`. The device evaluates the norm, the ratio and
    /// the `min(limit / norm, 1)` scale, so a list inside the limit passes
    /// through unchanged.
    ///
    /// # Errors
    /// Rejects an empty list, a nonpositive or nonfinite limit, an unknown
    /// slot, and a schedule whose value region is full.
    pub fn global_norm_clip(
        schedule: &mut Schedule,
        gradients: &[Slot],
        limit: f32,
    ) -> Result<NormClip> {
        if gradients.is_empty() {
            return Err(Error::Invalid("a norm clip reads one gradient"));
        }
        if !limit.is_finite() || limit <= 0.0 {
            return Err(Error::Invalid(
                "a norm limit stays positive and finite",
            ));
        }
        let mut squares = Vec::with_capacity(gradients.len());
        for gradient in gradients {
            squares.push(schedule.combine(
                *gradient,
                *gradient,
                Combine::Multiply,
            )?);
        }
        let total = schedule.sum(&squares)?;
        let norm = schedule.unary(total, Operation::Sqrt)?;
        let ceiling = schedule.scalar(limit)?;
        let unit = schedule.scalar(1.0)?;
        let ratio = schedule.combine(ceiling, norm, Combine::Divide)?;
        let scale = schedule.combine(ratio, unit, Combine::Minimum)?;
        let mut scaled = Vec::with_capacity(gradients.len());
        for gradient in gradients {
            scaled.push(schedule.combine(
                *gradient,
                scale,
                Combine::Multiply,
            )?);
        }
        Ok(NormClip {
            norm,
            scale,
            gradients: scaled,
        })
    }

    /// Derivative of one activation, applied to the gradient that reaches it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ActivationDerivative {
        /// `step(x)`, over inputs away from the origin.
        Relu,
        /// `s * (1 - s)` with `s = sigmoid(x)`.
        Sigmoid,
        /// `1 - tanh(x)^2`.
        Tanh,
        /// `s * (1 + x * (1 - s))` with `s = sigmoid(x)`.
        Silu,
        /// `0.5 * (1 + erf(x / sqrt(2))) + x * exp(-x^2 / 2) / sqrt(2 * pi)`.
        Gelu,
        /// `exp(x)`.
        Exponential,
        /// `1 / x`.
        Logarithm,
        /// `0.5 / sqrt(x)`.
        SquareRoot,
        /// `2 * exp(-x^2) / sqrt(pi)`.
        ErrorFunction,
        /// `cos(x)`.
        Sine,
        /// `-sin(x)`.
        Cosine,
    }

    impl ActivationDerivative {
        /// Every activation derivative this module lowers.
        pub const ALL: [Self; 11] = [
            Self::Relu,
            Self::Sigmoid,
            Self::Tanh,
            Self::Silu,
            Self::Gelu,
            Self::Exponential,
            Self::Logarithm,
            Self::SquareRoot,
            Self::ErrorFunction,
            Self::Sine,
            Self::Cosine,
        ];

        /// Name this derivative carries in probe evidence.
        pub const fn name(self) -> &'static str {
            match self {
                Self::Relu => "relu-derivative",
                Self::Sigmoid => "sigmoid-derivative",
                Self::Tanh => "tanh-derivative",
                Self::Silu => "silu-derivative",
                Self::Gelu => "gelu-derivative",
                Self::Exponential => "exp-derivative",
                Self::Logarithm => "log-derivative",
                Self::SquareRoot => "sqrt-derivative",
                Self::ErrorFunction => "erf-derivative",
                Self::Sine => "sine-derivative",
                Self::Cosine => "cosine-derivative",
            }
        }

        /// Append the kernels that produce the local derivative at `input`.
        ///
        /// # Errors
        /// Rejects an unknown slot and a schedule whose value region is full.
        pub fn local(
            self,
            schedule: &mut Schedule,
            input: Slot,
        ) -> Result<Slot> {
            match self {
                Self::Relu => {
                    let rectified =
                        schedule.unary(input, Operation::Maximum(0.0))?;
                    schedule.combine(rectified, input, Combine::Divide)
                }
                Self::Sigmoid => {
                    let value = schedule.unary(input, Operation::Sigmoid)?;
                    let negated =
                        schedule.unary(value, Operation::Multiply(-1.0))?;
                    let complement =
                        schedule.unary(negated, Operation::Add(1.0))?;
                    schedule.combine(value, complement, Combine::Multiply)
                }
                Self::Tanh => {
                    let value = schedule.unary(input, Operation::Tanh)?;
                    let square =
                        schedule.combine(value, value, Combine::Multiply)?;
                    let negated =
                        schedule.unary(square, Operation::Multiply(-1.0))?;
                    schedule.unary(negated, Operation::Add(1.0))
                }
                Self::Silu => {
                    let value = schedule.unary(input, Operation::Sigmoid)?;
                    let negated =
                        schedule.unary(value, Operation::Multiply(-1.0))?;
                    let complement =
                        schedule.unary(negated, Operation::Add(1.0))?;
                    let scaled =
                        schedule.combine(input, complement, Combine::Multiply)?;
                    let shifted =
                        schedule.unary(scaled, Operation::Add(1.0))?;
                    schedule.combine(value, shifted, Combine::Multiply)
                }
                Self::Gelu => {
                    let root = core::f32::consts::FRAC_1_SQRT_2;
                    let scaled =
                        schedule.unary(input, Operation::Multiply(root))?;
                    let error = schedule.unary(scaled, Operation::Erf)?;
                    let shifted =
                        schedule.unary(error, Operation::Add(1.0))?;
                    let cumulative =
                        schedule.unary(shifted, Operation::Multiply(0.5))?;
                    let half_square =
                        schedule.combine(scaled, scaled, Combine::Multiply)?;
                    let density =
                        schedule.unary(half_square, Operation::NegExp)?;
                    let weighted =
                        schedule.combine(input, density, Combine::Multiply)?;
                    let coefficient =
                        root * core::f32::consts::FRAC_2_SQRT_PI * 0.5;
                    let term = schedule
                        .unary(weighted, Operation::Multiply(coefficient))?;
                    schedule.combine(cumulative, term, Combine::Add)
                }
                Self::Exponential => schedule.unary(input, Operation::Exp),
                Self::Logarithm => {
                    let one = schedule.scalar(1.0)?;
                    schedule.combine(one, input, Combine::Divide)
                }
                Self::SquareRoot => {
                    let root = schedule.unary(input, Operation::Sqrt)?;
                    let half = schedule.scalar(0.5)?;
                    schedule.combine(half, root, Combine::Divide)
                }
                Self::ErrorFunction => {
                    let square =
                        schedule.combine(input, input, Combine::Multiply)?;
                    let density = schedule.unary(square, Operation::NegExp)?;
                    schedule.unary(
                        density,
                        Operation::Multiply(core::f32::consts::FRAC_2_SQRT_PI),
                    )
                }
                Self::Sine => schedule.unary(input, Operation::Cos),
                Self::Cosine => {
                    let sine = schedule.unary(input, Operation::Sin)?;
                    schedule.unary(sine, Operation::Multiply(-1.0))
                }
            }
        }

        /// Append the kernels that multiply the gradient reaching this
        /// activation by its local derivative at `input`.
        ///
        /// # Errors
        /// Rejects an unknown slot and a schedule whose value region is full.
        pub fn apply(
            self,
            schedule: &mut Schedule,
            input: Slot,
            upstream: Slot,
        ) -> Result<Slot> {
            let derivative = self.local(schedule, input)?;
            schedule.combine(upstream, derivative, Combine::Multiply)
        }
    }

    /// Parameter and optimizer-state slots one update rule reads and rewrites.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Moments {
        /// Parameter element the rule updates.
        pub parameter: Slot,
        /// Gradient of the loss with respect to that parameter element.
        pub gradient: Slot,
        /// First-moment or velocity state.
        pub first: Slot,
        /// Second-moment or squared-gradient state.
        pub second: Slot,
        /// Running maximum of the second moment.
        pub maximum: Slot,
    }

    /// Parameter-update rule expressed through the FP32 vector cluster.
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub enum Update {
        /// `p - lr * g`.
        Sgd {
            /// Step size.
            learning_rate: f32,
        },
        /// `p - lr * (g + decay * p)`.
        WeightDecay {
            /// Step size.
            learning_rate: f32,
            /// Coupled L2 coefficient.
            decay: f32,
        },
        /// `v = beta * v + g`, then `p - lr * v`.
        Momentum {
            /// Step size.
            learning_rate: f32,
            /// Velocity retention.
            beta: f32,
        },
        /// `v = beta * v + (1 - d) * g`, then `p - lr * v`.
        Dampened {
            /// Step size.
            learning_rate: f32,
            /// Velocity retention.
            beta: f32,
            /// Gradient dampening.
            dampening: f32,
        },
        /// `v = beta * v + g`, then `p - lr * (g + beta * v)`.
        Nesterov {
            /// Step size.
            learning_rate: f32,
            /// Velocity retention.
            beta: f32,
        },
        /// `s = s + g^2`, then `p - lr * g / (sqrt(s) + eps)`.
        Adagrad {
            /// Step size.
            learning_rate: f32,
            /// Denominator floor.
            epsilon: f32,
        },
        /// `s = beta * s + (1 - beta) * g^2`, then
        /// `p - lr * g / (sqrt(s) + eps)`.
        RmsProp {
            /// Step size.
            learning_rate: f32,
            /// Second-moment retention.
            beta: f32,
            /// Denominator floor.
            epsilon: f32,
        },
        /// Bias-corrected first and second moments with a coupled step.
        Adam {
            /// Step size.
            learning_rate: f32,
            /// First-moment retention.
            first_beta: f32,
            /// Second-moment retention.
            second_beta: f32,
            /// Denominator floor.
            epsilon: f32,
            /// One-based step index driving bias correction.
            step: u32,
        },
        /// Adam with decoupled weight decay applied to the parameter.
        AdamW {
            /// Step size.
            learning_rate: f32,
            /// First-moment retention.
            first_beta: f32,
            /// Second-moment retention.
            second_beta: f32,
            /// Denominator floor.
            epsilon: f32,
            /// Decoupled decay coefficient.
            decay: f32,
            /// One-based step index driving bias correction.
            step: u32,
        },
        /// Adam over the running maximum of the second moment.
        AmsGrad {
            /// Step size.
            learning_rate: f32,
            /// First-moment retention.
            first_beta: f32,
            /// Second-moment retention.
            second_beta: f32,
            /// Denominator floor.
            epsilon: f32,
            /// One-based step index driving bias correction.
            step: u32,
        },
    }

    impl Update {
        /// Name this rule carries in probe evidence.
        pub const fn name(self) -> &'static str {
            match self {
                Self::Sgd { .. } => "sgd",
                Self::WeightDecay { .. } => "sgd-weight-decay",
                Self::Momentum { .. } => "momentum",
                Self::Dampened { .. } => "momentum-dampened",
                Self::Nesterov { .. } => "nesterov",
                Self::Adagrad { .. } => "adagrad",
                Self::RmsProp { .. } => "rmsprop",
                Self::Adam { .. } => "adam",
                Self::AdamW { .. } => "adamw",
                Self::AmsGrad { .. } => "amsgrad",
            }
        }

        fn rate(self) -> f32 {
            match self {
                Self::Sgd { learning_rate }
                | Self::WeightDecay { learning_rate, .. }
                | Self::Momentum { learning_rate, .. }
                | Self::Dampened { learning_rate, .. }
                | Self::Nesterov { learning_rate, .. }
                | Self::Adagrad { learning_rate, .. }
                | Self::RmsProp { learning_rate, .. }
                | Self::Adam { learning_rate, .. }
                | Self::AdamW { learning_rate, .. }
                | Self::AmsGrad { learning_rate, .. } => learning_rate,
            }
        }

        /// Append the kernels that carry one update step and return the slots
        /// holding the new parameter and the new optimizer state.
        ///
        /// Bias-correction divisors come from the rule's own constants, so the
        /// device evaluates every value that depends on a parameter or a
        /// gradient.
        ///
        /// # Errors
        /// Rejects a nonfinite or nonpositive learning rate, a step index of
        /// zero where bias correction applies, an unknown slot, and a schedule
        /// whose value region is full.
        pub fn apply(
            self,
            schedule: &mut Schedule,
            state: Moments,
        ) -> Result<Moments> {
            let rate = self.rate();
            if !rate.is_finite() || rate <= 0.0 {
                return Err(Error::Invalid(
                    "training step size stays positive and finite",
                ));
            }
            let Moments {
                parameter,
                gradient,
                first,
                second,
                maximum,
            } = state;
            match self {
                Self::Sgd { learning_rate } => {
                    let step = schedule
                        .unary(gradient, Operation::Multiply(learning_rate))?;
                    Ok(Moments {
                        parameter: schedule.combine(
                            parameter,
                            step,
                            Combine::Subtract,
                        )?,
                        ..state
                    })
                }
                Self::WeightDecay {
                    learning_rate,
                    decay,
                } => {
                    let penalty =
                        schedule.unary(parameter, Operation::Multiply(decay))?;
                    let total = schedule.combine(
                        gradient,
                        penalty,
                        Combine::Add,
                    )?;
                    let step = schedule
                        .unary(total, Operation::Multiply(learning_rate))?;
                    Ok(Moments {
                        parameter: schedule.combine(
                            parameter,
                            step,
                            Combine::Subtract,
                        )?,
                        ..state
                    })
                }
                Self::Momentum {
                    learning_rate,
                    beta,
                } => {
                    let retained =
                        schedule.unary(first, Operation::Multiply(beta))?;
                    let velocity = schedule.combine(
                        retained,
                        gradient,
                        Combine::Add,
                    )?;
                    let step = schedule
                        .unary(velocity, Operation::Multiply(learning_rate))?;
                    Ok(Moments {
                        parameter: schedule.combine(
                            parameter,
                            step,
                            Combine::Subtract,
                        )?,
                        first: velocity,
                        ..state
                    })
                }
                Self::Dampened {
                    learning_rate,
                    beta,
                    dampening,
                } => {
                    let retained =
                        schedule.unary(first, Operation::Multiply(beta))?;
                    let damped = schedule.unary(
                        gradient,
                        Operation::Multiply(1.0 - dampening),
                    )?;
                    let velocity =
                        schedule.combine(retained, damped, Combine::Add)?;
                    let step = schedule
                        .unary(velocity, Operation::Multiply(learning_rate))?;
                    Ok(Moments {
                        parameter: schedule.combine(
                            parameter,
                            step,
                            Combine::Subtract,
                        )?,
                        first: velocity,
                        ..state
                    })
                }
                Self::Nesterov {
                    learning_rate,
                    beta,
                } => {
                    let retained =
                        schedule.unary(first, Operation::Multiply(beta))?;
                    let velocity = schedule.combine(
                        retained,
                        gradient,
                        Combine::Add,
                    )?;
                    let lookahead =
                        schedule.unary(velocity, Operation::Multiply(beta))?;
                    let total = schedule.combine(
                        gradient,
                        lookahead,
                        Combine::Add,
                    )?;
                    let step = schedule
                        .unary(total, Operation::Multiply(learning_rate))?;
                    Ok(Moments {
                        parameter: schedule.combine(
                            parameter,
                            step,
                            Combine::Subtract,
                        )?,
                        first: velocity,
                        ..state
                    })
                }
                Self::Adagrad {
                    learning_rate,
                    epsilon,
                } => {
                    let square = schedule.combine(
                        gradient,
                        gradient,
                        Combine::Multiply,
                    )?;
                    let total =
                        schedule.combine(second, square, Combine::Add)?;
                    let step = Self::preconditioned(
                        schedule,
                        gradient,
                        total,
                        learning_rate,
                        epsilon,
                    )?;
                    Ok(Moments {
                        parameter: schedule.combine(
                            parameter,
                            step,
                            Combine::Subtract,
                        )?,
                        second: total,
                        ..state
                    })
                }
                Self::RmsProp {
                    learning_rate,
                    beta,
                    epsilon,
                } => {
                    let square = schedule.combine(
                        gradient,
                        gradient,
                        Combine::Multiply,
                    )?;
                    let retained =
                        schedule.unary(second, Operation::Multiply(beta))?;
                    let fresh = schedule
                        .unary(square, Operation::Multiply(1.0 - beta))?;
                    let total =
                        schedule.combine(retained, fresh, Combine::Add)?;
                    let step = Self::preconditioned(
                        schedule,
                        gradient,
                        total,
                        learning_rate,
                        epsilon,
                    )?;
                    Ok(Moments {
                        parameter: schedule.combine(
                            parameter,
                            step,
                            Combine::Subtract,
                        )?,
                        second: total,
                        ..state
                    })
                }
                Self::Adam {
                    learning_rate,
                    first_beta,
                    second_beta,
                    epsilon,
                    step,
                } => {
                    let (moment, velocity) = Self::moments(
                        schedule,
                        first,
                        second,
                        gradient,
                        first_beta,
                        second_beta,
                    )?;
                    let (corrected_moment, corrected_velocity) =
                        Self::corrected(
                            schedule,
                            moment,
                            velocity,
                            first_beta,
                            second_beta,
                            step,
                        )?;
                    let delta = Self::preconditioned(
                        schedule,
                        corrected_moment,
                        corrected_velocity,
                        learning_rate,
                        epsilon,
                    )?;
                    Ok(Moments {
                        parameter: schedule.combine(
                            parameter,
                            delta,
                            Combine::Subtract,
                        )?,
                        first: moment,
                        second: velocity,
                        ..state
                    })
                }
                Self::AdamW {
                    learning_rate,
                    first_beta,
                    second_beta,
                    epsilon,
                    decay,
                    step,
                } => {
                    let (moment, velocity) = Self::moments(
                        schedule,
                        first,
                        second,
                        gradient,
                        first_beta,
                        second_beta,
                    )?;
                    let (corrected_moment, corrected_velocity) =
                        Self::corrected(
                            schedule,
                            moment,
                            velocity,
                            first_beta,
                            second_beta,
                            step,
                        )?;
                    let delta = Self::preconditioned(
                        schedule,
                        corrected_moment,
                        corrected_velocity,
                        learning_rate,
                        epsilon,
                    )?;
                    let shrunk = schedule.unary(
                        parameter,
                        Operation::Multiply(1.0 - learning_rate * decay),
                    )?;
                    Ok(Moments {
                        parameter: schedule.combine(
                            shrunk,
                            delta,
                            Combine::Subtract,
                        )?,
                        first: moment,
                        second: velocity,
                        ..state
                    })
                }
                Self::AmsGrad {
                    learning_rate,
                    first_beta,
                    second_beta,
                    epsilon,
                    step,
                } => {
                    let (moment, velocity) = Self::moments(
                        schedule,
                        first,
                        second,
                        gradient,
                        first_beta,
                        second_beta,
                    )?;
                    let peak = schedule.combine(
                        velocity,
                        maximum,
                        Combine::Maximum,
                    )?;
                    let (corrected_moment, corrected_velocity) =
                        Self::corrected(
                            schedule,
                            moment,
                            peak,
                            first_beta,
                            second_beta,
                            step,
                        )?;
                    let delta = Self::preconditioned(
                        schedule,
                        corrected_moment,
                        corrected_velocity,
                        learning_rate,
                        epsilon,
                    )?;
                    Ok(Moments {
                        parameter: schedule.combine(
                            parameter,
                            delta,
                            Combine::Subtract,
                        )?,
                        gradient,
                        first: moment,
                        second: velocity,
                        maximum: peak,
                    })
                }
            }
        }

        fn moments(
            schedule: &mut Schedule,
            first: Slot,
            second: Slot,
            gradient: Slot,
            first_beta: f32,
            second_beta: f32,
        ) -> Result<(Slot, Slot)> {
            let retained_first =
                schedule.unary(first, Operation::Multiply(first_beta))?;
            let fresh_first = schedule
                .unary(gradient, Operation::Multiply(1.0 - first_beta))?;
            let moment =
                schedule.combine(retained_first, fresh_first, Combine::Add)?;
            let square =
                schedule.combine(gradient, gradient, Combine::Multiply)?;
            let retained_second =
                schedule.unary(second, Operation::Multiply(second_beta))?;
            let fresh_second = schedule
                .unary(square, Operation::Multiply(1.0 - second_beta))?;
            let velocity = schedule.combine(
                retained_second,
                fresh_second,
                Combine::Add,
            )?;
            Ok((moment, velocity))
        }

        fn corrected(
            schedule: &mut Schedule,
            moment: Slot,
            velocity: Slot,
            first_beta: f32,
            second_beta: f32,
            step: u32,
        ) -> Result<(Slot, Slot)> {
            if step == 0 {
                return Err(Error::Invalid(
                    "bias correction counts from step one",
                ));
            }
            let first_divisor = 1.0 - first_beta.powi(
                i32::try_from(step)
                    .map_err(|_| Error::Invalid("training step index"))?,
            );
            let second_divisor = 1.0 - second_beta.powi(
                i32::try_from(step)
                    .map_err(|_| Error::Invalid("training step index"))?,
            );
            if first_divisor <= 0.0 || second_divisor <= 0.0 {
                return Err(Error::Invalid(
                    "bias correction divisor stays positive",
                ));
            }
            Ok((
                schedule
                    .unary(moment, Operation::Divide(first_divisor))?,
                schedule
                    .unary(velocity, Operation::Divide(second_divisor))?,
            ))
        }

        fn preconditioned(
            schedule: &mut Schedule,
            numerator: Slot,
            variance: Slot,
            learning_rate: f32,
            epsilon: f32,
        ) -> Result<Slot> {
            let root = schedule.unary(variance, Operation::Sqrt)?;
            let denominator = schedule.unary(root, Operation::Add(epsilon))?;
            let scaled = schedule
                .unary(numerator, Operation::Multiply(learning_rate))?;
            schedule.combine(scaled, denominator, Combine::Divide)
        }
    }
}

#[cfg(feature = "std")]
pub use lowering::*;

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use crate::arch::furiosa::rngd::{dot, float};

    #[test]
    fn window_holds_its_value_and_weight_regions_without_overlap() {
        assert_eq!(WEIGHT_BASE, WINDOW + 0x4000);
        assert_eq!(VALUE_BYTES + WEIGHT_BYTES, 0x10000);
        assert_eq!(SLOTS, 512);
        assert_eq!(TILES, 24);
        // The window sits inside the range reserved for fresh probes.
        assert!(WINDOW >= 0xc010_9000_00);
        assert!(WINDOW + 0x10000 <= 0xc011_0000_00);
    }

    #[test]
    fn slots_receive_distinct_thirty_two_byte_addresses() {
        let mut schedule = Schedule::new();
        let first = schedule.scalar(1.0).expect("slot");
        let second = schedule.vector([1.0, 2.0, 3.0, 4.0]).expect("slot");
        assert_eq!(schedule.address(first).expect("address"), WINDOW);
        assert_eq!(schedule.address(second).expect("address"), WINDOW + 32);
        assert_eq!(schedule.values().len(), 64);
        // A scalar broadcasts over the four lanes; a vector keeps its lanes.
        let readback = schedule.values().to_vec();
        assert_eq!(
            schedule.lanes(&readback, first).expect("lanes"),
            [1.0; LANES]
        );
        assert_eq!(
            schedule.lanes(&readback, second).expect("lanes"),
            [1.0, 2.0, 3.0, 4.0]
        );
    }

    #[test]
    fn exact_bf16_constants_convert_and_inexact_constants_fail() {
        assert_eq!(bf16_bits(1.0).expect("bits"), 0x3f80);
        assert_eq!(bf16_bits(-2.0).expect("bits"), 0xc000);
        assert_eq!(bf16_bits(0.0).expect("bits"), 0x0000);
        assert!(bf16_bits(0.1).is_err());
        assert!(bf16_bits(f32::INFINITY).is_err());
    }

    #[test]
    fn unary_kernels_carry_the_float_task_length() {
        let mut schedule = Schedule::new();
        let input = schedule.scalar(0.5).expect("slot");
        schedule.unary(input, float::Operation::Sigmoid).expect("kernel");
        let chunk = schedule.chunks().next().expect("chunk").len();
        assert_eq!(chunk, float::TASK_BYTES);
        assert_eq!(schedule.operations(), 1);
    }

    #[test]
    fn linked_kernels_share_one_chunk_and_keep_their_order() {
        let mut schedule = Schedule::new();
        let input = schedule.scalar(3.0).expect("slot");
        let doubled = schedule
            .unary(input, float::Operation::Multiply(2.0))
            .expect("kernel");
        schedule.combine(doubled, input, Combine::Add).expect("kernel");
        let chunk = schedule.chunks().next().expect("chunk");
        assert_eq!(chunk.len(), float::TASK_BYTES * 2);
        // The first kernel branches over its own body into the second.
        let branch = u32::from_le_bytes(
            chunk[0x1e4..0x1e8].try_into().expect("branch word"),
        );
        assert_eq!(branch >> 26, 0x05);
        assert_eq!(schedule.operations(), 2);
    }

    #[test]
    fn tile_products_publish_one_packed_weight_block_each() {
        let mut schedule = Schedule::new();
        let mut weights = [0_u16; TILE_INPUTS];
        weights[0] = bf16_bits(2.0).expect("bits");
        let input = schedule.bf16_input(&weights).expect("slot");
        let product =
            schedule.tile_product(input, &weights, 1.0).expect("tile");
        assert_eq!(schedule.tiles(), 1);
        assert_eq!(schedule.weight_image().len(), dot::PACKED_WEIGHT_BYTES);
        // The destination carries the accumulator seed before the launch.
        let seed = f32::from_le_bytes(
            schedule.values()[product.offset()..product.offset() + 4]
                .try_into()
                .expect("seed word"),
        );
        assert_eq!(seed, 1.0);
        assert_eq!(schedule.chunks().next().expect("chunk").len(), dot::TASK_BYTES);
    }

    #[test]
    fn every_activation_derivative_lowers_into_kernels() {
        for derivative in ActivationDerivative::ALL {
            let mut schedule = Schedule::new();
            let input = schedule.scalar(0.5).expect("slot");
            let upstream = schedule.scalar(2.0).expect("slot");
            let result = derivative
                .apply(&mut schedule, input, upstream)
                .expect("derivative");
            assert!(schedule.operations() >= 2, "{}", derivative.name());
            assert!(schedule.address(result).is_ok());
        }
    }

    #[test]
    fn every_update_rule_lowers_into_kernels_and_returns_fresh_state() {
        let rules = [
            Update::Sgd {
                learning_rate: 0.5,
            },
            Update::WeightDecay {
                learning_rate: 0.5,
                decay: 0.25,
            },
            Update::Momentum {
                learning_rate: 0.5,
                beta: 0.5,
            },
            Update::Dampened {
                learning_rate: 0.5,
                beta: 0.5,
                dampening: 0.25,
            },
            Update::Nesterov {
                learning_rate: 0.5,
                beta: 0.5,
            },
            Update::Adagrad {
                learning_rate: 0.5,
                epsilon: 0.125,
            },
            Update::RmsProp {
                learning_rate: 0.5,
                beta: 0.5,
                epsilon: 0.125,
            },
            Update::Adam {
                learning_rate: 0.5,
                first_beta: 0.5,
                second_beta: 0.75,
                epsilon: 0.125,
                step: 1,
            },
            Update::AdamW {
                learning_rate: 0.5,
                first_beta: 0.5,
                second_beta: 0.75,
                epsilon: 0.125,
                decay: 0.25,
                step: 1,
            },
            Update::AmsGrad {
                learning_rate: 0.5,
                first_beta: 0.5,
                second_beta: 0.75,
                epsilon: 0.125,
                step: 1,
            },
        ];
        assert_eq!(rules.len(), 10);
        for rule in rules {
            let mut schedule = Schedule::new();
            let state = Moments {
                parameter: schedule.scalar(1.0).expect("slot"),
                gradient: schedule.scalar(0.5).expect("slot"),
                first: schedule.scalar(0.0).expect("slot"),
                second: schedule.scalar(0.0).expect("slot"),
                maximum: schedule.scalar(0.0).expect("slot"),
            };
            let updated = rule.apply(&mut schedule, state).expect("update");
            assert_ne!(updated.parameter, state.parameter, "{}", rule.name());
            assert!(schedule.operations() >= 2, "{}", rule.name());
        }
    }

    #[test]
    fn update_rules_reject_a_nonpositive_step_size() {
        let mut schedule = Schedule::new();
        let state = Moments {
            parameter: schedule.scalar(1.0).expect("slot"),
            gradient: schedule.scalar(0.5).expect("slot"),
            first: schedule.scalar(0.0).expect("slot"),
            second: schedule.scalar(0.0).expect("slot"),
            maximum: schedule.scalar(0.0).expect("slot"),
        };
        assert!(
            Update::Sgd {
                learning_rate: 0.0
            }
            .apply(&mut schedule, state)
            .is_err()
        );
        assert!(
            Update::Adam {
                learning_rate: 0.5,
                first_beta: 0.5,
                second_beta: 0.75,
                epsilon: 0.125,
                step: 0,
            }
            .apply(&mut schedule, state)
            .is_err()
        );
    }

    #[test]
    fn every_loss_lowers_into_kernels_and_returns_one_gradient_per_output() {
        for kind in Loss::ALL {
            let mut schedule = Schedule::new();
            let outputs: Vec<Slot> = [0.5_f32, -1.5, 0.25, 2.0]
                .iter()
                .map(|value| schedule.scalar(*value).expect("slot"))
                .collect();
            let targets: Vec<Slot> = [1.0_f32, 0.0, 0.0, 0.0]
                .iter()
                .map(|value| schedule.scalar(*value).expect("slot"))
                .collect();
            let (loss, gradients) = kind
                .gradient(&mut schedule, &outputs, &targets)
                .expect("loss");
            assert_eq!(gradients.len(), outputs.len(), "{}", kind.name());
            assert!(schedule.address(loss).is_ok(), "{}", kind.name());
            assert!(schedule.operations() >= 4, "{}", kind.name());
        }
    }

    #[test]
    fn a_loss_rejects_an_empty_output_list_and_a_mismatched_target_list() {
        let mut schedule = Schedule::new();
        let output = schedule.scalar(1.0).expect("slot");
        assert!(
            Loss::SquaredError
                .gradient(&mut schedule, &[], &[])
                .is_err()
        );
        assert!(
            Loss::SquaredError
                .gradient(&mut schedule, &[output], &[])
                .is_err()
        );
        assert!(
            Loss::Huber { delta: 0.0 }
                .gradient(&mut schedule, &[output], &[output])
                .is_err()
        );
    }

    #[test]
    fn every_rate_schedule_evaluates_its_step_on_the_device() {
        for kind in RateSchedule::ALL {
            let mut schedule = Schedule::new();
            let base = schedule.scalar(0.5).expect("slot");
            // Step zero of a decaying schedule reaches the base rate itself.
            let first = kind.rate(&mut schedule, base, 0).expect("rate");
            let later = kind.rate(&mut schedule, base, 2).expect("rate");
            assert!(schedule.address(first).is_ok(), "{}", kind.name());
            assert!(schedule.address(later).is_ok(), "{}", kind.name());
            assert!(schedule.operations() >= 2, "{}", kind.name());
        }
        let mut schedule = Schedule::new();
        let base = schedule.scalar(0.5).expect("slot");
        assert!(
            RateSchedule::CosineDecay { period: 0.0 }
                .rate(&mut schedule, base, 1)
                .is_err()
        );
    }

    #[test]
    fn a_norm_clip_publishes_a_norm_a_scale_and_one_gradient_per_input() {
        let mut schedule = Schedule::new();
        let gradients: Vec<Slot> = [3.0_f32, 4.0, 0.0, 0.0]
            .iter()
            .map(|value| schedule.scalar(*value).expect("slot"))
            .collect();
        let clip =
            global_norm_clip(&mut schedule, &gradients, 2.5).expect("clip");
        assert_eq!(clip.gradients.len(), gradients.len());
        assert!(schedule.address(clip.norm).is_ok());
        assert!(schedule.address(clip.scale).is_ok());
        assert!(global_norm_clip(&mut schedule, &[], 2.5).is_err());
        assert!(global_norm_clip(&mut schedule, &gradients, 0.0).is_err());
    }

    #[test]
    fn a_reduction_of_one_slot_reaches_that_slot_without_a_kernel() {
        let mut schedule = Schedule::new();
        let only = schedule.scalar(2.0).expect("slot");
        assert_eq!(schedule.sum(&[only]).expect("sum"), only);
        assert_eq!(schedule.operations(), 0);
        let second = schedule.scalar(3.0).expect("slot");
        let total = schedule.sum(&[only, second]).expect("sum");
        assert_ne!(total, only);
        assert_eq!(schedule.operations(), 1);
        assert!(schedule.sum(&[]).is_err());
        schedule.magnitude(only).expect("magnitude");
        assert_eq!(schedule.operations(), 3);
    }

    #[test]
    fn a_combination_reads_one_slot_as_both_operands() {
        let mut schedule = Schedule::new();
        let value = schedule.scalar(3.0).expect("slot");
        // The encoder accepts a right operand that aliases the source, which
        // is how a square reaches the device in one command.
        let square = schedule
            .combine(value, value, Combine::Multiply)
            .expect("square");
        assert_ne!(square, value);
        assert_eq!(schedule.operations(), 1);
        // Every destination the schedule hands out is fresh, so a kernel never
        // writes the window it reads its scalar operand from.
        let again = schedule
            .combine(square, value, Combine::Subtract)
            .expect("difference");
        assert_ne!(again, square);
        assert_ne!(again, value);
    }

    #[test]
    fn a_full_value_region_rejects_further_slots() {
        let mut schedule = Schedule::new();
        for _ in 0..SLOTS {
            schedule.scalar(0.0).expect("slot");
        }
        assert!(schedule.scalar(0.0).is_err());
    }
}
