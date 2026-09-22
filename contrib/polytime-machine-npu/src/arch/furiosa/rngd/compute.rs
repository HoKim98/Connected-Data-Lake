//! Scalar FP32 computation graphs lowered into native RNGD vector tasks.
//! Arithmetic and intermediates remain on the NPU; this conservative schedule
//! is a correctness path, not a claim of peak tensor throughput.
use super::{
    float::{self, Operation},
    model,
};
use crate::{Error, Result};

pub const ARENA: u64 = 0xc010800000;
const MAX_VALUES: usize = 32768;
const CHUNK_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Value(usize);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Binary {
    Add,
    Subtract,
    Multiply,
    Divide,
    Minimum,
    Maximum,
}

/// A graph owns all value handles. A handle must only be used with the graph
/// that returned it. `run_program` accepts inputs in creation order.
#[derive(Clone, Copy)]
enum Node {
    Leaf,
    Unary(Value, Operation),
    Binary(Value, Value, Binary),
}

#[derive(Default)]
pub struct Program {
    initial: Vec<u8>,
    nodes: Vec<Node>,
    inputs: Vec<Value>,
    outputs: Vec<Value>,
    chunks: Vec<Vec<u8>>,
    previous: Option<usize>,
    operations: usize,
}
impl Program {
    pub fn new() -> Self {
        Self::default()
    }

    fn value(&mut self, initial: f32) -> Result<Value> {
        if !initial.is_finite() {
            return Err(Error::Invalid("nonfinite graph constant"));
        }
        let index = self.initial.len() / 32;
        if index >= MAX_VALUES {
            return Err(Error::Invalid("FP graph exceeds reserved arena"));
        }
        self.initial.resize(self.initial.len() + 32, 0);
        self.nodes.push(Node::Leaf);
        self.initial[index * 32..index * 32 + 4]
            .copy_from_slice(&initial.to_le_bytes());
        Ok(Value(index))
    }

    fn address(&self, value: Value) -> Result<u64> {
        if value.0 >= self.initial.len() / 32 {
            return Err(Error::Invalid("unknown graph value"));
        }
        Ok(ARENA + u64::try_from(value.0 * 32).expect("arena bound"))
    }

    pub fn input(&mut self) -> Result<Value> {
        let v = self.value(0.0)?;
        self.inputs.push(v);
        Ok(v)
    }

    pub fn constant(&mut self, value: f32) -> Result<Value> {
        self.value(value)
    }

    pub fn unary(
        &mut self,
        input: Value,
        operation: Operation,
    ) -> Result<Value> {
        let source = self.address(input)?;
        let out = self.value(0.0)?;
        let code = float::task_4(source, self.address(out)?, operation)?;
        self.append(&code);
        self.nodes[out.0] = Node::Unary(input, operation);
        Ok(out)
    }

    pub fn binary(
        &mut self,
        left: Value,
        right: Value,
        operation: Binary,
    ) -> Result<Value> {
        let source = self.address(left)?;
        let rhs = self.address(right)?;
        let out = self.value(0.0)?;
        let op = match operation {
            Binary::Add => Operation::Add(0.0),
            Binary::Subtract => Operation::Subtract(0.0),
            Binary::Multiply => Operation::Multiply(0.0),
            Binary::Divide => Operation::Divide(1.0),
            Binary::Minimum => Operation::Minimum(0.0),
            Binary::Maximum => Operation::Maximum(0.0),
        };
        let code = float::scalar_rhs_task(source, rhs, self.address(out)?, op)?;
        self.append(&code);
        self.nodes[out.0] = Node::Binary(left, right, operation);
        Ok(out)
    }

    pub fn outputs(&mut self, values: &[Value]) -> Result<()> {
        for &v in values {
            self.address(v)?;
        }
        self.outputs = values.to_vec();
        Ok(())
    }

    pub fn silu(&mut self, x: Value) -> Result<Value> {
        let s = self.unary(x, Operation::Sigmoid)?;
        self.binary(x, s, Binary::Multiply)
    }

    /// Max-subtracted softmax. All reductions and exponentials run on RNGD.
    /// Min/max gradients are not implemented; differentiating this graph
    /// explicitly returns an error.
    pub fn softmax(&mut self, values: &[Value]) -> Result<Vec<Value>> {
        let mut maximum =
            *values.first().ok_or(Error::Invalid("empty softmax"))?;
        self.address(maximum)?;
        for &v in &values[1..] {
            maximum = self.binary(maximum, v, Binary::Maximum)?;
        }
        let mut denominator = self.constant(0.0)?;
        let mut exponentials = Vec::with_capacity(values.len());
        for &v in values {
            let shifted = self.binary(v, maximum, Binary::Subtract)?;
            let exp = self.unary(shifted, Operation::Exp)?;
            denominator = self.binary(denominator, exp, Binary::Add)?;
            exponentials.push(exp);
        }
        exponentials
            .into_iter()
            .map(|v| self.binary(v, denominator, Binary::Divide))
            .collect()
    }

    /// Gaussian-error GELU: 0.5*x*(1+erf(x/sqrt(2))).
    pub fn gelu(&mut self, x: Value) -> Result<Value> {
        let scaled = self
            .unary(x, Operation::Multiply(core::f32::consts::FRAC_1_SQRT_2))?;
        let erf = self.unary(scaled, Operation::Erf)?;
        let plus = self.unary(erf, Operation::Add(1.0))?;
        let product = self.binary(x, plus, Binary::Multiply)?;
        self.unary(product, Operation::Multiply(0.5))
    }

    /// Tanh-approximated GELU: 0.5*x*(1+tanh(sqrt(2/pi)*(x+0.044715*x^3))),
    /// the activation the gemma and phi lines specify.
    pub fn gelu_tanh(&mut self, x: Value) -> Result<Value> {
        let square = self.binary(x, x, Binary::Multiply)?;
        let cube = self.binary(square, x, Binary::Multiply)?;
        let weighted = self.unary(cube, Operation::Multiply(0.044_715))?;
        let inner = self.binary(x, weighted, Binary::Add)?;
        let scaled =
            self.unary(inner, Operation::Multiply(0.797_884_56))?;
        let bounded = self.unary(scaled, Operation::Tanh)?;
        let plus = self.unary(bounded, Operation::Add(1.0))?;
        let product = self.binary(x, plus, Binary::Multiply)?;
        self.unary(product, Operation::Multiply(0.5))
    }

    /// Softplus: max(x,0) + log(1+exp(-|x|)). The exponential reads a value
    /// at or below zero, so the result stays finite across the whole FP32
    /// range and a time step built on it reaches its published clamp with a
    /// real value.
    pub fn softplus(&mut self, x: Value) -> Result<Value> {
        let rectified = self.unary(x, Operation::Maximum(0.0))?;
        let folded = self.unary(x, Operation::Minimum(0.0))?;
        // min(x, 0) - max(x, 0) is the negated magnitude of x.
        let negated = self.binary(folded, rectified, Binary::Subtract)?;
        let exp = self.unary(negated, Operation::Exp)?;
        let plus = self.unary(exp, Operation::Add(1.0))?;
        let log = self.unary(plus, Operation::Log)?;
        self.binary(rectified, log, Binary::Add)
    }

    /// Mish: x*tanh(log(1+exp(x))). Finite-range formula; overflow-stable
    /// softplus requires additional range selection and is not claimed here.
    pub fn mish(&mut self, x: Value) -> Result<Value> {
        let exp = self.unary(x, Operation::Exp)?;
        let plus = self.unary(exp, Operation::Add(1.0))?;
        let log = self.unary(plus, Operation::Log)?;
        let tanh = self.unary(log, Operation::Tanh)?;
        self.binary(x, tanh, Binary::Multiply)
    }

    fn append(&mut self, code: &[u8]) {
        if self
            .chunks
            .last()
            .is_none_or(|c| c.len() + code.len() > CHUNK_BYTES)
        {
            self.chunks.push(Vec::new());
            self.previous = None;
        }
        let chunk = self.chunks.last_mut().expect("chunk exists");
        if let Some(start) = self.previous {
            model::link(&mut chunk[start..], 0x1e0, 2816);
        }
        self.previous = Some(chunk.len());
        chunk.extend_from_slice(code);
        self.operations += 1;
    }

    pub fn output_offsets(&self) -> Vec<usize> {
        self.outputs.iter().map(|v| v.0 * 32).collect()
    }

    pub fn operations(&self) -> usize {
        self.operations
    }

    pub fn input_count(&self) -> usize {
        self.inputs.len()
    }

    pub fn chunks(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        self.chunks.iter().map(Vec::as_slice)
    }

    pub fn initial_bytes(&self, inputs: &[f32]) -> Result<Vec<u8>> {
        if inputs.len() != self.inputs.len()
            || inputs.iter().any(|v| !v.is_finite())
        {
            return Err(Error::Invalid("incorrect FP program inputs"));
        }
        let mut bytes = self.initial.clone();
        for (v, x) in self.inputs.iter().zip(inputs) {
            bytes[v.0 * 32..v.0 * 32 + 4].copy_from_slice(&x.to_le_bytes());
        }
        Ok(bytes)
    }

    pub fn decode_outputs(&self, bytes: &[u8]) -> Result<Vec<f32>> {
        if bytes.len() != self.initial.len() {
            return Err(Error::Invalid("incorrect FP arena readback length"));
        }
        Ok(self
            .outputs
            .iter()
            .map(|v| {
                f32::from_le_bytes(
                    bytes[v.0 * 32..v.0 * 32 + 4]
                        .try_into()
                        .expect("value bounds"),
                )
            })
            .collect())
    }
}

impl Program {
    /// Reverse-mode derivatives for a scalar loss. The returned gradients are
    /// values in this graph, so updates and further steps stay device-resident.
    /// Derivatives follow real-valued formulas, not bitwise SFU approximations.
    pub fn gradients(
        &mut self,
        loss: Value,
        wrt: &[Value],
    ) -> Result<Vec<Value>> {
        self.address(loss)?;
        for &v in wrt {
            self.address(v)?;
        }
        let count = self.nodes.len();
        let mut gradients = vec![None; count];
        let one = self.constant(1.0)?;
        let zero = self.constant(0.0)?;
        gradients[loss.0] = Some(one);
        for index in (0..=loss.0).rev() {
            let Some(g) = gradients[index] else { continue };
            let mut contributions = Vec::with_capacity(2);
            match self.nodes[index] {
                Node::Leaf => {}
                Node::Unary(x, op) => {
                    let output = Value(index);
                    let derivative = match op {
                        Operation::Minimum(_) | Operation::Maximum(_) => {
                            return Err(Error::Invalid(
                                "min/max gradient is not implemented",
                            ));
                        }
                        Operation::Add(_) | Operation::ClipAdd(_) | Operation::Subtract(_) => one,
                        Operation::Multiply(c) | Operation::MultiplySecond(c) | Operation::MultiplyOnFma(c) => self.constant(c)?,
                        Operation::MultiplyAdd { multiplier, .. } => {
                            self.constant(multiplier)?
                        }
                        Operation::Divide(c) => self.constant(1.0 / c)?,
                        Operation::Exp => output,
                        Operation::NegExp => {
                            self.unary(output, Operation::Multiply(-1.0))?
                        }
                        Operation::Log => {
                            self.binary(one, x, Binary::Divide)?
                        }
                        Operation::Sqrt => {
                            let half = self.constant(0.5)?;
                            self.binary(half, output, Binary::Divide)?
                        }
                        Operation::Sin => self.unary(x, Operation::Cos)?,
                        Operation::Cos => {
                            let sin = self.unary(x, Operation::Sin)?;
                            self.unary(sin, Operation::Multiply(-1.0))?
                        }
                        Operation::Sigmoid => {
                            let complement =
                                self.binary(one, output, Binary::Subtract)?;
                            self.binary(output, complement, Binary::Multiply)?
                        }
                        Operation::Tanh => {
                            let square =
                                self.binary(output, output, Binary::Multiply)?;
                            self.binary(one, square, Binary::Subtract)?
                        }
                        Operation::Erf => {
                            let square = self.binary(x, x, Binary::Multiply)?;
                            let exp = self.unary(square, Operation::NegExp)?;
                            self.unary(
                                exp,
                                Operation::Multiply(
                                    2.0 / core::f32::consts::PI.sqrt(),
                                ),
                            )?
                        }
                    };
                    contributions.push((
                        x,
                        self.binary(g, derivative, Binary::Multiply)?,
                    ));
                }
                Node::Binary(x, y, op) => match op {
                    Binary::Minimum | Binary::Maximum => {
                        return Err(Error::Invalid(
                            "min/max gradient is not implemented",
                        ));
                    }
                    Binary::Add => {
                        contributions.push((x, g));
                        contributions.push((y, g));
                    }
                    Binary::Subtract => {
                        contributions.push((x, g));
                        contributions.push((
                            y,
                            self.unary(g, Operation::Multiply(-1.0))?,
                        ));
                    }
                    Binary::Multiply => {
                        contributions
                            .push((x, self.binary(g, y, Binary::Multiply)?));
                        contributions
                            .push((y, self.binary(g, x, Binary::Multiply)?));
                    }
                    Binary::Divide => {
                        let dx = self.binary(g, y, Binary::Divide)?;
                        let ratio = self.binary(x, y, Binary::Divide)?;
                        let dy = self.binary(dx, ratio, Binary::Multiply)?;
                        contributions.push((x, dx));
                        contributions.push((
                            y,
                            self.unary(dy, Operation::Multiply(-1.0))?,
                        ));
                    }
                },
            }
            for (value, contribution) in contributions {
                gradients[value.0] = Some(match gradients[value.0] {
                    Some(previous) => {
                        self.binary(previous, contribution, Binary::Add)?
                    }
                    None => contribution,
                });
            }
        }
        Ok(wrt.iter().map(|v| gradients[v.0].unwrap_or(zero)).collect())
    }

    pub fn sgd(
        &mut self,
        loss: Value,
        parameters: &[Value],
        learning_rate: f32,
    ) -> Result<Vec<Value>> {
        if !learning_rate.is_finite() || learning_rate <= 0.0 {
            return Err(Error::Invalid(
                "SGD learning rate must be positive and finite",
            ));
        }
        let gradients = self.gradients(loss, parameters)?;
        parameters
            .iter()
            .zip(gradients)
            .map(|(&parameter, gradient)| {
                let update =
                    self.unary(gradient, Operation::Multiply(learning_rate))?;
                self.binary(parameter, update, Binary::Subtract)
            })
            .collect()
    }

    /// Compressed sparse-row matrix-vector product. Coefficients may be graph
    /// inputs or computed values. No dense materialization is performed.
    pub fn csr_matvec(
        &mut self,
        row_offsets: &[usize],
        columns: &[usize],
        values: &[Value],
        input: &[Value],
    ) -> Result<Vec<Value>> {
        if row_offsets.len() < 2
            || row_offsets[0] != 0
            || row_offsets.last() != Some(&values.len())
            || columns.len() != values.len()
            || row_offsets.windows(2).any(|w| w[0] > w[1])
            || columns.iter().any(|&c| c >= input.len())
        {
            return Err(Error::Invalid("invalid CSR matrix"));
        }
        for &v in values.iter().chain(input) {
            self.address(v)?;
        }
        let zero = self.constant(0.0)?;
        row_offsets
            .windows(2)
            .map(|row| {
                let mut total = zero;
                for index in row[0]..row[1] {
                    let product = self.binary(
                        values[index],
                        input[columns[index]],
                        Binary::Multiply,
                    )?;
                    total = if index == row[0] {
                        product
                    } else {
                        self.binary(total, product, Binary::Add)?
                    };
                }
                Ok(total)
            })
            .collect()
    }

    /// Iterative radix-2 Cooley–Tukey FFT of interleaved real/imaginary value
    /// pairs. Twiddles are compile-time constants; all butterflies run on RNGD.
    /// Inverse transforms divide by N. Length must be a power of two <= 256.
    pub fn fft(
        &mut self,
        input: &[(Value, Value)],
        inverse: bool,
    ) -> Result<Vec<(Value, Value)>> {
        let n = input.len();
        if n == 0 || !n.is_power_of_two() || n > 256 {
            return Err(Error::Invalid(
                "FFT length must be a power of two in 1..=256",
            ));
        }
        for &(re, im) in input {
            self.address(re)?;
            self.address(im)?;
        }
        let bits = n.trailing_zeros();
        let mut output: Vec<_> = (0..n)
            .map(|j| {
                input[if bits == 0 {
                    0
                } else {
                    j.reverse_bits() >> (usize::BITS - bits)
                }]
            })
            .collect();
        let mut width = 2;
        while width <= n {
            for base in (0..n).step_by(width) {
                for j in 0..width / 2 {
                    let leg = u16::try_from(j)
                        .map_err(|_| Error::Invalid("FFT leg index"))?;
                    let span = u16::try_from(width)
                        .map_err(|_| Error::Invalid("FFT stage width"))?;
                    let angle = (if inverse { 2.0 } else { -2.0 })
                        * core::f32::consts::PI
                        * f32::from(leg)
                        / f32::from(span);
                    let (s, c) = angle.sin_cos();
                    let (re, im) = output[base + j + width / 2];
                    let rc = self.unary(re, Operation::Multiply(c))?;
                    let is = self.unary(im, Operation::Multiply(s))?;
                    let rs = self.unary(re, Operation::Multiply(s))?;
                    let ic = self.unary(im, Operation::Multiply(c))?;
                    let tr = self.binary(rc, is, Binary::Subtract)?;
                    let ti = self.binary(rs, ic, Binary::Add)?;
                    let (ar, ai) = output[base + j];
                    output[base + j] = (
                        self.binary(ar, tr, Binary::Add)?,
                        self.binary(ai, ti, Binary::Add)?,
                    );
                    output[base + j + width / 2] = (
                        self.binary(ar, tr, Binary::Subtract)?,
                        self.binary(ai, ti, Binary::Subtract)?,
                    );
                }
            }
            width *= 2;
        }
        if inverse {
            let length = f32::from(
                u16::try_from(n).map_err(|_| Error::Invalid("FFT length"))?,
            );
            for (re, im) in &mut output {
                let n = length;
                *re = self.unary(*re, Operation::Divide(n))?;
                *im = self.unary(*im, Operation::Divide(n))?;
            }
        }
        Ok(output)
    }
}

// ---------------------------------------------------------------------------
// Fourier transform schedules
// ---------------------------------------------------------------------------

/// First byte of the DRAM window the Fourier probe owns. The window sits above
/// every other reachable probe region, so a transform run and a neighbouring
/// probe keep separate device memory.
pub const FFT_ARENA: u64 = 0xc010_fe00_00;
/// Bytes the Fourier arena spans: one 64-KiB window of the reachable DRAM
/// range, the span one probe owns.
pub const FFT_ARENA_BYTES: usize = 0x1_0000;
/// Bytes one FP32 lane-zero value occupies. The vector cluster reads and
/// writes 32-byte windows, so one scalar owns one window.
pub const FFT_SLOT_BYTES: usize = 32;
/// Slots the arena holds in total.
const FFT_SLOTS: usize = FFT_ARENA_BYTES / FFT_SLOT_BYTES;
/// First slot of the scratch pool. Slots below it carry samples and results;
/// slots above it carry the butterfly registers one group allocates.
const FFT_POOL: usize = FFT_SLOTS / 2;
/// Longest complex transform the sample region holds. A complex mode owns two
/// slots per point, so the sample region bounds the length.
pub const FFT_MAX_POINTS: usize = FFT_POOL / 2;
/// Shortest transform the butterfly schedule retires: one two-point butterfly.
pub const FFT_MIN_POINTS: usize = 2;
/// Transform sizes the probe sweeps: every power of two the arena holds.
pub const FFT_SIZES: [usize; 9] = [2, 4, 8, 16, 32, 64, 128, 256, 512];

/// Direction the schedule gives its twiddle angles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Analysis transform, twiddle angle `-2 pi e / width`.
    Forward,
    /// Synthesis transform, twiddle angle `+2 pi e / width`, with the `1/length`
    /// output scale folded into the closing stage.
    Inverse,
}

impl Direction {
    /// Sign the twiddle angle carries.
    pub fn sign(self) -> f32 {
        match self {
            Self::Forward => -1.0,
            Self::Inverse => 1.0,
        }
    }

    /// Short lowercase name the probe prints.
    pub fn name(self) -> &'static str {
        match self {
            Self::Forward => "forward",
            Self::Inverse => "inverse",
        }
    }

    /// Both directions the schedule supports.
    pub const ALL: [Self; 2] = [Self::Forward, Self::Inverse];
}

/// Sample domain the transform reads and writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Domain {
    /// Interleaved real and imaginary FP32 pairs on both sides.
    Complex,
    /// Real samples on the time side and a Hermitian spectrum on the frequency
    /// side, carried through a half-length complex transform and a split step.
    Real,
}

impl Domain {
    /// Short lowercase name the probe prints.
    pub fn name(self) -> &'static str {
        match self {
            Self::Complex => "complex",
            Self::Real => "real",
        }
    }

    /// Both domains the schedule supports.
    pub const ALL: [Self; 2] = [Self::Complex, Self::Real];
}

/// Butterfly radix one stage retires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Radix {
    /// Two-point butterflies, one stage per binary digit.
    Two,
    /// Four-point butterflies, three twiddle multiplies per group.
    Four,
    /// Eight-point butterflies, seven twiddle multiplies per group.
    Eight,
    /// Sixteen-point butterflies, fifteen twiddle multiplies per group.
    Sixteen,
}

impl Radix {
    /// Points one butterfly group retires.
    pub fn points(self) -> usize {
        match self {
            Self::Two => 2,
            Self::Four => 4,
            Self::Eight => 8,
            Self::Sixteen => 16,
        }
    }

    /// Every radix the butterfly schedule allows. The radix-point core builds
    /// each group from two-point butterflies, so every power of two the arena
    /// holds joins the ladder.
    pub const ALL: [Self; 4] =
        [Self::Two, Self::Four, Self::Eight, Self::Sixteen];
}

/// One transform mode: a size, a radix, a direction and a domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transform {
    /// Samples the time side carries. A complex mode reads `points` complex
    /// values; a real mode reads `points` real values.
    pub points: usize,
    /// Radix every butterfly stage retires.
    pub radix: Radix,
    /// Direction the twiddle angles follow.
    pub direction: Direction,
    /// Domain the time side carries.
    pub domain: Domain,
}

impl Transform {
    /// Length of the complex transform the schedule runs. A real mode packs
    /// pairs of real samples into one complex point, so it halves the length.
    pub fn complex_length(self) -> usize {
        match self.domain {
            Domain::Complex => self.points,
            Domain::Real => self.points / 2,
        }
    }

    /// Butterfly stages the schedule runs, one per radix digit of the complex
    /// length.
    ///
    /// # Errors
    /// Rejects a size the radix leaves with a remainder and a size the arena
    /// holds no room for.
    pub fn stages(self) -> Result<usize> {
        let radix = self.radix.points();
        let length = self.complex_length();
        if self.points < FFT_MIN_POINTS
            || !self.points.is_power_of_two()
            || self.points > FFT_MAX_POINTS
            || length < radix
        {
            return Err(Error::Invalid("FFT size sits outside the arena"));
        }
        let mut stages = 0;
        let mut width = 1;
        while width < length {
            width *= radix;
            stages += 1;
        }
        if width == length {
            Ok(stages)
        } else {
            Err(Error::Invalid("FFT length is no power of the radix"))
        }
    }

    /// FP32 values the probe uploads for this mode.
    ///
    /// # Errors
    /// Rejects an unsupported mode.
    pub fn samples(self) -> Result<usize> {
        self.stages()?;
        Ok(match (self.domain, self.direction) {
            (Domain::Complex, _) | (Domain::Real, Direction::Inverse) => {
                self.points * 2
            }
            (Domain::Real, Direction::Forward) => self.points,
        })
    }

    /// FP32 values the probe reads back for this mode.
    ///
    /// # Errors
    /// Rejects an unsupported mode.
    pub fn results(self) -> Result<usize> {
        self.stages()?;
        Ok(match (self.domain, self.direction) {
            (Domain::Complex, _) | (Domain::Real, Direction::Forward) => {
                self.points * 2
            }
            (Domain::Real, Direction::Inverse) => self.points,
        })
    }

    /// Name the probe, the verifier and the pinned evidence share.
    pub fn name(self) -> String {
        format!(
            "{}-{}-radix{}-{}",
            self.domain.name(),
            self.direction.name(),
            self.radix.points(),
            self.points
        )
    }

    /// Every mode the butterfly schedule supports across [`FFT_SIZES`]:
    /// both directions, both domains, and each radix whose powers reach the
    /// complex length.
    pub fn modes() -> Vec<Self> {
        let mut modes = Vec::new();
        for domain in Domain::ALL {
            for points in FFT_SIZES {
                for radix in Radix::ALL {
                    for direction in Direction::ALL {
                        let mode = Self {
                            points,
                            radix,
                            direction,
                            domain,
                        };
                        if mode.stages().is_ok() {
                            modes.push(mode);
                        }
                    }
                }
            }
        }
        modes
    }

    /// Deterministic sample fixture the probe transforms. A complex mode reads
    /// interleaved pairs, a real forward mode reads real samples, and a real
    /// inverse mode reads a Hermitian spectrum built by construction, so its
    /// exact inverse transform lands on real samples.
    ///
    /// # Errors
    /// Rejects an unsupported mode.
    pub fn fixture(self) -> Result<Vec<f32>> {
        let count = self.samples()?;
        let mut state = 0x2545_f491_4f6c_dd1d
            ^ u64::try_from(self.points).map_err(|_| Error::Invalid("size"))?
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            ^ u64::try_from(self.radix.points())
                .map_err(|_| Error::Invalid("radix"))?
                .wrapping_mul(0xbf58_476d_1ce4_e5b9)
            ^ u64::from(self.direction == Direction::Inverse)
                .wrapping_mul(0x94d0_49bb_1331_11eb)
            ^ u64::from(self.domain == Domain::Real)
                .wrapping_mul(0xd6e8_feb8_6659_fd93);
        let mut next = move || {
            state = state
                .wrapping_mul(0x5851_f42d_4c95_7f2d)
                .wrapping_add(0x1405_7b7e_f767_814f);
            let raw = u16::try_from((state >> 40) & 0xffff)
                .map_err(|_| Error::Invalid("fixture draw"))?;
            Ok::<f32, Error>(f32::from(raw) / 32768.0 - 1.0)
        };
        if self.domain == Domain::Real && self.direction == Direction::Inverse {
            // A Hermitian spectrum: real direct-current and Nyquist bins, and
            // conjugate mirrors above the Nyquist bin.
            let mut values = vec![0.0_f32; count];
            let half = self.points / 2;
            values[0] = next()?;
            values[half * 2] = next()?;
            for bin in 1..half {
                let re = next()?;
                let im = next()?;
                values[bin * 2] = re;
                values[bin * 2 + 1] = im;
                values[(self.points - bin) * 2] = re;
                values[(self.points - bin) * 2 + 1] = -im;
            }
            return Ok(values);
        }
        (0..count).map(|_| next()).collect()
    }

    /// Arena image the probe uploads: a zeroed window with the fixture placed
    /// one value per 32-byte slot, so every vector lane reads a defined value.
    ///
    /// # Errors
    /// Rejects a fixture whose length misses the mode and a nonfinite value.
    pub fn initial_bytes(self, samples: &[f32]) -> Result<Vec<u8>> {
        if samples.len() != self.samples()?
            || samples.iter().any(|value| !value.is_finite())
        {
            return Err(Error::Invalid("incorrect FFT sample vector"));
        }
        let mut bytes = vec![0_u8; FFT_ARENA_BYTES];
        for (slot, value) in samples.iter().enumerate() {
            let start = slot * FFT_SLOT_BYTES;
            bytes[start..start + 4].copy_from_slice(&value.to_le_bytes());
        }
        Ok(bytes)
    }

    /// Bytes the probe reads back from [`FFT_ARENA`].
    ///
    /// # Errors
    /// Rejects an unsupported mode.
    pub fn readback_bytes(self) -> Result<usize> {
        Ok(self.results()? * FFT_SLOT_BYTES)
    }

    /// Results the readback carries, one FP32 value per 32-byte slot.
    ///
    /// # Errors
    /// Rejects a readback whose length misses the mode.
    pub fn decode(self, bytes: &[u8]) -> Result<Vec<f32>> {
        if bytes.len() != self.readback_bytes()? {
            return Err(Error::Invalid("incorrect FFT readback length"));
        }
        bytes
            .chunks_exact(FFT_SLOT_BYTES)
            .map(|slot| {
                let head: [u8; 4] = slot
                    .get(..4)
                    .and_then(|head| head.try_into().ok())
                    .ok_or(Error::Invalid("FFT slot holds four value bytes"))?;
                Ok(f32::from_le_bytes(head))
            })
            .collect()
    }

    /// Widest departure from conjugate symmetry in a published real forward
    /// spectrum. A real signal owns a Hermitian spectrum, so the direct-current
    /// and Nyquist bins stay real and bin `k` mirrors bin `points - k` under
    /// conjugation. The gap covers every one of those relations, the two
    /// axis bins included.
    ///
    /// # Errors
    /// Rejects a mode outside the real forward domain and a spectrum whose
    /// length misses the mode.
    pub fn hermitian_gap(self, observed: &[f32]) -> Result<f64> {
        if self.domain != Domain::Real || self.direction != Direction::Forward {
            return Err(Error::Invalid("mode publishes no Hermitian spectrum"));
        }
        if observed.len() != self.results()? {
            return Err(Error::Invalid("incorrect FFT readback length"));
        }
        let at = |index: usize| -> Result<f64> {
            observed
                .get(index)
                .map(|value| f64::from(*value))
                .ok_or(Error::Invalid("spectrum bin leaves the readback"))
        };
        let half = self.points / 2;
        let mut widest = at(1)?.abs().max(at(half * 2 + 1)?.abs());
        for bin in 1..half {
            let mirror = self.points - bin;
            widest = widest
                .max((at(bin * 2)? - at(mirror * 2)?).abs())
                .max((at(bin * 2 + 1)? + at(mirror * 2 + 1)?).abs());
        }
        Ok(widest)
    }

    /// Lower this mode into native vector tasks.
    ///
    /// # Errors
    /// Rejects an unsupported mode and a slot outside the arena.
    pub fn schedule(self) -> Result<Schedule> {
        let mut emitter = TaskEmitter::default();
        let groups = self.emit(&mut emitter)?;
        Ok(Schedule {
            transform: self,
            chunks: emitter.chunks,
            operations: emitter.operations,
            groups,
        })
    }

    /// Replay the emitted schedule in host FP32 arithmetic, so a test reads the
    /// butterfly order and the twiddle constants without a device.
    ///
    /// # Errors
    /// Rejects an unsupported mode and a fixture whose length misses the mode.
    pub fn evaluate(self, samples: &[f32]) -> Result<Vec<f32>> {
        if samples.len() != self.samples()? {
            return Err(Error::Invalid("incorrect FFT sample vector"));
        }
        let mut emitter = HostEmitter {
            values: vec![0.0; FFT_SLOTS],
        };
        emitter
            .values
            .get_mut(..samples.len())
            .ok_or(Error::Invalid("FFT fixture leaves the arena"))?
            .copy_from_slice(samples);
        self.emit(&mut emitter)?;
        Ok(emitter.values[..self.results()?].to_vec())
    }

    fn emit<E: Emitter>(self, emitter: &mut E) -> Result<usize> {
        self.stages()?;
        let mut planner = Planner {
            emitter,
            pool: FFT_POOL,
            groups: 0,
        };
        let length = self.complex_length();
        let sign = self.direction.sign();
        match (self.domain, self.direction) {
            (Domain::Complex, _) => {
                planner.complex_transform(length, self.radix.points(), sign, 0)?;
            }
            (Domain::Real, Direction::Forward) => {
                planner.complex_transform(length, self.radix.points(), -1.0, 0)?;
                planner.split_forward(self.points)?;
            }
            (Domain::Real, Direction::Inverse) => {
                planner.split_inverse(self.points)?;
                planner.complex_transform(length, self.radix.points(), 1.0, 0)?;
            }
        }
        Ok(planner.groups)
    }
}

/// One lowered transform: the chunked task stream, the operation count and the
/// butterfly group count.
pub struct Schedule {
    transform: Transform,
    chunks: Vec<Vec<u8>>,
    operations: usize,
    groups: usize,
}

impl Schedule {
    /// Mode this schedule lowers.
    pub fn transform(&self) -> Transform {
        self.transform
    }

    /// Task chunks, in launch order. Each chunk chains its tasks, so one launch
    /// retires every operation the chunk carries.
    pub fn chunks(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        self.chunks.iter().map(Vec::as_slice)
    }

    /// Vector tasks the whole schedule emits.
    pub fn operations(&self) -> usize {
        self.operations
    }

    /// Butterfly groups the whole schedule retires, each one a radix-point
    /// transform with its twiddle multiplies.
    pub fn groups(&self) -> usize {
        self.groups
    }

    /// Bytes the whole task stream occupies.
    pub fn task_bytes(&self) -> usize {
        self.chunks.iter().map(Vec::len).sum()
    }

    /// Fingerprint of the encoded task stream, an FNV-1a digest over every
    /// chunk in launch order. A run records the digest, so the pinned evidence
    /// names the exact bytes the device retires.
    pub fn digest(&self) -> u64 {
        let mut hash = 0xcbf2_9ce4_8422_2325_u64;
        for chunk in &self.chunks {
            for byte in chunk {
                hash ^= u64::from(*byte);
                hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
        hash
    }
}

/// Sink the planner writes its three device operations to.
trait Emitter {
    /// `destination = source * factor`, one FP32 multiply per lane.
    fn scale(
        &mut self,
        destination: usize,
        source: usize,
        factor: f32,
    ) -> Result<()>;
    /// `destination = left + right`, with `right` read as a device scalar.
    fn sum(
        &mut self,
        destination: usize,
        left: usize,
        right: usize,
    ) -> Result<()>;
    /// `destination = left - right`, with `right` read as a device scalar.
    fn difference(
        &mut self,
        destination: usize,
        left: usize,
        right: usize,
    ) -> Result<()>;
}

fn fft_address(slot: usize) -> Result<u64> {
    if slot >= FFT_SLOTS {
        return Err(Error::Invalid("FFT slot leaves the arena"));
    }
    Ok(FFT_ARENA
        + u64::try_from(slot * FFT_SLOT_BYTES)
            .map_err(|_| Error::Invalid("FFT slot address"))?)
}

#[derive(Default)]
struct TaskEmitter {
    chunks: Vec<Vec<u8>>,
    previous: Option<usize>,
    operations: usize,
}

impl TaskEmitter {
    fn append(&mut self, code: &[u8]) -> Result<()> {
        if self
            .chunks
            .last()
            .is_none_or(|chunk| chunk.len() + code.len() > CHUNK_BYTES)
        {
            self.chunks.push(Vec::new());
            self.previous = None;
        }
        let chunk = self
            .chunks
            .last_mut()
            .ok_or(Error::Invalid("FFT task stream holds a chunk"))?;
        if let Some(start) = self.previous {
            model::link(&mut chunk[start..], 0x1e0, 2816);
        }
        self.previous = Some(chunk.len());
        chunk.extend_from_slice(code);
        self.operations += 1;
        Ok(())
    }
}

impl Emitter for TaskEmitter {
    fn scale(
        &mut self,
        destination: usize,
        source: usize,
        factor: f32,
    ) -> Result<()> {
        let code = float::task_4(
            fft_address(source)?,
            fft_address(destination)?,
            Operation::Multiply(factor),
        )?;
        self.append(&code)
    }

    fn sum(
        &mut self,
        destination: usize,
        left: usize,
        right: usize,
    ) -> Result<()> {
        let code = float::scalar_rhs_task(
            fft_address(left)?,
            fft_address(right)?,
            fft_address(destination)?,
            Operation::Add(0.0),
        )?;
        self.append(&code)
    }

    fn difference(
        &mut self,
        destination: usize,
        left: usize,
        right: usize,
    ) -> Result<()> {
        let code = float::scalar_rhs_task(
            fft_address(left)?,
            fft_address(right)?,
            fft_address(destination)?,
            Operation::Subtract(0.0),
        )?;
        self.append(&code)
    }
}

struct HostEmitter {
    values: Vec<f32>,
}

impl HostEmitter {
    fn read(&self, slot: usize) -> Result<f32> {
        self.values
            .get(slot)
            .copied()
            .ok_or(Error::Invalid("FFT slot leaves the arena"))
    }

    fn write(&mut self, slot: usize, value: f32) -> Result<()> {
        *self
            .values
            .get_mut(slot)
            .ok_or(Error::Invalid("FFT slot leaves the arena"))? = value;
        Ok(())
    }
}

impl Emitter for HostEmitter {
    fn scale(
        &mut self,
        destination: usize,
        source: usize,
        factor: f32,
    ) -> Result<()> {
        if destination == source {
            return Err(Error::Invalid("FP windows overlap"));
        }
        let value = self.read(source)? * factor;
        self.write(destination, value)
    }

    fn sum(
        &mut self,
        destination: usize,
        left: usize,
        right: usize,
    ) -> Result<()> {
        if destination == left || destination == right {
            return Err(Error::Invalid("FP windows overlap"));
        }
        let value = self.read(left)? + self.read(right)?;
        self.write(destination, value)
    }

    fn difference(
        &mut self,
        destination: usize,
        left: usize,
        right: usize,
    ) -> Result<()> {
        if destination == left || destination == right {
            return Err(Error::Invalid("FP windows overlap"));
        }
        let value = self.read(left)? - self.read(right)?;
        self.write(destination, value)
    }
}

/// One complex register: the slot holding the real part and the slot holding
/// the imaginary part. Two registers share a slot freely, because a group
/// writes every result to a fresh slot.
#[derive(Clone, Copy)]
struct Pair {
    re: usize,
    im: usize,
}

struct Planner<'a, E: Emitter> {
    emitter: &'a mut E,
    pool: usize,
    groups: usize,
}

/// Exact twiddle factor `exp(sign * 2 pi i * exponent / width)`. The eight
/// angles that land on an axis or a diagonal carry exact constants, so the
/// schedule reaches an alias or a single multiply for them.
fn twiddle_factor(exponent: usize, width: usize, sign: f32) -> Result<(f32, f32)> {
    let root = core::f32::consts::FRAC_1_SQRT_2;
    let exponent = exponent % width;
    for (numerator, cosine, sine) in [
        (0, 1.0, 0.0),
        (1, root, root),
        (2, 0.0, 1.0),
        (3, -root, root),
        (4, -1.0, 0.0),
        (5, -root, -root),
        (6, 0.0, -1.0),
        (7, root, -root),
    ] {
        if exponent * 8 == numerator * width {
            return Ok((cosine, sign * sine));
        }
    }
    let scaled = f32::from(
        u16::try_from(exponent).map_err(|_| Error::Invalid("FFT exponent"))?,
    ) / f32::from(
        u16::try_from(width).map_err(|_| Error::Invalid("FFT width"))?,
    );
    let angle = sign * 2.0 * core::f32::consts::PI * scaled;
    let (sine, cosine) = angle.sin_cos();
    Ok((cosine, sine))
}

/// Index of `value` under a base-`radix` digit reversal over `digits` digits.
fn digit_reverse(value: usize, radix: usize, digits: usize) -> usize {
    let mut remaining = value;
    let mut reversed = 0;
    for _ in 0..digits {
        reversed = reversed * radix + remaining % radix;
        remaining /= radix;
    }
    reversed
}

impl<E: Emitter> Planner<'_, E> {
    fn reset(&mut self) {
        self.pool = FFT_POOL;
    }

    fn slot(&mut self) -> Result<usize> {
        if self.pool >= FFT_SLOTS {
            return Err(Error::Invalid("FFT butterfly pool overflows"));
        }
        let slot = self.pool;
        self.pool += 1;
        Ok(slot)
    }

    fn register(&mut self) -> Result<Pair> {
        Ok(Pair {
            re: self.slot()?,
            im: self.slot()?,
        })
    }

    fn copy(&mut self, destination: usize, source: usize) -> Result<()> {
        self.emitter.scale(destination, source, 1.0)
    }

    /// `destination = w * source` for the constant twiddle `(cosine, sine)`.
    fn twiddle(&mut self, value: Pair, cosine: f32, sine: f32) -> Result<Pair> {
        if sine == 0.0 {
            if cosine == 1.0 {
                return Ok(value);
            }
            let out = self.register()?;
            self.emitter.scale(out.re, value.re, cosine)?;
            self.emitter.scale(out.im, value.im, cosine)?;
            return Ok(out);
        }
        if cosine == 0.0 {
            let re = if sine == -1.0 {
                value.im
            } else {
                let slot = self.slot()?;
                self.emitter.scale(slot, value.im, -sine)?;
                slot
            };
            let im = if sine == 1.0 {
                value.re
            } else {
                let slot = self.slot()?;
                self.emitter.scale(slot, value.re, sine)?;
                slot
            };
            return Ok(Pair { re, im });
        }
        if cosine == sine || cosine == -sine {
            // A diagonal angle shares one magnitude, so one sum and one
            // difference carry both parts.
            let first = self.slot()?;
            let second = self.slot()?;
            let out = self.register()?;
            if cosine == sine {
                self.emitter.difference(first, value.re, value.im)?;
                self.emitter.sum(second, value.re, value.im)?;
            } else {
                self.emitter.sum(first, value.re, value.im)?;
                self.emitter.difference(second, value.im, value.re)?;
            }
            self.emitter.scale(out.re, first, cosine)?;
            self.emitter.scale(out.im, second, cosine)?;
            return Ok(out);
        }
        let rc = self.slot()?;
        let is = self.slot()?;
        let rs = self.slot()?;
        let ic = self.slot()?;
        self.emitter.scale(rc, value.re, cosine)?;
        self.emitter.scale(is, value.im, sine)?;
        self.emitter.scale(rs, value.re, sine)?;
        self.emitter.scale(ic, value.im, cosine)?;
        let out = self.register()?;
        self.emitter.difference(out.re, rc, is)?;
        self.emitter.sum(out.im, rs, ic)?;
        Ok(out)
    }

    fn add(&mut self, left: Pair, right: Pair) -> Result<Pair> {
        let out = self.register()?;
        self.emitter.sum(out.re, left.re, right.re)?;
        self.emitter.sum(out.im, left.im, right.im)?;
        Ok(out)
    }

    fn subtract(&mut self, left: Pair, right: Pair) -> Result<Pair> {
        let out = self.register()?;
        self.emitter.difference(out.re, left.re, right.re)?;
        self.emitter.difference(out.im, left.im, right.im)?;
        Ok(out)
    }

    /// Radix-point transform over registers, built from two-point butterflies
    /// and the exact eighth-turn twiddles.
    fn core(&mut self, points: &[Pair], sign: f32) -> Result<Vec<Pair>> {
        let count = points.len();
        let digits = count.trailing_zeros();
        let mut state = Vec::with_capacity(count);
        for index in 0..count {
            let source = if digits == 0 {
                0
            } else {
                index.reverse_bits() >> (usize::BITS - digits)
            };
            state.push(*points.get(source).ok_or(Error::Invalid("core index"))?);
        }
        let mut width = 2;
        while width <= count {
            for base in (0..count).step_by(width) {
                for step in 0..width / 2 {
                    let (cosine, sine) = twiddle_factor(step, width, sign)?;
                    let high = state[base + step + width / 2];
                    let twiddled = self.twiddle(high, cosine, sine)?;
                    let low = state[base + step];
                    state[base + step] = self.add(low, twiddled)?;
                    state[base + step + width / 2] =
                        self.subtract(low, twiddled)?;
                }
            }
            width *= 2;
        }
        Ok(state)
    }

    /// Move a register into the scratch pool, so a store never reads a slot a
    /// neighbouring store writes.
    fn hold(&mut self, value: Pair) -> Result<Pair> {
        let mut held = value;
        if held.re < FFT_POOL {
            let slot = self.slot()?;
            self.copy(slot, held.re)?;
            held.re = slot;
        }
        if held.im < FFT_POOL {
            let slot = self.slot()?;
            self.copy(slot, held.im)?;
            held.im = slot;
        }
        Ok(held)
    }

    /// Exchange two complex samples in the sample region.
    fn exchange(&mut self, left: usize, right: usize) -> Result<()> {
        self.reset();
        for lane in 0..2 {
            let a = left * 2 + lane;
            let b = right * 2 + lane;
            let keep = self.slot()?;
            self.copy(keep, a)?;
            self.copy(a, b)?;
            self.copy(b, keep)?;
        }
        Ok(())
    }

    /// Iterative decimation-in-time transform over the sample region, starting
    /// at complex index `origin` and running `length` points at `radix`.
    fn complex_transform(
        &mut self,
        length: usize,
        radix: usize,
        sign: f32,
        origin: usize,
    ) -> Result<()> {
        let mut digits = 0;
        let mut width = 1;
        while width < length {
            width *= radix;
            digits += 1;
        }
        if width != length {
            return Err(Error::Invalid("FFT length is no power of the radix"));
        }
        let closing = 1.0
            / f32::from(
                u16::try_from(length).map_err(|_| Error::Invalid("length"))?,
            );
        let scale = if sign > 0.0 { closing } else { 1.0 };
        for index in 0..length {
            let mirror = digit_reverse(index, radix, digits);
            if mirror > index {
                self.exchange(origin + index, origin + mirror)?;
            }
        }
        let mut width = radix;
        while width <= length {
            let half = width / radix;
            let last = width * radix > length;
            for base in (0..length).step_by(width) {
                for step in 0..half {
                    self.reset();
                    let mut inputs = Vec::with_capacity(radix);
                    for leg in 0..radix {
                        let index = origin + base + step + leg * half;
                        let sample = Pair {
                            re: index * 2,
                            im: index * 2 + 1,
                        };
                        let (cosine, sine) =
                            twiddle_factor(step * leg, width, sign)?;
                        inputs.push(self.twiddle(sample, cosine, sine)?);
                    }
                    let outputs = self.core(&inputs, sign)?;
                    let mut held = Vec::with_capacity(radix);
                    for output in outputs {
                        held.push(self.hold(output)?);
                    }
                    for (leg, value) in held.into_iter().enumerate() {
                        let index = origin + base + step + leg * half;
                        let factor = if last { scale } else { 1.0 };
                        self.emitter.scale(index * 2, value.re, factor)?;
                        self.emitter.scale(index * 2 + 1, value.im, factor)?;
                    }
                    self.groups += 1;
                }
            }
            width *= radix;
        }
        Ok(())
    }

    /// Split step that turns the half-length spectrum of the packed complex
    /// signal into the full Hermitian spectrum of `points` real samples.
    fn split_forward(&mut self, points: usize) -> Result<()> {
        let half = points / 2;
        self.reset();
        let direct = self.slot()?;
        let nyquist = self.slot()?;
        self.emitter.sum(direct, 0, 1)?;
        self.emitter.difference(nyquist, 0, 1)?;
        self.copy(0, direct)?;
        self.emitter.scale(1, direct, 0.0)?;
        self.copy(half * 2, nyquist)?;
        self.emitter.scale(half * 2 + 1, nyquist, 0.0)?;
        for bin in 1..half / 2 {
            self.reset();
            let low = Pair {
                re: bin * 2,
                im: bin * 2 + 1,
            };
            let high = Pair {
                re: (half - bin) * 2,
                im: (half - bin) * 2 + 1,
            };
            let even = self.register()?;
            let sum = self.slot()?;
            let difference = self.slot()?;
            self.emitter.sum(sum, low.re, high.re)?;
            self.emitter.difference(difference, low.im, high.im)?;
            self.emitter.scale(even.re, sum, 0.5)?;
            self.emitter.scale(even.im, difference, 0.5)?;
            let delta = self.register()?;
            self.emitter.difference(delta.re, low.re, high.re)?;
            self.emitter.sum(delta.im, low.im, high.im)?;
            let odd = self.register()?;
            self.emitter.scale(odd.re, delta.im, 0.5)?;
            self.emitter.scale(odd.im, delta.re, -0.5)?;
            let (cosine, sine) = twiddle_factor(bin, points, -1.0)?;
            let rotated = self.twiddle(odd, cosine, sine)?;
            let lower = self.add(even, rotated)?;
            let upper = self.subtract(even, rotated)?;
            let lower = self.hold(lower)?;
            let upper = self.hold(upper)?;
            self.copy(low.re, lower.re)?;
            self.copy(low.im, lower.im)?;
            self.copy(high.re, upper.re)?;
            self.emitter.scale(high.im, upper.im, -1.0)?;
        }
        self.reset();
        let middle = half / 2;
        let conjugate = self.slot()?;
        self.emitter.scale(conjugate, middle * 2 + 1, -1.0)?;
        self.copy(middle * 2 + 1, conjugate)?;
        for bin in half + 1..points {
            self.reset();
            let mirror = points - bin;
            self.copy(bin * 2, mirror * 2)?;
            self.emitter.scale(bin * 2 + 1, mirror * 2 + 1, -1.0)?;
        }
        Ok(())
    }

    /// Split step that turns the Hermitian spectrum of `points` real samples
    /// into the half-length spectrum the packed inverse transform reads.
    fn split_inverse(&mut self, points: usize) -> Result<()> {
        let half = points / 2;
        self.reset();
        let sum = self.slot()?;
        let difference = self.slot()?;
        self.emitter.sum(sum, 0, half * 2)?;
        self.emitter.difference(difference, 0, half * 2)?;
        self.emitter.scale(0, sum, 0.5)?;
        self.emitter.scale(1, difference, 0.5)?;
        for bin in 1..half / 2 {
            self.reset();
            let low = Pair {
                re: bin * 2,
                im: bin * 2 + 1,
            };
            let high = Pair {
                re: (half - bin) * 2,
                im: (half - bin) * 2 + 1,
            };
            let even = self.register()?;
            let raw_sum = self.slot()?;
            let raw_difference = self.slot()?;
            self.emitter.sum(raw_sum, low.re, high.re)?;
            self.emitter.difference(raw_difference, low.im, high.im)?;
            self.emitter.scale(even.re, raw_sum, 0.5)?;
            self.emitter.scale(even.im, raw_difference, 0.5)?;
            let odd = self.register()?;
            let gap = self.slot()?;
            let total = self.slot()?;
            self.emitter.difference(gap, low.re, high.re)?;
            self.emitter.sum(total, low.im, high.im)?;
            self.emitter.scale(odd.re, gap, 0.5)?;
            self.emitter.scale(odd.im, total, 0.5)?;
            let (cosine, sine) = twiddle_factor(bin, points, -1.0)?;
            let rotated = self.twiddle(odd, cosine, -sine)?;
            let lower = self.register()?;
            self.emitter.difference(lower.re, even.re, rotated.im)?;
            self.emitter.sum(lower.im, even.im, rotated.re)?;
            let upper = self.register()?;
            self.emitter.sum(upper.re, even.re, rotated.im)?;
            self.emitter.difference(upper.im, rotated.re, even.im)?;
            self.copy(low.re, lower.re)?;
            self.copy(low.im, lower.im)?;
            self.copy(high.re, upper.re)?;
            self.copy(high.im, upper.im)?;
        }
        self.reset();
        let middle = half / 2;
        let conjugate = self.slot()?;
        self.emitter.scale(conjugate, middle * 2 + 1, -1.0)?;
        self.copy(middle * 2 + 1, conjugate)?;
        Ok(())
    }
}
