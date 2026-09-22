//! Raw tensor addressing fields within RNGD fetch and commit configurations.
//! These patches preserve the surrounding control fields. They do not construct
//! a complete executable configuration or validate hardware address ownership.

/// Size of the fetch component in `MainRegisterMap`.
pub const FETCH_BYTES: usize = 0x80;
/// Size of the commit component in `MainRegisterMap`.
pub const COMMIT_BYTES: usize = 0x60;

/// Already-lowered addressing fields, in hardware dimension order.
///
/// `base` is the encoded u32 offset, not an absolute host or device pointer.
/// `size` is the lowered access-width field, not a tensor element count.
/// Limits and signed strides are copied without reordering or normalization.
/// Callers must supply the remaining control fields and valid memory layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TensorAddressing {
    pub base: u32,
    pub size: u8,
    pub limits: [u16; 8],
    pub strides: [i32; 8],
}

impl TensorAddressing {
    /// Update base, access width, limits and strides in an existing fetch
    /// block.
    pub fn write_fetch(self, block: &mut [u8; FETCH_BYTES]) {
        block[0x18..0x1c].copy_from_slice(&self.base.to_le_bytes());
        block[0x1c] = self.size;
        self.write_dimensions(&mut block[0x20..0x50]);
    }

    /// Update addressing and both access-width fields in an existing commit
    /// block. `in_size` is separate from the output `size` because
    /// conversion can change it.
    pub fn write_commit(self, in_size: u8, block: &mut [u8; COMMIT_BYTES]) {
        block[0x08..0x0c].copy_from_slice(&self.base.to_le_bytes());
        block[0x0c] = in_size;
        block[0x0d] = self.size;
        self.write_dimensions(&mut block[0x10..0x40]);
    }

    fn write_dimensions(self, block: &mut [u8]) {
        for (destination, value) in block[..16]
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .zip(self.limits)
        {
            destination.copy_from_slice(&value.to_le_bytes());
        }
        for (destination, value) in block[16..]
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(self.strides)
        {
            destination.copy_from_slice(&value.to_le_bytes());
        }
    }
}

/// Derived fetch transfer counts for an already-selected dimension volume.
/// This is not a source tensor shape mapper: `volume` must be the volume
/// selected by the hardware mapping, and the caller supplies the hardware
/// widths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FetchTransfer {
    pub flit_count: u32,
    pub words_per_packet: u16,
}

impl FetchTransfer {
    /// Calculate counts for 4-, 8-, 16-, 32- or 64-bit elements.
    ///
    /// `fetch_width` and `access_width` are in bytes. Four-bit packet sizes
    /// round up to bytes, but the selected volume must contain an exact
    /// number of flits. The one/two-channel topology and field-width bounds
    /// are checked here.
    pub fn from_element_counts(
        volume: u64,
        packet_elements: u64,
        element_bits: u8,
        channels: u8,
        fetch_width: u32,
        access_width: u32,
    ) -> crate::Result<Self> {
        use crate::Error;
        let invalid = || Error::Invalid("invalid RNGD fetch transfer geometry");
        if !matches!(element_bits, 4 | 8 | 16 | 32 | 64)
            || !matches!(channels, 1 | 2)
            || fetch_width == 0
            || access_width == 0
        {
            return Err(invalid());
        }
        let fetch_bits = u64::from(fetch_width) * 8;
        if !fetch_bits.is_multiple_of(u64::from(element_bits)) {
            return Err(invalid());
        }
        let elements_per_flit =
            fetch_bits / u64::from(element_bits) * u64::from(channels);
        if !volume.is_multiple_of(elements_per_flit) {
            return Err(invalid());
        }
        let packet_bytes = if element_bits == 4 {
            packet_elements / 2 + packet_elements % 2
        } else {
            packet_elements
                .checked_mul(u64::from(element_bits / 8))
                .ok_or_else(invalid)?
        };
        if !packet_bytes.is_multiple_of(u64::from(access_width)) {
            return Err(invalid());
        }
        let words = packet_bytes / u64::from(access_width);
        if words == 0 || words > u64::from(u16::MAX) {
            return Err(invalid());
        }
        Ok(Self {
            flit_count: u32::try_from(volume / elements_per_flit)
                .map_err(|_| invalid())?,
            words_per_packet: u16::try_from(words).map_err(|_| invalid())?,
        })
    }

    /// Patch the two count fields, preserving all surrounding fetch controls.
    pub fn write_fetch(self, block: &mut [u8; FETCH_BYTES]) {
        block[0x50..0x54].copy_from_slice(&self.flit_count.to_le_bytes());
        block[0x54..0x56].copy_from_slice(&self.words_per_packet.to_le_bytes());
    }
}

/// Raw fields of the eight-byte fetch `last_dim_info` word.
/// Field widths are checked; legal combinations still depend on the operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LastDimension {
    pub pad_value: u32,
    pub dimension: u8,
    pub pad_order: bool,
    pub rightmost_valid_count_dimension: u8,
    pub left_pad_size: u8,
    pub type_conversion: u8,
    pub left_pad_mode: bool,
    pub zero_point_dimensions: u8,
}

impl LastDimension {
    /// Select a named conversion while preserving the other raw fields.
    pub const fn with_conversion(
        mut self,
        conversion: super::fetch::Conversion,
    ) -> Self {
        self.type_conversion = conversion.code();
        self
    }

    /// Initial word emitted by the branch with no special dimension.
    /// Subsequent lowering may still patch conversion and zero-point fields.
    pub const fn without_special_dimension() -> Self {
        Self {
            pad_value: 0,
            dimension: 0,
            pad_order: false,
            rightmost_valid_count_dimension: 8,
            left_pad_size: 0,
            type_conversion: 0,
            left_pad_mode: false,
            zero_point_dimensions: 0,
        }
    }

    /// Encode named fields; reserved bits 47, 52, 53 and 55 are zero.
    pub fn encode(self) -> crate::Result<[u8; 8]> {
        if self.dimension > 7
            || self.rightmost_valid_count_dimension > 15
            || self.left_pad_size > 127
            || self.type_conversion > 14
        {
            return Err(crate::Error::Invalid(
                "RNGD last-dimension field out of range",
            ));
        }
        Ok((u64::from(self.pad_value)
            | (u64::from(self.dimension) << 32)
            | (u64::from(self.pad_order) << 35)
            | (u64::from(self.rightmost_valid_count_dimension) << 36)
            | (u64::from(self.left_pad_size) << 40)
            | (u64::from(self.type_conversion) << 48)
            | (u64::from(self.left_pad_mode) << 54)
            | (u64::from(self.zero_point_dimensions) << 56))
            .to_le_bytes())
    }
}

/// Iterator indexers each Tensor DMA side carries, from the embedded
/// `NUM_ITERATOR_INDEXERS`.
pub const ITERATOR_INDEXERS: usize = 8;

/// Bytes one Tensor DMA iteration moves, from the embedded `TDMA_WORD_SIZE`.
pub const TRANSFER_GRANULE: i32 = 32;

/// Index slots the embedded `dma_desc_t.indirect_indices` carries.
pub const INDIRECT_INDICES: usize = 32;

/// Byte delta the Tensor DMA address adder takes from one 32-bit descriptor
/// word.
///
/// The adder zero-extends every iterator stride and every index word into the
/// 40-bit address, so a word that sets bit 31 adds four gibibytes less its
/// magnitude and lands far above the region the descriptor names. Every delta
/// a working walk carries therefore stays non-negative.
pub fn address_delta(word: i32) -> u64 {
    u64::from(u32::from_ne_bytes(word.to_ne_bytes()))
}

/// Major slices one compressed sparse structure holds here.
pub const COMPRESSED_SLICES: usize = 32;

fn sparse(detail: &'static str) -> crate::Error {
    crate::Error::Invalid(detail)
}

/// The eight-axis Tensor DMA iterator one descriptor side drives.
///
/// Axis 0 advances fastest and axis 7 slowest, the order the embedded
/// `run_parallel_dma` writes when it pairs a contiguous 32-byte axis 0 with a
/// slice-spaced axis 1. Flat iteration `n` therefore holds coordinate
/// `n / (limits[0] * .. * limits[k-1]) % limits[k]` on axis `k`, and the
/// transfer moves one 32-byte granule per iteration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IteratorLoop {
    pub limits: [u16; ITERATOR_INDEXERS],
    pub strides: [i32; ITERATOR_INDEXERS],
}

impl IteratorLoop {
    /// A walk of `count` contiguous granules along axis 0.
    pub fn linear(count: u16) -> crate::Result<Self> {
        Self::on_dimension(0, count, TRANSFER_GRANULE)
    }

    /// A walk of `count` steps of `stride` bytes along `dimension`.
    ///
    /// Axis 0 keeps the granule stride the embedded `run_parallel_dma` always
    /// writes, and the remaining axes hold a single iteration.
    ///
    /// # Errors
    /// Rejects a dimension outside the eight indexers, an empty walk, and a
    /// zero stride on axis 0, which is the word stride the engine requires.
    pub fn on_dimension(
        dimension: usize,
        count: u16,
        stride: i32,
    ) -> crate::Result<Self> {
        if dimension >= ITERATOR_INDEXERS {
            return Err(sparse(
                "iterator dimension exceeds the eight indexers",
            ));
        }
        if count == 0 {
            return Err(sparse("iterator limits stay nonzero"));
        }
        let mut value = Self {
            limits: [1; ITERATOR_INDEXERS],
            strides: [0; ITERATOR_INDEXERS],
        };
        value.strides[0] = TRANSFER_GRANULE;
        value.limits[dimension] = count;
        value.strides[dimension] = stride;
        value.word_stride()
    }

    /// A walk over the named axes, each carrying its own limit and stride.
    ///
    /// Axis 0 advances fastest, so a list that names three or more axes fixes
    /// the mixed-radix flat order the hardware carries between them. A list
    /// that leaves axis 0 unnamed keeps the granule stride the hardware reads
    /// as its word size.
    ///
    /// # Errors
    /// Rejects a dimension outside the eight indexers, an empty walk on any
    /// axis, a dimension the list names twice, and a zero stride on axis 0.
    pub fn over_axes(axes: &[(usize, u16, i32)]) -> crate::Result<Self> {
        let outside =
            || sparse("iterator dimension exceeds the eight indexers");
        let mut value = Self {
            limits: [1; ITERATOR_INDEXERS],
            strides: [0; ITERATOR_INDEXERS],
        };
        value.strides[0] = TRANSFER_GRANULE;
        let mut named = [false; ITERATOR_INDEXERS];
        for (dimension, count, stride) in axes {
            let seen = named.get_mut(*dimension).ok_or_else(outside)?;
            if *seen {
                return Err(sparse("each iterator axis appears once"));
            }
            *seen = true;
            if *count == 0 {
                return Err(sparse("iterator limits stay nonzero"));
            }
            *value.limits.get_mut(*dimension).ok_or_else(outside)? = *count;
            *value.strides.get_mut(*dimension).ok_or_else(outside)? = *stride;
        }
        value.word_stride()
    }

    /// The same walk once axis 0 carries a word stride.
    ///
    /// The embedded `run_parallel_dma` writes `TDMA_WORD_SIZE` into both
    /// first-axis strides on every transfer it builds, and a descriptor that
    /// leaves the first-axis stride at zero moves granules the walk never
    /// names. A walk that repeats one address places the repeat count on an
    /// outer indexer or rides the index table.
    ///
    /// # Errors
    /// Rejects a zero stride on axis 0.
    fn word_stride(self) -> crate::Result<Self> {
        if self.strides[0] == 0 {
            return Err(sparse("axis 0 carries the transfer word stride"));
        }
        Ok(self)
    }

    /// A walk of `inner` contiguous granules inside `outer` steps of `stride`
    /// bytes along `dimension`.
    ///
    /// # Errors
    /// Rejects axis 0 as the outer dimension, a dimension outside the eight
    /// indexers, and an empty walk on either axis.
    pub fn nested(
        inner: u16,
        dimension: usize,
        outer: u16,
        stride: i32,
    ) -> crate::Result<Self> {
        if dimension == 0 || dimension >= ITERATOR_INDEXERS {
            return Err(sparse("the outer dimension follows axis 0"));
        }
        let mut value = Self::linear(inner)?;
        if outer == 0 {
            return Err(sparse("iterator limits stay nonzero"));
        }
        value.limits[dimension] = outer;
        value.strides[dimension] = stride;
        Ok(value)
    }

    /// Iterations the whole loop runs.
    pub fn iterations(self) -> u64 {
        self.limits.iter().map(|limit| u64::from(*limit)).product()
    }

    /// Coordinate along `dimension` at flat iteration `iteration`.
    ///
    /// # Errors
    /// Rejects a dimension outside the eight indexers and a zero limit.
    pub fn coordinate(
        self,
        iteration: u64,
        dimension: usize,
    ) -> crate::Result<u64> {
        if dimension >= ITERATOR_INDEXERS {
            return Err(sparse(
                "iterator dimension exceeds the eight indexers",
            ));
        }
        let mut rest = iteration;
        for (axis, limit) in self.limits.iter().enumerate() {
            let limit = u64::from(*limit);
            if limit == 0 {
                return Err(sparse("iterator limits stay nonzero"));
            }
            if axis == dimension {
                return Ok(rest % limit);
            }
            rest /= limit;
        }
        Err(sparse("iterator dimension exceeds the eight indexers"))
    }

    /// Byte delta the loop adds to its base at flat `iteration`.
    ///
    /// Each axis contributes its coordinate times the zero-extended stride
    /// word, which is the sum the address adder forms.
    ///
    /// # Errors
    /// Rejects a dimension outside the eight indexers and a delta that leaves
    /// the 64-bit range.
    pub fn offset(self, iteration: u64) -> crate::Result<u64> {
        let mut total: u64 = 0;
        for axis in 0..ITERATOR_INDEXERS {
            let coordinate = self.coordinate(iteration, axis)?;
            let step = coordinate
                .checked_mul(address_delta(self.strides[axis]))
                .ok_or_else(|| sparse("iterator step overflows"))?;
            total = total
                .checked_add(step)
                .ok_or_else(|| sparse("iterator offset overflows"))?;
        }
        Ok(total)
    }

    /// Byte delta the indirect side adds at flat `iteration`: the loop delta
    /// plus the zero-extended index the coordinate along `dimension` names.
    ///
    /// # Errors
    /// Rejects a dimension outside the eight indexers, a coordinate outside
    /// the 32 index slots, and a delta that leaves the 64-bit range.
    pub fn reached(
        self,
        iteration: u64,
        dimension: usize,
        indices: &[i32; INDIRECT_INDICES],
    ) -> crate::Result<u64> {
        let slot = usize::try_from(self.coordinate(iteration, dimension)?)
            .map_err(|_| sparse("index slot exceeds the address range"))?;
        let index = indices.get(slot).ok_or_else(|| {
            sparse("index slot exceeds the 32 descriptor slots")
        })?;
        self.offset(iteration)?
            .checked_add(address_delta(*index))
            .ok_or_else(|| sparse("indirect offset overflows"))
    }
}

/// An index table with the base retreat that keeps every slot non-negative.
///
/// The address adder zero-extends each index word, so a walk that visits a
/// granule below its own iteration reaches it by moving the descriptor base
/// down by a fixed retreat and raising every index by that same retreat. The
/// addresses the walk reaches stay exactly where the targets name them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexTable {
    indices: [i32; INDIRECT_INDICES],
    retreat: u64,
}

impl IndexTable {
    /// The 32 index words the descriptor carries.
    pub const fn indices(&self) -> &[i32; INDIRECT_INDICES] {
        &self.indices
    }

    /// Bytes the indexed side's base moves below the tensor base.
    pub const fn retreat(&self) -> u64 {
        self.retreat
    }

    /// The descriptor base one indexed side carries for a tensor at `tensor`.
    ///
    /// # Errors
    /// Rejects a retreat that leaves the address range.
    pub fn base(&self, tensor: u64) -> crate::Result<u64> {
        tensor
            .checked_sub(self.retreat)
            .ok_or_else(|| sparse("the index retreat leaves the address range"))
    }

    /// A table whose every slot carries the same byte index.
    ///
    /// # Errors
    /// Rejects an index below zero, which the address adder reads as four
    /// gibibytes less its magnitude.
    pub fn uniform(index: i32) -> crate::Result<Self> {
        if index < 0 {
            return Err(sparse("an index word stays non-negative"));
        }
        Ok(Self {
            indices: [index; INDIRECT_INDICES],
            retreat: 0,
        })
    }

    /// A table that carries the words the caller names, with the base in
    /// place.
    ///
    /// This form reaches the zero-extension the address adder applies: a word
    /// that sets bit 31 sends its iteration four gibibytes above the tensor.
    pub const fn verbatim(indices: [i32; INDIRECT_INDICES]) -> Self {
        Self {
            indices,
            retreat: 0,
        }
    }
}

/// Byte indices that bend a linear walk onto `targets`, with the base retreat
/// that keeps every index non-negative.
///
/// The additive index contract places iteration `i` of an indirect side at
/// `base + i * stride + indices[i]` with every delta zero-extended, so the
/// table lowers the base by `retreat` and carries `indices[i] = (targets[i] -
/// i) * stride + retreat`. Iteration `i` then reaches granule `targets[i]`
/// while axis 0 keeps the word stride the hardware reads. Slots beyond the
/// named targets carry the retreat, which names the tensor base.
///
/// # Errors
/// Rejects more targets than the 32 descriptor slots, a stride at or below
/// zero, and an index that leaves the signed word field.
pub fn permutation_indices(
    targets: &[u16],
    stride: i32,
) -> crate::Result<IndexTable> {
    if targets.len() > INDIRECT_INDICES {
        return Err(sparse("a walk fits the 32 descriptor index slots"));
    }
    if stride <= 0 {
        return Err(sparse("an index table rides a positive granule stride"));
    }
    let stride = i64::from(stride);
    let mut deltas = [0_i64; INDIRECT_INDICES];
    let mut lowest = 0_i64;
    for (slot, target) in targets.iter().enumerate() {
        let step = i64::try_from(slot)
            .map_err(|_| sparse("index slot exceeds the address range"))?;
        let delta = i64::from(*target)
            .checked_sub(step)
            .and_then(|distance| distance.checked_mul(stride))
            .ok_or_else(|| sparse("index distance overflows"))?;
        *deltas.get_mut(slot).ok_or_else(|| {
            sparse("index slot exceeds the 32 descriptor slots")
        })? = delta;
        lowest = lowest.min(delta);
    }
    let retreat = lowest
        .checked_neg()
        .ok_or_else(|| sparse("index retreat overflows"))?;
    let mut indices = [0_i32; INDIRECT_INDICES];
    for (slot, index) in indices.iter_mut().enumerate() {
        let delta = deltas
            .get(slot)
            .copied()
            .filter(|_| slot < targets.len())
            .unwrap_or(0);
        let raised = delta
            .checked_add(retreat)
            .ok_or_else(|| sparse("index raise overflows"))?;
        *index = i32::try_from(raised)
            .map_err(|_| sparse("index exceeds the signed word field"))?;
    }
    Ok(IndexTable {
        indices,
        retreat: u64::try_from(retreat)
            .map_err(|_| sparse("index retreat exceeds the address range"))?,
    })
}

/// Pair two iterator loops with their bases into a Tensor DMA descriptor.
pub fn tensor_dma(
    source: u64,
    source_loop: IteratorLoop,
    destination: u64,
    destination_loop: IteratorLoop,
) -> super::tuc::TensorDma {
    super::tuc::TensorDma {
        source,
        destination,
        source_limits: source_loop.limits,
        source_strides: source_loop.strides,
        destination_limits: destination_loop.limits,
        destination_strides: destination_loop.strides,
    }
}

/// Value the two-bit `dma_desc_t.metadata` opcode field carries in its
/// reserved fourth encoding.
///
/// The embedded comment enumerates three modes: 0 TensorLoop, 1
/// SourceIndirect and 2 DestinationIndirect. The engine retires the reserved
/// value as a TensorLoop and leaves `indirect_indices` unread, so one
/// descriptor bends one side and a walk that bends both sides carries one
/// descriptor per side.
pub const RESERVED_METADATA_OPCODE: u64 = 3;

/// Encode a descriptor whose metadata word carries the reserved fourth opcode
/// value over an otherwise complete indirect descriptor.
///
/// The engine walks both sides through their own iterators, which is the
/// TensorLoop result, and keeps the index table in place for a probe to read
/// back.
///
/// # Errors
/// Rejects a dimension outside the three-bit field and a loop descriptor the
/// indirect encoder rejects.
pub fn reserved_opcode_dma(
    loops: super::tuc::TensorDma,
    dimension: u8,
    entry: super::tuc::IndirectEntry,
    indices: [i32; INDIRECT_INDICES],
) -> crate::Result<[u8; 256]> {
    let mut bytes = super::tuc::IndirectDma {
        loop_descriptor: loops,
        indirection: super::tuc::Indirection::Source,
        dimension,
        entry,
        indices,
    }
    .encode()?;
    bytes[..8].copy_from_slice(&RESERVED_METADATA_OPCODE.to_le_bytes());
    Ok(bytes)
}

/// One orientation of a compressed sparse matrix: CSR over the rows of a
/// dense presence mask, CSC over its columns.
///
/// The structure holds the storage offset of every major slice and the minor
/// coordinate of every stored entry, which is what an indirect Tensor DMA
/// index walk consumes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompressedAxis {
    offsets: [u16; COMPRESSED_SLICES + 1],
    slices: usize,
    coordinates: [u16; INDIRECT_INDICES],
    entries: usize,
}

impl CompressedAxis {
    /// Compress a row-major presence mask by rows, giving the CSR structure.
    ///
    /// # Errors
    /// Rejects a shape outside the supported slice and entry capacity and a
    /// mask whose length misses the shape.
    pub fn compress_rows(
        rows: usize,
        columns: usize,
        present: &[bool],
    ) -> crate::Result<Self> {
        Self::compress(rows, columns, present, false)
    }

    /// Compress the same row-major presence mask by columns, giving the CSC
    /// structure over the identical matrix.
    ///
    /// # Errors
    /// Rejects a shape outside the supported slice and entry capacity and a
    /// mask whose length misses the shape.
    pub fn compress_columns(
        rows: usize,
        columns: usize,
        present: &[bool],
    ) -> crate::Result<Self> {
        Self::compress(columns, rows, present, true)
    }

    fn compress(
        slices: usize,
        span: usize,
        present: &[bool],
        transposed: bool,
    ) -> crate::Result<Self> {
        if slices == 0 || slices > COMPRESSED_SLICES || span == 0 {
            return Err(sparse("compressed shape exceeds the slice capacity"));
        }
        let cells = slices
            .checked_mul(span)
            .ok_or_else(|| sparse("compressed shape overflows"))?;
        if present.len() != cells {
            return Err(sparse("presence mask length misses the shape"));
        }
        let mut value = Self {
            offsets: [0; COMPRESSED_SLICES + 1],
            slices,
            coordinates: [0; INDIRECT_INDICES],
            entries: 0,
        };
        for slice in 0..slices {
            for position in 0..span {
                let flat = if transposed {
                    position * slices + slice
                } else {
                    slice * span + position
                };
                if *present
                    .get(flat)
                    .ok_or_else(|| sparse("presence mask misses a cell"))?
                {
                    let slot =
                        value.coordinates.get_mut(value.entries).ok_or_else(
                            || sparse("entries exceed the 32 descriptor slots"),
                        )?;
                    *slot = u16::try_from(position).map_err(|_| {
                        sparse("coordinate exceeds the index field")
                    })?;
                    value.entries += 1;
                }
            }
            let end = u16::try_from(value.entries)
                .map_err(|_| sparse("entry count exceeds the offset field"))?;
            *value
                .offsets
                .get_mut(slice + 1)
                .ok_or_else(|| sparse("slice exceeds the offset capacity"))? =
                end;
        }
        Ok(value)
    }

    /// Major slices the structure carries.
    pub const fn slices(&self) -> usize {
        self.slices
    }

    /// Entries the structure stores.
    pub const fn entries(&self) -> usize {
        self.entries
    }

    /// Storage position where one major slice begins.
    ///
    /// # Errors
    /// Rejects a slice outside the structure.
    pub fn start(&self, slice: usize) -> crate::Result<usize> {
        let offset = self
            .offsets
            .get(slice)
            .filter(|_| slice < self.slices)
            .ok_or_else(|| sparse("slice lies outside the structure"))?;
        Ok(usize::from(*offset))
    }

    /// Minor coordinates one major slice stores, in storage order.
    ///
    /// # Errors
    /// Rejects a slice outside the structure.
    pub fn slice(&self, slice: usize) -> crate::Result<&[u16]> {
        let start = self.start(slice)?;
        let end = usize::from(
            *self
                .offsets
                .get(slice + 1)
                .ok_or_else(|| sparse("slice lies outside the structure"))?,
        );
        self.coordinates
            .get(start..end)
            .ok_or_else(|| sparse("slice bounds leave the entry storage"))
    }

    /// Indices that walk one major slice's entries onto the minor coordinates
    /// it names, which is a CSR row walk or a CSC column walk.
    ///
    /// # Errors
    /// Rejects a slice outside the structure and an index the signed word
    /// field rejects.
    pub fn walk_indices(
        &self,
        slice: usize,
        stride: i32,
    ) -> crate::Result<IndexTable> {
        permutation_indices(self.slice(slice)?, stride)
    }

    /// Indices that expand every stored entry into a dense `span`-wide image
    /// in slice-major order: entry `k` of slice `s` lands at granule
    /// `s * span + coordinate`.
    ///
    /// # Errors
    /// Rejects a span that overflows the dense position and an index the
    /// signed word field rejects.
    pub fn expansion_indices(
        &self,
        span: usize,
        stride: i32,
    ) -> crate::Result<IndexTable> {
        let mut targets = [0_u16; INDIRECT_INDICES];
        for slice in 0..self.slices {
            let start = self.start(slice)?;
            for (step, coordinate) in self.slice(slice)?.iter().enumerate() {
                let position = slice
                    .checked_mul(span)
                    .and_then(|base| base.checked_add(usize::from(*coordinate)))
                    .ok_or_else(|| sparse("dense position overflows"))?;
                let target = targets
                    .get_mut(start + step)
                    .ok_or_else(|| sparse("entry exceeds the index slots"))?;
                *target = u16::try_from(position).map_err(|_| {
                    sparse("dense position exceeds the index field")
                })?;
            }
        }
        let used = targets
            .get(..self.entries)
            .ok_or_else(|| sparse("entry count exceeds the index slots"))?;
        permutation_indices(used, stride)
    }
}

#[cfg(test)]
mod sparse_tests {
    use super::*;

    const ROWS: usize = 4;
    const COLUMNS: usize = 4;
    /// Four gibibytes, the delta a word that sets bit 31 contributes.
    const WRAP: u64 = 1 << 32;
    // Row 0 holds columns 0 and 3, row 1 column 2, row 2 nothing, row 3
    // columns 1 and 3.
    const PATTERN: [bool; ROWS * COLUMNS] = [
        true, false, false, true, false, false, true, false, false, false,
        false, false, false, true, false, true,
    ];

    #[test]
    fn axis_zero_advances_fastest_in_the_flat_iteration_order() {
        let walk = IteratorLoop::nested(2, 1, 3, 128).expect("loop");
        assert_eq!(walk.iterations(), 6);
        let offsets: Vec<u64> =
            (0..6).map(|n| walk.offset(n).expect("offset")).collect();
        assert_eq!(offsets, [0, 32, 128, 160, 256, 288]);
        for n in 0..6 {
            assert_eq!(walk.coordinate(n, 0).expect("inner"), n % 2);
            assert_eq!(walk.coordinate(n, 1).expect("outer"), n / 2);
        }
    }

    #[test]
    fn every_indexer_dimension_carries_its_own_walk() {
        for dimension in 0..ITERATOR_INDEXERS {
            let walk =
                IteratorLoop::on_dimension(dimension, 8, 32).expect("loop");
            assert_eq!(walk.iterations(), 8);
            assert_eq!(walk.strides[0], 32, "axis 0 keeps the granule stride");
            for n in 0..8 {
                assert_eq!(walk.coordinate(n, dimension).expect("step"), n);
                assert_eq!(walk.offset(n).expect("offset"), n * 32);
            }
        }
        assert!(IteratorLoop::on_dimension(8, 4, 32).is_err());
        assert!(IteratorLoop::on_dimension(0, 0, 32).is_err());
    }

    #[test]
    fn axis_zero_carries_the_transfer_word_stride() {
        // A zero first-axis stride leaves the descriptor without the word
        // size the embedded runtime always writes, so the encoder answers a
        // value.
        assert!(IteratorLoop::on_dimension(0, 8, 0).is_err());
        assert!(IteratorLoop::over_axes(&[(0, 8, 0)]).is_err());
        // An outer indexer carries a zero stride while axis 0 keeps the word
        // stride, which is the form a replay takes.
        let replay = IteratorLoop::on_dimension(3, 8, 0).expect("replay");
        assert_eq!(replay.strides[0], TRANSFER_GRANULE);
        assert_eq!(replay.strides[3], 0);
        // A list that leaves axis 0 unnamed keeps the word stride.
        let outer = IteratorLoop::over_axes(&[(2, 4, 128)]).expect("outer");
        assert_eq!(outer.strides[0], TRANSFER_GRANULE);
    }

    #[test]
    fn the_address_adder_zero_extends_every_descriptor_word() {
        assert_eq!(address_delta(32), 32);
        assert_eq!(address_delta(0), 0);
        assert_eq!(address_delta(-32), WRAP - 32);
        assert_eq!(address_delta(i32::MIN), WRAP / 2);
    }

    #[test]
    fn permutation_indices_reach_the_granules_the_targets_name() {
        let targets = [5_u16, 3, 7, 1, 6, 0, 4, 2];
        let table = permutation_indices(&targets, 32).expect("indices");
        // The lowest distance is five granules below its own iteration, so
        // the base retreats five granules and every index stays positive.
        assert_eq!(table.retreat(), 160);
        assert!(table.indices().iter().all(|index| *index >= 0));
        let tensor = 0xc010_9e00_00_u64;
        let base = table.base(tensor).expect("base");
        assert_eq!(base, tensor - 160);
        let walk = IteratorLoop::linear(8).expect("loop");
        for (step, target) in targets.iter().enumerate() {
            let iteration = u64::try_from(step).expect("iteration");
            let reached =
                walk.reached(iteration, 0, table.indices()).expect("reach");
            assert_eq!(
                base + reached,
                tensor + u64::from(*target) * 32,
                "iteration {step} reaches the granule the target names"
            );
        }
    }

    #[test]
    fn an_index_table_keeps_its_slots_non_negative() {
        let uniform = IndexTable::uniform(16).expect("uniform");
        assert_eq!(uniform.retreat(), 0);
        assert_eq!(uniform.indices()[31], 16);
        assert!(IndexTable::uniform(-16).is_err());
        assert!(permutation_indices(&[0; 8], 0).is_err());
        assert!(permutation_indices(&[0; 33], 32).is_err());
        // A verbatim table reaches the zero-extension the adder applies.
        let mut words = [0_i32; INDIRECT_INDICES];
        words[1] = -32;
        let verbatim = IndexTable::verbatim(words);
        let walk = IteratorLoop::linear(8).expect("loop");
        assert_eq!(
            walk.reached(1, 0, verbatim.indices()).expect("reach"),
            32 + WRAP - 32
        );
    }

    #[test]
    fn row_and_column_compression_describe_one_matrix() {
        let rows = CompressedAxis::compress_rows(ROWS, COLUMNS, &PATTERN)
            .expect("csr");
        let columns = CompressedAxis::compress_columns(ROWS, COLUMNS, &PATTERN)
            .expect("csc");
        assert_eq!(rows.entries(), 5);
        assert_eq!(columns.entries(), rows.entries());
        assert_eq!(rows.slice(0).expect("row 0"), [0, 3]);
        assert_eq!(rows.slice(2).expect("row 2"), [] as [u16; 0]);
        assert_eq!(columns.slice(3).expect("column 3"), [0, 3]);
        assert_eq!(columns.slice(0).expect("column 0"), [0]);
        assert_eq!(rows.start(3).expect("row 3 start"), 3);
    }

    #[test]
    fn compressed_walks_keep_the_base_in_place() {
        let rows = CompressedAxis::compress_rows(ROWS, COLUMNS, &PATTERN)
            .expect("csr");
        // Storage order rises along every slice, so each walk reaches its
        // targets with the base where the tensor sits.
        for row in 0..rows.slices() {
            assert_eq!(rows.walk_indices(row, 32).expect("walk").retreat(), 0);
        }
        assert_eq!(
            rows.expansion_indices(COLUMNS, 32)
                .expect("expansion")
                .retreat(),
            0
        );
    }

    #[test]
    fn expansions_transpose_the_same_dense_image() {
        let rows = CompressedAxis::compress_rows(ROWS, COLUMNS, &PATTERN)
            .expect("csr");
        let columns = CompressedAxis::compress_columns(ROWS, COLUMNS, &PATTERN)
            .expect("csc");
        let dense = |axis: &CompressedAxis, span: usize| {
            let table = axis.expansion_indices(span, 32).expect("indices");
            let walk = IteratorLoop::linear(
                u16::try_from(axis.entries()).expect("entries"),
            )
            .expect("loop");
            (0..axis.entries())
                .map(|entry| {
                    let iteration = u64::try_from(entry).expect("iteration");
                    walk.reached(iteration, 0, table.indices()).expect("reach")
                        / 32
                })
                .collect::<Vec<u64>>()
        };
        let row_major = dense(&rows, COLUMNS);
        let column_major = dense(&columns, ROWS);
        assert_eq!(row_major, [0, 3, 6, 13, 15]);
        assert_eq!(column_major, [0, 7, 9, 12, 15]);
        // Both walks name the same cells of the same matrix.
        let mut from_rows: Vec<(u64, u64)> =
            row_major.iter().map(|cell| (cell / 4, cell % 4)).collect();
        let mut from_columns: Vec<(u64, u64)> = column_major
            .iter()
            .map(|cell| (cell % 4, cell / 4))
            .collect();
        from_rows.sort_unstable();
        from_columns.sort_unstable();
        assert_eq!(from_rows, from_columns);
    }

    #[test]
    fn three_active_indexers_carry_the_mixed_radix_flat_order() {
        let walk =
            IteratorLoop::over_axes(&[(0, 2, 32), (3, 2, 128), (5, 2, 64)])
                .expect("loop");
        assert_eq!(walk.iterations(), 8);
        let granules: Vec<u64> = (0..8)
            .map(|n| walk.offset(n).expect("offset") / 32)
            .collect();
        assert_eq!(granules, [0, 1, 4, 5, 2, 3, 6, 7]);
        assert!(
            IteratorLoop::over_axes(&[(0, 2, 32), (0, 2, 64)]).is_err(),
            "each axis appears once"
        );
        assert!(IteratorLoop::over_axes(&[(8, 2, 32)]).is_err());
        assert!(IteratorLoop::over_axes(&[(1, 0, 32)]).is_err());
    }

    #[test]
    fn a_negative_stride_sends_its_iterations_four_gibibytes_up() {
        for dimension in 0..ITERATOR_INDEXERS {
            let walk =
                IteratorLoop::on_dimension(dimension, 8, -32).expect("loop");
            let deltas: Vec<u64> =
                (0..8).map(|n| walk.offset(n).expect("offset")).collect();
            let expected: Vec<u64> = (0..8).map(|n| n * (WRAP - 32)).collect();
            assert_eq!(deltas, expected);
        }
        // A walk that descends keeps the base at the lowest granule and
        // reaches the rest through an index table.
        let table = permutation_indices(&[7, 6, 5, 4, 3, 2, 1, 0], 32)
            .expect("descending table");
        assert_eq!(table.retreat(), 224);
        let walk = IteratorLoop::linear(8).expect("loop");
        let granules: Vec<u64> = (0..8)
            .map(|n| {
                (walk.reached(n, 0, table.indices()).expect("reach") - 224) / 32
            })
            .collect();
        assert_eq!(granules, [7, 6, 5, 4, 3, 2, 1, 0]);
    }

    #[test]
    fn a_zero_stride_replays_one_granule_on_an_outer_indexer() {
        for dimension in 1..ITERATOR_INDEXERS {
            let walk =
                IteratorLoop::on_dimension(dimension, 8, 0).expect("loop");
            assert_eq!(walk.iterations(), 8);
            for n in 0..8 {
                assert_eq!(walk.offset(n).expect("offset"), 0);
            }
        }
        // Axis 0 replays through an index table that names one granule.
        let table = permutation_indices(&[7; 8], 32).expect("replay table");
        assert_eq!(table.retreat(), 0);
        let walk = IteratorLoop::linear(8).expect("loop");
        for n in 0..8 {
            assert_eq!(
                walk.reached(n, 0, table.indices()).expect("reach"),
                7 * 32
            );
        }
    }

    #[test]
    fn the_reserved_opcode_carries_the_fourth_metadata_value() {
        let loops = tensor_dma(
            0xc010_9e00_00,
            IteratorLoop::linear(8).expect("source"),
            0xc010_9e20_00,
            IteratorLoop::on_dimension(0, 8, 64).expect("destination"),
        );
        let table = permutation_indices(&[0, 2, 4, 6, 1, 3, 5, 7], 32)
            .expect("indices");
        let reserved = reserved_opcode_dma(
            loops,
            0,
            super::super::tuc::IndirectEntry::Address,
            *table.indices(),
        )
        .expect("reserved descriptor");
        assert_eq!(
            u64::from_le_bytes(
                reserved[..8].try_into().expect("metadata word")
            ),
            RESERVED_METADATA_OPCODE,
        );
        let single = super::super::tuc::IndirectDma {
            loop_descriptor: loops,
            indirection: super::super::tuc::Indirection::Source,
            dimension: 0,
            entry: super::super::tuc::IndirectEntry::Address,
            indices: *table.indices(),
        }
        .encode()
        .expect("source descriptor");
        // The reserved descriptor changes the opcode word alone.
        assert_eq!(reserved[8..], single[8..]);
        assert_eq!(single[0], 1);
    }

    #[test]
    fn oversized_structures_stay_rejected() {
        assert!(
            CompressedAxis::compress_rows(ROWS, COLUMNS, &PATTERN[..3])
                .is_err()
        );
        assert!(CompressedAxis::compress_rows(0, COLUMNS, &[]).is_err());
        let full = [true; 64];
        assert!(CompressedAxis::compress_rows(8, 8, &full).is_err());
    }
}
