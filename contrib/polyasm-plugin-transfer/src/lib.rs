//! The transfer extension instruction set of PolyASM: the moves of the
//! transfer engines of a device. A strided copy moves one fragment of bytes
//! over up to seven loop axes, each axis with its own source and destination
//! stride, so a source stride of zero repeats one block into many places; a
//! gather copies the rows of a table that a slice of indices names into
//! consecutive rows; and a scatter copies consecutive rows into the rows of a
//! table that a slice of indices names.
//!
//! Each function is an `extern "polyasm" fn` of the namespace
//! [`consts::NAMESPACE`] whose body, through the copy of the memory set, is
//! its fallback: a machine spells each function it accelerates with
//! an engine of its own and every other one through that body. A machine that
//! accelerates this set spells an engine for every [`Name`].
//!
//! The transfer engines of an RNGD card spell this set: a strided copy is one
//! direct DMA descriptor of the Direct Memory Access command of its tensor
//! unit controller, the fragment its first axis and the loop axes its counts
//! and strides; a gather and a scatter are one fragment a row at the address
//! each index names; and the channels carry the same descriptors between the
//! memory of the host and the memory of the card. The other moves of the card
//! spell the memory set, each of the same meaning: the Copy command of its PE
//! queue and the Element Transfer command move one region as the copy of the
//! memory set, a DMA_W descriptor with a source stride of zero the fill, and
//! the Write Word and Read Word management commands one word as a load or a
//! store of the core instructions. The Start, Wait, Interrupt, Load
//! Registers, Set Register and Set Register Immediate commands of the tensor
//! unit controller, the Initialize, Load, Place and Run commands of the PE
//! queue and the health, identity, frequency and window commands of
//! management carry no value of their own: they are the mechanism every
//! instruction of these sets runs through, named in the comment of each.

#![cfg_attr(bootstrap, allow(dead_code, unused_imports))]
#![no_std]

pub mod consts;

use ::core::str::FromStr;
use ::polyasm_plugin_memory as memory;

use self::consts::AXES;

/// One strided copy: a fragment of `fragment` bytes repeated over the loop
/// axes, axis `k` taking `extents[k]` steps of `from[k]` bytes in the source
/// and of `to[k]` bytes in the destination, axis 0 the innermost.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Descriptor {
    pub fragment: usize,
    pub extents: [usize; AXES],
    pub from: [usize; AXES],
    pub to: [usize; AXES],
}

/// Declares the names of the functions of this set: the variants of
/// [`Name`].
macro_rules! transfer {
    ($($variant:ident = $name:ident;)+) => {
        /// One function of this set.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum Name {
            $($variant,)+
        }

        /// Answers the function of each name.
        impl FromStr for Name {
            type Err = ();

            fn from_str(name: &str) -> Result<Self, ()> {
                match name {
                    $(stringify!($name) => Ok(Self::$variant),)+
                    _ => Err(()),
                }
            }
        }
    };
}

transfer! {
    CopyStrided = copy_strided;
    GatherRows = gather_rows;
    ScatterRows = scatter_rows;
}

/// Copies every fragment of `descriptor` from `from` on to `to` on.
///
/// RNGD: one DMA_W command (TUC opcode 22) whose operand cell points at one
/// direct descriptor of 256 bytes (mode 0, Direct): the fragment its first
/// limit and stride, the seven loop axes its next limits and the byte
/// strides of its source side and of its destination side; the four engines
/// of a fused PE each take one slot (0 to 3) of a part of the outer axis and
/// the Wait command (opcode 17) on the DMA tag closes the copy. Between the
/// memory of the host and the memory of the card the same descriptor rides
/// the Node to Card or Card to Node operation of a channel. Expected: every
/// byte of every fragment at its place, bits equal.
///
/// # Safety
///
/// Every fragment of `descriptor` lies in the bytes `from` names for the call
/// to read and in the bytes `to` names for the call to write, the two apart.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(transfer, copy_strided)]
pub unsafe extern "polyasm" fn __copy_strided(
    descriptor: Descriptor,
    to: *mut u8,
    from: *const u8,
) {
    let Descriptor {
        fragment,
        extents,
        from: source,
        to: target,
    } = descriptor;
    for step in 0..extents.iter().product() {
        let (mut rest, mut read, mut write) = (step, 0, 0);
        for axis in 0..AXES {
            let index = rest % extents[axis];
            rest /= extents[axis];
            read += index * source[axis];
            write += index * target[axis];
        }
        // SAFETY: forwarded from the caller.
        unsafe { memory::__copy(to.add(write), from.add(read), fragment) }
    }
}

/// Copies row `indices[k]` of the rows of `width` bytes of `table` into row
/// `k` of `to`, for each `k` of `indices`, each row through the copy of the
/// memory set.
///
/// RNGD: one DMA_W command (TUC opcode 22) whose direct descriptor takes the
/// Source Offset mode (1): the row its fragment, the count of indices its
/// index accesses, and each index the signed byte offset `index · width` of
/// one entry of the source side, the destination side consecutive rows; the
/// Wait command (opcode 17) on the DMA tag closes it. Expected: each row
/// `indices[k]` at row `k`, bits equal.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(transfer, gather_rows)]
pub extern "polyasm" fn __gather_rows(
    width: usize,
    indices: &[usize],
    table: &[u8],
    to: &mut [u8],
) {
    for (row, &index) in indices.iter().enumerate() {
        let (to, from) = (
            &mut to[row * width..][..width],
            &table[index * width..][..width],
        );
        // SAFETY: `to` and `from` each span `width` bytes, two slices apart.
        unsafe { memory::__copy(to.as_mut_ptr(), from.as_ptr(), width) }
    }
}

/// Copies row `k` of the rows of `width` bytes of `from` into row
/// `indices[k]` of `table`, for each `k` of `indices`, in their order, each
/// row through the copy of the memory set.
///
/// RNGD: one DMA_W command (TUC opcode 22) whose direct descriptor takes the
/// Destination Offset mode (2): the row its fragment, the count of indices
/// its index accesses, and each index the signed byte offset
/// `index · width` of one entry of the destination side, the source side
/// consecutive rows; the Wait command (opcode 17) on the DMA tag closes it.
/// Expected: row `k` at each row `indices[k]`, the last of equal indices
/// kept, bits equal.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(transfer, scatter_rows)]
pub extern "polyasm" fn __scatter_rows(
    width: usize,
    indices: &[usize],
    from: &[u8],
    table: &mut [u8],
) {
    for (row, &index) in indices.iter().enumerate() {
        let (to, from) = (
            &mut table[index * width..][..width],
            &from[row * width..][..width],
        );
        // SAFETY: `to` and `from` each span `width` bytes, two slices apart.
        unsafe { memory::__copy(to.as_mut_ptr(), from.as_ptr(), width) }
    }
}
