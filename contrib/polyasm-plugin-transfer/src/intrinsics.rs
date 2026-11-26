//! The low functions of this set: every `extern "polyasm" fn` of the
//! namespace [`NAMESPACE`](crate::consts::NAMESPACE) and the bodies it
//! runs.

use ::core::str::FromStr;
use ::polyasm_plugin_memory as memory;

use crate::consts::AXES;

/// One strided copy: a fragment of `fragment` bytes repeated over the loop
/// axes, axis `k` taking `extents[k]` steps of `from[k]` bytes in the source
/// and of `to[k]` bytes in the destination, axis 0 the innermost.
#[repr(C)]
#[derive(Copy, Debug)]
#[derive_const(Clone, PartialEq, Eq)]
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
        #[derive(Copy, Debug)]
        #[derive_const(Clone, PartialEq, Eq)]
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
        let mut rest = step;
        let mut read = 0;
        let mut write = 0;
        for axis in 0..AXES {
            let index = rest % extents[axis];
            rest /= extents[axis];
            read += index * source[axis];
            write += index * target[axis];
        }
        // SAFETY: forwarded from the caller.
        unsafe {
            <u8 as memory::Memory>::copy(
                to.add(write),
                from.add(read),
                fragment,
            )
        }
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
        let to = &mut to[row * width..][..width];
        let from = &table[index * width..][..width];
        // SAFETY: `to` and `from` each span `width` bytes, two slices apart.
        unsafe {
            <u8 as memory::Memory>::copy(to.as_mut_ptr(), from.as_ptr(), width)
        }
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
        let to = &mut table[index * width..][..width];
        let from = &from[row * width..][..width];
        // SAFETY: `to` and `from` each span `width` bytes, two slices apart.
        unsafe {
            <u8 as memory::Memory>::copy(to.as_mut_ptr(), from.as_ptr(), width)
        }
    }
}
