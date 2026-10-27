use core::{marker::Destruct, mem, ops};

/// The number of bitmap bytes of an `Array` with `N` slots.
const BITMAP_LEN<const N: usize>: usize = N.div_ceil(8);

/// A generic fixed-size array.
pub struct Array<const N: usize, T>
where
    [(); ::core::gca!(BITMAP_LEN::<N>)]:,
{
    array: [mem::MaybeUninit<T>; N],
    bitmap: [u8; ::core::gca!(BITMAP_LEN::<N>)],
    filled: usize,
}

const impl<const N: usize, T> Default for Array<N, T>
where
    [(); ::core::gca!(BITMAP_LEN::<N>)]:,
{
    #[inline]
    fn default() -> Self {
        Self {
            array: [const { mem::MaybeUninit::uninit() }; N],
            bitmap: [0; ::core::gca!(BITMAP_LEN::<N>)],
            filled: 0,
        }
    }
}

impl<const N: usize, T> Array<N, T>
where
    [(); ::core::gca!(BITMAP_LEN::<N>)]:,
{
    /// Returns the total number of elements the array can hold without
    /// reallocating.
    #[inline]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Clears the array, removing all values.
    #[inline]
    pub fn clear(&mut self) {
        // Drop elements
        for index in 0..N {
            let byte = self.bitmap[index >> 3];
            let bit_index = 1 << (index & 0b111);
            if byte & bit_index != 0 {
                // SAFETY: valid index
                unsafe { self.array[index].assume_init_drop() }
            }
        }

        // Reset
        self.bitmap.fill(0);
        self.filled = 0;
    }

    /// Returns a reference to an element depending on the type of index.
    #[inline]
    pub const fn get(&self, index: usize) -> Option<&T> {
        // Do nothing if the index is out of array
        if index >= self.capacity() {
            return None;
        }

        // Do nothing if the corresponding element is uninitialized
        let byte = self.bitmap[index >> 3];
        let bit_index = 1 << (index & 0b111);
        if byte & bit_index == 0 {
            return None;
        }

        // SAFETY: valid index
        unsafe { Some(self.array[index].assume_init_ref()) }
    }

    /// Returns a mutable reference to an element depending on the type of index
    /// (see `get`) or `None` if the index is out of bounds.
    #[inline]
    pub const fn get_mut(&mut self, index: usize) -> Option<&mut T> {
        // Do nothing if the index is out of array
        if index >= self.capacity() {
            return None;
        }

        // Do nothing if the corresponding element is uninitialized
        let byte = self.bitmap[index >> 3];
        let bit_index = 1 << (index & 0b111);
        if byte & bit_index == 0 {
            return None;
        }

        // SAFETY: valid index
        unsafe { Some(self.array[index].assume_init_mut()) }
    }

    /// Inserts an element at position index within the array. Returns the
    /// original `value` if insertion fails.
    #[inline]
    pub const fn insert(&mut self, index: usize, value: T) -> Option<T>
    where
        T: [const] Destruct,
    {
        // Do nothing if the index is out of array
        if index >= self.capacity() {
            return Some(value);
        }

        // Drop if the corresponding element is initialized
        let byte = &mut self.bitmap[index >> 3];
        let bit_index = 1 << (index & 0b111);
        if *byte & bit_index != 0 {
            // SAFETY: valid index
            unsafe { self.array[index].assume_init_drop() }
        } else {
            // Set
            *byte |= bit_index;
            self.filled += 1;
        }

        // Write
        self.array[index].write(value);
        None
    }

    /// Returns `true` if the slice has a length of `0`.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns `true` if the slice has a length of `capacity`.
    #[inline]
    pub const fn is_full(&self) -> bool {
        self.len() == self.capacity()
    }

    /// Returns the number of elements in the array.
    #[inline]
    pub const fn len(&self) -> usize {
        self.filled
    }

    /// Removes and returns the element at position `index` within the array,
    /// shifting all elements after it to the left.
    #[inline]
    pub const fn remove(&mut self, index: usize) -> Option<T> {
        // Do nothing if the index is out of array
        if index >= self.capacity() {
            return None;
        }

        // Do nothing if the corresponding element is uninitialized
        let byte = &mut self.bitmap[index >> 3];
        let bit_index = 1 << (index & 0b111);
        if *byte & bit_index != 0 {
            return None;
        }

        // Unset
        *byte ^= bit_index;

        // SAFETY: valid index
        unsafe { Some(self.array[index].assume_init_read()) }
    }

    /// Takes all elements if the whole slots are filled.
    #[inline]
    pub const fn take_all(&mut self) -> Option<ArraySliceMut<'_, N, T>> {
        // Do nothing if the whole elements are not filled yet
        if !self.is_full() {
            return None;
        }

        // Take
        Some(ArraySliceMut(self))
    }
}

impl<const N: usize, T> Drop for Array<N, T>
where
    [(); ::core::gca!(BITMAP_LEN::<N>)]:,
{
    fn drop(&mut self) {
        // Drop elements
        for index in 0..N {
            let byte = self.bitmap[index >> 3];
            let bit_index = 1 << (index & 0b111);
            if byte & bit_index != 0 {
                // SAFETY: valid index
                unsafe { self.array[index].assume_init_drop() }
            }
        }
    }
}

/// A generic fixed-size mutable array slice.
pub struct ArraySliceMut<'a, const N: usize, T>(&'a mut Array<N, T>)
where
    [(); ::core::gca!(BITMAP_LEN::<N>)]:;

const impl<const N: usize, T> ops::Deref for ArraySliceMut<'_, N, T>
where
    [(); ::core::gca!(BITMAP_LEN::<N>)]:,
{
    type Target = [T; N];

    #[inline]
    fn deref(&self) -> &Self::Target {
        // SAFETY: valid slice
        unsafe {
            (&raw const self.0.array)
                .cast::<Self::Target>()
                .as_ref_unchecked()
        }
    }
}

const impl<const N: usize, T> ops::DerefMut for ArraySliceMut<'_, N, T>
where
    [(); ::core::gca!(BITMAP_LEN::<N>)]:,
{
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: valid slice
        unsafe {
            (&raw mut self.0.array)
                .cast::<Self::Target>()
                .as_mut_unchecked()
        }
    }
}

impl<const N: usize, T> Drop for ArraySliceMut<'_, N, T>
where
    [(); ::core::gca!(BITMAP_LEN::<N>)]:,
{
    #[inline]
    fn drop(&mut self) {
        self.0.clear()
    }
}
