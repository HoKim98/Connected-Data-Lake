extern crate alloc;

use alloc::{boxed::Box, collections::BTreeSet, rc::Rc, vec};
use core::{alloc::AllocError, any::Any, cell::UnsafeCell};

use crate::{
    buf::{Buf, Bytes},
    error::{Error, bail},
    primitive::ShortPrimitive,
};

#[inline]
const fn block_order(size: usize) -> usize {
    debug_assert!(size > 0 && size.is_power_of_two());
    size.highest_one().unwrap_or_default().to_usize()
}

#[inline]
const fn block_size(order: usize) -> usize {
    1 << order
}

/// A lifetime holder for buddy allocator.
pub struct BuddyGuard<T = Box<dyn Any>> {
    alloc: BuddyAlloc<T>,
    offset: usize,
    order: usize,
}

impl<T> Drop for BuddyGuard<T> {
    #[inline]
    fn drop(&mut self) {
        let &mut Self {
            ref mut alloc,
            offset,
            order,
        } = self;

        // SAFETY: Valid offset and order
        unsafe { alloc.dealloc(offset, order) }
    }
}

/// A buddy allocator.
///
/// Internally, a large memory pool is secured, and then managed by dividing and
/// merging it into blocks of size that are powers of 2.
pub struct BuddyAlloc<T = Box<dyn Any>>(Rc<UnsafeCell<BuddyAllocInner<T>>>);

struct BuddyAllocInner<T> {
    /// base memory pool
    pool: Bytes<T>,
    /// A free list by order. Each element is an offset from the start of the
    /// pool.
    free_lists: Box<[BTreeSet<usize>]>,
}

#[cfg(debug_assertions)]
impl<T> Drop for BuddyAllocInner<T> {
    #[inline]
    fn drop(&mut self) {
        let root_list = self.free_lists.last().unwrap();
        debug_assert!(root_list.len() == 1, "still being allocated");
    }
}

impl<T> BuddyAlloc<T> {
    /// Creates a new [`BuddyAlloc`] with given base memory pool. The pool's
    /// total size must be power of two.
    pub fn new(pool: Bytes<T>) -> Result<Self, Error> {
        // validate the pool size
        let pool_size = pool.len();
        if !pool_size.is_power_of_two() {
            bail!(InvalidInput, "the pool size must be power of 2")
        }

        // get pool order
        let pool_order = block_order(pool_size);

        // register a root block to the free lists
        let mut free_lists =
            vec![BTreeSet::default(); pool_order.strict_add(1)];
        free_lists[pool_order].insert(0);

        // initialize
        Ok(Self(Rc::new(UnsafeCell::new(BuddyAllocInner {
            pool,
            free_lists: free_lists.into(),
        }))))
    }

    /// Allocates a memory.
    pub fn alloc(
        &mut self,
        size: usize,
    ) -> Result<Bytes<BuddyGuard<T>>, AllocError>
    where
        T: 'static,
    {
        // SAFETY: thread-local access
        let this = unsafe { self.0.as_mut_unchecked() };

        // do nothing if the size is empty
        if size == 0 {
            return Err(AllocError);
        }

        // get order
        let order = block_order(size.next_power_of_two());
        let max_order = this.free_lists.len();

        // search for available blocks at or above that order
        let mut found_order = order;
        let mut offset = 0;
        while found_order < max_order {
            if let Some(off) = this.free_lists[found_order].pop_first() {
                offset = off;
                break;
            }
            found_order += 1;
        }
        if found_order == max_order {
            return Err(AllocError); // out of memory
        }

        // split: iteratively divides from found_order to order in half
        let mut current_order = found_order;
        while current_order > order {
            current_order -= 1;
            let buddy_offset = offset ^ block_size(current_order);
            this.free_lists[current_order].insert(buddy_offset);
        }

        // create a guard
        let guard = BuddyGuard {
            alloc: BuddyAlloc(self.0.clone()),
            offset,
            order,
        };

        // SAFETY: valid offset and guard
        Ok(unsafe { this.pool.byte_add(offset, guard) })
    }

    /// Releases the allocated memory.
    ///
    /// # Safety
    ///
    /// The `offset` and `order` must be valid.
    #[inline]
    unsafe fn dealloc(&mut self, mut offset: usize, mut order: usize) {
        // SAFETY: thread-local access
        let this = unsafe { self.0.as_mut_unchecked() };

        // merge: iteratively concats from order to the end in half
        let max_order = this.free_lists.len();
        while order < max_order {
            let buddy_offset = offset ^ block_size(order);
            if this.free_lists[order].remove(&buddy_offset) {
                // merge it and move it up to the next level
                offset = offset.min(buddy_offset);
                order += 1;
            } else {
                // register for the current order's free list
                this.free_lists[order].insert(offset);
                break;
            }
        }
    }
}
#[cfg(all(test, feature = "mmap"))]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;

    fn create_pool(order: usize) -> Bytes {
        create_pool_with_size(block_size(order))
    }

    fn create_pool_with_size(size: usize) -> Bytes {
        Bytes::anonymous(size).unwrap().into_dyn()
    }

    /* block_order */

    #[test]
    fn block_order_power_of_two() {
        assert_eq!(block_order(1), 0);
        assert_eq!(block_order(2), 1);
        assert_eq!(block_order(4), 2);
        assert_eq!(block_order(8), 3);
        assert_eq!(block_order(1024), 10);
        assert_eq!(block_order(4096), 12);
    }

    #[should_panic(
        expected = "assertion failed: size > 0 && size.is_power_of_two()"
    )]
    #[test]
    fn block_order_non_power_of_two_rounds_up() {
        let _ = block_order(3);
    }

    #[test]
    fn block_order_size_roundtrip() {
        for size in [1, 2, 4, 8, 16, 256, 1024] {
            let order = block_order(size);
            assert!(block_size(order) >= size);
            if order > 0 {
                assert!(block_size(order - 1) < size);
            }
        }
    }

    /* alloc / dealloc */

    #[test]
    fn alloc_zero_returns_err() {
        let mut alloc = BuddyAlloc::new(create_pool(4)).unwrap();
        assert!(alloc.alloc(0).is_err());
    }

    #[test]
    fn alloc_exceeds_pool_returns_err() {
        let mut alloc = BuddyAlloc::new(create_pool(4)).unwrap();
        assert!(alloc.alloc(block_size(4) + 1).is_err());
    }

    #[test]
    fn alloc_single_block() {
        let mut alloc = BuddyAlloc::new(create_pool(4)).unwrap();
        let buf = alloc.alloc(1).unwrap();
        assert!(buf.len() >= 1);
    }

    #[test]
    fn alloc_full_pool() {
        let mut alloc = BuddyAlloc::new(create_pool(4)).unwrap();

        let buf = alloc.alloc(block_size(4)).unwrap();
        assert!(buf.len() >= block_size(4));
        assert!(alloc.alloc(1).is_err());
    }

    #[test]
    fn alloc_exhaust_minimum_blocks() {
        let order = 4;
        let mut alloc = BuddyAlloc::new(create_pool(order)).unwrap();

        let mut guards: Vec<_> = (0..block_size(order))
            .map(|_| alloc.alloc(1).unwrap())
            .collect();

        assert!(alloc.alloc(1).is_err());

        // free one, then re-alloc
        guards.pop();
        guards.push(alloc.alloc(1).unwrap());
    }

    #[test]
    fn dealloc_via_drop_frees_memory() {
        let mut alloc = BuddyAlloc::new(create_pool(4)).unwrap();

        {
            let _buf = alloc.alloc(block_size(4)).unwrap();
            assert!(alloc.alloc(1).is_err());
        }

        let _buf = alloc.alloc(block_size(4)).unwrap();
    }

    #[test]
    fn coalesce_full_after_fragmented_free() {
        let order = 4;
        let mut alloc = BuddyAlloc::new(create_pool(order)).unwrap();

        let guards: Vec<_> = (0..block_size(order))
            .map(|_| alloc.alloc(1).unwrap())
            .collect();

        // drop evens first, then odds
        let odds: Vec<_> = guards
            .into_iter()
            .enumerate()
            .filter_map(|(i, g)| (i % 2 != 0).then_some(g))
            .collect();
        drop(odds);

        let _full = alloc.alloc(block_size(order)).unwrap();
    }

    #[test]
    fn coalesce_buddy_pair() {
        let mut alloc = BuddyAlloc::new(create_pool(3)).unwrap();

        let a = alloc.alloc(1).unwrap();
        let b = alloc.alloc(1).unwrap();
        drop(a);
        drop(b);

        let _c = alloc.alloc(2).unwrap();
    }

    #[test]
    fn split_fills_pool() {
        let mut alloc = BuddyAlloc::new(create_pool(3)).unwrap();

        // 8 -> [4,4] -> [2,2,4] -> [1,1,2,4]
        let a = alloc.alloc(1).unwrap();
        let b = alloc.alloc(1).unwrap();
        let c = alloc.alloc(2).unwrap();
        let d = alloc.alloc(4).unwrap();
        assert!(alloc.alloc(1).is_err());

        drop(d);
        drop(c);
        drop(b);
        drop(a);
        let _full = alloc.alloc(8).unwrap();
    }

    #[test]
    fn various_sizes() {
        let mut alloc = BuddyAlloc::new(create_pool(8)).unwrap();

        let a = alloc.alloc(3).unwrap(); // -> 4
        let b = alloc.alloc(1).unwrap(); // -> 1
        let c = alloc.alloc(30).unwrap(); // -> 32
        let d = alloc.alloc(64).unwrap(); // -> 64

        drop(a);
        drop(b);
        drop(c);
        drop(d);
        let _full = alloc.alloc(256).unwrap();
    }

    #[test]
    fn interleaved_alloc_drop() {
        let mut alloc = BuddyAlloc::new(create_pool(4)).unwrap();

        let a = alloc.alloc(1).unwrap();
        let b = alloc.alloc(1).unwrap();
        drop(a);
        let c = alloc.alloc(2).unwrap();
        drop(b);
        let d = alloc.alloc(1).unwrap();
        drop(c);
        drop(d);

        let _full = alloc.alloc(block_size(4)).unwrap();
    }

    #[test]
    fn repeated_alloc_dealloc_cycles() {
        let mut alloc = BuddyAlloc::new(create_pool(4)).unwrap();

        for _ in 0..100 {
            drop(alloc.alloc(1).unwrap());
        }

        let _full = alloc.alloc(block_size(4)).unwrap();
    }

    #[test]
    fn non_power_of_two_pool_rejected() {
        let pool = create_pool_with_size(6);
        assert!(BuddyAlloc::new(pool).is_err());
    }
}
