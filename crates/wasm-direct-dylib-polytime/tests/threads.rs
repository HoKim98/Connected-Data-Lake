//! What two threads see of the guest memory each of them mapped.
//!
//! Every emitted body reads the base of its linear memory from a symbol, and
//! that symbol stands in the calling thread's own block. Nothing had ever
//! shown that: the shared object has only ever been entered from one thread,
//! and a thread-local read by one thread answers the same as a process-wide
//! word read by one thread. So the structure said "one per thread" and the
//! execution said nothing.
//!
//! These three run two threads at once and ask the three questions a shared
//! word would answer differently. Do two threads that map get two bases? Does
//! one thread's release leave the other thread's base standing? And does a
//! thread that mapped nothing see nothing, while another thread holds a
//! mapping?
//!
//! [`GuestMapping`] is the one transition that opens a window and its `Drop`
//! is the one that closes it, so these drive the whole state machine and no
//! part of it is reached another way.

use std::{
    sync::{Arc, Barrier},
    thread,
};

use polytime_machine_host::{
    global::linear_memory_base, sys::linux::virtual_memory::GuestMapping,
};

/// Bytes each reservation below covers.
///
/// Sixty-four kibibytes, which is wider than any page size this runs on so
/// the kernel has a whole number of pages to place, and narrow enough that
/// two of them stand at once on any machine that runs a test suite. Nothing
/// is committed, so no page is charged against it.
const BYTES: usize = 1 << 16;

/// How many threads every test here runs.
///
/// Two, which is the smallest number that can disagree. A third would repeat
/// the second's question rather than ask a new one.
const THREADS: usize = 2;

/// Answers what one thread saw, or nothing where it could not map.
///
/// The pair is the base the kernel gave this thread and the base the window
/// showed it while its mapping stood. Both are read on the thread that mapped,
/// because a base read on another thread is that thread's answer.
type Seen = Option<(usize, Option<usize>)>;

/// Maps, waits for its peer to have mapped, and reads its own window.
///
/// The barrier is what makes this a two-thread question. Without it one thread
/// maps, reads and releases before the other begins, and a single process-wide
/// word would answer exactly as a thread-local one does.
fn mapped(gate: &Barrier) -> Seen {
    let mapping = GuestMapping::map(BYTES).ok()?;
    let base = mapping.base().addr();
    gate.wait();
    let seen = linear_memory_base();
    drop(mapping);
    Some((base, seen))
}

/// Two threads that map at once get two bases, and each reads its own.
#[test]
fn each_thread_reads_the_base_it_mapped_itself() {
    let gate = Arc::new(Barrier::new(THREADS));
    let peer = Arc::clone(&gate);
    let other = thread::spawn(move || self::mapped(&peer));
    let here = self::mapped(&gate);
    let there = other.join().expect("the peer thread answered");

    let (here_base, here_seen) = here.expect("this thread mapped");
    let (there_base, there_seen) = there.expect("the peer thread mapped");
    assert_eq!(
        here_seen,
        Some(here_base),
        "this thread's window shows something other than what it mapped",
    );
    assert_eq!(
        there_seen,
        Some(there_base),
        "the peer thread's window shows something other than what it mapped",
    );
    assert_ne!(
        here_base, there_base,
        "two threads that mapped at once were handed one reservation",
    );
}

/// One thread's release leaves the other thread's base exactly as it was.
///
/// The order is forced by two waits. Both map, then one releases while the
/// other still holds, and only then does the holder read. A window shared
/// across threads would show nothing to the holder at that point, which is
/// every access of a running guest sent to address zero.
#[test]
fn one_thread_releasing_leaves_the_other_thread_its_base() {
    let gate = Arc::new(Barrier::new(THREADS));
    let peer = Arc::clone(&gate);
    let releasing = thread::spawn(move || -> Option<Option<usize>> {
        let mapping = GuestMapping::map(BYTES).ok()?;
        peer.wait();
        drop(mapping);
        peer.wait();
        Some(linear_memory_base())
    });

    let holding = GuestMapping::map(BYTES).expect("this thread mapped");
    let base = holding.base().addr();
    gate.wait();
    gate.wait();
    let seen = linear_memory_base();
    drop(holding);

    let released = releasing.join().expect("the releasing thread answered");
    assert_eq!(
        seen,
        Some(base),
        "a peer thread's release took this thread's base with it",
    );
    assert_eq!(
        released,
        Some(None),
        "the thread that released still shows a base of its own",
    );
}

/// A thread that mapped nothing sees nothing, while a peer holds a mapping.
///
/// The window is a state and not a number, and this is the state a guest that
/// has not been given memory is in. A process-wide word would hand this thread
/// the peer's address and let a body form every access against a reservation
/// that is not its own.
#[test]
fn a_thread_that_mapped_nothing_sees_no_base() {
    let gate = Arc::new(Barrier::new(THREADS));
    let peer = Arc::clone(&gate);
    let bare = thread::spawn(move || {
        peer.wait();
        let seen = linear_memory_base();
        peer.wait();
        seen
    });

    let holding = GuestMapping::map(BYTES).expect("this thread mapped");
    gate.wait();
    gate.wait();
    drop(holding);

    let seen = bare.join().expect("the bare thread answered");
    assert_eq!(
        seen, None,
        "a thread that mapped nothing was handed another thread's base",
    );
}
