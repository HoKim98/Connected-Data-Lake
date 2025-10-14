use std::{borrow::Cow, fmt, io, mem};

const MAX_CPUS: usize = 1024;

#[derive(Clone)]
#[repr(transparent)]
pub struct CpuSet(pub(crate) ::libc::cpu_set_t);

impl const Default for CpuSet {
    fn default() -> Self {
        // SAFETY: Valid void cpuset
        Self(unsafe { mem::MaybeUninit::zeroed().assume_init() })
    }
}

impl CpuSet {
    const ZERO: CpuSet = Self::default();

    /// Apply the [CpuSet] into the current thread.
    ///
    #[inline]
    pub fn apply(&self) -> io::Result<()> {
        let pid = 0; // current PID
        self.apply_to(pid)
    }

    /// Apply the [CpuSet] into the target thread.
    ///
    pub fn apply_to(&self, pid: i32) -> io::Result<()> {
        let cpusetsize = size_of::<::libc::cpu_set_t>();
        // SAFETY: Valid cpuset, and the error is handled
        match unsafe { ::libc::sched_setaffinity(pid, cpusetsize, &self.0) } {
            0 => Ok(()),
            _ => {
                let error = io::Error::last_os_error();
                Err(error)
            }
        }
        // match unsafe {
        //     let policy = ::libc::SCHED_FIFO;
        //     let param = ::libc::sched_param { sched_priority: 80 };
        //     ::libc::sched_setscheduler(pid, policy, &param)
        // } {
        //     0 => (),
        //     _ => {
        //         let error = io::Error::last_os_error();
        //         return Err(error);
        //     }
        // }
        // match unsafe {
        //     let native = ::libc::pthread_self();
        //     let policy = ::libc::SCHED_FIFO;
        //     let param = ::libc::sched_param { sched_priority: 80 };
        //     ::libc::pthread_setschedparam(native, policy, &param)
        // } {
        //     0 => Ok(()),
        //     _ => {
        //         let error = io::Error::last_os_error();
        //         Err(error)
        //     }
        // }
    }

    /// Return `true` if the specific CPU core is set.
    ///
    #[inline]
    pub fn contains(&self, cpu: usize) -> bool {
        // SAFETY: Valid cpuset
        unsafe { ::libc::CPU_ISSET(cpu, &self.0) }
    }

    /// Return the current thread's CPU affinity.
    ///
    pub fn current() -> io::Result<Self> {
        let pid = 0; // current PID
        let mut cpuset = Self::default();
        let cpusetsize = size_of::<::libc::cpu_set_t>();
        // SAFETY: Valid cpuset, and the error is handled
        match unsafe { ::libc::sched_getaffinity(pid, cpusetsize, &mut cpuset.0) } {
            0 => Ok(cpuset),
            _ => {
                let error = io::Error::last_os_error();
                Err(error)
            }
        }
    }

    /// Enable the specific CPU core.
    ///
    #[inline]
    pub fn insert(&mut self, cpu: usize) {
        // SAFETY: Valid cpuset
        unsafe { ::libc::CPU_SET(cpu, &mut self.0) }
    }

    /// Return `true` if none of CPU cores are enabled.
    ///
    #[inline]
    pub fn is_empty(&self) -> bool {
        // SAFETY: Valid cpuset
        unsafe { ::libc::CPU_EQUAL(&self.0, &Self::ZERO.0) }
    }

    /// Start iterating the CPU core set.
    ///
    #[inline]
    pub fn iter(&self) -> CpuSetIter<'_> {
        self.into_iter()
    }

    /// Return the number of enabled CPU cores.
    ///
    #[inline]
    pub fn len(&self) -> usize {
        // SAFETY: Valid cpuset
        unsafe { ::libc::CPU_COUNT(&self.0) as _ }
    }

    /// Create a new [CpuSet] with specific CPU core set.
    ///
    #[inline]
    pub fn one(cpu: usize) -> Self {
        let mut this = Self::default();
        this.insert(cpu);
        this
    }
}

impl fmt::Debug for CpuSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self).finish()
    }
}

impl FromIterator<usize> for CpuSet {
    fn from_iter<T: IntoIterator<Item = usize>>(iter: T) -> Self {
        let mut this = Self::default();
        for cpu in iter {
            this.insert(cpu);
        }
        this
    }
}

impl IntoIterator for CpuSet {
    type Item = usize;
    type IntoIter = CpuSetIter<'static>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        CpuSetIter::new(Cow::Owned(self))
    }
}

impl<'a> IntoIterator for &'a CpuSet {
    type Item = usize;
    type IntoIter = CpuSetIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        CpuSetIter::new(Cow::Borrowed(self))
    }
}

#[derive(Clone, Debug)]
pub struct CpuSetIter<'a> {
    cpuset: Cow<'a, CpuSet>,
    pos: usize,
}

impl<'a> CpuSetIter<'a> {
    fn new(cpuset: Cow<'a, CpuSet>) -> Self {
        Self { cpuset, pos: 0 }
    }
}

impl Iterator for CpuSetIter<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<Self::Item> {
        let Self { cpuset, pos } = self;

        // Validate index
        loop {
            // Validate index
            let cpu = *pos;
            if cpu >= MAX_CPUS {
                break None;
            }
            *pos += 1;

            // Find a value
            if cpuset.contains(cpu) {
                break Some(cpu);
            }
        }
    }
}
