use core::{fmt, mem};

use crate::primitive::ShortPrimitive;

const MAX_CPUS: usize = cfg_select! {
    any(target_os = "macos", windows) => RawCpuSet::BITS.to_usize(),
    _ => crate::consts::CPU_SETSIZE.to_usize(),
};

type RawCpuSet = cfg_select! {
    any(target_os = "macos", windows) => usize,
    _ => ::libc::cpu_set_t,
};

#[derive(Clone)]
#[repr(transparent)]
pub struct CpuSet(pub(crate) RawCpuSet);

const impl Default for CpuSet {
    #[inline]
    fn default() -> Self {
        // SAFETY: Valid void cpuset
        Self(unsafe { mem::MaybeUninit::zeroed().assume_init() })
    }
}

impl CpuSet {
    const ZERO: CpuSet = Self::default();

    /// Apply the [CpuSet] into the current thread.
    #[cfg(feature = "std")]
    #[inline]
    pub fn apply(&self) -> crate::result::Result<()> {
        let pid = 0; // current PID
        self.apply_to(pid)
    }

    /// Apply the [CpuSet] into the target thread.
    #[cfg(feature = "std")]
    pub fn apply_to(&self, pid: i32) -> crate::result::Result<()> {
        cfg_select! {
            windows => {
                use windows_sys::Win32::{
                    Foundation::CloseHandle,
                    System::Threading::{
                        GetCurrentThread, OpenThread, SetThreadAffinityMask,
                        THREAD_SET_INFORMATION,
                    },
                };

                let thread = if pid == 0 {
                    unsafe { GetCurrentThread() }
                } else {
                    unsafe {
                        OpenThread(
                            THREAD_SET_INFORMATION,
                            0,
                            pid.cast_unsigned(),
                        )
                    }
                };
                if thread.is_null() {
                    return Err(crate::error::ErrorKind::InvalidInput.into());
                }
                let ret = unsafe { SetThreadAffinityMask(thread, self.0) };
                if pid != 0 {
                    unsafe { CloseHandle(thread) };
                }
                match ret {
                    0 => Err(crate::error::ErrorKind::InvalidInput.into()),
                    _ => Ok(()),
                }
            }
            target_os = "macos" => {
                // Darwin binds no thread to a CPU.
                let _ = pid;
                Err(crate::error::ErrorKind::Unsupported.into())
            }
            _ => {
                let cpusetsize = size_of::<::libc::cpu_set_t>();
                // SAFETY: Valid cpuset, and the error is handled
                match unsafe {
                    ::libc::sched_setaffinity(pid, cpusetsize, &self.0)
                } {
                    0 => Ok(()),
                    _ => {
                        let error = crate::error::Error::last_os_error();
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
                //         let error = crate::error::Error::last_os_error();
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
                //         let error = crate::error::Error::last_os_error();
                //         Err(error)
                //     }
                // }
            }
        }
    }

    /// Returns `true` if the specific CPU core is set.
    #[inline]
    pub fn contains(&self, cpu: usize) -> bool {
        cfg_select! {
            any(target_os = "macos", windows) => {
                cpu < MAX_CPUS && self.0 & (1usize << cpu) != 0
            }
            _ => {
                // SAFETY: Valid cpuset
                unsafe { ::libc::CPU_ISSET(cpu, &self.0) }
            }
        }
    }

    /// Returns the current thread's CPU affinity.
    #[cfg(feature = "std")]
    pub fn current() -> crate::result::Result<Self> {
        cfg_select! {
            windows => {
                use windows_sys::Win32::System::Threading::{
                    GetCurrentThread, GetThreadGroupAffinity,
                };

                let mut cpuset = mem::MaybeUninit::uninit();
                match unsafe {
                    GetThreadGroupAffinity(
                        GetCurrentThread(),
                        cpuset.as_mut_ptr(),
                    )
                } {
                    0 => Err(crate::error::ErrorKind::Other.into()),
                    _ => Ok(Self(unsafe { cpuset.assume_init() }.Mask)),
                }
            }
            target_os = "macos" => {
                // Darwin binds no thread to a CPU, so the thread runs on
                // every CPU the process holds.
                let count = ::std::thread::available_parallelism()?.get();
                Ok((0..count.min(MAX_CPUS)).collect())
            }
            _ => {
                let pid = 0; // current PID
                let mut cpuset = Self::default();
                let cpusetsize = size_of::<::libc::cpu_set_t>();
                // SAFETY: Valid cpuset, and the error is handled
                match unsafe {
                    ::libc::sched_getaffinity(pid, cpusetsize, &mut cpuset.0)
                } {
                    0 => Ok(cpuset),
                    _ => {
                        let error = crate::error::Error::last_os_error();
                        Err(error)
                    }
                }
            }
        }
    }

    /// Enables the specific CPU core.
    #[inline]
    pub fn insert(&mut self, cpu: usize) {
        cfg_select! {
            any(target_os = "macos", windows) => {
                assert!(cpu < MAX_CPUS);
                self.0 |= 1usize << cpu
            }
            _ => {
                // SAFETY: Valid cpuset
                unsafe { ::libc::CPU_SET(cpu, &mut self.0) }
            }
        }
    }

    /// Returns `true` if none of CPU cores are enabled.
    #[inline]
    pub fn is_empty(&self) -> bool {
        cfg_select! {
            any(target_os = "macos", windows) => self.0 == Self::ZERO.0,
            _ => {
                // SAFETY: Valid cpuset
                unsafe { ::libc::CPU_EQUAL(&self.0, &Self::ZERO.0) }
            }
        }
    }

    /// Starts iterating the CPU core set.
    #[inline]
    pub fn iter(&self) -> CpuSetIter<&Self> {
        self.into_iter()
    }

    /// Returns the number of enabled CPU cores.
    #[inline]
    pub fn len(&self) -> usize {
        cfg_select! {
            any(target_os = "macos", windows) => self.0.count_ones().to_usize(),
            _ => {
                // SAFETY: Valid cpuset
                unsafe { ::libc::CPU_COUNT(&self.0).to_usize() }
            }
        }
    }

    /// Creates a new [CpuSet] with specific CPU core set.
    #[inline]
    pub fn one(cpu: usize) -> Self {
        let mut this = Self::default();
        this.insert(cpu);
        this
    }
}

const impl AsRef<Self> for CpuSet {
    #[inline]
    fn as_ref(&self) -> &Self {
        self
    }
}

impl fmt::Debug for CpuSet {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self).finish()
    }
}

impl FromIterator<usize> for CpuSet {
    #[inline]
    fn from_iter<T: IntoIterator<Item = usize>>(iter: T) -> Self {
        let mut this = Self::default();
        for cpu in iter {
            this.insert(cpu);
        }
        this
    }
}

impl IntoIterator for CpuSet {
    type IntoIter = CpuSetIter<Self>;
    type Item = usize;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        CpuSetIter::new(self)
    }
}

impl IntoIterator for &'_ CpuSet {
    type IntoIter = CpuSetIter<Self>;
    type Item = usize;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        CpuSetIter::new(self)
    }
}

#[derive(Clone, Debug)]
pub struct CpuSetIter<T> {
    cpuset: T,
    pos: usize,
}

impl<T> CpuSetIter<T> {
    #[inline]
    const fn new(cpuset: T) -> Self {
        Self { cpuset, pos: 0 }
    }
}

impl<T> Iterator for CpuSetIter<T>
where
    T: AsRef<CpuSet>,
{
    type Item = usize;

    #[inline]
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
            if cpuset.as_ref().contains(cpu) {
                break Some(cpu);
            }
        }
    }
}
