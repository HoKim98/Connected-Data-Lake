use core::fmt;

pub(super) fn panic_info(panic_info: impl fmt::Display) {
    cfg_select! {
        all(
            feature = "std",
            not(target_os = "none"),
            not(target_os = "unknown"),
        ) => {
            let thread = crate::thread::current();
            crate::print::eprintln!("\n{thread} {panic_info}")
        },
        _ => {
            let _ = panic_info;
        },
    }
}

#[inline]
pub(super) fn unwind_enter() {
    cfg_select! {
        all(
            feature = "std",
            not(target_os = "none"),
            not(target_os = "unknown"),
        ) => {
            crate::print::eprintln!("stack backtrace:")
        },
        _ => {},
    }
}

#[inline]
pub(super) fn unwind_trace_span<Name, File>(span: TraceSpan<Name, File>)
where
    Name: fmt::Display,
    File: fmt::Display,
{
    cfg_select! {
        all(
            feature = "std",
            not(target_os = "none"),
            not(target_os = "unknown"),
        ) => {
            crate::print::eprintln!("{span}")
        },
        _ => {
            let _ = span;
        },
    }
}

#[inline]
pub(super) fn unwind_exit() {}

pub(super) struct TraceSpan<Name, File> {
    pub(super) counter: usize,
    pub(super) ip: usize,
    pub(super) name: Option<Name>,
    pub(super) file: Option<File>,
    pub(super) lineno: Option<u32>,
    pub(super) colno: Option<u32>,
}

impl<Name, File> fmt::Display for TraceSpan<Name, File>
where
    Name: fmt::Display,
    File: fmt::Display,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let &Self {
            counter,
            ip,
            ref name,
            ref file,
            lineno,
            colno,
        } = self;

        write!(f, "{counter:4}:{ip:#19x} - ")?;
        match name {
            Some(name) => write!(f, "{name}")?,
            None => write!(f, "<unknown>")?,
        }

        if let Some(file) = file {
            write!(f, "\n                               at {file}")?;
            if let Some(no) = lineno {
                write!(f, ":{no}")?;
            }
            if let Some(no) = colno {
                write!(f, ":{no}")?;
            }
        }
        Ok(())
    }
}
