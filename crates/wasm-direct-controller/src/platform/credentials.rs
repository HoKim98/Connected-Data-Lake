//! Per-thread credentials of existing serial eDMA owners.

mod consts;

use alloc::rc::Rc;
use core::marker::PhantomData;
use wasm_direct_core::{
    error::{Error, ErrorKind},
    result::Result,
};

// 교시: "인지가능한 모든 리소스를 등록해야 하므로"
// FUSE identifies its owner by all three UID/GID values. Raw Linux calls
// change only the dedicated volume worker, whose queue serializes observations.
pub(crate) struct Credentials {
    users: [libc::uid_t; consts::CREDENTIAL_IDS],
    groups: [libc::gid_t; consts::CREDENTIAL_IDS],
    secure: libc::c_int,
    active: bool,
    thread: PhantomData<Rc<()>>,
}

impl Credentials {
    pub(crate) fn enter(
        filesystem: &str,
        options: &str,
    ) -> Result<Option<Self>> {
        if !filesystem.starts_with(consts::FUSE_PREFIX) {
            return Ok(None);
        }
        let mut user: Option<libc::uid_t> = None;
        let mut group: Option<libc::gid_t> = None;
        for option in options.split(',') {
            if let Some(value) = option.strip_prefix(consts::FUSE_USER) {
                user = Some(value.parse().map_err(|_| ErrorKind::InvalidData)?);
            }
            if let Some(value) = option.strip_prefix(consts::FUSE_GROUP) {
                group =
                    Some(value.parse().map_err(|_| ErrorKind::InvalidData)?);
            }
        }
        let (Some(user), Some(group)) = (user, group) else {
            return Ok(None);
        };
        let mut users = [0; consts::CREDENTIAL_IDS];
        let mut groups = [0; consts::CREDENTIAL_IDS];
        // SAFETY: each output points to one initialized UID/GID value.
        if unsafe {
            libc::getresuid(&mut users[0], &mut users[1], &mut users[2])
        } != 0
            || unsafe {
                libc::getresgid(&mut groups[0], &mut groups[1], &mut groups[2])
            } != 0
        {
            return Err(Error::last_os_error());
        }
        if users == [user; consts::CREDENTIAL_IDS]
            && groups == [group; consts::CREDENTIAL_IDS]
        {
            return Ok(None);
        }
        // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
        // OS 의존성이 극도로 높은 경우 외엔 예외는 없다."
        // Retain this worker's native capabilities while adopting a FUSE
        // owner's identities. Every file operation still uses its eDMA ring.
        let secure = unsafe { libc::prctl(libc::PR_GET_SECUREBITS) };
        if secure < 0
            || unsafe {
                libc::prctl(
                    libc::PR_SET_SECUREBITS,
                    secure | libc::SECBIT_NO_SETUID_FIXUP,
                )
            } != 0
        {
            return Err(Error::last_os_error());
        }
        let credentials = Self {
            users,
            groups,
            secure,
            active: true,
            thread: PhantomData,
        };
        // SAFETY: Linux's raw calls affect only the current owner thread.
        if unsafe { libc::syscall(libc::SYS_setresgid, group, group, group) }
            != 0
            || unsafe { libc::syscall(libc::SYS_setresuid, user, user, user) }
                != 0
        {
            return Err(Error::last_os_error());
        }
        Ok(Some(credentials))
    }

    // 교시: "모든 권한과 기능이 콘솔에서 제어할 수 있어야 하며"
    pub(crate) async fn for_path(
        path: &std::path::Path,
    ) -> Result<Option<Self>> {
        let mounts = polylogy_probe::sysfs::read_text(consts::MOUNTS).await?;
        let mut selected = None;
        let mut length = 0;
        for line in mounts.lines() {
            let mut fields = line.split_whitespace();
            let mount = fields
                .nth(1)
                .ok_or(ErrorKind::InvalidData)?
                .replace("\\040", " ")
                .replace("\\011", "\t")
                .replace("\\012", "\n")
                .replace("\\134", "\\");
            let filesystem = fields.next().ok_or(ErrorKind::InvalidData)?;
            let options = fields.next().ok_or(ErrorKind::InvalidData)?;
            if mount.len() > length && path.starts_with(&mount) {
                length = mount.len();
                selected = Some((filesystem, options));
            }
        }
        match selected {
            Some((filesystem, options)) => Self::enter(filesystem, options),
            None => Ok(None),
        }
    }

    pub(crate) fn close(mut self) -> Result<()> {
        self.restore()
    }

    fn restore(&mut self) -> Result<()> {
        // SAFETY: the saved IDs and secure bits belong to this owner thread.
        if unsafe {
            libc::syscall(
                libc::SYS_setresuid,
                self.users[0],
                self.users[1],
                self.users[2],
            )
        } != 0
            || unsafe {
                libc::syscall(
                    libc::SYS_setresgid,
                    self.groups[0],
                    self.groups[1],
                    self.groups[2],
                )
            } != 0
            || unsafe { libc::prctl(libc::PR_SET_SECUREBITS, self.secure) } != 0
        {
            return Err(Error::last_os_error());
        }
        self.active = false;
        Ok(())
    }
}

impl Drop for Credentials {
    fn drop(&mut self) {
        if self.active {
            let _ = self.restore();
        }
    }
}
