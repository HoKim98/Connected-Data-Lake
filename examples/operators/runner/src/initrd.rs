//! The VM bootstrap is an uncompressed newc archive built by the runner.

use std::{
    io::{self, Write},
    path::{Path, PathBuf},
};

use wasm_direct_fs::store::Store;

use crate::Arguments;

/// A newc archive in progress.
struct Archive {
    /// Archive bytes so far.
    bytes: Vec<u8>,
    /// Inode number of the latest entry.
    inode: u32,
}

impl Archive {
    /// Appends one entry of `name`, `mode` and `contents`.
    fn add(
        &mut self,
        name: &str,
        mode: u32,
        contents: &[u8],
    ) -> io::Result<()> {
        self.inode += 1;
        let size = u32::try_from(contents.len()).map_err(io::Error::other)?;
        let names = u32::try_from(name.len() + 1).map_err(io::Error::other)?;
        self.bytes.extend_from_slice(b"070701");
        for field in [self.inode, mode, 0, 0, 1, 0, size, 0, 0, 0, 0, names, 0]
        {
            self.bytes
                .extend_from_slice(format!("{field:08x}").as_bytes());
        }
        self.bytes.extend_from_slice(name.as_bytes());
        self.bytes.push(0);
        self.bytes.resize(self.bytes.len().next_multiple_of(4), 0);
        self.bytes.extend_from_slice(contents);
        self.bytes.resize(self.bytes.len().next_multiple_of(4), 0);
        Ok(())
    }
}

/// Quotes `text` for a POSIX shell.
fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// Imports the host file at `path` into the store as `name` and answers its
/// bytes.
fn import(store: &Store, path: &Path, name: &str) -> io::Result<Vec<u8>> {
    let source = path.display().to_string();
    let name_owned = name.to_owned();
    store
        .run(move |fs| async move {
            fs.import(&source, &name_owned, &[], false).await
        })
        .map_err(io::Error::other)?;
    store.read(name).map_err(io::Error::other)
}

/// Builds the bootstrap archive that runs this runner inside the VM and
/// answers its path in the share.
pub fn prepare(args: &Arguments, store: &Store) -> io::Result<PathBuf> {
    let share = args.share.as_ref().ok_or(io::ErrorKind::InvalidInput)?;
    let modules = args
        .vm_modules
        .as_ref()
        .ok_or(io::ErrorKind::InvalidInput)?;
    let executable = std::env::current_exe()?;
    let mut command = vec![
        executable.display().to_string(),
        "--guest".to_owned(),
        args.guest.display().to_string(),
        "--store".to_owned(),
        share.join("guest-results").display().to_string(),
        "--elements".to_owned(),
        args.elements.to_string(),
        "--repeats".to_owned(),
        args.repeats.to_string(),
        "--operation".to_owned(),
        args.operation.to_string(),
        "--scale".to_owned(),
        args.scale.to_string(),
        "--goal".to_owned(),
        args.goal.to_string(),
    ];
    command.shrink_to_fit();
    let command = command
        .iter()
        .map(|word| quote(word))
        .collect::<Vec<_>>()
        .join(" ");
    let share_point = quote(&format!("/hostroot{}", share.display()));
    let cache = quote(&format!("XDG_CACHE_HOME={}/cache", share.display()));
    let init = format!(
        r#"#!/bin/sh
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mkdir -p /dev/shm
mount -t tmpfs tmpfs /dev/shm
mount -t tmpfs -o size=1G tmpfs /tmp
for name in netfs 9pnet 9pnet_virtio 9p; do insmod /modules/$name.ko || poweroff -f; done
mount -t 9p -o trans=virtio,version=9p2000.L,cache=mmap,msize=262144,ro hostroot /hostroot
for point in proc sys dev tmp; do mount --bind /$point /hostroot/$point; done
mount -t tmpfs -o size=64M tmpfs /hostroot/run
mount -t 9p -o trans=virtio,version=9p2000.L,cache=mmap,msize=262144 operators {share_point}
chroot /hostroot /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin {cache} {command}
rc=$?
echo "OPERATORS_EXIT $rc"
poweroff -f
"#
    );
    let mut archive = Archive {
        bytes: Vec::new(),
        inode: 0,
    };
    for name in [
        ".", "bin", "modules", "proc", "sys", "dev", "tmp", "hostroot",
    ] {
        archive.add(name, 0o040755, &[])?;
    }
    let busybox = import(store, &args.busybox, "operators/bootstrap/busybox")?;
    archive.add("bin/busybox", 0o100755, &busybox)?;
    for name in ["sh", "mount", "insmod", "chroot", "poweroff", "mkdir"] {
        archive.add(&format!("bin/{name}"), 0o120777, b"busybox")?;
    }
    for name in ["netfs", "9pnet", "9pnet_virtio", "9p"] {
        let bytes = import(
            store,
            &modules.join(format!("{name}.ko")),
            &format!("operators/bootstrap/{name}"),
        )?;
        archive.add(&format!("modules/{name}.ko"), 0o100644, &bytes)?;
    }
    archive.add("init", 0o100755, init.as_bytes())?;
    archive.add("TRAILER!!!", 0, &[])?;
    let mut writer = store
        .writer("operators/vm-initrd")
        .map_err(io::Error::other)?;
    writer.write_all(&archive.bytes)?;
    writer.finish().map_err(io::Error::other)?;
    let output = share.join("initramfs.cpio");
    let destination = output.display().to_string();
    store
        .run(move |fs| async move {
            fs.export("operators/vm-initrd", &destination).await
        })
        .map_err(io::Error::other)?;
    Ok(output)
}
