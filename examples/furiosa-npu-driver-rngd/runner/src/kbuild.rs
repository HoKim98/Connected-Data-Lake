//! Copies the canonical module sources into the kbuild directory and links
//! them with the freestanding object.

use std::path::{Path, PathBuf};

use crate::{
    Fault, Layout, Outcome, consts::kbuild::MODULE, copy_file, make_directory,
    run, toolchain, write_file,
};

/// Builds the module and answers its path.
pub fn build(layout: &Layout) -> Outcome<PathBuf> {
    let module = layout.module();
    make_directory(&module)?;
    let kmod = layout.kmod();
    for entry in std::fs::read_dir(&kmod)
        .map_err(|error| Fault::new(format!("{}: {error}", kmod.display())))?
    {
        let entry = entry.map_err(|error| Fault::new(error.to_string()))?;
        if entry
            .path()
            .extension()
            .is_some_and(|extension| extension == "rs")
        {
            copy_file(&entry.path(), &module.join(entry.file_name()))?;
        }
    }
    for source in ["bar_dmabuf.c", "pdma_user.c"] {
        copy_file(&kmod.join(source), &module.join(source))?;
    }
    write_file(&module.join("Makefile"), &makefile(layout))?;

    let arguments = [
        "-C".to_owned(),
        layout.mirror().display().to_string(),
        format!("M={}", module.display()),
        format!("RUSTC={}", layout.kernel_rustc().display()),
        "modules".to_owned(),
    ];
    run(
        Path::new("make"),
        &arguments,
        None,
        &toolchain::variables(layout),
    )?;
    Ok(layout.object())
}

/// The kbuild `Makefile` of the module directory.
fn makefile(layout: &Layout) -> String {
    format!(
        "obj-m += {MODULE}.o\n\
         {MODULE}-y := main.o bar_dmabuf.o pdma_user.o wdcshim.o\n\
         KDIR ?= {}\n\
         PWD := $(CURDIR)\n\
         all:\n\
         \t$(MAKE) -C $(KDIR) M=$(PWD) modules\n\
         clean:\n\
         \t$(MAKE) -C $(KDIR) M=$(PWD) clean\n",
        layout.mirror().display()
    )
}
