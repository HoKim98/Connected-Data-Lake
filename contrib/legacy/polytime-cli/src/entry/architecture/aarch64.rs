#[cfg(not(test))]
::core::arch::global_asm!(
    ".global _start",
    ".type _start,%function",
    ".hidden __polytime_cli_start",
    "_start:",
    "mov x29, xzr",
    "mov x0, sp",
    "bl __polytime_cli_start",
    "brk #0",
);

#[cfg(test)]
::core::arch::global_asm!(
    ".global _start",
    ".type _start,%function",
    "_start:",
    "mov x29, xzr",
    "ldr x0, [sp]",
    "add x1, sp, #8",
    "bl main",
    "mov x8, #94",
    "svc #0",
    "brk #0",
);
