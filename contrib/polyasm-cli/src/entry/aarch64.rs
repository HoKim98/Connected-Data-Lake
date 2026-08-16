#[cfg(not(test))]
core::arch::global_asm!(
    ".global _start",
    ".type _start,%function",
    "_start:",
    "mov x29, xzr",
    "mov x0, sp",
    "bl {start}",
    "brk #0",
    start = sym super::start,
);

#[cfg(test)]
core::arch::global_asm!(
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
