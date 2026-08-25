#[cfg(not(test))]
::core::arch::global_asm!(
    ".global _start",
    ".type _start,@function",
    ".hidden __polytime_cli_start",
    "_start:",
    "mv s0, zero",
    "mv a0, sp",
    "andi sp, sp, -16",
    "call __polytime_cli_start",
    "unimp",
);

#[cfg(test)]
::core::arch::global_asm!(
    ".global _start",
    ".type _start,@function",
    "_start:",
    "mv s0, zero",
    "ld a0, 0(sp)",
    "addi a1, sp, 8",
    "andi sp, sp, -16",
    "call main",
    "li a7, 94",
    "ecall",
    "unimp",
);
