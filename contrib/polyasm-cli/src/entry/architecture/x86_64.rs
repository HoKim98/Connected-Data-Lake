#[cfg(not(test))]
::core::arch::global_asm!(
    ".global _start",
    ".type _start,@function",
    ".hidden __polyasm_cli_start",
    "_start:",
    "xor rbp, rbp",
    "mov rdi, rsp",
    "and rsp, -16",
    "call __polyasm_cli_start",
    "ud2",
);

#[cfg(test)]
::core::arch::global_asm!(
    ".global _start",
    ".type _start,@function",
    "_start:",
    "xor rbp, rbp",
    "mov rdi, [rsp]",
    "lea rsi, [rsp + 8]",
    "and rsp, -16",
    "call main",
    "mov rdi, rax",
    "mov rax, 231",
    "syscall",
    "ud2",
);
