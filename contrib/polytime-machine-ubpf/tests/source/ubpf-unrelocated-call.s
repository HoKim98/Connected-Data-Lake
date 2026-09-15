.section prog,"ax",@progbits
.p2align 3
.type callee,@function
callee:
    r0 = 7
    exit
.size callee, .-callee
.globl entry
.type entry,@function
entry:
    # BPF_PSEUDO_CALL (src=1), relative to the following instruction.
    .byte 0x85, 0x10
    .short 0
    .long -3
    exit
.size entry, .-entry
