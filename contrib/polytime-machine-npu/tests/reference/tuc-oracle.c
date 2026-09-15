#include <stdint.h>
#include <stdio.h>
#include <stddef.h>
#include <stdalign.h>
#include <assert.h>
typedef union { struct { unsigned option:1, operand3:6, operand2:6, operand1:6, operand0:6, opcode:7; } op; uint32_t raw; } command;
typedef union { uint64_t raw; struct { uint64_t addr:40, tag:6, reserved:1, profile:1, id:16; }; } operand;
struct descriptor { alignas(256) uint64_t metadata; uint64_t indirect, src, dst; uint16_t sl[8]; int32_t ss[8]; uint16_t dl[8]; int32_t ds[8]; int32_t indices[32]; };
typedef union { uint64_t raw; struct { uint64_t base:12, reserved0:4, count:12, mac:4, flits:12, reserved1:4, valid:12, reserved2:4; }; } write_rows;
typedef union { uint64_t raw; struct {
uint64_t mode:8, r0cmp:2, r1cmp:2, r2cmp:2, reserved0:2, rhscmp:2, acccmp:2, reserved1:4;
uint64_t r0id:4, r0mask:4, r1id:4, r1mask:4, r2id:4, r2mask:4, rhsid:4, rhsmask:4, accid:4, accmask:4;
}; } vector_predicates;
int main(void) {
union { uint32_t raw; struct { unsigned add:3, r0:1, lshift:3, r1:1, mul:3, r2:1, rshift:3, r3:1, io:3, r4:13; }; } sources = { .raw=UINT32_MAX };
sources.add=1; sources.lshift=2; sources.mul=3; sources.rshift=4; sources.io=5;
assert(sources.raw==UINT32_C(0xfffdcba9));
vector_predicates v = { .raw=UINT64_MAX };
v.r0cmp=0; v.r1cmp=1; v.r2cmp=2; v.rhscmp=3; v.acccmp=0;
v.r0id=1; v.r0mask=2; v.r1id=3; v.r1mask=4; v.r2id=5; v.r2mask=6;
v.rhsid=7; v.rhsmask=8; v.accid=9; v.accmask=10;
assert(v.raw==UINT64_C(0xa987654321f3e4ff));
write_rows rows = { .raw=0 }; rows.base=0xabc; rows.count=0xdef; rows.mac=5; rows.flits=0x123; rows.valid=0x456;
assert(rows.raw==UINT64_C(0x045601235def0abc));
command c = { .raw=0 }; c.op.opcode=22; c.op.operand0=1; c.op.operand1=2; c.op.operand2=3; c.op.operand3=4;
operand o = { .raw=0 }; o.addr=0x1234567800; o.tag=31; o.profile=1; o.id=0xabcd;
printf("%08x %016lx\n",c.raw,(unsigned long)o.raw);
assert(c.raw==0x2c084188); assert(o.raw==0xabcd9f1234567800);
assert(sizeof(struct descriptor)==256); assert(offsetof(struct descriptor,sl)==32); assert(offsetof(struct descriptor,ss)==48); assert(offsetof(struct descriptor,dl)==80); assert(offsetof(struct descriptor,ds)==96); assert(offsetof(struct descriptor,indices)==128);
}
