volatile unsigned value = 11;
__attribute__((noinline)) unsigned twice(unsigned input) { return input * 2; }
__attribute__((section("program"))) unsigned entry(void) { return twice(value); }
