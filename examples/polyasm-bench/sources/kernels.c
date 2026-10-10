/* The kernels the C and LLVM frontends of `polyasm-bench compose` read: a
   dot product and a byte fold over static data, entered at `main`. */

static int left[64];
static int right[64];
static unsigned char bytes[256];

static int dot(const int *first, const int *second, int count) {
    int sum = 0;
    for (int index = 0; index < count; index++) {
        sum += first[index] * second[index];
    }
    return sum;
}

static unsigned fold(const unsigned char *data, int count) {
    unsigned folded = 2166136261u;
    for (int index = 0; index < count; index++) {
        folded = (folded ^ data[index]) * 16777619u;
    }
    return folded;
}

int main(void) {
    for (int index = 0; index < 64; index++) {
        left[index] = index;
        right[index] = 64 - index;
    }
    for (int index = 0; index < 256; index++) {
        bytes[index] = (unsigned char)index;
    }
    return dot(left, right, 64) ^ (int)fold(bytes, 256);
}
