// Four FP32 activations share one compressed MXFP4 expert PE image.
#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern void mxfp4_fp32_batch_entry(const uint64_t arguments[4]);

static float from_bits(uint32_t bits) {
    float value;
    memcpy(&value, &bits, 4);
    return value;
}

static uint32_t to_bits(float value) {
    uint32_t bits;
    memcpy(&bits, &value, 4);
    return bits;
}

int main(void) {
    float input[4][32];
    uint8_t codes[16][16];
    uint8_t scales[16];
    float output[4][16];
    const float magnitudes[8] = {0.0f, 0.5f, 1.0f, 1.5f,
                                 2.0f, 3.0f, 4.0f, 6.0f};
    for (int token = 0; token < 4; token++) {
        for (int column = 0; column < 32; column++) {
            uint32_t bits = ((uint32_t)(120 + (column + token) % 11) << 23)
                | (uint32_t)(((column + 1) * 134267 + token * 271) & 0x7fffff);
            if ((column + token) & 1) bits |= 0x80000000u;
            input[token][column] = from_bits(bits);
        }
    }
    for (int row = 0; row < 16; row++) {
        scales[row] = (uint8_t)(118 + row % 9);
        for (int pair = 0; pair < 16; pair++) {
            int low = (row * 11 + pair * 7) & 15;
            int high = (row * 3 + pair * 13 + 5) & 15;
            codes[pair][row] = (uint8_t)(low | (high << 4));
        }
    }
    memset(output, 0xa5, sizeof(output));
    const uint64_t arguments[4] = {
        (uint64_t)(uintptr_t)input,
        (uint64_t)(uintptr_t)codes,
        (uint64_t)(uintptr_t)scales,
        (uint64_t)(uintptr_t)output,
    };
    mxfp4_fp32_batch_entry(arguments);
    int mismatches = 0;
    for (int token = 0; token < 4; token++) {
        for (int row = 0; row < 16; row++) {
            float expected = 0.0f;
            for (int column = 0; column < 32; column++) {
                uint8_t packed = codes[column / 2][row];
                uint8_t code = (column & 1) ? packed >> 4 : packed & 15;
                float magnitude = magnitudes[code & 7];
                float value = (code & 8) ? -magnitude : magnitude;
                float scale = from_bits((uint32_t)scales[row] << 23);
                float weight = (value * scale) * 1.0f;
                expected += input[token][column] * weight;
            }
            if (to_bits(output[token][row]) != to_bits(expected)) {
                if (mismatches < 8) {
                    fprintf(stderr, "token=%d row=%d actual=%08x expected=%08x\n",
                        token, row, to_bits(output[token][row]), to_bits(expected));
                }
                mismatches++;
            }
        }
    }
    printf("FP32 compressed batch PE matched=%d/64\n", 64 - mismatches);
    return mismatches ? 1 : 0;
}
