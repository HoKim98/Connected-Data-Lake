#include "Vpolytime_top.h"
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <new>

struct SignalModel {
    VerilatedContext context;
    Vpolytime_top model;
    SignalModel() : context(), model(&context) {
        std::memset(&model.arguments, 0, sizeof(model.arguments));
        model.record = 0;
        model.start = 0;
        model.rst = 0;
        model.clk = 0;
        model.mem_rdata = 0;
        model.host_ready = 0;
        model.host_answer = 0;
    }
    void cycle() {
        model.clk = 0;
        model.eval();
        model.clk = 1;
        model.eval();
    }
};

extern "C" void *subring_signal_open() {
    try { return new SignalModel; } catch (...) { return nullptr; }
}

extern "C" int subring_signal_step(void *opaque, const uint64_t arguments[5], uint64_t *output) {
    auto &state = *static_cast<SignalModel *>(opaque);
    auto &model = state.model;
    for (unsigned index = 0; index != 5; ++index) {
        model.arguments[2 * index] = static_cast<uint32_t>(arguments[index]);
        model.arguments[2 * index + 1] = static_cast<uint32_t>(arguments[index] >> 32);
    }
    model.start = 0;
    model.rst = 1;
    state.cycle();
    model.rst = 0;
    model.start = 1;
    for (unsigned cycles = 0; cycles != 1048576; ++cycles) {
        state.cycle();
        if (model.trapped) return EFAULT;
        if (model.mem_read || model.mem_write || model.host_request) return EOPNOTSUPP;
        if (model.done) { *output = model.status; return 0; }
    }
    return ETIMEDOUT;
}

extern "C" void subring_signal_close(void *opaque) {
    delete static_cast<SignalModel *>(opaque);
}
