// Copyright (c) the PolyASM contributors.
// SPDX-License-Identifier: MIT

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <tuple>
#include <vector>

#include <bpf_conformance_core/bpf_assembler.h>
#include <bpf_conformance_core/bpf_test_parser.h>

namespace {

void
append_byte(std::ostream& output, std::uint8_t value)
{
    output << std::hex << std::setfill('0') << std::setw(2)
           << static_cast<unsigned>(value);
}

void
append_u16(std::ostream& output, std::uint16_t value)
{
    append_byte(output, static_cast<std::uint8_t>(value));
    append_byte(output, static_cast<std::uint8_t>(value >> 8));
}

void
append_u32(std::ostream& output, std::uint32_t value)
{
    append_byte(output, static_cast<std::uint8_t>(value));
    append_byte(output, static_cast<std::uint8_t>(value >> 8));
    append_byte(output, static_cast<std::uint8_t>(value >> 16));
    append_byte(output, static_cast<std::uint8_t>(value >> 24));
}

void
append_program(std::ostream& output, const std::vector<ebpf_inst>& program)
{
    for (const auto& instruction : program) {
        append_byte(output, instruction.opcode);
        append_byte(
            output,
            static_cast<std::uint8_t>(
                instruction.dst | static_cast<std::uint8_t>(instruction.src << 4)));
        append_u16(output, static_cast<std::uint16_t>(instruction.offset));
        append_u32(output, static_cast<std::uint32_t>(instruction.imm));
    }
}

void
append_bytes(std::ostream& output, const std::vector<std::uint8_t>& bytes)
{
    for (const auto byte : bytes) {
        append_byte(output, byte);
    }
}

void
append_text(std::ostream& output, const std::string& text)
{
    for (const auto byte : text) {
        append_byte(output, static_cast<std::uint8_t>(byte));
    }
}

} // namespace

int
main(int argc, char** argv)
try {
    if (argc == 2 && std::string(argv[1]) == "--assemble") {
        const auto program = bpf_assembler(std::cin);
        if (program.empty()) {
            throw std::runtime_error("the assembler produced an empty program");
        }
        append_program(std::cout, program);
        std::cout << '\n';
        return 0;
    }
    if (argc == 3 && std::string(argv[1]) == "--parse") {
        std::ostringstream parser_log;
        auto* output_buffer = std::cout.rdbuf(parser_log.rdbuf());
        std::tuple<
            std::vector<std::uint8_t>,
            std::uint64_t,
            std::string,
            std::vector<ebpf_inst>> parsed;
        try {
            parsed = parse_test_file(argv[2]);
        } catch (...) {
            std::cout.rdbuf(output_buffer);
            throw;
        }
        std::cout.rdbuf(output_buffer);

        const auto& [memory, expected, error, program] = parsed;
        append_bytes(std::cout, memory);
        std::cout << "|0x" << std::hex << expected << '|';
        append_text(std::cout, error);
        std::cout << '|';
        append_program(std::cout, program);
        std::cout << '|';
        append_text(std::cout, parser_log.str());
        std::cout << '\n';
        return 0;
    }
    if (argc != 2) {
        std::cerr
            << "usage: bpf_conformance_import TESTS_DIRECTORY|--assemble|--parse FILE\n";
        return 2;
    }

    const std::filesystem::path tests = argv[1];
    if (!std::filesystem::is_directory(tests)) {
        throw std::runtime_error("the positive corpus directory does not exist");
    }

    std::vector<std::filesystem::path> inputs;
    for (const auto& entry : std::filesystem::directory_iterator(tests)) {
        if (entry.is_regular_file() && entry.path().extension() == ".data") {
            inputs.emplace_back(entry.path());
        }
    }
    std::sort(inputs.begin(), inputs.end());
    if (inputs.size() != 313) {
        throw std::runtime_error("the positive corpus must contain exactly 313 cases");
    }

    for (const auto& input : inputs) {
        const auto [memory, expected, error, program] = parse_test_file(input);
        if (!error.empty()) {
            throw std::runtime_error(
                input.filename().string() + " unexpectedly declares an error");
        }
        if (program.empty()) {
            throw std::runtime_error(
                input.filename().string() + " produced an empty program");
        }

        std::cout << input.filename().string() << '|';
        std::cout << "0x" << std::hex << expected << '|';
        append_bytes(std::cout, memory);
        std::cout << '|';
        append_program(std::cout, program);
        std::cout << '\n';
    }
} catch (const std::exception& error) {
    std::cerr << "bpf_conformance import failed: " << error.what() << '\n';
    return 1;
}
