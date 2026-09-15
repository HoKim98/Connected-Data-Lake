#!/usr/bin/env python3
"""Statically locate RNGD ISA encoders in the pinned official driver ELF.

Never loads or executes vendor code. Output addresses are ELF virtual addresses,
not file offsets. Requires only Python; --disassemble additionally uses objdump.
"""

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess

SHA256 = "32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049"
FIELDS = (
    "VectorUnitOpMode.op_mode",
    "VectorUnitOpMode.reg0_cmp_op",
    "VectorUnitOpMode.reg1_cmp_op",
    "VectorUnitOpMode.reg2_cmp_op",
    "VectorUnitOpMode.rhs_or_rf_cmp_op",
    "VectorUnitOpMode.acc_cmp_op",

    "LoadSfrArg0.fetch_base",
    "LoadSfrArg0.fetch_limit",
    "LoadRegisterFileArg0.fetch_base",
    "LoadRegisterFileArg2.register_file_write_row_base",
    "LoadRegisterFileArg2.register_file_write_row_count",
    "LoadRegisterFileArg2.register_file_write_mac_rows",
    "LoadRegisterFileArg2.register_file_write_flits_per_period",
    "LoadRegisterFileArg2.register_file_write_valid_flits_per_period",
)
RANGES = (
    (0x195B550, 0x195B579),  # execution context immediate wrapper
    (0x195B5B0, 0x195B5D9),  # execution main-context immediate wrapper
    (0x1BF66B0, 0x1BF66DC),  # referenced bitmap immediate wrapper

    (0x196F9C0, 0x196F9E1),  # internal instruction tag formatter dispatch

    (0x196FA33, 0x196FA9D),  # ExecuteTensorUnit internal named fields

    (0x1971860, 0x1971884),  # rotated opcode to mnemonic formatter
    (0x18D9613, 0x18D9628),  # SFR memory load opcode passed to builder
    (0x18DC512, 0x18DC576),  # opcode and argument expression AST construction
    (0x1924350, 0x19243F2),  # named buffer lookup/insertion

    (0x6C9ED40, 0x6C9ED7E),  # raw SFR slice length selection
    (0x6CA6F30, 0x6CA6F50),  # slice pointer/length collection
    (0x192A848, 0x192A977),  # configuration bytes consumed by load writer
    (0x18D93E0, 0x18D94D0),  # SFR load size/address construction
    (0x6C7EF60, 0x6C7F020),  # LoadSfrFromMemoryArg field names

    (0x6C88C00, 0x6C89153),  # vector predicate patching and named error branches
    (0x19236B0, 0x1923EF1),  # LoadSfr argument construction
    (0x1D14BF0, 0x1D14C41),  # VectorUnitOpMode low-field check/store
    (0x6C8C660, 0x6C8C696),  # enum dispatch reached through .rela.dyn
    (0x63AB500, 0x63AB9A8),  # LoadRegisterFileArg0 construction
    (0x6C891F0, 0x6C89222),  # vector condition-setting wrapper
    (0x6C89270, 0x6C89297),  # three 32-bit vector operand stores
    (0x6C8C630, 0x6C8C658),  # nearby formatter, not an arithmetic-mode table
    (0x6C7AD00, 0x6C7AD28),  # internal unit-name formatter
    (0x6C79C50, 0x6C79F43),  # packed fixed-point cluster source decoder
    (0x6CA4D00, 0x6CA515B),  # parent VectorArithmeticUnit Debug field references
    (0x6C75040, 0x6C751BF),  # unit-tag dispatch to 24-byte object slots
    (0x1D670A3, 0x1D67175),  # FXP mode/unit tags passed to constructor and setter
    (0x1D3018D, 0x1D301B5),  # preserved constructor arguments to mode converter
    (0x1D66194, 0x1D661C2),  # 76-byte lowered FXP record dispatch
    (0x1D66735, 0x1D66796),  # 0x2f8-byte arithmetic object copied into result
    (0x1D67005, 0x1D67030),  # staged object: first word and remaining 0x2f0 bytes
    (0x1D51325, 0x1D5147D),  # caller receives and relocates arithmetic object
    (0x1D51B3F, 0x1D51B84),  # arithmetic block at aggregate offset 0x230
    (0x1D51FBB, 0x1D51FE0),  # complete aggregate copy extent 0x528
    (0x1D51FE0, 0x1D52029),  # aggregate plus 0x60-byte tail returned as 0x588 bytes
    (0x1D50120, 0x1D5017F),  # aggregate caller and first-word separation
    (0x1D50238, 0x1D50299),  # tagged wrapper stores aggregate and tail
    (0x1D31792, 0x1D31813),  # verified wrapper call and 0xa50-byte body copy
    (0x1D3215E, 0x1D3219F),  # same two blocks forwarded to the next result
    (0x1D30992, 0x1D30A7F),  # two 0x530-byte blocks returned as 0xa60 bytes
    (0x1FB3823, 0x1FB387E),  # 22-bit in-object adjustment, not stream serialization
)
CALL_SLOTS = (0x72422E8, 0x72422F0, 0x7242300, 0x7242288, 0x7242360,
              0x71E2318, 0x71E53F0, 0x7241F20, 0x7241EA8,
              0x7233458, 0x7233448, 0x72333F8, 0x72424C0, 0x72424C8, 0x72424D0, 0x72424A0, 0x7242198, 0x7233850, 0x7232940, 0x6F959E0, 0x6F95A00, 0x6F95A20)
# Verified formatter table extents, not hardware opcode assignments.
NAME_TABLES = (
    (0x6C791A0, 0x15A8E28, 0x15A8E60, 7),
    (0x6C79F50, 0x15A8E80, 0x15A8EB0, 6),
    (0x6C79F80, 0x15A8EC8, 0x15A8F00, 7),
    (0x6C7A670, 0x15A8F20, 0x15A8F38, 3),
    (0x6C7A6A0, 0x15A8F48, 0x15A8F78, 6),
    (0x6C7A940, 0x15A8FA0, 0x15A8FC8, 5),
    (0x6C7A970, 0x15A8FE0, 0x15A8FF8, 3),
    (0x6C7AA70, 0x15A9018, 0x15A9040, 5),
    (0x6C7AC10, 0x15A9058, 0x15A9090, 7),
    (0x6C7AD00, 0x15A90B0, 0x15A91A8, 31),
)


def inspect(path):
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA256:
        raise ValueError(f"unexpected driver SHA256: {digest}")
    if data[:6] != b"\x7fELF\x02\x01":
        raise ValueError("expected little-endian ELF64")
    shoff = struct.unpack_from("<Q", data, 40)[0]
    shsize, shnum, names_index = struct.unpack_from("<HHH", data, 58)
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shsize)
                for i in range(shnum)]
    names = sections[names_index]
    strings = data[names[4]:names[4] + names[5]]
    named = {strings[s[0]:].split(b"\0", 1)[0].decode(): s for s in sections}

    def virtual(file_offset):
        for s in sections:
            if s[1] != 8 and s[4] <= file_offset < s[4] + s[5]:
                return s[3] + file_offset - s[4]
        raise ValueError("file offset not in a section")

    def read_virtual(address, size):
        for s in sections:
            if s[1] != 8 and s[3] <= address and address + size <= s[3] + s[5]:
                start = s[4] + address - s[3]
                return data[start:start + size]
        raise ValueError("virtual range not in a file-backed section")

    text = named[".text"]
    code = data[text[4]:text[4] + text[5]]
    instruction_dispatch_candidates = []
    pattern = rb"\x0f\xb6.{1,8}\x48\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d].{4}\x48\x63.{2,8}\xff[\xe0-\xe7]"
    for match in re.finditer(pattern, code, re.S):
        encoded = match.group()
        lea = encoded.index(b"\x48\x8d")
        address = text[3] + match.start()
        if not 0x1800000 <= address < 0x1A00000:
            continue
        table = address + lea + 7 + struct.unpack_from("<i", encoded, lea + 3)[0]
        try:
            targets = [table + struct.unpack("<i", read_virtual(table + 4*i, 4))[0] for i in range(12)]
        except ValueError:
            continue
        if all(text[3] <= target < text[3] + text[5] for target in targets):
            instruction_dispatch_candidates.append({"candidate_address": hex(address),
                "table": hex(table), "entry_11_target": hex(targets[11]),
                "instruction_boundaries_verified": False})

    # Candidate RIP-relative LEAs. The pinned results are checked against
    # objdump instruction boundaries; this is not a general CFG recovery tool.
    references = {}
    for match in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", code):
        at = match.start()
        target = text[3] + at + 7 + struct.unpack_from("<i", code, at + 3)[0]
        references.setdefault(target, []).append(hex(text[3] + at))
    indirect_references = {}
    for match in re.finditer(rb"\xff[\x15\x25]", code):
        at = match.start()
        if at + 6 > len(code):
            continue
        target = text[3] + at + 6 + struct.unpack_from("<i", code, at + 2)[0]
        if target in CALL_SLOTS:
            indirect_references.setdefault(hex(target), []).append(hex(text[3] + at))
    fields = {}
    for field in FIELDS:
        needle = ("value out of bounds for field " + field).encode()
        positions = [m.start() for m in re.finditer(re.escape(needle), data)]
        fields[field] = [{"string_address": hex(virtual(p)),
                          "lea_candidates": references.get(virtual(p), [])}
                         for p in positions]
    relocations = {}
    opcode_names = {}
    external_symbols = {}
    section = named[".rela.dyn"]
    for at in range(section[4], section[4] + section[5], section[9]):
        offset, info, addend = struct.unpack_from("<QQq", data, at)
        if offset in (0x6F95E10 + 8 * i for i in (4, 16, 17, 18, 22)):
            if info & 0xffffffff != 8:
                raise ValueError("unexpected opcode name relocation")
            opcode = (offset - 0x6F95E10) // 8
            size = struct.unpack("<Q", read_virtual(0x13511D0 + 8 * opcode, 8))[0]
            opcode_names[str(opcode)] = read_virtual(addend, size).decode()
        if offset == 0x72468A8:
            if info & 0xffffffff != 6:  # R_X86_64_GLOB_DAT
                raise ValueError("unexpected copy relocation type")
            symbols = named[".dynsym"]
            strings_section = sections[symbols[6]]
            symbol_at = symbols[4] + (info >> 32) * symbols[9]
            name_offset = struct.unpack_from("<I", data, symbol_at)[0]
            name_at = strings_section[4] + name_offset
            name = data[name_at:].split(b"\0", 1)[0].decode()
            if name != "memcpy":
                raise ValueError("unexpected object copy function")
            external_symbols[hex(offset)] = name
        if offset in CALL_SLOTS:
            if info & 0xffffffff != 8:  # R_X86_64_RELATIVE
                raise ValueError("unexpected relocation type")
            relocations[hex(offset)] = hex(addend)
    locations = {}
    for address in (0x6FB33A0, 0x71AFFB8):
        pointer, size, line, column = struct.unpack("<QQII", read_virtual(address, 24))
        locations[hex(address)] = {
            "file": read_virtual(pointer, size).decode(),
            "line": line, "column": column,
        }
    dispatch = []
    for tag in range(22):
        relative = struct.unpack("<i", read_virtual(0x15AA508 + 4 * tag, 4))[0]
        dispatch.append({"internal_tag": tag, "target": hex(0x15AA508 + relative)})
    name_tables = []
    for formatter, lengths, offsets, count in NAME_TABLES:
        entries = []
        for tag in range(count):
            size = struct.unpack("<Q", read_virtual(lengths + 8 * tag, 8))[0]
            relative = struct.unpack("<i", read_virtual(offsets + 4 * tag, 4))[0]
            entries.append({"internal_tag": tag,
                            "name": read_virtual(offsets + relative, size).decode()})
        name_tables.append({"formatter": hex(formatter),
                            "length_table": hex(lengths),
                            "relative_string_table": hex(offsets),
                            "entries": entries})
    fxp_sources = []
    for field, low_bit, table in (
        ("add_source", 0, 0x15A8310),
        ("lshift_source", 4, 0x15A8328),
        ("mul_source", 8, 0x15A8340),
        ("rshift_source", 12, 0x15A8358),
        ("cluster_io_source", 16, 0x15A8370),
    ):
        decoded_tags = []
        for encoded in range(6):
            relative = struct.unpack("<i", read_virtual(table + 4 * encoded, 4))[0]
            branch = read_virtual(table + relative, 7)
            # mov word ptr [rsp+disp8], imm16: Result discriminant then enum tag.
            if branch[:4] != b"\x66\xc7\x44\x24" or branch[5] != 0:
                raise ValueError("unexpected source-decoder branch")
            decoded_tags.append(branch[6])
        fxp_sources.append({"field": field, "low_bit": low_bit, "width": 3,
                            "jump_table": hex(table),
                            "decoded_internal_tags": decoded_tags})
    parent_fields = []
    for name, address, size, offset, instruction in (
        ("fxp_destination", 0x15AC05D, 15, 0xA0, 0x6CA4D71),
        ("fxp_add", 0x15AC06C, 7, 0xA8, 0x6CA4D7D),
        ("fxp_lshift", 0x15AC073, 10, 0xC0, 0x6CA4D89),
        ("fxp_mul", 0x15AC07D, 7, 0xD8, 0x6CA4D95),
        ("fxp_rshift", 0x15AC084, 10, 0xF0, 0x6CA4DA1),
    ):
        if read_virtual(address, size).decode() != name:
            raise ValueError("unexpected parent field name")
        if read_virtual(instruction, 7) != b"\x48\x8d\x87" + struct.pack("<I", offset):
            raise ValueError("unexpected parent field address calculation")
        parent_fields.append({"name": name, "object_offset": hex(offset),
                              "address_calculation": hex(instruction)})
    unit_slots = []
    for tag in range(1, 19):
        relative = struct.unpack("<i", read_virtual(0x15A81E8 + 4 * (tag-1), 4))[0]
        target = 0x15A81E8 + relative
        slot = None
        if target != 0x6C75182:
            branch = read_virtual(target, 11)
            if branch[:4] != b"\x48\x8b\x42\x10":
                raise ValueError("unexpected unit-slot load")
            if branch[4:7] == b"\x48\x89\x47":
                slot = branch[7] - 16
            elif branch[4:7] == b"\x48\x89\x87":
                slot = struct.unpack("<I", branch[7:11])[0] - 16
            else:
                raise ValueError("unexpected unit-slot store")
        unit_slots.append({"internal_tag": tag, "branch": hex(target),
                           "object_offset": None if slot is None else hex(slot)})
    fxp_mode_links = []
    for unit, mode, address in ((6, 9, 0x1D670BB), (7, 10, 0x1D670D1),
                                (8, 11, 0x1D670E8), (9, 12, 0x1D67111)):
        if read_virtual(address, 2) != bytes((0xB1, mode)):
            raise ValueError("unexpected FXP mode-tag assignment")
        fxp_mode_links.append({"unit_tag": unit, "mode_tag": mode,
                               "mode_assignment": hex(address)})
    execution_field_types = {}
    for field, address, width in (("context", 0x1350E3F, 1),
                                  ("main_context_id", 0x1350E6D, 8),
                                  ("subunit_bitmap", 0x136207F, 16)):
        expected = f"UnsignedImmediateValue{width}"
        if read_virtual(address, len(expected)).decode() != expected:
            raise ValueError("unexpected execution field wrapper")
        execution_field_types[field] = {"wrapper": expected, "name_address": hex(address)}
    execution_branch = 0x134EF4C + struct.unpack("<i", read_virtual(0x134EF4C + 11 * 4, 4))[0]
    if execution_branch != 0x196FA33:
        raise ValueError("unexpected execution formatter tag")
    helper_start = data.index(b"static inline __attribute__((always_inline)) uint64_t register_op_1(")
    helper_end = data.index(b"static inline __attribute__((always_inline)) uint64_t register_op_2(", helper_start)
    helper = data[helper_start:helper_end]
    for statement in (b"command.op.operand0 = regs[0];", b"TUC_GENERAL_REGISTERS[regs[0]] = op0;",
                      b"TUC_COMMAND_QUEUE_ENTRY[tail % TUC_COMMAND_QUEUE_SIZE] = command.raw;"):
        if statement not in helper:
            raise ValueError("unexpected single-operand helper")
    single_operand_helper = {"file_range": [hex(helper_start), hex(helper_end)],
                             "sha256": hashlib.sha256(helper).hexdigest()}
    return {"execution_field_types": execution_field_types, "instruction_dispatch_candidates": instruction_dispatch_candidates, "execute_tensor_unit_internal_tag": 11, "single_operand_helper": single_operand_helper, "verified_opcode_names": opcode_names, "sha256": digest, "fields": fields, "relocations": relocations,
            "external_symbols": external_symbols,
            "indirect_call_or_jump_candidates": indirect_references,
            "source_locations": locations,
            "vector_mode_dispatch": dispatch,
            "vector_mode_conversion_table": list(read_virtual(0x15AAC38, 10)),
            "internal_name_tables": name_tables,
            "fixed_point_cluster_sources": fxp_sources,
            "vector_arithmetic_unit_object_fields": parent_fields,
            "vector_arithmetic_unit_slot_dispatch": unit_slots,
            "fixed_point_unit_mode_links": fxp_mode_links,
            "lowered_fixed_point_record_dispatch": [
                {"record_tag": tag,
                 "target": hex(0x136E528 + struct.unpack(
                     "<i", read_virtual(0x136E528 + 4 * tag, 4))[0])}
                for tag in range(4)
            ],
            "parent_object_is_wire_layout_verified": False,
            "disassembly_ranges": [[hex(a), hex(b)] for a, b in RANGES],
            "executes_vendor_code": False,
            "native_inference_verified": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("driver", type=Path)
    parser.add_argument("--disassemble", type=Path,
                        help="write selected static disassembly to this file")
    args = parser.parse_args()
    result = inspect(args.driver)
    if args.disassemble:
        with args.disassemble.open("w") as output:
            for start, stop in RANGES:
                subprocess.run(["objdump", "-d", "-Mintel",
                                f"--start-address={start}", f"--stop-address={stop}",
                                str(args.driver.resolve())], check=True, stdout=output)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
