#!/usr/bin/env python3
"""Pin one native register-file load mode sweep as evidence.

Reads the JSON lines that `rngd-register-file-probe` prints on the accelerator
host. The sweep covers every mode the `LoadRegisterFile` (opcode 12) and
`LoadVectorRegisterFile` (opcode 13) operand records encode: every conversion
code, every register-file write mode, both fetch sequencer modes, both MAC row
interleavings, every MAC row count, every interleaving flit count nibble, every
single bit of every fetch, layout, slice, row and stride field, the ten-bit
interleaving count that spans two records, the saturated record set, the bits
the pinned formatters leave unnamed, the all-ones record set, the top of the
64-register operand index space, the `tuc_command_t` option bit, and the pinned
BF16 dot schedule's three-register load. This verifier rebuilds that
enumeration, each mode's operand words, its operand registers and its command
word from its own copy of the recovered field table, and requires every
enumerated case to appear with the words the device reports.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
REFERENCES = REPO / 'contrib/polytime-machine-npu/tests/reference'

# (operand record, field, low bit, width) for each load command.
TENSOR_FIELDS = (
    (0, 'fetch_base', 0, 24),
    (0, 'fetch_size', 24, 8),
    (0, 'rx_flit_count', 32, 16),
    (0, 'type_conversion', 48, 4),
    (0, 'register_file_write_mode', 52, 2),
    (0, 'fetch_sequencer_mode', 54, 1),
    (0, 'write_mac_row_interleaving', 55, 1),
    (0, 'zeropoint', 56, 8),
    (1, 'topology', 0, 8),
    (1, 'slice_dim', 8, 8),
    (1, 'dim0_size', 16, 8),
    (1, 'dim1_size', 24, 8),
    (1, 'flits_per_packet', 32, 8),
    (1, 'dim0_chunk_size', 40, 8),
    (1, 'register_file_write_skip_flit_count', 48, 10),
    (1, 'interleaving_flit_count_high', 58, 6),
    (2, 'register_file_write_row_base', 0, 12),
    (2, 'register_file_write_row_count', 16, 12),
    (2, 'register_file_write_mac_rows', 28, 4),
    (2, 'register_file_write_flits_per_period', 32, 12),
    (2, 'register_file_write_valid_flits_per_period', 48, 12),
    (2, 'interleaving_flit_count_low', 60, 4),
    (3, 'limit1', 0, 8),
    (3, 'limit2', 8, 8),
    (3, 'limit3', 16, 8),
    (3, 'limit4', 24, 8),
    (3, 'stride1', 32, 8),
    (3, 'stride2', 40, 8),
    (3, 'stride3', 48, 8),
    (3, 'stride4', 56, 8),
)

VECTOR_FIELDS = (
    (0, 'fetch_base', 0, 24),
    (0, 'fetch_size', 24, 8),
    (0, 'rx_flit_count', 32, 16),
    (0, 'type_conversion', 48, 4),
    (0, 'fetch_sequencer_mode', 54, 1),
    (1, 'topology', 0, 8),
    (1, 'slice_dim', 8, 8),
    (1, 'dim0_size', 16, 8),
    (1, 'dim1_size', 24, 8),
    (1, 'words_per_packet', 32, 16),
    (1, 'register_file_write_skip_flit_count', 48, 16),
    (2, 'register_file_write_row_base', 0, 16),
    (2, 'register_file_write_row_count', 16, 16),
    (2, 'register_file_write_row_stride', 32, 8),
    (3, 'limit1', 0, 8),
    (3, 'limit2', 8, 8),
    (3, 'limit3', 16, 8),
    (3, 'limit4', 24, 8),
    (3, 'stride1', 32, 8),
    (3, 'stride2', 40, 8),
    (3, 'stride3', 48, 8),
    (3, 'stride4', 56, 8),
)

UNITS = (('trf', 12, TENSOR_FIELDS), ('vrf', 13, VECTOR_FIELDS))
INTERLEAVING_VALUES = (1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 0x3ff)
MASK64 = (1 << 64) - 1
BASE_REGISTERS = (0, 1, 2, 3)
HIGH_REGISTERS = (60, 61, 62, 63)
# The control task at `dot::CONTROL` names registers 9, 10 and 11 for the three
# loaded records and register 0 for the fourth.
PINNED_REGISTERS = (9, 10, 11, 0)
PINNED_SCHEDULE_VALUES = (
    ('fetch_base', 32),
    ('fetch_size', 32),
    ('topology', 9),
    ('slice_dim', 8),
    ('dim0_size', 4),
    ('dim1_size', 6),
    ('flits_per_packet', 1),
    ('dim0_chunk_size', 1),
    ('register_file_write_row_count', 2),
    ('register_file_write_mac_rows', 8),
    ('register_file_write_flits_per_period', 1),
    ('register_file_write_valid_flits_per_period', 1),
)


def probe_values(width):
    """Values one field carries: every value of a selector four bits wide or
    narrower, and every single bit plus the saturated value of a wider one."""
    if width <= 4:
        return [value for value in range(1, 1 << width)]
    return [1 << bit for bit in range(width)] + [(1 << width) - 1]


def named_words(fields):
    """Bits the pinned formatters name in each of the four records."""
    words = [0, 0, 0, 0]
    for slot, _name, lsb, width in fields:
        words[slot] |= ((1 << width) - 1) << lsb
    return words


def field_entry(fields, name):
    """The (record, low bit, width) the pinned table gives one field."""
    for slot, field, lsb, width in fields:
        if field == name:
            return slot, lsb, width
    raise KeyError(name)


def command_word(opcode, registers, option):
    """`tuc_command_t`: opcode at bit 25, operands at 19, 13, 7 and 1."""
    word = opcode << 25
    for register, shift in zip(registers, (19, 13, 7, 1)):
        word |= register << shift
    return word | int(option)


def enumerated_modes():
    """Every mode of both register files, as
    (case, opcode, words, registers, option)."""
    modes = []
    for tag, opcode, fields in UNITS:
        named = named_words(fields)
        reserved = [MASK64 ^ word for word in named]
        modes.append((f'{tag}-baseline', opcode, (0, 0, 0, 0),
                      BASE_REGISTERS, False))
        for slot, name, lsb, width in fields:
            for value in probe_values(width):
                words = [0, 0, 0, 0]
                words[slot] = value << lsb
                modes.append((f'{tag}-arg{slot}-{name}-{hex(value)}', opcode,
                              tuple(words), BASE_REGISTERS, False))
        if tag == 'trf':
            low_slot, low_lsb, low_width = field_entry(
                fields, 'interleaving_flit_count_low')
            high_slot, high_lsb, high_width = field_entry(
                fields, 'interleaving_flit_count_high')
            for value in INTERLEAVING_VALUES:
                words = [0, 0, 0, 0]
                words[low_slot] |= (value & ((1 << low_width) - 1)) << low_lsb
                words[high_slot] |= ((value >> low_width)
                                     & ((1 << high_width) - 1)) << high_lsb
                modes.append((f'{tag}-interleaving-{hex(value)}', opcode,
                              tuple(words), BASE_REGISTERS, False))
        modes.append((f'{tag}-saturated', opcode, tuple(named),
                      BASE_REGISTERS, False))
        modes.append((f'{tag}-reserved-bits', opcode, tuple(reserved),
                      BASE_REGISTERS, False))
        modes.append((f'{tag}-all-bits', opcode, (MASK64,) * 4,
                      BASE_REGISTERS, False))
        modes.append((f'{tag}-high-operand-registers', opcode, tuple(named),
                      HIGH_REGISTERS, False))
        modes.append((f'{tag}-option-bit', opcode, (0, 0, 0, 0),
                      BASE_REGISTERS, True))
        if tag == 'trf':
            words = [0, 0, 0, 0]
            for name, value in PINNED_SCHEDULE_VALUES:
                slot, lsb, width = field_entry(fields, name)
                assert value < (1 << width), name
                words[slot] |= value << lsb
            modes.append((f'{tag}-pinned-bf16-schedule', opcode, tuple(words),
                          PINNED_REGISTERS, False))
    return modes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path, help='JSON lines from the host run')
    parser.add_argument('--output', type=Path,
                        default=REFERENCES / 'rngd-register-file.json')
    parser.add_argument('--binary', type=Path)
    args = parser.parse_args()
    rows = [json.loads(line) for line in
            args.run.read_text().splitlines() if line.strip()]
    cases = {row['case']: row for row in rows}
    modes = enumerated_modes()
    misses = []
    for name, opcode, words, registers, option in modes:
        row = cases.get(name)
        if row is None:
            misses.append(f'{name} is missing from the run')
            continue
        if row.get('opcode') != opcode:
            misses.append(f'{name} names opcode {row.get("opcode")}')
        observed = tuple(int(word, 16) for word in row.get('observed_words', ()))
        if observed != words:
            misses.append(f'{name} loads {observed} for {words}')
        if row.get('observed_opcode') != opcode:
            misses.append(f'{name} records opcode {row.get("observed_opcode")}')
        if tuple(row.get('operands', ())) != registers:
            misses.append(f'{name} names registers {row.get("operands")}')
        if bool(row.get('option')) != option:
            misses.append(f'{name} carries option {row.get("option")}')
        expected = command_word(opcode, registers, option)
        if row.get('command_word') != f'{expected:#010x}':
            misses.append(f'{name} publishes {row.get("command_word")}')
        if row.get('matches_model') is not True:
            misses.append(f'{name} misses its model: {row}')
    verified = not misses
    evidence = {
        'scope': 'Native tensor and vector register-file load mode space for '
                 'TUC opcodes 12 and 13, swept in one session run',
        'mode_contract': 'LoadRegisterFile and LoadVectorRegisterFile each name '
                         'four TUC operand registers holding four packed '
                         'argument records, and the fetch, conversion, write '
                         'mode, sequencer, interleaving, topology, slice, row '
                         'and stride fields occupy the bit positions the pinned '
                         'packed-field formatters print',
        'enumeration': 'Every value of every selector four bits wide or '
                       'narrower, every single bit and the saturated value of '
                       'every wider field, the ten-bit interleaving flit count '
                       'that spans two records, the saturated record set, the '
                       'bits the formatters leave unnamed, the all-ones record '
                       'set, the top of the 64-register operand index space, '
                       'the tuc_command_t option bit, and the pinned BF16 dot '
                       'schedule three-register load',
        'enumerated_modes': len(modes),
        'register_file_verified': verified,
        'implementation': 'src/arch/furiosa/rngd/register_file.rs',
        'task_builder': 'src/arch/furiosa/rngd/register_file.rs:mode_probe',
        'driver_example': 'examples/rngd-register-file-probe.rs',
        'probe_record_window': '0xc010b00000',
        'run_sha256': hashlib.sha256(args.run.read_bytes()).hexdigest(),
        'misses': misses,
        'cases': rows,
    }
    if args.binary:
        evidence['binary_sha256'] = hashlib.sha256(
            args.binary.read_bytes()).hexdigest()
    args.output.write_text(json.dumps(evidence, indent=1) + '\n')
    print(json.dumps({'output': str(args.output), 'cases': len(rows),
                      'enumerated_modes': len(modes), 'verified': verified}))
    if not verified:
        sys.exit(f'{len(misses)} register-file modes miss their model')


if __name__ == '__main__':
    main()
