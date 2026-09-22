#!/usr/bin/env python3
"""Turn one complete hardware opcode sweep into pinned universe evidence.

Reads the JSON lines that `rngd-opcode-universe` prints on the accelerator
host and requires every value of the seven-bit `tuc_command_t` opcode field,
each probed with and without operand indices and with and without the option
bit. Values missing from the sweep fail; a partial sweep establishes no
universe. The output classifies each opcode by the controller responses it
produced and names the classes the acceptance contract consumes.
"""
import argparse
import hashlib
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
REFERENCES = REPO / 'contrib/polytime-machine-npu/tests/reference'
VARIANTS = [([0, 0, 0, 0], False), ([0, 1, 2, 3], False),
            ([0, 0, 0, 0], True), ([0, 1, 2, 3], True)]

# The pinned serializer's variant names, keyed by the opcode each one emits.
SERIALIZER = {0: 'Nop', 1: 'ImmToSfr', 2: 'SetSfrFromRegister',
              4: 'LoadSfrFromMemory', 5: 'LoadSfr', 7: 'Stall',
              8: 'ParallelMemSet', 10: 'ParallelCopy', 11: 'LoadTable',
              12: 'LoadRegisterFile', 13: 'LoadVectorRegisterFile',
              16: 'Execute', 17: 'Wait', 18: 'Interrupt', 22: 'DmaWide',
              24: 'Profile', 25: 'ProfileImmediate', 26: 'ProfileFlush',
              27: 'SetProfileId', 28: 'SetProfileIdImmediate', 32: 'Add',
              33: 'AddImmediate'}
# Command numbers the embedded `tuc.h` defines by name.
HEADER = {17: 'TUC_COMMAND_WAIT', 18: 'TUC_COMMAND_INTERRUPT',
          19: 'TUC_COMMAND_DMA', 21: 'TUC_COMMAND_WAIT_INTERRUPT',
          22: 'TUC_COMMAND_DMA_W'}


def classify(outcomes):
    """Name what the controller did across the four probed words."""
    if 'LaunchFailed' in outcomes:
        return 'decoded; faults the PE under a zero operand schedule'
    if all(outcome == 'Retired' for outcome in outcomes):
        return 'decoded; retires without further operand state'
    if any(outcome == 'Retired' for outcome in outcomes):
        return 'decoded; retires only for part of the probed operand space'
    return 'no retiring effect under any probed operand word'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('sweep', type=Path, help='JSON lines from the host sweep')
    parser.add_argument('--output', type=Path,
                        default=REFERENCES / 'rngd-opcode-universe.json')
    parser.add_argument('--binary', type=Path,
                        help='The sweep executable, hashed into the evidence')
    args = parser.parse_args()
    rows = [json.loads(line) for line in
            args.sweep.read_text().splitlines() if line.strip()]
    observed = {}
    for row in rows:
        key = (row['opcode'], tuple(row['operands']), row['option'])
        if key in observed:
            raise ValueError(f'duplicate probe for {key}')
        observed[key] = row
    opcodes = []
    for opcode in range(128):
        probes = []
        for operands, option in VARIANTS:
            row = observed.get((opcode, tuple(operands), option))
            if row is None:
                raise ValueError(
                    f'opcode {opcode} operands {operands} option {option} '
                    'is missing; the universe stays unestablished')
            probes.append({'command_word': row['command_word'],
                           'operands': row['operands'], 'option': row['option'],
                           'outcome': row['outcome'],
                           'spent_poll_iterations': row.get('spent_poll_iterations'),
                           'queue_head': row.get('queue_head'),
                           'error': row.get('error')})
        outcomes = [probe['outcome'] for probe in probes]
        entry = {'opcode': opcode, 'probes': probes,
                 'classification': classify(outcomes),
                 'decoded': not all(outcome == 'Pending' for outcome in outcomes)}
        if opcode in SERIALIZER:
            entry['serializer_name'] = SERIALIZER[opcode]
        if opcode in HEADER:
            entry['header_name'] = HEADER[opcode]
        opcodes.append(entry)
    decoded = [entry['opcode'] for entry in opcodes if entry['decoded']]
    named = sorted(set(SERIALIZER) | set(HEADER))
    evidence = {
        'scope': 'Every value of the seven-bit tuc_command_t opcode field, '
                 'each probed with four command words on RNGD hardware',
        'hardware_instruction_universe_established': True,
        'probes_per_opcode': len(VARIANTS),
        'probe_variants': [{'operands': operands, 'option': option}
                           for operands, option in VARIANTS],
        'method': 'One ARM control task per word clears TUC general registers '
                  '0..3, publishes the word at the queue tail, and polls the '
                  'queue head for a bounded budget. Every outcome returns as a '
                  'DRAM record, so no probe poisons the next.',
        'implementation': 'src/arch/furiosa/rngd/opcode.rs',
        'driver_example': 'examples/rngd-opcode-universe.rs',
        'sweep_sha256': hashlib.sha256(args.sweep.read_bytes()).hexdigest(),
        'sweep_rows': len(rows),
        'decoded_opcodes': decoded,
        'decoded_count': len(decoded),
        'named_opcodes': named,
        'decoded_without_a_pinned_name': [op for op in decoded if op not in named],
        'named_without_a_decoded_response': [op for op in named if op not in decoded],
        'opcodes': opcodes,
    }
    if args.binary:
        evidence['sweep_binary_sha256'] = hashlib.sha256(
            args.binary.read_bytes()).hexdigest()
    args.output.write_text(json.dumps(evidence, indent=1) + '\n')
    print(json.dumps({'output': str(args.output), 'decoded': len(decoded),
                      'opcodes': len(opcodes)}))


if __name__ == '__main__':
    main()
