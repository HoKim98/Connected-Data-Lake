#!/usr/bin/env python3
"""Pin one native sparse hardware addressing run as evidence.

Reads the JSON lines that `rngd-sparse-probe` prints on the accelerator host,
replays every line through an independent host model, and writes the pinned
evidence file the crate tests and the coverage assembler read.

The Tensor DMA address adder zero-extends every 32-bit iterator stride word
and every 32-bit index word into the 40-bit address, so a descriptor walks
over unsigned byte deltas: iteration ``i`` of an indexed side lands at
``base + sum(coordinate * stride) + indices[slot]`` with each word taken as it
stands in memory. A word that sets bit 31 adds four gibibytes less its
magnitude and leaves the uploaded window, which delivers the zeros that
surround the image to a gather and keeps the window in place for a scatter. A
walk that visits granules in any order lowers its base by a fixed retreat and
raises every index by that retreat, which keeps every delta non-negative. The
two-bit `dma_desc_t.metadata` opcode enumerates 0 TensorLoop, 1 SourceIndirect
and 2 DestinationIndirect, and the engine retires the reserved fourth value as
a TensorLoop with the index table unread.

The run publishes the dense iterator indexers, a stride below zero and a
retreating index reversal on every indexer, replaying strides on every
indexer, the mixed-radix order three active indexers carry, gather and scatter
through both indirect entry kinds on every dimension, indirect walks nested
under an outer indexer in both directions, the full 32-slot index table,
repeated and unaligned index tables, index words that reach the zero
extension, the reserved metadata opcode under both entry kinds, the CSR row
walks and CSC column walks over one sparse matrix, both dense expansions, and
the sparse matrix-vector products the gathered operands feed into the dot
engine. A case pins as evidence when the hardware bytes, the probe's model and
this script's model agree and the case names a recovered rule.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
REFERENCES = REPO / 'contrib/polytime-machine-npu/tests/reference'

GRANULE = 32
IMAGE_BYTES = 0x3000
TAG_GRANULES = 32
VECTOR = 0x0800
ROW_VALUES = 0x0A00
COLUMN_VALUES = 0x0E00
DESTINATION = 0x2000
DESTINATION_BYTES = 0x1000
REPORTED = DESTINATION_BYTES // GRANULE
ORDER = 8
DIMENSIONS = range(8)
TRIPLES = range(6)

DENSE = [
    [1.0, 0.0, 0.0, 2.0, 0.0, 3.0, 0.0, 0.0],
    [0.0, 4.0, 5.0, 0.0, 0.0, 0.0, 0.0, 0.0],
    [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 6.0],
    [7.0, 8.0, 9.0, 10.0, 0.0, 0.0, 0.0, 0.0],
    [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
    [0.0, 0.0, 0.0, 0.0, 11.0, 0.0, 12.0, 0.0],
    [0.0, 0.0, 13.0, 0.0, 0.0, 14.0, 0.0, 15.0],
    [16.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 17.0],
]
VALUES = [256.0, 512.0, 1024.0, 2048.0, 4096.0, 8192.0, 16384.0, 32768.0]

RULES = (
    'axis-0-advances-fastest',
    'zero-extended-stride-word',
    'retreating-base-reverses-a-walk',
    'first-axis-carries-the-word-stride',
    'zero-stride-replays-one-granule',
    'mixed-radix-flat-order',
    'retreating-base-reorders-a-walk',
    'a-list-entry-keeps-the-loop-address',
    'the-named-coordinate-selects-the-index-slot',
    'a-repeated-target-replays-its-granule',
    'a-repeated-target-keeps-the-last-write',
    'an-index-counts-bytes',
    'zero-extended-index-word',
    'the-reserved-opcode-retires-as-a-tensor-loop',
    'a-row-walk-gathers-the-lanes-its-columns-name',
    'a-column-walk-scatters-into-the-rows-it-stores',
    'an-expansion-lands-every-entry-in-slice-major-order',
    'an-empty-slice-moves-nothing',
    'gathered-operands-feed-the-dot-engine',
)


def required_names():
    """Every case name one complete sweep publishes."""
    names = [f'dense-indexer-{index}' for index in DIMENSIONS]
    names += [f'descending-{index}' for index in DIMENSIONS]
    names += ['descending-indexed']
    names += [f'replay-{index}' for index in DIMENSIONS]
    names += [f'triple-{index}' for index in TRIPLES]
    for family in ('gather-address', 'gather-list',
                   'scatter-address', 'scatter-list',
                   'nested-gather', 'nested-scatter'):
        names += [f'{family}-{index}' for index in DIMENSIONS]
    names += ['full-gather-32', 'full-scatter-32']
    names += ['duplicate-source', 'duplicate-destination', 'unaligned-index']
    names += ['wrap-gather-index', 'wrap-scatter-index']
    names += ['dual-address', 'dual-list']
    names += [f'csr-row-{index}' for index in DIMENSIONS]
    names += [f'csc-column-{index}' for index in DIMENSIONS]
    names += ['csr-expansion', 'csc-expansion']
    names += [f'product-row-{index}' for index in DIMENSIONS]
    names += ['product-expanded']
    return names


REQUIRED_CASES = len(required_names())


def bf16(value):
    """The BF16 halfword an eight-bit significand holds exactly."""
    return struct.unpack('<I', struct.pack('<f', value))[0] >> 16


def compress(transposed):
    """Slice offsets and minor coordinates of one compression orientation."""
    offsets = [0]
    coordinates = []
    for slice_index in range(ORDER):
        for position in range(ORDER):
            value = (DENSE[position][slice_index] if transposed
                     else DENSE[slice_index][position])
            if value != 0.0:
                coordinates.append(position)
        offsets.append(len(coordinates))
    return offsets, coordinates


def uploaded_image():
    """The image every case uploads: tags, lanes, both value orders, zeros."""
    image = bytearray(IMAGE_BYTES)
    for index in range(TAG_GRANULES):
        image[index * GRANULE:(index + 1) * GRANULE] = \
            bytes([(index + 1) & 0xFF]) * GRANULE
    for lane, value in enumerate(VALUES):
        at = VECTOR + lane * GRANULE
        image[at:at + 2] = struct.pack('<H', bf16(value))
    for base, transposed in ((ROW_VALUES, False), (COLUMN_VALUES, True)):
        offsets, coordinates = compress(transposed)
        for slice_index in range(ORDER):
            start = offsets[slice_index]
            for step, minor in enumerate(
                    coordinates[start:offsets[slice_index + 1]]):
                value = (DENSE[minor][slice_index] if transposed
                         else DENSE[slice_index][minor])
                at = base + (start + step) * GRANULE
                image[at:at + 2] = struct.pack('<H', bf16(value))
    return bytes(image)


IMAGE = uploaded_image()


def fingerprint(granule):
    """Uploaded granule one destination granule carries."""
    if not any(granule):
        return -1
    for index in range(DESTINATION // GRANULE):
        if IMAGE[index * GRANULE:(index + 1) * GRANULE] == granule:
            return index
    return -2


def signature(slab):
    """Fingerprints of the destination granules one line reports."""
    return [fingerprint(slab[index * GRANULE:(index + 1) * GRANULE])
            for index in range(REPORTED)]


IDLE_SIGNATURE = signature(IMAGE[DESTINATION:DESTINATION + DESTINATION_BYTES])


def delta(word):
    """Byte delta the address adder takes from one 32-bit descriptor word."""
    return word & 0xFFFFFFFF


def coordinate(limits, iteration, axis):
    """Coordinate along one axis at a flat iteration, axis 0 fastest."""
    rest = iteration
    for index, limit in enumerate(limits):
        if index == axis:
            return rest % limit
        rest //= limit
    return 0


def loop_offset(limits, strides, iteration):
    """Byte delta the iterator adds to its base."""
    return sum(coordinate(limits, iteration, axis) * delta(strides[axis])
               for axis in range(len(limits)))


def indexed_offset(limits, strides, iteration, dimension, indices):
    """Byte delta an indexed side adds to its base."""
    slot = coordinate(limits, iteration, dimension)
    return loop_offset(limits, strides, iteration) + delta(indices[slot])


def side_offset(row, side, iteration, bent, indices, dimension):
    """Byte delta one descriptor side reaches at one flat iteration."""
    limits = row[f'{side}_limits']
    strides = row[f'{side}_strides']
    if bent:
        return indexed_offset(limits, strides, iteration, dimension, indices)
    return loop_offset(limits, strides, iteration)


def transfer_model(row):
    """The destination signature the recovered rules predict for one line."""
    result = bytearray(IMAGE)
    indices = row.get('indices') or [0] * 32
    address = row.get('indirect_entry') == 'address'
    opcode = row.get('descriptor_opcode')
    # The metadata opcode enumerates three modes, so the reserved fourth value
    # leaves the index table unread and both sides walk their own iterators.
    source_bent = opcode == 1 and address
    destination_bent = opcode == 2 and address
    dimension = row.get('indirect_dimension', 0)
    for iteration in range(row.get('iterations', 0)):
        origin = row['source_base'] + side_offset(
            row, 'source', iteration, source_bent, indices, dimension)
        landing = row['destination_base'] + side_offset(
            row, 'destination', iteration, destination_bent, indices,
            dimension)
        if not 0 <= landing <= IMAGE_BYTES - GRANULE:
            continue
        if 0 <= origin <= IMAGE_BYTES - GRANULE:
            result[landing:landing + GRANULE] = IMAGE[origin:origin + GRANULE]
        else:
            result[landing:landing + GRANULE] = bytes(GRANULE)
    return signature(result[DESTINATION:DESTINATION + DESTINATION_BYTES])


def product_model(case):
    """The matrix-vector result one product case computes on the dot engine."""
    rows = [sum(value * VALUES[column]
                for column, value in enumerate(cells))
            for cells in DENSE]
    if case == 'product-expanded':
        return rows
    index = int(case.rsplit('-', 1)[1])
    return [rows[row] if row == index else 0.0 for row in range(ORDER)]


def model_rows(row):
    """The result this script predicts for one case, whatever kind it is."""
    case = row.get('case', '')
    if row.get('source_base') is not None:
        return transfer_model(row)
    if case.startswith('product-'):
        return product_model(case)
    return list(IDLE_SIGNATURE)


def observed_rows(row):
    """The result the hardware publishes for one case, whatever kind it is."""
    if row.get('case', '').startswith('product-'):
        return row.get('observed')
    return row.get('observed_granules')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path, help='JSON lines from the host run')
    parser.add_argument('--output', type=Path,
                        default=REFERENCES / 'rngd-sparse.json')
    parser.add_argument('--binary', type=Path)
    args = parser.parse_args()
    rows = [json.loads(line) for line in
            args.run.read_text().splitlines() if line.strip()]
    cases = {row['case']: row for row in rows}
    if len(cases) != len(rows):
        raise ValueError('the run repeats a case name')
    missing = [name for name in required_names() if name not in cases]
    if missing:
        raise ValueError(f'{len(missing)} cases are missing from the run: '
                         f'{missing[:4]}')
    if len(rows) != REQUIRED_CASES:
        raise ValueError(f'the run holds {len(rows)} cases and the sweep '
                         f'covers {REQUIRED_CASES}')
    unruled = [name for name in required_names()
               if cases[name].get('rule') not in RULES]
    if unruled:
        raise ValueError(f'{len(unruled)} cases name a rule the recovery '
                         f'record leaves open: {unruled[:4]}')
    for row in rows:
        row['model_rows'] = model_rows(row)
        row['observed_rows'] = observed_rows(row)
    missed = [name for name in required_names()
              if cases[name].get('matches_model') is not True
              or cases[name].get('unmodelled_iterations', 0) != 0]
    # A descriptor case that moves every granule outside the window
    # reproduces its slab by standing still, so each one lands a granule
    # inside the window.
    standing = [name for name in required_names()
                if cases[name].get('source_base') is not None
                and not cases[name].get('placed_iterations', 0) >= 1]
    if standing:
        raise ValueError(f'{len(standing)} cases land no granule inside the '
                         f'window: {standing[:4]}')
    host = [name for name in required_names()
            if cases[name]['observed_rows'] != cases[name]['model_rows']]
    probe = [name for name in required_names()
             if cases[name].get('source_base') is not None
             and cases[name].get('expected_granules')
             != cases[name]['model_rows']]
    verified = not missed and not host and not probe
    evidence = {
        'scope': 'Native sparse hardware addressing over the RNGD Tensor DMA: '
                 'every iterator indexer dimension with a positive, a zero '
                 'and a below-zero stride, the index reversal a retreating '
                 'base carries, the mixed-radix order of three active '
                 'indexers, gather and scatter through both indirect entry '
                 'kinds, nested indirect walks in both directions, the full '
                 '32-slot index table, repeated, unaligned and '
                 'zero-extending index tables, the reserved metadata opcode, '
                 'CSR row and CSC column index walks, both dense expansions, '
                 'and the sparse matrix-vector products the unsigned additive '
                 'index contract builds',
        'iterator_contract': 'Each side carries eight iterator indexers with '
                             'a uint16 limit and an int32 stride, axis 0 '
                             'advances fastest and carries TDMA_WORD_SIZE, '
                             'and one iteration moves a 32-byte granule',
        'opcode_contract': 'The two-bit dma_desc_t.metadata opcode enumerates '
                           '0 TensorLoop, 1 SourceIndirect and 2 '
                           'DestinationIndirect, and the engine retires the '
                           'reserved fourth value as a TensorLoop with '
                           'indirect_indices unread, so one descriptor bends '
                           'one side',
        'index_contract': 'The address adder zero-extends every stride word '
                          'and every index word, so iteration i of an '
                          'indexed side reaches base + i * stride + '
                          'indirect_indices[i] over unsigned byte deltas; a '
                          'walk onto any order lowers the base by a retreat '
                          'and raises every index by that retreat, and a '
                          'word that sets bit 31 lands four gibibytes above '
                          'the window',
        'window_contract': 'A source address outside the uploaded window '
                           'delivers the zeros that surround the image, and a '
                           'destination address outside the window keeps the '
                           'window as it stands',
        'compressed_contract': 'A CSR row walk gathers the vector lanes the '
                               'row columns name, a CSC column walk scatters '
                               'a column into the row slots it names, and the '
                               'two expansions rebuild one matrix in '
                               'transposed order',
        'rules': list(RULES),
        'sparse_verified': verified,
        'modes_enumerated': REQUIRED_CASES,
        'cases_missing_their_model': missed,
        'cases_missing_the_host_model': host,
        'cases_missing_the_probe_model': probe,
        'implementation': 'src/arch/furiosa/rngd/addressing.rs',
        'task_builder': 'src/arch/furiosa/rngd/task.rs:dma_descriptor_task',
        'driver_example': 'examples/rngd-sparse-probe.rs',
        'run_sha256': hashlib.sha256(args.run.read_bytes()).hexdigest(),
        'cases': rows,
    }
    if args.binary:
        evidence['binary_sha256'] = hashlib.sha256(
            args.binary.read_bytes()).hexdigest()
    args.output.write_text(json.dumps(evidence, indent=1) + '\n')
    print(json.dumps({'output': str(args.output), 'cases': len(rows),
                      'sparse_verified': verified}))
    if not verified:
        raise SystemExit(
            f'{len(missed)} cases miss their model, {len(host)} miss the host '
            f'model and {len(probe)} publish an expectation the host model '
            f'rejects: '
            + ', '.join(sorted(set(missed + host + probe))[:8]))


if __name__ == '__main__':
    main()
