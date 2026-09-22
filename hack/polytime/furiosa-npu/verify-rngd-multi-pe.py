#!/usr/bin/env python3
"""Pin one native multi-PE and multi-card run as evidence.

Reads the JSON lines that `rngd-multi-pe-probe` prints on the accelerator host
and requires the complete mode space: the twenty live `shared_field_t` tail
fields of each card, every address the `pe.h` helpers compute, every
`get_base_raw_dram` partition, every `msg_recv` selector, every
`dma_w_operand0_t` field combination, every aperture entry probed as a live
Tensor DMA read, every aligned PE fusion, every independent descriptor slot
mask, every trampoline operation with every DMA completion identifier, every
`msg_send` target, the self-loop receive and the card-to-card receive. A run
that skips a mode establishes no contract, so a missing case fails. The
verifier recomputes the address arithmetic, the request-word packing and the
descriptor slot map from the header constants, so a row whose observation
misses this third model fails as well.
"""
import argparse
import hashlib
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
REFERENCES = REPO / 'contrib/polytime-machine-npu/tests/reference'

APERTURES = ('get_base_raw', 'get_base_raw_core')
APERTURE_DATA = 0x8000000000
APERTURE_CORE = 0x4000000000
ENTRY = 0x100000000
ENTRY_PER_PE = 0x20000000
SENTINEL = 0xffffffff
DESCRIPTOR_BASE = 0x400
DESCRIPTOR_STRIDE = 0x100
DMA_COMPLETION_IDS = 32
SHARED_FIELDS = (
    'is_any_valid', 'dma_desc', 'self_remote_base', 'profile_count',
    'num_peers', 'prepare_tuc_clock_control', 'dma_send', 'msg_send',
    'tuc_profile_level', 'panic_message_ptr', 'panic_lr', 'panic',
    'trampoline', 'span_enter', 'span_leave', 'npu_id', 'npu_vid', 'pe_id',
    'commit_fn', 'pert_isr')
TRAMPOLINE_CASES = ('trampoline-exit-zero', 'trampoline-exit-status',
                    'trampoline-wait-for-tuc')
OPERAND0_DESCRIPTORS = 2
OPERAND0_PROFILE_IDS = 4
CARD_MODES = 20 + 784 + 136 + 128 + 1024 + 256 + 14 + 8 + 35 + 128 + 1


def fusion_groups():
    """Every aligned fusion four descriptor slots express inside a cluster."""
    for cluster in (0, 1):
        for width in (1, 2, 4):
            for offset in range(0, 4, width):
                yield cluster, offset, width


def request_word(descriptor, tag, profile, profile_id):
    """Pack `dma_w_operand0_t` from the header bit positions."""
    return (descriptor
            | (tag << 40)
            | (profile << 47)
            | (profile_id << 48))


def slot_operands(mask, self_remote_base, image_base):
    """Descriptor slot operands `run_tdma_bulk` writes for one slot mask."""
    operands = []
    for slot in range(4):
        address = image_base + DESCRIPTOR_BASE + slot * DESCRIPTOR_STRIDE
        if slot == 0:
            operands.append(address)
        elif mask & (1 << slot):
            operands.append(self_remote_base + address)
        else:
            operands.append(SENTINEL)
    return operands


def required_cases():
    """Name every case one complete run publishes for a single card."""
    names = [f'shared-field-{field}' for field in SHARED_FIELDS]
    for aperture in APERTURES:
        for npu in range(16):
            for pe in range(8):
                names.append(f'address-{aperture}-npu{npu}-pe{pe}')
    for offset in range(8):
        names.append(f'address-self_cluster_pe_base-offset{offset}')
    for offset in range(8):
        names.append(f'address-other_cluster_pe_base-offset{offset}')
    for npu in range(16):
        for cluster in range(4):
            for offset in range(8):
                names.append(
                    f'address-remote_pe_base-npu{npu}-cluster{cluster}'
                    f'-offset{offset}')
    for chips in range(1, 17):
        for npu in range(chips):
            names.append(f'dram-entry-npu{npu}-chips{chips}')
    for npu in range(16):
        for pe in range(8):
            names.append(f'peer-selector-npu{npu}-pe{pe}')
    for descriptor in range(OPERAND0_DESCRIPTORS):
        for tag in range(64):
            for profile in range(2):
                for slot in range(OPERAND0_PROFILE_IDS):
                    names.append(
                        f'operand0-d{descriptor}-t{tag}-p{profile}-i{slot}')
    for aperture in APERTURES:
        for npu in range(16):
            for pe in range(8):
                names.append(f'window-{aperture}-npu{npu}-pe{pe}')
    for cluster, offset, width in fusion_groups():
        names.append(f'fusion-cluster{cluster}-offset{offset}-width{width}')
    for peers in range(8):
        names.append(f'slot-mask-{(peers << 1) | 1}')
    names.extend(TRAMPOLINE_CASES)
    for identifier in range(DMA_COMPLETION_IDS):
        names.append(f'trampoline-complete-dma-id{identifier}')
    for npu in range(16):
        for pe in range(8):
            names.append(f'message-send-npu{npu}-pe{pe}')
    names.append('message-loopback')
    return names


def card_case_names(rows, chip):
    """Case names one card publishes."""
    return {row['case'] for row in rows if row.get('chip') == chip}


def number(value):
    """Read a decimal or hexadecimal field out of one published row."""
    if isinstance(value, bool) or value is None:
        return 0
    if isinstance(value, int):
        return value
    return int(str(value), 16 if str(value).startswith('0x') else 10)


def recheck_addresses(rows, chip):
    """Recompute every aperture address the card publishes."""
    failures = []
    for aperture, base in ((APERTURES[0], APERTURE_DATA),
                           (APERTURES[1], APERTURE_CORE)):
        for npu in range(16):
            for pe in range(8):
                name = f'address-{aperture}-npu{npu}-pe{pe}'
                row = find(rows, name, chip)
                model = base + ENTRY * npu + ENTRY_PER_PE * pe
                if number(row['observed']) != model:
                    failures.append(name)
    for chips in range(1, 17):
        for npu in range(chips):
            name = f'dram-entry-npu{npu}-chips{chips}'
            row = find(rows, name, chip)
            model = APERTURE_DATA + ENTRY * (chips + npu * (16 - chips) // chips)
            if number(row['observed']) != model:
                failures.append(name)
    for npu in range(16):
        for pe in range(8):
            name = f'peer-selector-npu{npu}-pe{pe}'
            row = find(rows, name, chip)
            if number(row['observed']) != (0x100 | (npu * 8 + pe)):
                failures.append(name)
    return failures


def recheck_request_words(rows, chip):
    """Recompute every request word the card packs."""
    failures = []
    for row in rows:
        if row.get('chip') != chip or row.get('phase') != 'request-word':
            continue
        model = request_word(number(row['descriptor']),
                             number(row['dma_tag_id']),
                             number(row['profile']),
                             number(row['profile_id']))
        if number(row['observed']) != model:
            failures.append(row['case'])
    return failures


def recheck_slot_maps(rows, chip):
    """Recompute every descriptor slot map the card publishes."""
    failures = []
    base = number(find(rows, 'shared-field-self_remote_base', chip)['observed'])
    for row in rows:
        if row.get('chip') != chip:
            continue
        if row.get('phase') not in ('fusions', 'slot-masks'):
            continue
        image_base = number(row.get('image_base', 0))
        if image_base == 0 or image_base % 256:
            failures.append(row['case'])
            continue
        model = slot_operands(number(row['slot_mask']), base, image_base)
        observed = [number(value) for value in row['observed_operands']]
        if observed != model:
            failures.append(row['case'])
    return failures


def find(rows, case, chip):
    """The row one case name carries on one card."""
    for row in rows:
        if row.get('case') == case and row.get('chip') == chip:
            return row
    raise ValueError(f'card {chip} misses case {case}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path, help='JSON lines from the host run')
    parser.add_argument('--output', type=Path,
                        default=REFERENCES / 'rngd-multi-pe.json')
    parser.add_argument('--binary', type=Path,
                        help='The probe executable, hashed into the evidence')
    args = parser.parse_args()
    rows = [json.loads(line) for line in
            args.run.read_text().splitlines() if line.strip()]
    chips = sorted({row['chip'] for row in rows if 'chip' in row})
    if len(chips) != 2:
        raise ValueError(f'a complete run covers two cards, found {chips}')
    expected = required_cases()
    if len(expected) != CARD_MODES:
        raise ValueError(f'the required list holds {len(expected)} cases')
    recomputed = []
    for chip in chips:
        published = card_case_names(rows, chip)
        missing = [name for name in expected if name not in published]
        if missing:
            raise ValueError(
                f'card {chip} misses {len(missing)} cases, first {missing[:5]}')
        if len(published) != CARD_MODES:
            raise ValueError(
                f'card {chip} publishes {len(published)} distinct cases')
        recomputed.extend(recheck_addresses(rows, chip))
        recomputed.extend(recheck_request_words(rows, chip))
        recomputed.extend(recheck_slot_maps(rows, chip))
    card_to_card = [row for row in rows if row.get('phase') == 'card-to-card']
    if len(card_to_card) != 2:
        raise ValueError('a complete run sends in both card directions')
    missed = [row for row in rows if row.get('matches_model') is not True]
    summary = [row for row in rows if row.get('phase') == 'summary']
    cases = [row for row in rows if row.get('phase') != 'summary']
    if len(cases) != 2 * CARD_MODES + 2:
        raise ValueError(f'the run publishes {len(cases)} cases')
    phases = sorted({row['phase'] for row in cases})
    per_phase = {
        phase: {
            'cases': sum(1 for row in cases if row['phase'] == phase),
            'misses': sum(1 for row in cases if row['phase'] == phase
                          and row.get('matches_model') is not True),
        }
        for phase in phases
    }
    evidence = {
        'scope': 'Multi-PE and multi-card RNGD execution: the live '
                 'shared_field_t identity, every pe.h remote base helper, '
                 'every get_base_raw_dram partition, every msg_recv selector, '
                 'every dma_w_operand0_t field combination, every aperture '
                 'entry read through Tensor DMA, every aligned PE fusion, '
                 'every independent descriptor slot mask, every trampoline '
                 'operation and the message send and receive path within a '
                 'card and between cards',
        'aperture_contract': 'A PE window sits at REMOTE_PE_DATA_BASE + '
                             'REMOTE_ENTRY_SIZE * npu + '
                             'REMOTE_ENTRY_SIZE_PER_PE * pe, the core aperture '
                             'repeats that layout from '
                             'REMOTE_PE_DATA_BASE_CORE, and the entry matching '
                             'the live self_remote_base aliases the running PE',
        'request_word_contract': 'DMA_W operand0 packs pe0_desc_addr in bits '
                                 '0 through 39, dma_tag_id in bits 40 through '
                                 '45, one reserved bit, profile at bit 47 and '
                                 'profile_id in bits 48 through 63',
        'fusion_contract': 'A Tensor DMA request carries four descriptor '
                           'slots, each peer slot taking a descriptor address '
                           'or the sentinel on its own; slot zero keeps the '
                           'local descriptor address the task image publishes, '
                           'active peer slots add self_remote_base at a '
                           '256-byte stride, idle slots keep 0xffffffff, and '
                           'only a request naming no peer retires on a '
                           'one-PE session',
        'ipc_contract': 'msg_send takes the destination NPU, the destination '
                        'PE and a payload; msg_recv enters the trampoline with '
                        '0x100 | (npu_vid * 8 + pe_id) and returns the sending '
                        'peer id with the payload',
        'multi_pe_verified': not missed and not recomputed,
        'cards': chips,
        'card_modes': CARD_MODES,
        'implementation': 'src/arch/furiosa/rngd/transport.rs',
        'driver_example': 'examples/rngd-multi-pe-probe.rs',
        'run_sha256': hashlib.sha256(args.run.read_bytes()).hexdigest(),
        'run_rows': len(rows),
        'case_count': len(cases),
        'miss_count': len(missed),
        'missed_cases': [row['case'] for row in missed],
        'recomputation_failures': recomputed,
        'phases': per_phase,
        'summary': summary,
        'cases': cases,
    }
    if args.binary:
        evidence['probe_binary_sha256'] = hashlib.sha256(
            args.binary.read_bytes()).hexdigest()
    args.output.write_text(json.dumps(evidence, indent=1) + '\n')
    print(json.dumps({'output': str(args.output), 'cases': len(cases),
                      'misses': len(missed),
                      'recomputation_failures': len(recomputed),
                      'multi_pe_verified': not missed and not recomputed}))
    if missed or recomputed:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
