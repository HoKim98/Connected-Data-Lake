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
verifier recomputes the address arithmetic, the request-word packing, the
descriptor slot map, the two task-published shared slots and the message
routing rule from the header constants, so a row whose observation misses this
third model fails as well. Every row names the rule it applies, so a run states
which model each case carries.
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
PES_PER_CHIP = 8
PES_PER_CLUSTER = 4
NPU_ENTRIES = 16
SHARED_FIELD_HANDLER = 768
SHARED_FIELDS_ADDR = 0xeb000
SHARED_FIELDS_BYTES = 0x15000
SHARED_AREA = SHARED_FIELDS_ADDR
SHARED_DMA_COMPLETION_ID_USAGE = 0xff180
SHARED_DMA_QUEUE_HEAD = 0xff188
SHARED_DMA_QUEUE_TAIL = 0xff190
SHARED_DMA_QUEUE = 0xffea8
DRAM_BASE = 0xc000000000
ALIAS_ABSENT = 3
TASK_IMAGE_BASE = SHARED_FIELDS_ADDR + SHARED_FIELDS_BYTES
HELD = 'missing or mismatched IPC completion'
REFUSED = 'RNGD task launch failed'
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


def self_cluster_pe_base(npu_vid, pe_id):
    """Remote base `run_tdma_bulk` derives, from `pe.h self_cluster_pe_base`."""
    return (APERTURE_DATA + ENTRY * npu_vid
            + ENTRY_PER_PE * (pe_id % PES_PER_CLUSTER))


def data_entry_role(entry, npus):
    """Role `get_base_raw_dram` assigns one data-aperture entry.

    The first `npus` entries hold the PE windows of the cards one image runs,
    and `get_base_raw_dram` places the DRAM of each card in the entries above
    them, so an entry at or above the card count serves DRAM.
    """
    if npus < 1 or npus > NPU_ENTRIES or entry >= NPU_ENTRIES:
        raise ValueError(f'entry {entry} leaves an image of {npus} cards')
    return 'pe-window' if entry < npus else 'dram-partition'


def dram_entry_index(npu, npus):
    """Aperture entry `get_base_raw_dram` opens for one card."""
    return npus + npu * (NPU_ENTRIES - npus) // npus


def dram_entry_card(entry, npus):
    """Card whose DRAM one partition entry carries."""
    if data_entry_role(entry, npus) != 'dram-partition':
        raise ValueError(f'entry {entry} holds a PE window')
    return max(npu for npu in range(npus)
               if dram_entry_index(npu, npus) <= entry)


def dram_alias(entry, pe, offset, npus):
    """DRAM address a data-aperture address names inside the partition.

    The entry belongs to the card `dram_entry_card` names, that card opens its
    DRAM at the entry `dram_entry_index` gives it, and the entries the card
    spans, the PE sub-entry stride and the byte offset add to the base of that
    card DRAM.
    """
    card = dram_entry_card(entry, npus)
    return (DRAM_BASE + ENTRY * (entry - dram_entry_index(card, npus))
            + ENTRY_PER_PE * pe + offset)


def record_dma_push(usage, tail, identifier):
    """Mirror `record_dma_push` leaves for one completion identifier."""
    if identifier >= DMA_COMPLETION_IDS:
        raise ValueError(f'identifier {identifier} leaves the completion ring')
    return (usage | (1 << identifier),
            SHARED_DMA_QUEUE + tail % DMA_COMPLETION_IDS,
            tail + 1)


def receive_waits_for_peer(running, named):
    """True when a receive selector names a peer other than the running PE."""
    for peer in (running, named):
        if peer >= NPU_ENTRIES * PES_PER_CHIP:
            raise ValueError(f'peer {peer} leaves the addressable PE space')
    return running != named


def send_returns_without_waiting(npu_vid, entry, pe):
    """True when `msg_send` returns without waiting for its destination."""
    if entry >= NPU_ENTRIES or pe >= PES_PER_CHIP:
        raise ValueError(f'entry {entry} pe {pe} leaves the PE space')
    return entry != npu_vid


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


def recheck_identity(rows, chip):
    """Recompute the two shared slots the running task publishes."""
    failures = []
    npu_vid = number(find(rows, 'shared-field-npu_vid', chip)['observed'])
    pe_id = number(find(rows, 'shared-field-pe_id', chip)['observed'])
    base = find(rows, 'shared-field-self_remote_base', chip)
    if number(base['observed']) != self_cluster_pe_base(npu_vid, pe_id):
        failures.append(base['case'])
    isr = find(rows, 'shared-field-pert_isr', chip)
    image = number(isr.get('image_base', 0))
    if image != TASK_IMAGE_BASE:
        failures.append(isr['case'])
    elif number(isr['observed']) != image + SHARED_FIELD_HANDLER:
        failures.append(isr['case'])
    for field in ('is_any_valid', 'dma_desc', 'profile_count', 'commit_fn'):
        row = find(rows, f'shared-field-{field}', chip)
        if number(row['observed']) != 0:
            failures.append(row['case'])
    return failures


def recheck_message_routing(rows, chip):
    """Recompute the entry rule every send and receive follows."""
    failures = []
    npu_vid = number(find(rows, 'shared-field-npu_vid', chip)['observed'])
    for entry in range(NPU_ENTRIES):
        for pe in range(PES_PER_CHIP):
            row = find(rows, f'message-send-npu{entry}-pe{pe}', chip)
            returns = send_returns_without_waiting(npu_vid, entry, pe)
            role = 'remote-entry' if returns else 'own-entry'
            if row.get('card_role') != role:
                failures.append(row['case'])
                continue
            if returns and number(row.get('echoed_payload', 0)) != number(
                    row['payload']):
                failures.append(row['case'])
            if not returns and row.get('observed') != HELD:
                failures.append(row['case'])
    loopback = find(rows, 'message-loopback', chip)
    if number(loopback.get('num_peers', 0)) <= 1 and (
            loopback.get('observed') != HELD):
        failures.append(loopback['case'])
    return failures


def recheck_windows(rows, chip):
    """Every aperture entry reads the value its role defines.

    A PE window serves the addressed PE through its own offset space, so a
    sample at the sender shared-area offset reads zero. An entry at or above
    the live peer count carries the DRAM partition, so the same launch reads
    the DRAM address the partition names and the two samples agree.
    """
    failures = []
    peers = max(1, min(NPU_ENTRIES,
                       number(find(rows, 'shared-field-num_peers',
                                   chip)['observed'])))
    for row in rows:
        if row.get('chip') != chip or row.get('phase') != 'remote-windows':
            continue
        sample = row.get('observed')
        if not isinstance(sample, list):
            failures.append(row['case'])
            continue
        entry = row.get('npu', 0)
        partition = (row.get('aperture') == APERTURES[0]
                     and data_entry_role(entry, peers) == 'dram-partition')
        if row.get('entry_role') != ('dram-partition' if partition
                                     else 'pe-window'):
            failures.append(row['case'])
            continue
        if partition:
            alias = dram_alias(entry, row.get('pe', 0), SHARED_AREA, peers)
            mirror = row.get('alias_sample')
            if number(row.get('alias')) != alias:
                failures.append(row['case'])
            elif number(row.get('alias_outcome')) != 0:
                failures.append(row['case'])
            elif not isinstance(mirror, list) or [
                    number(value) for value in sample] != [
                    number(value) for value in mirror]:
                failures.append(row['case'])
            continue
        if number(row.get('alias_outcome')) != ALIAS_ABSENT:
            failures.append(row['case'])
        elif any(number(value) != 0 for value in sample):
            failures.append(row['case'])
    return failures


def recheck_completions(rows, chip):
    """Every completion row recomputes the mirror push from its own record.

    The task reads `dma_completion_id_usage` and `dma_queue_tail`, sets the
    bit of its identifier, writes that identifier into the ring slot the tail
    selects and advances the tail. The row carries the mirror the task reads,
    so `record_dma_push` recomputes the three writes the task makes.
    """
    failures = []
    for row in rows:
        if row.get('chip') != chip or row.get('phase') != 'trampoline':
            continue
        if 'dma_tag_id' not in row:
            continue
        if 'mirror_usage' not in row:
            failures.append(row['case'])
            continue
        usage, slot, tail = record_dma_push(number(row['mirror_usage']),
                                            number(row['mirror_tail']),
                                            row['dma_tag_id'])
        if (number(row.get('pushed_usage')) != usage
                or number(row.get('pushed_slot')) != slot
                or number(row.get('pushed_tail')) != tail):
            failures.append(row['case'])
    return failures


def recheck_rules(rows):
    """Every row names the rule it applies."""
    return [row.get('case', 'unnamed') for row in rows
            if not isinstance(row.get('rule'), str) or not row['rule']]


def recheck_slot_maps(rows, chip):
    """Recompute every descriptor slot map the card publishes."""
    failures = []
    npu_vid = number(find(rows, 'shared-field-npu_vid', chip)['observed'])
    pe_id = number(find(rows, 'shared-field-pe_id', chip)['observed'])
    base = self_cluster_pe_base(npu_vid, pe_id)
    for row in rows:
        if row.get('chip') != chip:
            continue
        if row.get('phase') not in ('fusions', 'slot-masks'):
            continue
        image_base = number(row.get('image_base', 0))
        if image_base != TASK_IMAGE_BASE:
            failures.append(row['case'])
            continue
        model = slot_operands(number(row['slot_mask']), base, image_base)
        observed = [number(value) for value in row['observed_operands']]
        if observed != model:
            failures.append(row['case'])
            continue
        # self_cluster_pe_base masks the PE index with three, so a PE inside
        # the first four cluster positions reads its own aperture window back
        # and the controller retires the request whatever the mask names.
        retires = pe_id < PES_PER_CLUSTER
        if (row.get('outcome') == 'Retired') != retires:
            failures.append(row['case'])
    return failures


def recheck_card_to_card(rows):
    """Both single-chip sessions hold entry zero of their own space.

    The send names the sender own entry and waits for a PE of that card to
    drain it, so its launch stays outstanding. The receive folds the sender
    into the peer id the receiving PE itself carries, so it names the
    receiver own mailbox, which PERT refuses with a nonzero exit.
    """
    failures = []
    for row in rows:
        if row.get('phase') != 'card-to-card':
            continue
        if row.get('from_npu_vid') != row.get('to_npu_vid'):
            continue
        running = (row.get('to_npu_vid', 0) * PES_PER_CHIP
                   + row.get('to_pe_id', 0))
        waits = receive_waits_for_peer(running, row.get('peer_id', 0))
        if row.get('receive_waits') is not waits:
            failures.append(row['case'])
            continue
        answer = HELD if waits else REFUSED
        if row.get('observed') != f'send {HELD} receive {answer}':
            failures.append(row['case'])
    return failures


def reconciled():
    """The record of every miss the hardware sweep reported and its repair."""
    return [
        {
            'cause': 'The identity probe reads self_remote_base and pert_isr '
                     'from the task half of the shared tail, which PERT '
                     'leaves zero.',
            'cases': 4,
            'resolution': 'The identity task publishes both slots before the '
                          'copy, from self_cluster_pe_base of the live '
                          'npu_vid and pe_id and from the ret handler its own '
                          'image carries, and restores both to zero before it '
                          'exits.',
        },
        {
            'cause': 'Two faults meet in one row. The probe places a task '
                     'image below SHARED_FIELDS_ADDR, while the run reports '
                     f'{TASK_IMAGE_BASE:#x} for all 44 rows, the first byte '
                     'past shared_field_t. The probe also predicts that a '
                     'mask naming a peer waits, while the controller retires '
                     'all 44 requests.',
            'cases': 44,
            'resolution': 'The image predicate names TASK_IMAGE_BASE exactly, '
                          'and the retirement rule follows '
                          'self_cluster_pe_base: the base masks the PE index '
                          'with three, so a PE inside the first four cluster '
                          'positions reads its own aperture window back and '
                          'retires every mask. The encoder also derives the '
                          'base the way run_tdma_bulk derives it, from the '
                          'live npu_vid and the low two bits of the live '
                          'pe_id, which replaces the bare local descriptor '
                          'address every peer slot carries.',
        },
        {
            'cause': 'The trampoline probe asked for a DMA completion '
                     'identifier no outstanding request carries, so the '
                     'firmware holds the task.',
            'cases': 64,
            'resolution': 'trampoline_dma_probe stages a DMA_W whose request '
                          'word carries the identifier in dma_tag_id and then '
                          'enters the trampoline.',
        },
        {
            'cause': 'Every completion identifier ends on a nonzero '
                     'exit. A request pushed straight into the controller '
                     'queue reaches the hardware, while PERT retires an '
                     'identifier out of the software mirror of the Tensor DMA '
                     'queue that shared_field_t carries: '
                     f'dma_completion_id_usage at {SHARED_DMA_COMPLETION_ID_USAGE:#x}, '
                     f'the dma_queue ring at {SHARED_DMA_QUEUE:#x} and the '
                     f'tail at {SHARED_DMA_QUEUE_TAIL:#x}. The probe leaves '
                     'the mirror empty, so PERT reads an identifier nothing '
                     'pushes.',
            'cases': 64,
            'resolution': 'trampoline_dma_probe publishes the mirror the way '
                          'record_dma_push publishes it, setting the usage '
                          'bit, writing the identifier into the ring slot the '
                          'tail selects and advancing the tail, before it '
                          'enters the trampoline, and the record carries '
                          'the mirror it reads back, which record_dma_push '
                          'turns into the three writes the task makes.',
        },
        {
            'cause': 'The window sweep models all sixteen data-aperture '
                     'entries as remote PE windows and predicts zero words '
                     'from every one of them. get_base_raw_dram splits the '
                     'aperture: the first num_peers entries hold PE windows '
                     'and the entries above them hold the DRAM partition, so '
                     'entries 1 through 15 of a single-chip image read the '
                     'card own DRAM on both chips.',
            'cases': 240,
            'resolution': 'The sweep names the role of each entry from '
                          'data_entry_role and reads each one where its value '
                          'is defined. A PE-window entry keeps the zero-word '
                          'model. A DRAM-partition entry carries the address '
                          'dram_alias names, and the same launch reads that '
                          'DRAM address directly into a second landing line, '
                          'so the model predicts the aperture sample word for '
                          'word from the DRAM behind it.',
        },
        {
            'cause': 'The card-to-card receive predicts a launch that stays '
                     'outstanding, while both receives end on a nonzero '
                     'status. Each single-chip session publishes one peer, so '
                     'the selector npu_vid * 8 + pe_id of the sender equals '
                     'the peer id the receiving PE itself carries.',
            'cases': 2,
            'resolution': 'receive_waits_for_peer states the rule: the '
                          'trampoline waits for a peer other than the running '
                          'PE and PERT refuses a selector that names the '
                          'running PE own mailbox. The pair therefore '
                          f'predicts "{HELD}" for the send and '
                          f'"{REFUSED}" for the receive.',
        },
        {
            'cause': 'The send, loopback and card-to-card phases addressed '
                     'msg_send by npu_id and expected every destination to '
                     'return. Chip 1 carries npu_id 1 and npu_vid 0, and both '
                     'chips hold every destination of entry 0 and return '
                     'from entries 1 through 15, so the destination names the '
                     'aperture entry npu_vid carries.',
            'cases': 20,
            'resolution': 'The phases address the destination by aperture '
                          'entry and model an own-entry send as one that '
                          'returns when a PE of the running card drains it. A '
                          'one-PE session therefore predicts a launch that '
                          'stays outstanding until the session timeout, which '
                          f'the runtime names "{HELD}", and the card-to-card '
                          'pair predicts that text for both the send and the '
                          'receive.',
        },
        {
            'cause': 'The run summary counts the misses above.',
            'cases': 1,
            'resolution': 'The summary names the rule every case carries and '
                          'reaches zero once every phase above matches.',
        },
    ]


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
        recomputed.extend(recheck_identity(rows, chip))
        recomputed.extend(recheck_slot_maps(rows, chip))
        recomputed.extend(recheck_message_routing(rows, chip))
        recomputed.extend(recheck_windows(rows, chip))
        recomputed.extend(recheck_completions(rows, chip))
    card_to_card = [row for row in rows if row.get('phase') == 'card-to-card']
    if len(card_to_card) != 2:
        raise ValueError('a complete run sends in both card directions')
    recomputed.extend(recheck_card_to_card(rows))
    recomputed.extend(recheck_rules(
        [row for row in rows if row.get('phase') != 'summary']))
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
                             'REMOTE_PE_DATA_BASE_CORE, the entry matching '
                             'self_cluster_pe_base of the live npu_vid and '
                             'pe_id belongs to the running PE, and a window '
                             'serves the addressed PE through its own offset '
                             'space, so a sample at the sender shared_area '
                             'offset reads zero from every window entry; '
                             'get_base_raw_dram splits the data aperture, so '
                             'the first num_peers entries hold PE windows and '
                             'every entry above them holds a 4 GiB slice of a '
                             'card DRAM; a card opens its DRAM at the entry '
                             'get_base_raw_dram gives it and keeps the entries '
                             'below the next card, so the entries it spans, '
                             'the PE sub-entry stride and the byte offset add '
                             'to that card own DRAM base, which a sample reads '
                             'back word for word, while the core aperture '
                             'keeps windows across all sixteen entries',
        'shared_field_contract': 'PERT fills the callback half of the shared '
                                 'tail and leaves the task half zero: '
                                 'is_any_valid, dma_desc, profile_count and '
                                 'the deprecated commit slot read zero, '
                                 'self_remote_base reads back the '
                                 'self_cluster_pe_base a task publishes, and '
                                 'pert_isr reads back the interrupt service '
                                 'routine a task publishes at image base plus '
                                 f'{SHARED_FIELD_HANDLER}',
        'completion_contract': 'TRAMPOLINE_COMPLETE_DMA | id answers for a '
                               'completion identifier an outstanding DMA_W '
                               'carries in dma_w_operand0_t dma_tag_id, so a '
                               'task stages the tagged request before it '
                               'enters the trampoline and publishes the '
                               'software mirror of the Tensor DMA queue that '
                               'shared_field_t carries, setting the '
                               'dma_completion_id_usage bit, filling the '
                               'dma_queue ring slot the tail selects and '
                               'advancing dma_queue_tail',
        'request_word_contract': 'DMA_W operand0 packs pe0_desc_addr in bits '
                                 '0 through 39, dma_tag_id in bits 40 through '
                                 '45, one reserved bit, profile at bit 47 and '
                                 'profile_id in bits 48 through 63',
        'image_contract': 'A launched task image loads at the first byte '
                          'past shared_field_t, SHARED_FIELDS_ADDR plus '
                          f'{SHARED_FIELDS_BYTES:#x}, so a task that publishes '
                          f'its own position records {TASK_IMAGE_BASE:#x} and '
                          'the host names every address the image carries '
                          'from that base',
        'fusion_contract': 'A Tensor DMA request carries four descriptor '
                           'slots, each peer slot taking a descriptor address '
                           'or the sentinel on its own; slot zero keeps the '
                           'local descriptor address the task image publishes, '
                           'active peer slots add the self_cluster_pe_base the '
                           'task derives from the live npu_vid and pe_id at a '
                           '256-byte stride, idle slots keep 0xffffffff, and a '
                           'PE inside the first four cluster positions retires '
                           'every mask because self_cluster_pe_base masks the '
                           'PE index with three and hands that PE its own '
                           'aperture window',
        'ipc_contract': 'msg_send takes the destination aperture entry, the '
                        'destination PE and a payload; an entry other than the '
                        'running card own entry posts into that entry window '
                        'and returns, the running card own entry returns once '
                        'a PE of that card drains the message, and msg_recv '
                        'enters the trampoline with 0x100 | (npu_vid * 8 + '
                        'pe_id) and returns the sending peer id with the '
                        'payload; cards of one image hold distinct entries of '
                        'a shared space, so separate single-chip sessions each '
                        'hold entry zero and reach only themselves; a receive '
                        'waits for a peer other than the running PE, and PERT '
                        'refuses a selector that names the running PE own '
                        'mailbox',
        'rules': sorted({row['rule'] for row in cases
                         if isinstance(row.get('rule'), str) and row['rule']}),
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
        'reconciled_misses': reconciled(),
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
