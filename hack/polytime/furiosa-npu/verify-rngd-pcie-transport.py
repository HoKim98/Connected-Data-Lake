#!/usr/bin/env python3
"""Pin one native PCI and MMIO transport run as evidence.

Reads the JSON lines that `rngd-pcie-transport-probe` prints on the
accelerator host. The probe enumerates every PLDA DMA channel plan, every
descriptor mode, every DMA_CONTROL field, every interrupt mask and
acknowledgement word, every host, local and channel status decode, the bridge
version and PCIe link status words, both halves of the RNGD MSI-X source
namespace, every register offset the PLDA address map declares and the owned
BAR mmap transport. Each case carries the crate's encoded record, the record an
independent model computes from the driver's declared bitfield positions, and
the record the accelerator returns after the case travels the host PCIe DMA
path into device DRAM and back through a Tensor DMA copy. Every group must
appear with its full case count and every case must match its model.
"""
import argparse
import hashlib
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
REFERENCES = REPO / 'contrib/polytime-machine-npu/tests/reference'
GROUPS = {
    'channel-register': 186,
    'transfer-plan': 596,
    'parameters': 82,
    'descriptor': 569,
    'control-word': 209,
    'interrupt-mask': 258,
    'interrupt-acknowledge': 66,
    'host-status': 40,
    'local-status': 40,
    'dma-status': 376,
    'management-doorbell': 49,
    'pe-doorbell': 25,
    'msix-source': 40,
    'bridge-identity': 41,
    'link-status': 40,
    'bar-window': 236,
    'bar-mmap': 57,
}
TOTAL = sum(GROUPS.values())


def audit(rows):
    """Report every reason the run falls short of the full mode space."""
    faults = []
    counts = {}
    for row in rows:
        counts[row.get('group')] = counts.get(row.get('group'), 0) + 1
    for group, expected in GROUPS.items():
        present = counts.get(group, 0)
        if present != expected:
            faults.append(f'{group} carries {present} cases, {expected} expected')
    for group in sorted(set(counts) - set(GROUPS)):
        faults.append(f'{group} is outside the enumerated mode space')
    if len(rows) != TOTAL:
        faults.append(f'the run carries {len(rows)} cases, {TOTAL} expected')
    for row in rows:
        name = row.get('case', 'unnamed')
        if row.get('matches_model') is not True:
            faults.append(f'{name} misses its model')
        elif row.get('observed') != row.get('model'):
            faults.append(f'{name} returns a record the model rejects')
        elif row.get('encoded') != row.get('model'):
            faults.append(f'{name} encodes a record the model rejects')
        elif row.get('transported') is not True:
            faults.append(f'{name} loses its record in transport')
    return faults


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path, help='JSON lines from the host run')
    parser.add_argument('--output', type=Path,
                        default=REFERENCES / 'rngd-pcie-transport.json')
    parser.add_argument('--binary', type=Path)
    args = parser.parse_args()
    rows = [json.loads(line) for line in
            args.run.read_text().splitlines() if line.strip()]
    faults = audit(rows)
    evidence = {
        'scope': 'Complete PCI and MMIO transport mode space of the RNGD '
                 'PLDA bridge: channel register plans for both functions and '
                 'all eight channels, direct and scatter/gather descriptor '
                 'modes, DMA_CONTROL fields, source and destination '
                 'parameters, interrupt masks and acknowledgements, host, '
                 'local and channel status decode, bridge version and PCIe '
                 'link status, MSI-X processing-element and management '
                 'doorbell acknowledgement, every declared PLDA register '
                 'offset in the bridge window and the owned BAR mmap '
                 'transport, each case carried through the host PCIe DMA '
                 'path and the device Tensor DMA engine in one session',
        'record_contract': 'Each case record holds an acceptance tag byte, '
                           'the encoded payload and zero padding to a 32-byte '
                           'Tensor DMA row; a rejected input carries the tag '
                           '0xff alone',
        'model_contract': 'The expected record places every field by the '
                          'offset and width plda_regs.h declares for '
                          'plda_dma_src_param_t, plda_dma_dest_param_t, '
                          'plda_dma_control_t, plda_pcie_dma_desc2_t, '
                          'plda_dma_status_t, plda_istatus_host_t, '
                          'plda_istatus_local_t, plda_bridge_ver_t, '
                          'pcie_basic_status_t and msix_int_src_status_t, '
                          'with every register address taken from the '
                          'PLDA_REG address map',
        'pcie_transport_verified': not faults,
        'case_total': TOTAL,
        'groups': GROUPS,
        'faults': faults,
        'implementation': 'src/arch/furiosa/rngd/pcie.rs, '
                          'src/arch/furiosa/rngd/pcie_mapping.rs',
        'driver_example': 'examples/rngd-pcie-transport-probe.rs',
        'run_sha256': hashlib.sha256(args.run.read_bytes()).hexdigest(),
        'cases': rows,
    }
    if args.binary:
        evidence['binary_sha256'] = hashlib.sha256(
            args.binary.read_bytes()).hexdigest()
    args.output.write_text(json.dumps(evidence, indent=1) + '\n')
    print(json.dumps({'output': str(args.output), 'cases': len(rows),
                      'faults': len(faults)}))
    if faults:
        raise SystemExit(f'{len(faults)} PCI and MMIO transport faults: '
                         f'{faults[0]}')


if __name__ == '__main__':
    main()
