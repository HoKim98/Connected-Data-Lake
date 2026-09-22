#!/usr/bin/env python3
"""Pin one native contraction precision sweep as evidence.

Reads the JSON lines that `rngd-contraction-probe` prints on the accelerator
host. One run sweeps the four main-map fields that select a contraction
precision: the fetch `type_conversion` nibble in byte 0x0e over all sixteen
values the four-bit field encodes, and the `DotProductEngine` element-type
bytes `feed_data_type` at 0x97, `mac_tree_types` at 0xea and `reg_types` at
0xf0 over all 256 values each whole byte carries, which makes 784 modes.

Two recovered rules shape the model each verified-carrier row carries. The
engine decodes `feed_data_type` from two bits, `mac_tree_types` from three and
`reg_types` from two, so a byte value above its field width reaches the outcome
of the value it shares those bits with. An element-type code names one widened
feed width in the order the pinned `FetchTypeConversion` table gives the
widths, and the MAC tree publishes the rendering its `mac_tree_types` code
fixes. A matched-precision row holds its precision state as one set, so the
fetch conversion code, the three element-type codes and the packed element
encoding of that row name one width together.

One run covers two families. The verified-carrier family sweeps each field
alone while every other precision field holds the verified BF16 8x16 carrier,
and the pinned outcome of each decoded code is the model. The
matched-precision family sweeps the same fields while the whole precision
state follows the decoded code, which supplies the state a mixed mode leaves
unset. Both families cover 784 modes, so one run covers 1568.

The matched-precision family carries its own numeric semantics, which this
verifier holds in `matched_expectation`. Two facts fix every one of its 784
modes. The fetch `type_conversion` code alone decides the outcome: codes 0, 1
and 3 retire and the other thirteen hold the queue, whatever the three
element-type bytes carry. A retiring integer mode contracts the low nibble of
each TRF weight byte, zero extended, against the source element of the same
index, sign extended at the packed width, over the first eight bytes of the
slice. The bfloat16 carrier contracts all sixteen columns exactly.

Each row therefore carries one expected outcome, one lane model and the name
of the rule that produces it. A retired row publishes exactly the lane words
its model names, and a held row carries the rule that holds it.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
REFERENCES = REPO / 'contrib/polytime-machine-npu/tests/reference'
GROUPS = ('feed_data_type', 'mac_tree_types', 'reg_types',
          'type_conversion', 'feed_data_type_matched',
          'mac_tree_types_matched', 'reg_types_matched',
          'type_conversion_matched')
MATCHED_GROUPS = frozenset(group for group in GROUPS
                           if group.endswith('_matched'))
TYPE_FIELD_VALUES = 256
CONVERSION_VALUES = 16
EXPECTED_ROWS = {'feed_data_type': TYPE_FIELD_VALUES,
                 'mac_tree_types': TYPE_FIELD_VALUES,
                 'reg_types': TYPE_FIELD_VALUES,
                 'type_conversion': CONVERSION_VALUES,
                 'feed_data_type_matched': TYPE_FIELD_VALUES,
                 'mac_tree_types_matched': TYPE_FIELD_VALUES,
                 'reg_types_matched': TYPE_FIELD_VALUES,
                 'type_conversion_matched': CONVERSION_VALUES}
FIELD_BITS = {'feed_data_type': 2, 'mac_tree_types': 3, 'reg_types': 2}
SWEPT_FIELD = {'feed_data_type': 'feed_data_type',
               'mac_tree_types': 'mac_tree_types',
               'reg_types': 'reg_types',
               'feed_data_type_matched': 'feed_data_type',
               'mac_tree_types_matched': 'mac_tree_types',
               'reg_types_matched': 'reg_types'}
ANCHOR_RULES = {'verified-carrier-lane-evidence',
                'precision-state-travels-together',
                'mac-tree-code-beyond-named-widths-holds',
                'fetch-conversion-retires-codes-0-1-3',
                'integer-feed-reads-the-weight-low-nibble'}
RENDERINGS = ('binary32', 'bfloat16', 'twos-complement')
PRECISIONS = ('int4', 'int8', 'int16', 'float8e4m3', 'float8e5m2',
              'bfloat16', 'float16', 'float32')
MODELS = {f'{p}/{r}' for p in PRECISIONS for r in RENDERINGS}
WIDENED = ('int5', 'int9', 'int32', 'bfloat16', 'float32')
ALIAS_RULES = {'feed_data_type': 'feed-data-type-bits-0-1',
               'mac_tree_types': 'mac-tree-types-bits-0-2',
               'reg_types': 'reg-types-bits-0-1'}
RULES = {'verified-carrier-lane-evidence',
         'precision-state-travels-together',
         'mac-tree-code-beyond-named-widths-holds',
         'conversion-code-stays-open-holds',
         'fetch-conversion-retires-codes-0-1-3',
         'integer-feed-reads-the-weight-low-nibble'} | set(ALIAS_RULES.values())


def spatial_column(slot):
    """Logical column the packer places at one physical weight slot."""
    return slot // 2 + 8 * (slot % 2)


# Source column vector the probe uploads, in logical column order.
CONTRACTION_INPUTS = (1, -1, 2, -2, 3, -3, 4, -4, 6, -6, 1, -1, 2, -2, 3, -3)
# Eight weight rows the probe uploads, in logical column order. The packer
# places logical column `spatial_column(slot)` at physical weight slot `slot`.
CONTRACTION_WEIGHTS = (
    (3, -2, 2, -6, -6, -3, -6, -6, -2, -2, -8, -4, -2, -4, 0, 4),
    (4, -4, -3, -2, 0, 2, -1, -3, -1, 0, -8, 4, 0, 2, 2, -3),
    (6, 4, 1, -8, -6, -4, -1, -8, -3, 4, 6, -2, 3, 3, 1, 4),
    (1, 2, -4, 1, -4, -2, 0, 0, -3, -4, -8, -2, 3, -2, -1, -4),
    (-2, 3, 1, -2, 2, -2, 2, 3, 0, 2, 2, 6, 4, 0, 0, 1),
    (4, -4, -3, 1, -4, -2, 0, 6, 4, 6, -3, -4, 4, 0, 4, -8),
    (-8, 6, -6, -3, -1, -1, -6, 2, 1, -4, -1, 1, 6, -6, 1, 2),
    (3, -2, -8, -6, 6, -2, -1, -1, -8, -2, 6, -6, 6, 3, -2, -1),
)
# Fetch `type_conversion` codes that reach a retiring task. The conversion
# sweep of both families pins the set: `type-conversion-none-bfloat16-float32`,
# `type-conversion-int4-int5` and `type-conversion-int8-int9` retire in the
# verified-carrier family, their `-matched` rows retire in the
# matched-precision family, and the remaining thirteen codes hold in both.
RETIRING_CONVERSIONS = (0, 1, 3)
# Lane rendering each `mac_tree_types` code publishes, in code order.
MAC_CODE_RENDERINGS = ('twos-complement', 'twos-complement', 'binary32',
                       'bfloat16', 'binary32')
# Products a retiring integer mode forms, as (logical weight column, source
# element index) pairs. The engine reads the low nibble of one TRF byte per
# eight bits of source element over the first eight bytes of the slice, so an
# Int4 source pairs the low nibble of weight byte 2*term, which the packer
# fills from logical column 2*term, with source nibble `term`, and an Int8
# source pairs the low nibble of weight byte `term`, which the packer fills
# from logical column `spatial_column(term)`, with source byte `term`.
#
# Evidence rows: `feed-data-type-0-matched`, `reg-types-0-matched`,
# `mac-tree-types-0-matched` and `type-conversion-int4-int5-matched` publish
# [1, -39, -5, 13, 13, 15, 8, -23] for the Int4 pairs, and
# `feed-data-type-1-matched`, `reg-types-1-matched`,
# `mac-tree-types-1-matched` and `type-conversion-int8-int9-matched` publish
# [-37, 68, -46, -72, 45, -32, 28, 1] for the Int8 pairs. Each of the four
# element-type byte values that decodes to the same code repeats those lane
# words, so 161 rows carry each vector.
LOW_NIBBLE_PRODUCTS = {
    'int4': tuple((2 * term, term) for term in range(4)),
    'int8': tuple((spatial_column(term), term) for term in range(8)),
}
RECOVERED_RULES = {
    'verified-carrier-lane-evidence':
        'One hardware sweep pins the outcome each decoded code reaches while '
        'every other precision field holds the verified BF16 8x16 carrier: '
        'the triple (3, 4, 3), fetch conversion 0 and a bfloat16 fetch '
        'window, and the run reaches that outcome again bit for bit.',
    'feed-data-type-bits-0-1':
        'The dot product engine decodes feed_data_type from bits 0 and 1 of '
        'main-map byte 0x97, so a byte value above three reaches the lane '
        'words of the value it shares those bits with.',
    'mac-tree-types-bits-0-2':
        'The dot product engine decodes mac_tree_types from bits 0 through 2 '
        'of main-map byte 0xea, so a byte value above seven reaches the '
        'outcome of the value it shares those bits with.',
    'reg-types-bits-0-1':
        'The dot product engine decodes reg_types from bits 0 and 1 of '
        'main-map byte 0xf0, so a byte value above three reaches the lane '
        'words of the value it shares those bits with.',
    'element-type-codes-name-the-widened-feed-widths':
        'Element-type code 0 names Int5, 1 Int9, 2 Int32, 3 Bfloat16 and 4 '
        'Float32, the five widened feed widths the pinned '
        'FetchTypeConversion table targets, in the order the table gives '
        'them. The verified-carrier family fixes the rendering each code '
        'publishes, and the matched-precision family settles the width each '
        'code names.',
    'mac-tree-code-beyond-named-widths-holds':
        'The mac_tree_types field reaches all five widths, and codes 5 '
        'through 7 reach past them, so the controller holds those tasks.',
    'operand-codes-stop-at-bfloat16':
        'The feed_data_type and reg_types bytes hold two bits, so the '
        'operand codes reach Int5, Int9, Int32 and Bfloat16, and the Float32 '
        'MAC tree pairs with bfloat16 operands in the verified BF16 8x16 '
        'triple (3, 4, 3).',
    'lane-rendering-follows-the-mac-code':
        'One hardware sweep of the mac_tree_types byte over bfloat16 '
        'operands fixes the rendering each code publishes: codes 0 and 1 '
        'publish two\'s complement lanes, code 2 publishes binary32 lanes, '
        'code 3 publishes a bfloat16 word in the high half of the lane, and '
        'code 4 publishes binary32 lanes. The code alone fixes the '
        'rendering, which codes 0 and 1 show by publishing integers from the '
        'same bfloat16 operands that reach floats at codes 2, 3 and 4.',
    'precision-state-travels-together':
        'The fetch conversion code, the three element-type codes and the '
        'packed element encoding name one widened feed width together, and '
        'the engine then contracts the fixture at the numeric semantics that '
        'width carries.',
    'conversion-code-stays-open-holds':
        'The pinned FetchTypeConversion table names codes 0 through 14, and '
        'code 15 stays open, so the controller holds that task. Under the '
        'bfloat16 element-type triple the controller retires codes 0, 1 and '
        '3 and holds the other thirteen, so an integer conversion reaches a '
        'retiring mode through an integer mac_tree_types code.',
    'fetch-conversion-retires-codes-0-1-3':
        'The fetch type_conversion code alone decides the outcome of a '
        'contraction task. Codes 0, 1 and 3, which name no conversion, '
        'Int4ToInt5 and Int8ToInt9, reach a retiring task, and the other '
        'thirteen codes hold the queue whatever the three element-type '
        'bytes carry. The verified-carrier conversion sweep and the '
        'matched-precision conversion sweep reach the same sixteen '
        'outcomes. All 205 matched-precision modes that carry a holding '
        'conversion code hold, and the 204 of them that name a conversion '
        'carry the element-type triple of their own width.',
    'integer-feed-reads-the-weight-low-nibble':
        'A retiring integer contraction reads the low four bits of each TRF '
        'weight byte and zero extends them, reads the source element at the '
        'packed width and sign extends it, and sums one product per eight '
        'bits of source element over the first eight bytes of the weight '
        'slice. An Int4 source therefore forms four products from weight '
        'bytes 0, 2, 4 and 6 against source nibbles 0 through 3, an Int8 '
        'source forms eight products from weight bytes 0 through 7 against '
        'source bytes 0 through 7, and the accumulator carries the full '
        'two\'s complement sum without saturation, wrap-around or a '
        'zero-point offset.',
}
VERIFIED_TRIPLE = {'feed_data_type': 3, 'mac_tree_types': 4, 'reg_types': 3}


def binary32_bits(value):
    """Lane word one exact integer contraction reaches as binary32."""
    return int.from_bytes(struct.pack('<f', float(value)), 'little')


def exact_contraction(columns):
    """Exact integer contraction of each fixture row over its columns."""
    return [sum(weights[column] * CONTRACTION_INPUTS[column]
                for column in range(columns))
            for weights in CONTRACTION_WEIGHTS]


def low_nibble_lanes(precision):
    """Lane words the low-nibble integer feed publishes for one precision."""
    products = LOW_NIBBLE_PRODUCTS[precision]
    return [sum((weights[column] & 0xf) * CONTRACTION_INPUTS[element]
                for column, element in products) & 0xffff_ffff
            for weights in CONTRACTION_WEIGHTS]


def recovered_lane_models():
    """Lane words each recovered matched-precision model publishes."""
    models = {'bfloat16/binary32':
              [binary32_bits(value) for value in exact_contraction(16)]}
    for precision in LOW_NIBBLE_PRODUCTS:
        models[f'{precision}/twos-complement'] = low_nibble_lanes(precision)
    return models


def matched_expectation(row):
    """Lane words and rule the recovered semantics give one matched mode.

    Answers `(None, rule)` for a mode the controller holds.
    """
    if row.get('type_conversion') not in RETIRING_CONVERSIONS:
        return None, 'fetch-conversion-retires-codes-0-1-3'
    if row.get('mac_code', len(MAC_CODE_RENDERINGS)) >= len(
            MAC_CODE_RENDERINGS):
        return None, 'mac-tree-code-beyond-named-widths-holds'
    precision = row.get('packed_precision')
    if precision in LOW_NIBBLE_PRODUCTS:
        return (low_nibble_lanes(precision),
                'integer-feed-reads-the-weight-low-nibble')
    return ([binary32_bits(value) for value in exact_contraction(16)],
            'precision-state-travels-together')


def check_fields(row):
    """Raise when one row leaves its codes or its rule open."""
    name = row.get('case')
    rule = row.get('rule')
    if rule not in RULES:
        raise ValueError(f'{name} names the rule {rule}')
    if not isinstance(row.get('rule_statement'), str):
        raise ValueError(f'{name} states no rule')
    for field in ('feed_code', 'mac_code', 'reg_code'):
        if not isinstance(row.get(field), int):
            raise ValueError(f'{name} carries no {field}')


def check_matched(row):
    """Raise when one matched mode leaves the recovered numeric semantics."""
    name = row.get('case')
    lanes, rule = matched_expectation(row)
    if lanes is None:
        if row.get('outcome') != 'held':
            raise ValueError(f'{name} retires where {rule} holds it')
        if not isinstance(row.get('error'), str):
            raise ValueError(f'{name} names no reason for holding')
        if row.get('required') is not False:
            raise ValueError(f'{name} holds and stands as required')
        return
    if row.get('outcome') != 'retired':
        raise ValueError(f'{name} holds where {rule} retires it')
    rendering = MAC_CODE_RENDERINGS[row['mac_code']]
    if row.get('lane_rendering') != rendering:
        raise ValueError(f'{name} renders {row.get("lane_rendering")} where '
                         f'mac code {row["mac_code"]} publishes {rendering}')
    if row.get('observed_lanes') != lanes:
        raise ValueError(f'{name} publishes {row.get("observed_lanes")}, '
                         f'which {rule} misses: {lanes}')


def check_carrier(row):
    """Raise when one verified-carrier row leaves its model open."""
    name = row.get('case')
    widened = row.get('widened_feed')
    models = row.get('candidate_models') or {}
    expected = row.get('expected_outcome')
    if expected == 'held':
        if models:
            raise ValueError(f'{name} holds and carries a lane model')
        if row.get('outcome') != 'held':
            raise ValueError(f'{name} retires where its model holds')
        if not isinstance(row.get('error'), str):
            raise ValueError(f'{name} names no reason for holding')
        if row.get('required') is not False:
            raise ValueError(f'{name} holds and stands as required')
        return
    if expected != 'retired':
        raise ValueError(f'{name} carries the outcome {expected}')
    if widened not in WIDENED:
        raise ValueError(f'{name} names the feed width {widened}')
    model = row.get('model')
    if model not in MODELS and not str(model).startswith('carrier/'):
        raise ValueError(f'{name} names the model {model}')
    if len(models) != 1 or models.get(model) != row.get('expected_lanes'):
        raise ValueError(f'{name} carries more than one lane model')
    if row.get('outcome') != 'retired':
        raise ValueError(f'{name} holds where its model retires')
    if row['observed_lanes'] != row['expected_lanes']:
        raise ValueError(f'{name} publishes lanes its model misses')


def check_alias(rows):
    """Raise when two byte values that share their low bits disagree."""
    for group, field in SWEPT_FIELD.items():
        mask = (1 << FIELD_BITS[field]) - 1
        anchors = {}
        for row in rows:
            if row.get('group') != group:
                continue
            value = row[field]
            code = value & mask
            anchor = anchors.setdefault(code, row)
            if row.get('outcome') != anchor.get('outcome'):
                raise ValueError(f'{row["case"]} leaves the outcome of the '
                                 f'{group} code {code}')
            if row.get('observed_lanes') != anchor.get('observed_lanes'):
                raise ValueError(f'{row["case"]} leaves the lanes of the '
                                 f'{group} code {code}')
            if value == code:
                if row.get('rule') not in ANCHOR_RULES:
                    raise ValueError(f'{row["case"]} anchors on the rule '
                                     f'{row.get("rule")}')
            elif row.get('rule') != ALIAS_RULES[field]:
                raise ValueError(f'{row["case"]} names the rule '
                                 f'{row.get("rule")}')
        if len(anchors) != mask + 1:
            raise ValueError(f'{group} decodes {len(anchors)} codes, the '
                             f'field holds {mask + 1}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path, help='JSON lines from the host run')
    parser.add_argument('--output', type=Path,
                        default=REFERENCES / 'rngd-contraction.json')
    parser.add_argument('--binary', type=Path)
    args = parser.parse_args()
    rows = [json.loads(line) for line in
            args.run.read_text().splitlines() if line.strip()]
    cases = {row['case']: row for row in rows}
    counts = {group: 0 for group in GROUPS}
    for row in rows:
        group = row.get('group')
        if group not in counts:
            raise ValueError(f'{row.get("case")} carries an unknown group')
        counts[group] += 1
    for group, expected in EXPECTED_ROWS.items():
        if counts[group] != expected:
            raise ValueError(f'{group} carries {counts[group]} rows, '
                             f'the field encodes {expected}')
    required = [row for row in rows if row.get('required') is True]
    if len(required) != 4:
        raise ValueError(f'{len(required)} required rows, the pinned BF16 '
                         'kernel fixes four')
    for row in required:
        if row.get('model') != 'bfloat16/binary32':
            raise ValueError(f'{row["case"]} names {row.get("model")}')
        if row.get('rule') != 'verified-carrier-lane-evidence':
            raise ValueError(f'{row["case"]} names {row.get("rule")}')
    recovered = 0
    for row in rows:
        check_fields(row)
        if row.get('group') in MATCHED_GROUPS:
            check_matched(row)
            if row.get('matches_model') is not True:
                recovered += 1
            continue
        if row.get('matches_model') is not True:
            raise ValueError(f'{row["case"]} misses its model: {row}')
        check_carrier(row)
    check_alias(rows)
    for field, value in VERIFIED_TRIPLE.items():
        name = f'{field.replace("_", "-")}-{value}'
        if name not in cases:
            raise ValueError(f'{name} is missing from the run')
    modes = sorted({row['case'] for row in rows})
    evidence = {
        'scope': 'Native contraction precision sweep over the four main-map '
                 'bytes that select an arithmetic precision, probed against '
                 'the verified BF16 8x16 spatial geometry',
        'precision_field_contract': 'The fetch type_conversion nibble in '
                                    'main-map byte 0x0e encodes sixteen '
                                    'values, fifteen of which name a source '
                                    'and widened target pair over Int4, Int8, '
                                    'Int16, Float8e4m3, Float8e5m2, Bfloat16, '
                                    'Float16 and Float32; the '
                                    'DotProductEngine bytes feed_data_type at '
                                    '0x97, mac_tree_types at 0xea and '
                                    'reg_types at 0xf0 occupy one whole byte '
                                    'each of the component at main-map offset '
                                    '136, and the engine decodes two, three '
                                    'and two bits from them',
        'verified_triple': VERIFIED_TRIPLE,
        'reference_model': 'A verified-carrier mode reaches the outcome one '
                           'hardware sweep pins for its decoded code while '
                           'every other precision field holds the verified '
                           'BF16 8x16 carrier; a matched-precision mode '
                           'retires when its fetch conversion code is 0, 1 '
                           'or 3 and holds otherwise, and a retiring integer '
                           'mode contracts the zero-extended low nibble of '
                           'each TRF weight byte against the sign-extended '
                           'source element of the same index while the '
                           'bfloat16 carrier contracts all sixteen columns '
                           'exactly',
        'recovered_rules': RECOVERED_RULES,
        'retiring_conversion_codes': list(RETIRING_CONVERSIONS),
        'mac_code_renderings': list(MAC_CODE_RENDERINGS),
        'contraction_inputs': list(CONTRACTION_INPUTS),
        'contraction_weights': [list(row) for row in CONTRACTION_WEIGHTS],
        'recovered_lane_models': recovered_lane_models(),
        'modes_the_recovered_semantics_supply': recovered,
        'implementation': 'src/arch/furiosa/rngd/dot.rs',
        'driver_example': 'examples/rngd-contraction-probe.rs',
        'specification': 'docs/furiosa/rngd/CONTRACTION_SEMANTICS.md',
        'modes_enumerated': len(modes),
        'mode_space': 2 * (3 * TYPE_FIELD_VALUES + CONVERSION_VALUES),
        'group_rows': counts,
        'contraction_verified': True,
        'run_sha256': hashlib.sha256(args.run.read_bytes()).hexdigest(),
        'cases': rows,
    }
    if args.binary:
        evidence['binary_sha256'] = hashlib.sha256(
            args.binary.read_bytes()).hexdigest()
    args.output.write_text(json.dumps(evidence, indent=1) + '\n')
    print(json.dumps({'output': str(args.output), 'cases': len(rows),
                      'modes': len(modes), 'recovered': recovered}))


if __name__ == '__main__':
    main()
