#!/usr/bin/env python3
"""Index every public vector operation and its source-level semantic branch.

Reads the pinned source tree only. Device mode encodings and execution receipts
remain separate evidence; public API enumeration is not a complete hardware ISA.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
RNGD = REPO / 'contrib/polytime-machine-npu/src/arch/furiosa/rngd'
REFERENCES = REPO / 'contrib/polytime-machine-npu/tests/reference'


def semantic_examples():
    """Literal mathematical examples, not execution results or mode probes."""
    result = {}
    def group(name, inputs, outputs, representation='numeric'):
        for operation, output in outputs.items():
            result[name, operation] = dict(inputs=inputs, expected=output,
                                           representation=representation,
                                           evidence='worked source-level example; execution receipt separate')
    group('LogicBinaryOpI32', [6, 3],
          dict(BitAnd=2, BitOr=7, BitXor=5, LeftShift=48, LogicRightShift=0, ArithRightShift=0))
    group('LogicBinaryOpF32', ['0x3f800000', '0xbf800000'],
          dict(BitAnd='0x3f800000', BitOr='0xbf800000', BitXor='0x80000000'), 'IEEE754 binary32 bits')
    group('FxpBinaryOp', [6, 2], dict(AddFxp=8, AddFxpSat=8, SubFxp=4, SubFxpSat=4,
                                     LeftShift=24, LeftShiftSat=24, MulInt=12,
                                     LogicRightShift=1, ArithRightShift=1, ArithRightShiftRound=2))
    group('FxpBinaryOp', [1073741824, 1073741824], dict(MulFxp=536870912))
    group('FpUnaryOp', [0.0], dict(Exp=1.0, NegExp=1.0, Tanh=0.0, Sigmoid=0.5,
                                  Erf=0.0, Sin=0.0, Cos=1.0))
    group('FpUnaryOp', [4.0], dict(Sqrt=2.0))
    group('FpUnaryOp', [1.0], dict(Log=0.0))
    group('FpBinaryOp', [6.0, 2.0], dict(AddF=8.0, SubF=4.0, MulF=12.0, DivF=3.0))
    group('FpDivBinaryOp', [6.0, 2.0], dict(DivF=3.0))
    group('FpTernaryOp', [2.0, 3.0, 4.0], dict(FmaF=10.0))
    group('ClipBinaryOpI32', [-3, 2], dict(Min=-3, Max=2, AbsMin=2, AbsMax=-3, AddFxp=-1, AddFxpSat=-1))
    group('ClipBinaryOpF32', [-3.0, 2.0], dict(Min=-3.0, Max=2.0, AbsMin=2.0, AbsMax=-3.0, Add=-1.0))
    group('IntraSliceReduceOpI32', [2, 3], dict(AddSat=5, Max=3, Min=2))
    group('IntraSliceReduceOpF32', [2.0, 3.0], dict(Add=5.0, Max=3.0, Min=2.0))
    group('InterSliceReduceOpI32', [2, 3], dict(Add=5, AddSat=5, Max=3, Min=2))
    group('InterSliceReduceOpF32', [2.0, 3.0], dict(Add=5.0, Max=3.0, Min=2.0, Mul=6.0))
    return result


def recorded_semantic_conflicts():
    """Join existing receipts, without running the device or a simulator."""
    path = REFERENCES / 'rngd-vector-units-native.json'
    receipt = json.loads(path.read_text())
    conflicts = {}
    for group, operation, unit, mode, floating, value in [
        ('ClipBinaryOpI32', 'AbsMin', 'clip-min', 2, False, -7),
        ('ClipBinaryOpI32', 'AbsMax', 'clip-max', 2, False, -1),
        ('ClipBinaryOpF32', 'AbsMin', 'clip-min', 4, True, -7.0),
        ('ClipBinaryOpF32', 'AbsMax', 'clip-max', 4, True, -1.0),
    ]:
        case = next(row for row in receipt['cases']
                    if row.get('unit') == unit and row.get('mode') == mode and row.get('floating') == floating)
        index = receipt['float_input' if floating else 'integer_input'].index(value)
        conflicts[group, operation] = dict(
            inputs=[value, 2], public_semantic_result=2,
            candidate_mode=mode, recorded_native_result=case['output'][index],
            receipt=path.name, receipt_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
            conclusion='This candidate mode is not equivalent to the public semantic function',
            resolution='Mapping requires further architecture evidence; keep direct encoder unassigned')
    path = REFERENCES / 'rngd-word-native.json'
    receipt = json.loads(path.read_text())
    case = next(row for row in receipt['cases'] if row['operation'] == 'SaturatingLeftShift(31)')
    conflicts['FxpBinaryOp', 'LeftShiftSat'] = dict(
        inputs=[1, 31], public_semantic_result=-2147483648,
        recorded_native_result=case['output'][case['input'].index(1)],
        receipt=path.name, receipt_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
        conclusion='The public i32 multiplication formula uses a negative factor at shift 31',
        resolution='The direct encoder and VM use signed saturation of a widened left shift, matching the recorded native result')
    return conflicts


def historical_word_cases():
    """Reference preserved pre-baseline results without executing any test."""
    path = REFERENCES / 'rngd-word-native.json'
    document = json.loads(path.read_text())
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    result = {}
    for index, case in enumerate(document['cases']):
        operation = case['operation'].split('(', 1)[0]
        result.setdefault(operation, []).append(dict(
            file=path.name, sha256=digest, case_index=index,
            operation=case['operation'], input=case['input'], output=case['output'],
            recorded_passed=case['passed'],
            scope='Historical native integer fixture before the declared whole-test baseline; not a current-source or complete-domain execution proof'))
    return result


def implemented_encodings():
    """Join source semantics to existing direct encoders, without execution.

    An encoder association is not a native execution receipt. In particular,
    equal mathematical operations on different ALUs remain distinct entries.
    """
    rows = {}
    word = (RNGD / 'word.rs').read_text()
    aliases = {
        'And': [('LogicBinaryOpI32', 'BitAnd'), ('LogicBinaryOpF32', 'BitAnd')],
        'Or': [('LogicBinaryOpI32', 'BitOr'), ('LogicBinaryOpF32', 'BitOr')],
        'Xor': [('LogicBinaryOpI32', 'BitXor'), ('LogicBinaryOpF32', 'BitXor')],
        'LeftShift': [('LogicBinaryOpI32', 'LeftShift')],
        'LogicalRightShift': [('LogicBinaryOpI32', 'LogicRightShift')],
        'ArithmeticRightShift': [('LogicBinaryOpI32', 'ArithRightShift')],
        'SaturatingLeftShift': [('FxpBinaryOp', 'LeftShiftSat')],
        'FxpLeftShift': [('FxpBinaryOp', 'LeftShift')],
        'FxpLogicalRightShift': [('FxpBinaryOp', 'LogicRightShift')],
        'FxpArithmeticRightShift': [('FxpBinaryOp', 'ArithRightShift')],
        'RoundedArithmeticRightShift': [('FxpBinaryOp', 'ArithRightShiftRound')],
        'Add': [('FxpBinaryOp', 'AddFxp')],
        'Multiply': [('FxpBinaryOp', 'MulInt')],
        'FixedPointMultiply': [('FxpBinaryOp', 'MulFxp')],
        'ClipAdd': [('ClipBinaryOpI32', 'AddFxp')],
        'ClipSaturatingAdd': [('ClipBinaryOpI32', 'AddFxpSat')],
        'SaturatingAdd': [('FxpBinaryOp', 'AddFxpSat')],
        'Subtract': [('FxpBinaryOp', 'SubFxp')],
        'SaturatingSubtract': [('FxpBinaryOp', 'SubFxpSat')],
        'Minimum': [('ClipBinaryOpI32', 'Min')],
        'Maximum': [('ClipBinaryOpI32', 'Max')],
    }
    for match in re.finditer(r'(\w+)\(v\) => \((0x[0-9a-f]+), (0x[0-9a-f]+), (0x[0-9a-f]+), (\d+),', word):
        for key in aliases[match[1]]:
            rows[key] = dict(call=f'word::task_8(source, destination, word::Operation::{match[1]}(rhs))',
                             arithmetic_cluster_offset=int(match[2], 16),
                             arithmetic_unit_offset=int(match[3], 16),
                             route_word=int(match[4], 16), mode=int(match[5]),
                             immediate_offset=8, input_lanes=8,
                             source='src/arch/furiosa/rngd/word.rs')
    floating = (RNGD / 'float.rs').read_text()
    aliases = {'Add': ('FpBinaryOp', 'AddF'), 'ClipAdd': ('ClipBinaryOpF32', 'Add'), 'Subtract': ('FpBinaryOp', 'SubF'),
               'Multiply': ('FpBinaryOp', 'MulF'), 'Divide': ('FpBinaryOp', 'DivF'),
               'MultiplySecond': ('FpBinaryOp', 'MulF'), 'MultiplyOnFma': ('FpBinaryOp', 'MulF'),
               'Minimum': ('ClipBinaryOpF32', 'Min'), 'Maximum': ('ClipBinaryOpF32', 'Max')}
    for match in re.finditer(r'Self::(\w+)(\(v\))? => \((0x[0-9a-f]+), (\d+), (\d+), (\d+), (?:v|0\.0)\)', floating):
        key = aliases.get(match[1], ('FpUnaryOp', match[1]))
        offset = int(match[3], 16)
        clip = offset >= 0x1c8
        encoding = dict(call=f'float::task_4(source, destination, float::Operation::{match[1]}' + ('(rhs))' if match[2] else ')'),
                         arithmetic_cluster_offset=0x1c8 if clip else 0x108,
                         arithmetic_unit_offset=offset, mode=int(match[6]),
                         route_word=(int(match[4]) << (12 if clip else 20)) | ((4 if clip else 6) << int(match[5])),
                         immediate_offset=8 if match[2] else None,
                         input_lanes=4, source='src/arch/furiosa/rngd/float.rs')
        if key in rows:
            rows[key].setdefault('alternative_encoders', []).append(encoding)
        else:
            rows[key] = encoding
    # This block has two immediate fields, so it intentionally falls outside
    # the scalar tuple parser above.
    fma = re.search(r'Self::MultiplyAdd \{ multiplier, \.\. \} =>\s*\{\s*\((0x[0-9a-f]+), (\d+), (\d+), (\d+), multiplier\)', floating)
    if fma:
        rows['FpTernaryOp', 'FmaF'] = dict(
            call='float::task_4(source, destination, float::Operation::MultiplyAdd { multiplier, bias })',
            arithmetic_cluster_offset=0x108, arithmetic_unit_offset=int(fma[1], 16),
            route_word=(int(fma[2]) << 20) | (6 << int(fma[3])), mode=int(fma[4]),
            multiplier_offset=8, bias_offset=20, input_lanes=4,
            source='src/arch/furiosa/rngd/float.rs')
    return rows


def body_at(text, opening):
    depth = 1
    end = opening + 1
    while depth and end < len(text):
        depth += (text[end] == '{') - (text[end] == '}')
        end += 1
    if depth:
        raise ValueError('Unbalanced source block')
    return text[opening + 1:end - 1], end


def alu_assignments(definitions):
    """Read the public allocation rules, including shared match arms.

    Inter-slice reductions have no alu() method in this API. Keep that
    distinction instead of inventing a vector ALU for them.
    """
    assignments = {}
    for match in re.finditer(r'\bimpl\s+(\w+)\s*\{', definitions):
        body, _ = body_at(definitions, match.end() - 1)
        method = re.search(r'fn\s+alu\b[^\{]*\{', body)
        if not method:
            continue
        implementation, _ = body_at(body, method.end() - 1)
        rows = {}
        for arm in re.finditer(r'((?:Self::\w+(?:\([^)]*\))?\s*\|?\s*)+|_)\s*=>\s*RngdAlu::(\w+)', implementation):
            variants = re.findall(r'Self::(\w+)', arm[1]) or ['*']
            for variant in variants:
                rows[variant] = [arm[2]]
        if 'alu.to_alu()' in implementation:
            rows['MulF'] = ['FpMul0', 'FpMul1', 'FpFma']
        if not rows:
            direct = re.fullmatch(r'\s*RngdAlu::(\w+)\s*', implementation)
            if direct:
                rows['*'] = [direct[1]]
        assignments[match[1]] = rows
    return assignments


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    root = args.source / 'furiosa-opt-std/src/engine/vector/op'
    definitions = (root / 'mod.rs').read_text()
    semantics = (root / 'semantics.rs').read_text().split('#[cfg(test)]')[0]
    allocations = alu_assignments(definitions)
    encodings = implemented_encodings()
    conflicts = recorded_semantic_conflicts()
    examples = semantic_examples()
    historical = historical_word_cases()
    implementations = {}
    identities = {}
    for match in re.finditer(r'\bimpl\s+(\w+)\s*\{', semantics):
        body, _ = body_at(semantics, match.end() - 1)
        identity = re.search(r'fn\s+identity\b[^\{]*\{', body)
        if identity:
            identity_body, _ = body_at(body, identity.end() - 1)
            for arm in re.finditer(r'((?:Self::\w+\s*\|?\s*)+)\s*=>\s*([^,]+),', identity_body):
                for variant in re.findall(r'Self::(\w+)', arm[1]):
                    identities[match[1], variant] = arm[2].strip()
        method = re.search(r'fn\s+(op_fn|reduce_fn)\b[^\{]*\{', body)
        if not method:
            continue
        implementation, _ = body_at(body, method.end() - 1)
        branches = list(re.finditer(r'Self::(\w+)(?:\([^)]*\))?\s*=>', implementation))
        rows = {}
        for index, branch in enumerate(branches):
            end = branches[index + 1].start() if index + 1 < len(branches) else implementation.rfind('}')
            expression = implementation[branch.end():end].strip().rstrip(',').strip()
            expression = re.sub(r'//[^\n]*', '', expression)
            rows[branch[1]] = ' '.join(expression.split())
        implementations[match[1]] = rows
    operations = []
    for match in re.finditer(r'pub enum\s+(\w+)\s*\{', definitions):
        name = match[1]
        body, _ = body_at(definitions, match.end() - 1)
        for variant in re.finditer(r'^\s*(\w+)(?:\(([^\n]*)\))?,\s*$', body, re.M):
            semantic = implementations.get(name, {}).get(variant[1])
            allocation = allocations.get(name, {})
            alus = allocation.get(variant[1], allocation.get('*'))
            encoder = encodings.get((name, variant[1]))
            native_cases = []
            if encoder and (name.endswith('I32') or name == 'FxpBinaryOp'):
                operation_name = re.search(r'word::Operation::(\w+)', encoder['call'])
                if operation_name:
                    native_cases = historical.get(operation_name[1], [])
            operations.append(dict(group=name, operation=variant[1],
                                   parameter_type=variant[2],
                                   semantic_expression=semantic,
                                   reduction_identity=identities.get((name, variant[1])),
                                   semantic_source='furiosa-opt-std/src/engine/vector/op/semantics.rs',
                                   definition_line=definitions.count('\n', 0, match.end()) + body.count('\n', 0, variant.start()) + 1,
                                   alu_choices=alus,
                                   direct_encoder=encoder,
                                   historical_native_cases=native_cases,
                                   semantic_conflict=conflicts.get((name, variant[1])),
                                   example=examples[(name, variant[1])],
                                   alu_assignment_scope='public source allocation rule' if alus else 'separate inter-slice unit; vector ALU mapping absent from public API',
                                   native_execution=None, vm_execution=None))
    if any(row['semantic_expression'] is None for row in operations):
        raise ValueError('A public vector operation has no indexed semantic branch')
    files = ['mod.rs', 'semantics.rs', 'arg_mode.rs', 'has_alu.rs', '../alu.rs',
             '../tensor/vector_tensor.rs', '../../../tensor/mod.rs']
    report = dict(scope='Every operation variant in the pinned public vector API',
                  source_revision='9b9cf0fdc78df00cdc430eae725a5ad9084a735e',
                  source_sha256={name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in files},
                  analysis='Static enum and semantic-branch indexing', test_execution=False,
                  direct_encoder_sha256={name: hashlib.sha256((RNGD / name).read_bytes()).hexdigest()
                                         for name in ['word.rs', 'float.rs']},
                  hardware_instruction_universe_established=False,
                  counts=dict(groups=len({row['group'] for row in operations}), operations=len(operations),
                              direct_encoder_associations=sum(row['direct_encoder'] is not None for row in operations),
                              source_native_semantic_conflicts=len(conflicts)),
                  allocation_contract=dict(max_uses_per_alu_per_configuration=1,
                                           multiplication_choices=['FpMul0', 'FpMul1', 'FpFma'],
                                           source='furiosa-opt-std/src/engine/vector/alu.rs',
                                           route_and_dependency_legality='additional constraints; allocation alone does not establish a legal schedule'),
                  reduction_contract=dict(
                      intra_slice=dict(call='vector_intra_slice_reduce::<Reduce, OutTime, OutPacket>(op)',
                                       input='Standalone Way4 stage; no group condition',
                                       output_axes='Chip/Cluster/Slice retained; reduce labelled factors from Time/Packet',
                                       broadcast=False, tag='last reduced tag, starting from zero',
                                       resource='ReduceAccTree'),
                      inter_slice=dict(call='vector_inter_slice_reduce::<OutSlice, OutTime>(op)',
                                       input='Way8; either VectorInitTensor or permitted IntraFirst stage',
                                       output_axes='Chip/Cluster/Packet retained; Slice/Time factors may reduce and broadcast',
                                       broadcast=True, tag='reset to zero',
                                       state='new VE state at inter-slice output'),
                      mapping_rule='Reduce input factors absent from destination; extra destination factors broadcast only when permitted',
                      optimizer_constraints=[
                          'Preserve the specified reduction tree for FP32 addition and multiplication unless a numerical relaxation is explicitly part of the contract',
                          'Saturating integer addition is not associative; reassociation changes values',
                          'Wrapping i32 addition is associative modulo 2^32; routing, tags and memory effects still constrain scheduling',
                          'Infinity identities and host min/max formulas alone establish no native NaN or signed-zero policy'],
                      reassociation_examples=[
                          dict(operation='i32 saturating add', inputs=[2147483647, 1, -1],
                               left_grouped=2147483646, right_grouped=2147483647),
                          dict(operation='f32 add, round-to-nearest ties-to-even', inputs=[16777216.0, 1.0, -16777216.0],
                               left_grouped=0.0, right_grouped=1.0)],
                      example_scope='Derived arithmetic examples; no new execution',
                      native_reduction_tree=None, hardware_mode_encoding=None),
                  unary_float_contract=dict(input_subnormals='signed zero', output_subnormals='signed zero',
                                            nan_bits='0x7fc00000', sine_cosine_max_absolute_input_bits='0x40c90fda'),
                  binary_argument_modes={'00': ['main', 'main'], '01': ['main', 'operand0'],
                                         '10': ['operand0', 'main'], '11': ['operand0', 'operand0']},
                  ternary_argument_modes={name: [{'0': 'main', '1': 'operand0', '2': 'operand1'}[c] for c in name]
                                          for name in ['012', '002', '102', '112', '020', '021', '120']},
                  operations=operations)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report['counts']))


if __name__ == '__main__':
    main()
