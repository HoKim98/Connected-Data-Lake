#!/usr/bin/env python3
"""Extract the complete source-level control inventory from a driver tree.

Records definitions and references across all C/header files in one traversal.
Conditional definitions retain file/line identities. Expressions remain C
expressions; this inventory preserves configuration-dependent interpretation.
This is static source analysis and performs no hardware access or tests.
"""
import argparse
import ast
import hashlib
import json
import re
from pathlib import Path


def literal_integer(expression):
    """Resolve literal-only register expressions without executing source code."""
    def visit(node):
        if isinstance(node, ast.Constant) and type(node.value) is int:
            return node.value
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
            value = visit(node.operand)
            return value if isinstance(node.op, ast.UAdd) else -value
        if isinstance(node, ast.BinOp):
            left, right = visit(node.left), visit(node.right)
            if isinstance(node.op, ast.Add): return left + right
            if isinstance(node.op, ast.Sub): return left - right
            if isinstance(node.op, ast.Mult): return left * right
            if isinstance(node.op, ast.BitOr): return left | right
            if isinstance(node.op, ast.BitAnd): return left & right
            if isinstance(node.op, ast.LShift) and 0 <= right <= 64: return left << right
            if isinstance(node.op, ast.RShift) and 0 <= right <= 64: return left >> right
        raise ValueError('Expression requires C/preprocessor context')
    try:
        return visit(ast.parse(expression, mode='eval').body)
    except (SyntaxError, ValueError):
        return None


def mask_comments(text):
    return re.sub(r'/\*.*?\*/|//[^\n]*',
                  lambda m: ''.join('\n' if c == '\n' else ' ' for c in m[0]),
                  text, flags=re.S)


def mask_literals(text):
    return re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',
                  lambda m: ''.join('\n' if c == '\n' else ' ' for c in m[0]), text)


def closing(text, opening, left, right):
    depth = 1
    cursor = opening + 1
    while cursor < len(text) and depth:
        depth += (text[cursor] == left) - (text[cursor] == right)
        cursor += 1
    return cursor if depth == 0 else None


def functions(source, definitions):
    """Index whole function contracts and ordered call arguments statically.

    Call-like macro uses retain that classification; preprocessor alternatives
    remain distinct source locations, rather than pretending to select a build.
    """
    text = source['text']
    masked = mask_literals(text)
    levels = []
    depth = 0
    for character in masked:
        levels.append(depth)
        depth += (character == '{') - (character == '}')
    ignored = {'if', 'for', 'while', 'switch', 'sizeof', 'typeof', '__typeof__', '_Alignof'}
    result = []
    for match in re.finditer(r'\b([A-Za-z_]\w*)\s*\(', masked):
        if match[1] in ignored or levels[match.start()] != 0:
            continue
        line_start = masked.rfind('\n', 0, match.start()) + 1
        if masked[line_start:match.start()].lstrip().startswith('#'):
            continue
        end_args = closing(masked, match.end() - 1, '(', ')')
        if end_args is None:
            continue
        opening = end_args
        while opening < len(masked) and masked[opening].isspace():
            opening += 1
        if opening == len(masked) or masked[opening] != '{':
            continue
        end = closing(masked, opening, '{', '}')
        if end is None:
            continue
        body = masked[opening + 1:end - 1]
        calls = []
        for call in re.finditer(r'\b([A-Za-z_]\w*)\s*\(', body):
            if call[1] in ignored:
                continue
            start = opening + 1 + call.start()
            args_start = opening + call.end()
            args_end = closing(masked, args_start, '(', ')')
            if args_end is not None and args_end <= end:
                calls.append(dict(name=call[1], line=text.count('\n', 0, start) + 1,
                                  arguments=' '.join(text[args_start + 1:args_end - 1].split()),
                                  kind='macro' if call[1] in definitions else 'call-like expression'))
        identifiers = set(re.findall(r'\b[A-Za-z_]\w*\b', body))
        result.append(dict(name=match[1], file=source['path'],
                           line=text.count('\n', 0, match.start()) + 1,
                           end_line=text.count('\n', 0, end) + 1,
                           parameters=' '.join(text[match.end():end_args - 1].split()),
                           definition_references=sorted(identifiers & definitions),
                           switch_cases=[' '.join(value.split()) for value in re.findall(r'\bcase\s+([^:]+):', body)],
                           ordered_call_expressions=calls))
    return result


def inspect(root):
    sources = []
    definitions = []
    aggregate_types = []
    for path in sorted(root.rglob('*')):
        if path.suffix not in ('.c', '.h') or not path.is_file():
            continue
        raw = path.read_bytes()
        original = raw.decode('utf-8', errors='replace')
        text = mask_comments(original)
        relative = str(path.relative_to(root))
        sources.append(dict(path=relative, sha256=hashlib.sha256(raw).hexdigest(),
                            text=text))
        # Backslash continuations remain attached to one definition.
        for match in re.finditer(r'^\s*#\s*define[ \t]+(\w+)(\([^\n]*?\))?[ \t]*((?:[^\n]*\\\n)*[^\n]*)', text, re.M):
            definitions.append(dict(name=match[1], parameters=match[2],
                                    expression=match[3].replace('\\\n', ' ').strip(),
                                    kind='preprocessor', file=relative,
                                    line=text.count('\n', 0, match.start()) + 1))
        for match in re.finditer(r'^\s*([A-Z_]+_REG)\(\s*(\w+)\s*,\s*([^\n]*?)\s*\)', text, re.M):
            prefix = match[1][:-4]
            definitions.append(dict(name=prefix + '_' + match[2],
                                    expression=match[3], kind=match[1],
                                    file=relative,
                                    line=text.count('\n', 0, match.start()) + 1))
        for match in re.finditer(r'\b(struct|union|enum)(?:\s+(\w+))?\s*\{', text):
            depth = 1
            end = match.end()
            while end < len(text) and depth:
                depth += (text[end] == '{') - (text[end] == '}')
                end += 1
            if depth:
                raise ValueError(f'Unclosed aggregate at {relative}:{match.start()}')
            body = text[match.end():end - 1]
            declaration_end = text.find(';', end)
            suffix = text[end:declaration_end + 1] if declaration_end >= 0 else ''
            suffix = re.sub(r'__attribute__\s*\(\(.*?\)\)', '', suffix, flags=re.S)
            alias = re.fullmatch(r'\s*(\w+)\s*;', suffix)
            name = match[2] or (alias[1] if alias else None)
            bit_fields = []
            # Only flat, homogeneous uint32_t/uint64_t bitfield records receive
            # bit positions. Mixed types and nested layouts retain declarations.
            bit_pattern = r'\s*uint(32|64)_t\s+(\w+)\s*:\s*(\d+)\s*;'
            parts = list(re.finditer(bit_pattern, body))
            if parts and not re.sub(bit_pattern, '', body).strip() and len({p[1] for p in parts}) == 1:
                offset = 0
                for part in parts:
                    width = int(part[3])
                    bit_fields.append(dict(name=part[2], offset=offset, width=width))
                    offset += width
                if offset > int(parts[0][1]):
                    bit_fields = []
            aggregate_types.append(dict(kind=match[1], name=name,
                                        file=relative,
                                        source_start=match.start(), source_end=end,
                                        line=text.count('\n', 0, match.start()) + 1,
                                        bit_fields=bit_fields,
                                        declaration=' '.join(body.split())))
    bitfield_views = []
    for aggregate in aggregate_types:
        if not aggregate['bit_fields']:
            continue
        owners = [parent for parent in aggregate_types
                  if parent['name'] and parent['file'] == aggregate['file']
                  and parent['source_start'] <= aggregate['source_start']
                  and parent['source_end'] >= aggregate['source_end']]
        owner = min(owners, key=lambda parent: parent['source_end'] - parent['source_start']) if owners else None
        bitfield_views.append(dict(owner=owner['name'] if owner else None,
                                   file=aggregate['file'], line=aggregate['line'],
                                   fields=[dict(field, mask=((1 << field['width']) - 1) << field['offset'])
                                           for field in aggregate['bit_fields']],
                                   offset_scope='Bits within this homogeneous integer allocation unit; nested struct byte offset requires its containing layout'))
    plda_map = []
    for definition in definitions:
        if definition['kind'] != 'PLDA_REG':
            continue
        plda_map.append(dict(name=definition['name'], expression=definition['expression'],
                             value=literal_integer(definition['expression']),
                             file=definition['file'], line=definition['line'],
                             scope='Header enum member; includes register offsets and non-address constants'))
    names = {entry['name'] for entry in definitions}
    references = {name: [] for name in names}
    api_calls = []
    function_contracts = []
    api_pattern = re.compile(r'\b(?:pci_\w+|dma_\w+|[a-z_]*read[blqw]|[a-z_]*write[blqw]|ioremap\w*|iounmap|request_irq|free_irq)\s*\(')
    for source in sources:
        function_contracts.extend(functions(source, names))
        for number, line in enumerate(source['text'].splitlines(), 1):
            if re.match(r'\s*#\s*define\b', line):
                continue
            for name in set(re.findall(r'\b[A-Za-z_]\w*\b', line)) & names:
                references[name].append(dict(file=source['path'], line=number))
            for match in api_pattern.finditer(line):
                api_calls.append(dict(function=match[0].split('(')[0].strip(),
                                      file=source['path'], line=number))
    for source in sources:
        del source['text']
    return dict(schema_version=3,
                scope='All C/header definitions, aggregate declarations and control API references in the supplied driver tree',
                analysis_kind='static source inventory', hardware_execution=False,
                call_order='Lexical source order; branches, loops and indirect-call targets require their source context',
                semantic_completion=False, source_files=sources,
                definitions=definitions, aggregates=aggregate_types,
                named_bitfield_views=bitfield_views, plda_address_map=plda_map,
                function_contracts=function_contracts,
                definition_references=references, control_api_references=api_calls,
                counts=dict(files=len(sources), definitions=len(definitions),
                            aggregates=len(aggregate_types), control_api_references=len(api_calls),
                            bitfield_views=len(bitfield_views), plda_enum_members=len(plda_map),
                            functions=len(function_contracts),
                            ordered_call_expressions=sum(len(row['ordered_call_expressions']) for row in function_contracts)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = inspect(args.source)
    if not result['source_files']:
        raise ValueError('Driver source tree contains no C/header files')
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result['counts']))


if __name__ == '__main__':
    main()
