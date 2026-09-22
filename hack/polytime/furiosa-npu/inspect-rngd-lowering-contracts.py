#!/usr/bin/env python3
"""Index public configuration/validation functions without calling the compiler.

This is lexical source indexing, not a Rust evaluator. It preserves public
implementation versus private FFI boundaries and source locations for review.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path


def mask(text):
    pattern = r'/\*.*?\*/|//[^\n]*|r#".*?"#|"(?:\\.|[^"\\])*"'
    return re.sub(pattern, lambda m: ''.join('\n' if c == '\n' else ' ' for c in m[0]), text, flags=re.S)


def inspect(root):
    sources, functions, constants = [], [], []
    for package in ['furiosa-opt-lower', 'furiosa-opt-lower-types']:
        for path in sorted((root / package / 'src').rglob('*.rs')):
            raw = path.read_bytes()
            text = raw.decode()
            # Unit-test modules are outside this configuration API inventory.
            boundary = text.find('#[cfg(test)]')
            production = text if boundary < 0 else text[:boundary]
            masked = mask(production)
            relative = str(path.relative_to(root))
            sources.append(dict(path=relative, sha256=hashlib.sha256(raw).hexdigest()))
            for found in re.finditer(r'\bpub\s+fn\s+((?:config_|validate_|check_)\w+)\s*\(', masked):
                opening = masked.find('{', found.end())
                if opening < 0:
                    raise ValueError(f'Missing function body: {relative}:{found[1]}')
                depth, end = 1, opening + 1
                while end < len(masked) and depth:
                    depth += (masked[end] == '{') - (masked[end] == '}')
                    end += 1
                if depth:
                    raise ValueError(f'Unclosed function body: {relative}:{found[1]}')
                body = masked[opening:end]
                private = sorted(set(re.findall(r'\bsys::(\w+)\s*\(', body)))
                references = sorted(set(re.findall(r'\b(\w+(?:::\w+)+)', body)))
                functions.append(dict(
                    name=found[1], file=relative, line=text.count('\n', 0, found.start()) + 1,
                    end_line=text.count('\n', 0, end) + 1,
                    signature=' '.join(text[found.start():opening].split()),
                    function_sha256=hashlib.sha256(text[found.start():end].encode()).hexdigest(),
                    private_ffi_calls=private,
                    implementation_scope='private FFI wrapper' if private else 'public Rust body; transitive dependencies retain their own scope',
                    qualified_symbol_references=references,
                    error_symbol_references=[name for name in references if 'Error::' in name or 'Cause::' in name],
                    public_predicates=[' '.join(match[1].split()) for match in re.finditer(r'\bif\s+([^{}]+)\{', body)],
                    predicate_scope='Lexical conditions; includes nested branches and excludes conditions containing braces',
                ))
            for found in re.finditer(r'\bpub\s+const\s+(\w+)\s*:\s*([^=;]+)=\s*([^;]+);', masked):
                constants.append(dict(name=found[1], rust_type=found[2].strip(), expression=found[3].strip(),
                                      file=relative, line=text.count('\n', 0, found.start()) + 1))
    return dict(schema_version=1,
                scope='Every public config_/validate_/check_ function and public constant lexically declared in the two pinned lowering packages, before unit-test modules',
                source_revision='9b9cf0fdc78df00cdc430eae725a5ad9084a735e',
                source_files=sources, functions=functions, constants=constants,
                compiler_pipeline_invoked=False, test_execution=False,
                hardware_semantic_completion=False,
                counts=dict(source_files=len(sources), functions=len(functions), constants=len(constants),
                            private_ffi_wrappers=sum(bool(row['private_ffi_calls']) for row in functions)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = inspect(args.source)
    if not result['functions']:
        raise ValueError('No public configuration functions found')
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result['counts']))
