#!/usr/bin/env python3
"""One acceptance result for the complete RNGD backend requirement.

No component success is an overall pass. Missing model drivers, incomplete ISA
coverage, incomplete catalog discovery, or unmatched benchmark conditions fail
the same acceptance test. This entry point never substitutes CPU model execution
for native inference. CPU references run only after a native result exists.

This runner is prepared but has not passed the complete acceptance contract.
"""
import argparse
import datetime
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import shlex
import signal
import subprocess
import sys
import tarfile
import time
import unittest

REPO = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
# Several sessions build this workspace at once, so the run reads its
# executables from the target directory its own build wrote, which
# `CARGO_TARGET_DIR` names. A shared default directory hands the run whatever
# binary another build left behind.
TARGET = Path(os.environ.get('CARGO_TARGET_DIR', REPO / 'target'))
REFERENCES = REPO / 'contrib/polytime-machine-npu/tests/reference'

# Drivers that instantiate a guest on the accelerator through polytime. The
# gpt-oss-120b reproduction runs through one of these and nothing else.
POLYTIME_DRIVERS = ('wasm-direct run --machine rngd', 'wasm-direct gateway')
# Driver the dense example binary carries.
DIRECT_DRIVER = 'direct-rngd-qwen'
# The one model whose published number the polytime path owns.
POLYTIME_PERFORMANCE_MODEL = 'gpt-oss-120b'


def sha(path):
    with Path(path).open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def native_architectures(document):
    """Architecture names the native decoder covers.

    The set comes from the coverage document alone: its declared architecture
    list, widened by every architecture a model marked decoder-ready names. An
    empty result refuses every model instead of opening the gate.
    """
    names = {name for name in document.get('native_architectures') or () if name}
    for row in document.get('models') or ():
        if row.get('native_decoder_ready') and row.get('native_architecture'):
            names.add(row['native_architecture'])
    if not names:
        raise RuntimeError('Model coverage names no architecture the native decoder covers')
    return frozenset(names)


class CompleteRngdAcceptance(unittest.TestCase):
    """Exactly one test, with one indivisible final verdict."""

    def test_all_requirements(self):
        args = self.args
        report = {'started_at_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
                  'passed': False, 'cases': [], 'errors': [],
                  'deadline_utc': args.deadline.isoformat(),
                  'scope': 'All ISA/hardware requirements, VM, native computation, all catalog models, published model performance'}
        report['cumulative_test_invocations'] = args.test_invocation
        report['test_category'] = 'compute'
        source_paths = sorted((REPO / 'contrib/polytime-machine-npu/src').rglob('*.rs'))
        source_paths += sorted((REPO / 'contrib/polytime-machine-npu/examples').glob('*.rs'))
        source_paths += [Path(__file__).resolve(), HERE / 'validate-rngd-qwen.py',
                         HERE / 'validate-rngd-virtual-model.py', HERE / 'reference-python.py',
                         HERE / 'verify-rngd-neural-vm.py', HERE / 'verify-rngd-compute-vm.py']
        source_paths += [path for path in [REPO / 'Cargo.toml', REPO / 'Cargo.lock',
                          REPO / 'rust-toolchain.toml',
                          REPO / 'contrib/polytime-machine-npu/Cargo.toml'] if path.exists()]
        report['source_snapshot'] = {str(path.relative_to(REPO)): sha(path) for path in source_paths}
        args.output.mkdir(parents=True, exist_ok=True)
        source_archive = args.output / 'source-snapshot.tar.gz'
        with tarfile.open(source_archive, 'w:gz') as archive:
            for path in source_paths:
                archive.add(path, arcname=str(path.relative_to(REPO)), recursive=False)
        report['source_archive'] = {'path': str(source_archive), 'sha256': sha(source_archive)}
        report_path = args.output / 'acceptance.json'

        def save():
            report_path.write_text(json.dumps(report, indent=2) + '\n')

        def case(name, action):
            start = time.monotonic()
            row = {'name': name, 'passed': False}
            try:
                row['result'] = action()
                row['passed'] = True
            except Exception as error:
                row['error'] = str(error)
                report['errors'].append({'name': name, 'error': str(error)})
            row['elapsed_seconds'] = time.monotonic() - start
            report['cases'].append(row)
            save()
            return row

        def remaining():
            seconds = (args.deadline - datetime.datetime.now(datetime.timezone.utc)).total_seconds()
            if seconds <= 0:
                raise RuntimeError('User deadline reached; no further work may execute')
            return seconds

        def run(name, argv, limit=None):
            timeout = remaining()
            if limit is not None:
                timeout = min(timeout, limit)
            logfile = args.output / (name + '.log')
            with logfile.open('w') as log:
                process = subprocess.Popen([str(v) for v in argv], cwd=REPO, stdout=log,
                                           stderr=subprocess.STDOUT, start_new_session=True)
                try:
                    code = process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
                    raise RuntimeError(f'{name}: deadline/timeout; log={logfile}')
            if code:
                raise RuntimeError(f'{name}: exit={code}; log={logfile}')
            return {'log': str(logfile), 'sha256': sha(logfile)}

        def remote(name, argv, limit=900):
            # Bound the remote child too: killing the local SSH client alone
            # must not leave an accelerator job running past the deadline.
            seconds = max(1, int(min(remaining(), limit)))
            command = ['timeout', '--signal=TERM', '--kill-after=2', str(seconds), *map(str, argv)]
            return run(name, ['ssh', '-o', 'BatchMode=yes', args.host, shlex.join(command)], seconds + 3)

        def copy(name, paths):
            return run(name, ['scp', *map(str, paths), args.host + ':' + remote_dir + '/'], 120)

        catalog = json.loads(args.catalog.read_text())
        model_specs = json.loads(args.models.read_text())
        if args.synthetic_models:
            synthetic_specs = json.loads(args.synthetic_models.read_text())
            if any(entry.get('synthetic') is not True for entry in synthetic_specs):
                raise ValueError('Synthetic fixture manifest must mark every entry synthetic=true')
            model_specs.extend(synthetic_specs)
            report['synthetic_models'] = {
                'path': str(args.synthetic_models),
                'sha256': sha(args.synthetic_models),
                'names': [entry['name'] for entry in synthetic_specs],
            }
        required_models = list(dict.fromkeys(catalog['models']))
        if not required_models:
            report['errors'].append({'name': 'catalog', 'error': 'Empty required model universe'})
        if not catalog.get('all_pages_exhausted'):
            report['errors'].append({'name': 'catalog', 'error': 'Catalog pagination is not exhausted; all-model coverage cannot be established'})
        report['catalog'] = {'path': str(args.catalog), 'sha256': sha(args.catalog),
                             'models': required_models, 'observed_at_utc': catalog.get('observed_at_utc')}
        specs = {entry['name']: entry for entry in model_specs}
        if len(specs) != len(model_specs):
            report['errors'].append({'name': 'model-manifest', 'error': 'Duplicate model names'})
        for name in required_models:
            if name not in specs:
                report['errors'].append({'name': name, 'error': 'Missing end-to-end model implementation and fixture'})

        case('build', lambda: run('build', ['cargo', 'build', '--offline', '-p', 'polytime-machine-npu', '--all-features', '--example', 'rngd-qwen', '--example', 'rngd-virtual-model']))
        # The acceptance contract permits whole-model execution only.
        # Component suites, opcode probes and standalone extraction are excluded.

        remote_dir = '/tmp/polytime-acceptance-' + str(os.getpid()) + '-' + str(time.time_ns())
        case('remote-directory', lambda: remote('remote-directory', ['mkdir', '-m', '700', remote_dir], 30))
        binaries = ['rngd-qwen', 'rngd-virtual-model']
        case('upload', lambda: copy('upload', [TARGET / 'debug/examples' / name for name in binaries] + [HERE / 'validate-rngd-qwen.py', HERE / 'reference-python.py']))
        def spectral_model():
            artifacts = args.output / 'spectral-model'
            run('spectral-emit', [TARGET / 'debug/examples/rngd-virtual-model', '--emit', artifacts])
            simulated = run('spectral-vm', [args.numerical_python, HERE / 'validate-rngd-virtual-model.py', '--evaluate-artifacts', artifacts])
            oracle = json.loads(Path(simulated['log']).read_text())
            native_run = remote('spectral-native', [remote_dir + '/rngd-virtual-model', args.chip, args.bootloader, args.firmware])
            native = json.loads(Path(native_run['log']).read_text().splitlines()[-1])
            expected = oracle['expected']
            outputs = {'VM': oracle['vm_output'], 'RNGD': native['output']}
            errors = {}
            for environment, values in outputs.items():
                if len(values) != len(expected):
                    raise RuntimeError(f'{environment}: incomplete final model output')
                errors[environment] = max(abs(a-b) for a,b in zip(values, expected))
                if not all(math.isfinite(a) and abs(a-b) <= 2e-5*(1+abs(b)) for a,b in zip(values, expected)):
                    raise RuntimeError(f'{environment}: whole-model numerical mismatch')
            return {'vm': simulated, 'native': native_run, 'max_absolute_error': errors,
                    'scope': 'DPE projection, FFT/IFFT, nonlinear features, CSR head, SGD updates and final inference',
                    'outputs': outputs, 'expected': expected,
                    'whole_hardware_coverage': False}
        case('model:synthetic-spectral-training-inference', spectral_model)
        # The architectures the native decoder covers come from the pinned model
        # coverage document. Every other architecture fails explicitly instead of
        # being routed to Ollama CPU/GPU or vendor FXB.
        def decoder_architectures():
            document = json.loads(args.model_coverage.read_text())
            names = native_architectures(document)
            return {'path': str(args.model_coverage), 'sha256': sha(args.model_coverage),
                    'architectures': sorted(names),
                    'models_with_a_ready_decoder': document.get('models_with_a_ready_decoder'),
                    'models_awaiting_a_decoder': document.get('models_awaiting_a_decoder')}

        coverage_row = case('native-decoder-architectures', decoder_architectures)
        native_decoder_architectures = frozenset(
            coverage_row['result']['architectures'] if coverage_row['passed'] else ())
        report['model_coverage'] = coverage_row.get('result')
        model_receipts = {}
        report['model_attempts'] = {}
        for model_index, name in enumerate(dict.fromkeys([*required_models, *specs])):
            def model(name=name, model_index=model_index):
                spec = specs.get(name)
                if not spec:
                    raise RuntimeError('No native driver and checkpoint fixture')
                if spec.get('architecture') not in native_decoder_architectures or spec.get('checkpoint_format') != 'BF16 safetensors':
                    raise RuntimeError('Native architecture/checkpoint implementation missing')
                if spec.get('reference') != 'pinned-qwen3-0.6b' and not spec.get('remote_checkpoint_manifest'):
                    raise RuntimeError('Independent reference requires a pinned complete checkpoint manifest')
                driver = spec.get('driver', DIRECT_DRIVER)
                if driver not in (DIRECT_DRIVER, *POLYTIME_DRIVERS):
                    raise RuntimeError('Unknown reproduction driver: ' + str(driver))
                prefix = remote_dir + '/model-' + str(model_index)
                native = remote('model-' + str(model_index), [remote_dir + '/rngd-qwen', args.chip, args.bootloader, args.firmware, spec['remote_directory'], spec['input_token'], spec['generated_tokens'], prefix], 1800)
                receipts_dir = args.output / ('receipts-' + str(model_index))
                receipts_dir.mkdir()
                run('fetch-native-' + str(model_index),
                    ['scp', args.host + ':' + prefix + '.json', receipts_dir], 120)
                native_manifest = receipts_dir / (Path(prefix).name + '.json')
                report['model_attempts'][name] = {
                    'native': native, 'prefix': prefix,
                    'native_manifest': json.loads(native_manifest.read_text()),
                    'native_manifest_sha256': sha(native_manifest),
                    'reference_passed': False}
                save()
                reference_python = [args.remote_python]
                if args.reference_uv_cache:
                    reference_python.extend([remote_dir + '/reference-python.py', args.reference_uv_cache])
                reference = remote('reference-' + str(model_index), [*reference_python, remote_dir + '/validate-rngd-qwen.py', '--model', spec['remote_directory'], '--native-prefix', prefix, '--output', prefix + '-comparison.json', *(['--checkpoint-manifest', spec['remote_checkpoint_manifest']] if spec.get('remote_checkpoint_manifest') else [])], 300)
                run('fetch-receipts-' + str(model_index),
                    ['scp', args.host + ':' + prefix + '-comparison.json', receipts_dir], 120)
                comparison_manifest = receipts_dir / (Path(prefix).name + '-comparison.json')
                comparison = json.loads(comparison_manifest.read_text())
                if comparison.get('passed') is not True:
                    raise RuntimeError('Independent numerical comparison failed')
                receipt = {'native': native, 'reference': reference, 'prefix': prefix,
                           'synthetic': spec.get('synthetic', False),
                           'architecture': spec['architecture'],
                           'native_manifest': json.loads(native_manifest.read_text()),
                           'native_manifest_sha256': sha(native_manifest),
                           'comparison_manifest': str(comparison_manifest),
                           'comparison_manifest_sha256': sha(comparison_manifest),
                           'model_id': comparison['model'],
                           'checkpoint_sha256': comparison['model_sha256'],
                           'execution_conditions': {'cards': spec.get('cards', 1),
                                                    'batch_size': spec.get('batch_size', 1),
                                                    'precision': spec.get('precision', 'BF16'),
                                                    'driver': driver}}
                model_receipts[name] = receipt
                report['model_attempts'][name]['reference_passed'] = True
                return receipt
            case('model:' + name, model)

        # No discovered-so-far denominator may certify the complete hardware ISA.
        coverage = json.loads(args.coverage.read_text())
        contract = json.loads(args.instruction_contract.read_text())
        report['instruction_contract_sha256'] = sha(args.instruction_contract)
        case('complete-instruction-semantics', lambda: self.require_instruction_semantics(contract))
        case('all-hardware-functions', lambda: self.require_complete_coverage(coverage))
        case('published-model-performance', lambda: self.require_performance(args.performance, model_receipts))
        changed_sources = [name for name, digest in report['source_snapshot'].items()
                           if sha(REPO / name) != digest]
        if changed_sources:
            report['errors'].append({'name': 'source-snapshot',
                                     'error': 'Execution sources changed during the acceptance run',
                                     'paths': changed_sources})
        report['passed'] = not report['errors']
        report['finished_at_utc'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        save()
        self.assertTrue(report['passed'], f'Complete acceptance failed: {len(report["errors"])} errors; {report_path}')

    @staticmethod
    def require_instruction_semantics(contract):
        rows = contract['instructions']
        if sorted(row['opcode'] for row in rows) != list(range(128)):
            raise RuntimeError('Instruction contract must account for the complete seven-bit opcode space')
        pending = [row['opcode'] for row in rows if not row.get('semantic_completion')]
        if pending or not contract.get('semantic_table_complete'):
            raise RuntimeError(f'Instruction semantics require completion for opcodes: {pending}')
        if not contract.get('hardware_instruction_universe_established'):
            raise RuntimeError('Hardware command universe requires architecture evidence')
        return contract

    @staticmethod
    def require_complete_coverage(coverage):
        if not coverage.get('hardware_instruction_universe_established'):
            raise RuntimeError('Complete hardware ISA universe is not established')
        missing = [row['name'] for row in coverage['requirements'] if not all(row.get(key) for key in ('implementation', 'calling_convention', 'usage', 'expected_results', 'examples', 'native_verified', 'vm_verified'))]
        if missing:
            raise RuntimeError('Incomplete hardware requirements: ' + ', '.join(missing))
        return coverage

    @staticmethod
    def require_performance(path, receipts):
        """Every published target reaches its number under its own conditions."""
        if path is None:
            raise RuntimeError('No native same-model/same-conditions published performance comparison')
        result = json.loads(path.read_text())
        targets = result.get('targets')
        if not targets:
            raise RuntimeError('The published performance reference names no benchmark target')
        names = [target.get('model') for target in targets]
        if POLYTIME_PERFORMANCE_MODEL not in names:
            raise RuntimeError('The published performance reference must carry the ' + POLYTIME_PERFORMANCE_MODEL + ' target')
        observations = []
        unmet = []
        for target in targets:
            try:
                observations.append(CompleteRngdAcceptance.require_target(target, receipts))
            except Exception as error:
                unmet.append({'model': target.get('model'), 'error': str(error)})
        if unmet:
            raise RuntimeError('Published performance targets unmet: ' + json.dumps(unmet))
        return observations

    @staticmethod
    def require_target(target, receipts):
        """One published number, compared against one native receipt."""
        model = target.get('model')
        if model not in receipts:
            raise RuntimeError('Benchmark model did not pass native end-to-end execution in this run')
        receipt = receipts[model]
        if receipt.get('synthetic'):
            raise RuntimeError('Reduced synthetic workload has different conditions from a published full-model benchmark')
        native = receipt['native_manifest']
        measured_conditions = {
            **receipt['execution_conditions'],
            'model_id': receipt['model_id'],
            'prompt_tokens': native['prompt_tokens'],
            'generated_tokens': native['generated_tokens'],
        }
        expected_conditions = target['conditions']
        required = {'cards', 'batch_size', 'precision', 'model_id', 'prompt_tokens', 'generated_tokens'}
        if not required.issubset(expected_conditions):
            raise RuntimeError('Published conditions must specify exact model, precision, card/batch counts and token lengths')
        mismatches = {key: {'published': value, 'measured': measured_conditions.get(key)}
                      for key, value in expected_conditions.items() if measured_conditions.get(key) != value}
        if mismatches:
            raise RuntimeError('Published benchmark conditions differ: ' + json.dumps(mismatches))
        if not target.get('source_url') or not target.get('source_excerpt'):
            raise RuntimeError('Published benchmark requires its source URL and supporting excerpt')
        # The gpt-oss-120b reproduction is a polytime reproduction: its target
        # names the wasm-direct drivers, and its receipt names one of them.
        drivers = target.get('required_drivers')
        if model == POLYTIME_PERFORMANCE_MODEL and sorted(drivers or ()) != sorted(POLYTIME_DRIVERS):
            raise RuntimeError('The ' + model + ' target must require the polytime drivers: ' + json.dumps(list(POLYTIME_DRIVERS)))
        if drivers is not None and measured_conditions.get('driver') not in drivers:
            raise RuntimeError('Reproduction driver differs: ' + json.dumps(
                {'required': drivers, 'measured': measured_conditions.get('driver')}))
        generated = native['generated_tokens']
        elapsed = native['request_elapsed_ms']
        metric = target['metric']
        if metric in ('decode_tokens_per_second', 'time_per_output_token_ms'):
            generated -= 1
            elapsed -= native['token_elapsed_ms'][0]
        elif metric != 'request_tokens_per_second':
            raise RuntimeError('Unsupported benchmark metric')
        if generated <= 0 or elapsed <= 0:
            raise RuntimeError('Benchmark measurement requires positive token count and elapsed duration')
        observation = {'model': model, 'metric': metric, 'conditions': measured_conditions,
                       'source_url': target['source_url'],
                       'measurement_sha256': receipt['native_manifest_sha256'],
                       'numerical_comparison_sha256': receipt['comparison_manifest_sha256']}
        if metric == 'time_per_output_token_ms':
            measured = elapsed / generated
            published = float(target['published_time_per_output_token_ms'])
            if not math.isfinite(published) or published <= 0:
                raise RuntimeError('Invalid published time per output token')
            observation['measured_time_per_output_token_ms'] = measured
            observation['published_time_per_output_token_ms'] = published
            if measured > published:
                raise RuntimeError('Published latency target missed: ' + json.dumps(observation))
            return observation
        throughput = generated * 1000.0 / elapsed
        published = float(target['published_tokens_per_second'])
        ratio = 1.0
        if not math.isfinite(published) or published <= 0:
            raise RuntimeError('Invalid published throughput')
        observation['measured_tokens_per_second'] = throughput
        observation['published_tokens_per_second'] = published
        observation['minimum_ratio'] = ratio
        if throughput < published * ratio:
            raise RuntimeError('Published throughput target missed: ' + json.dumps(observation))
        return observation


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host', required=True)
    parser.add_argument('--chip', type=int, default=2)
    parser.add_argument('--bootloader', required=True)
    parser.add_argument('--firmware', required=True)
    parser.add_argument('--driver', type=Path, required=True)
    parser.add_argument('--kernel', type=Path, required=True)
    parser.add_argument('--numerical-python', type=Path, required=True)
    parser.add_argument('--remote-python', default='python3')
    parser.add_argument('--reference-uv-cache', help='Remote uv archive directory containing the pinned CPU-reference wheels')
    parser.add_argument('--catalog', type=Path, required=True)
    parser.add_argument('--models', type=Path, required=True)
    parser.add_argument('--synthetic-models', type=Path,
                        help='Additional deterministic whole-model fixtures; retains the full catalog and performance requirements')
    parser.add_argument('--coverage', type=Path, required=True)
    parser.add_argument('--model-coverage', type=Path,
                        default=REFERENCES / 'rngd-model-coverage.json',
                        help='Catalog-to-decoder mapping that names the architectures the native decoder covers')
    parser.add_argument('--instruction-contract', type=Path,
                        default=REPO / 'contrib/polytime-machine-npu/tests/reference/rngd-instruction-semantics.json')
    parser.add_argument('--test-counter', type=Path,
                        default=Path('/tmp/polytime-npu-test-counter.json'))
    parser.add_argument('--performance', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--deadline', required=True, help='Absolute ISO-8601 deadline including timezone')
    args = parser.parse_args()
    args.deadline = datetime.datetime.fromisoformat(args.deadline)
    if args.deadline.tzinfo is None:
        parser.error('deadline must include timezone')
    if datetime.datetime.now(datetime.timezone.utc) >= args.deadline:
        parser.error('User deadline reached')
    # Count one invocation before any work executes; exceptions and timeouts
    # remain part of this invocation. A completed or failed run is never erased.
    with args.test_counter.open('r+') as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        counter = json.load(stream)
        category = counter['categories']['compute']
        if category['test_invocations'] >= category.get('maximum_invocations', category['target']):
            parser.error('The authorized whole-test invocation budget is exhausted')
        category['test_invocations'] += 1
        counter['test_invocations'] += 1
        args.test_invocation = category['test_invocations']
        receipt = {
            'started_at_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'output': str(args.output.resolve()),
            'entrypoint': str(Path(__file__).resolve()),
            'category': 'compute',
        }
        category['runs'].append(receipt)
        counter['runs'].append(receipt)
        stream.seek(0)
        json.dump(counter, stream, indent=2)
        stream.write('\n')
        stream.truncate()
        stream.flush()
        os.fsync(stream.fileno())
    CompleteRngdAcceptance.args = args
    suite = unittest.TestSuite([CompleteRngdAcceptance('test_all_requirements')])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)


if __name__ == '__main__':
    main()
