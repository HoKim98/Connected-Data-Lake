from pathlib import Path
import json
import shutil
import struct
import subprocess
import tarfile


def facts(*command):
    lines = subprocess.run(command, check=True, capture_output=True, text=True).stdout.splitlines()
    return dict(line.split(': ', 1) for line in lines if ': ' in line)


root = Path(__file__).resolve().parents[2]
output = root / 'examples/pico'
target = root / 'target'
guest = facts('rustc', '+polyasm-stage1-llvm', '-Zcodegen-backend=llvm', '-vV')
runtime = facts('rustc', '+nightly', '-vV')
cargo = subprocess.run(['cargo', '+polyasm-stage1-llvm', '--version'], check=True, capture_output=True, text=True).stdout.split()[1]
image = (root / 'target-llvm-guest/polyasm32-unknown-unknown/nostd/wasm_direct_example_pico_guest.poly').read_bytes()
magic, payload, memory, entry, functions, sources = struct.unpack_from('<4sIQIII', image)
position = 28
for _ in range(sources):
    language, reserved, path_length, content_length = struct.unpack_from('<BBHI', image, position)
    position += 8 + path_length + content_length
if sources:
    for _ in range(functions):
        name, parameters, result, reserved, registers, code, always, hints, locations, source, scopes, variables = struct.unpack_from('<HHBBH7I', image, position)
        position += 36 + name + parameters + registers + code * 16 + always * 16 + hints * 20 + locations * 16 + scopes * 4
        for _ in range(variables):
            name, projections, ranges, register, scope, local, reserved = struct.unpack_from('<HHHHIII', image, position)
            position += 20 + name + projections * 16 + ranges * 8
packed = struct.pack('<4sIQIII', magic, len(image) - position, memory, entry, functions, 0) + image[position:]
(output / 'pico-http.poly').write_bytes(packed)
shutil.copy2(target / 'armv7-unknown-linux-gnueabihf/production/wasm-direct', output / 'wasm-direct')
metadata = {
    'board': {'name': 'HongOU PI Pico', 'soc': 'HI3516CV610 · Cortex-A7 MP2', 'firmware': 'HongOUPI_PICO ROOTFS V1.2'},
    'guest': {
        'package': 'wasm-direct-example-pico-guest', 'package_release': '0.1.0', 'rustc': guest['release'],
        'compiler_host': guest['host'], 'toolchain': 'polyasm-stage1-llvm',
        'backend': 'LLVM', 'backend_release': guest['LLVM version'], 'target': 'polyasm32-unknown-unknown',
        'profile': 'nostd · optimized · panic=abort · debuginfo=0', 'standard_library': 'core + alloc · LLVM bitcode rlib',
        'cargo': cargo, 'flags': '-Zcodegen-backend=llvm -Cdebuginfo=0',
        'source': 'examples/pico/guest/src/lib.rs', 'artifact': 'pico-http.poly', 'bytes': len(packed)
    },
    'polyasm': {
        'magic': magic.decode(), 'pointer_bits': 32, 'work': 'env::serve', 'functions': functions,
        'memory_bytes': memory, 'address_budget_bytes': 33554432, 'stack_limit_bytes': 262144,
        'max_connections': 8
    },
    'runtime': {
        'name': 'wasm-direct', 'engine': 'Polytime', 'mode': 'interpreter',
        'rustc': runtime['release'], 'backend': 'LLVM', 'backend_release': runtime['LLVM version'],
        'target': 'armv7-unknown-linux-gnueabihf', 'linkage': 'static GNU libc · ARM EABI5',
        'bytes': (output / 'wasm-direct').stat().st_size
    },
    'edma': {
        'active': 'io-uring',
        'operations': 'io_uring: recv/send · open/statx · read/write · timeout; libc: 소켓 생성·설정·bind·listen · poll 기반 accept · close',
        'io_uring_status': 'ARM 32-bit ABI 생성 · SQ 64개 · 기본 ring 설정',
        'kernel_status': 'Linux 5.10 · 커널 기능 조회에 따른 호환 경로',
        'kernel_candidate': '5.10.221 · 제조사 HongOUPI_PICO_CV610 FIT',
        'kernel_upgrade_status': '보드용 FIT 확보 · 전용 NAND 설치 도구와 USB 부트 진입 구성 필요'
    },
    'launch': './launch.sh'
}
(output / 'assets/build.json').write_text(json.dumps(metadata, ensure_ascii=False, indent=2) + '\n')
with tarfile.open(output / 'pico-polyasm.tar', 'w') as archive:
    for name in ['wasm-direct', 'pico-http.poly', 'assets', 'launch.sh']:
        archive.add(output / name, arcname=name)
print(json.dumps({'guest_bytes': len(packed), 'runtime_bytes': metadata['runtime']['bytes'], 'functions': functions}))
