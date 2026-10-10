# polydoom

polydoom은 Doom2Rust 기반 Rust DOOM을 커스텀 rustc 타깃 `polyasm32-unknown-unknown`으로 빌드해
`.poly` 바이트코드로 만들고, wasm-direct(polytime) 런타임의 work `polydoom/play`로 실행한다.
게임 프레임은 guest의 X11 창으로 가거나, 링크 소켓으로 GPU 뷰어에 전달되고, 뷰어는 WGSL 셰이더로 팔레트를 펼쳐 화면과 PNG로 출력한다.
guest가 읽고 쓰는 파일(WAD, 저장, 녹화 데모, 최종 프레임)은 모두 wasm-direct-fs 저장소를 거친다.
guest는 장치 이름 0개의 평범한 Rust이고, 네 진입점 호출이 도는 장치는 런타임의 placement가 정한다(아래 "RNGD NPU 상태").

## 구성

| 경로          | 내용                                                                                                                                                                                                                                                                                                                                   |
|---------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `engine/`     | `polydoom-engine`: Doom2Rust `rust_doomgeneric` 엔진 (`no_std` + `alloc`, GPL-2.0, `LICENSE`, 출처는 `engine/README.md`)                                                                                                                                                                                                               |
| `pure/`       | `polydoom-pure`: 호스트 호출 0개인 공용 층 (mailbox, 링크 프로토콜, 인자, 인메모리 WAD 파일시스템, 엔진 플랫폼, 네 진입점 본문 `boot/tic/render/frame`, DOOM 키 코드, PNG 인코더). guest, `bench`, `viewer`가 함께 쓴다                                                                                                                |
| `guest/`      | `polydoom-guest`: cdylib → `polydoom_guest.poly`, 순수 진입점 `polydoom_boot/frame/tic/render(*mut Mailbox)`(본문은 `polydoom-pure`), work `polydoom/play`(X11 창 또는 링크 I/O ↔ mailbox), work `polydoom/bench`(W0–W2 시간 측정), X11 창 `guest/src/screen.rs`(X11 클라이언트는 `../wasm-direct-x11`), keysym 표 `guest/src/keys.rs` |
| `bench/`      | `polydoom-bench`: 같은 진입점 본문을 네이티브 포인터로 부르는 x86_64 실행 파일, native 기준선                                                                                                                                                                                                                                          |
| `viewer/`     | `polydoom-viewer`: x86_64 네이티브 뷰어 (wgpu Vulkan + winit), guest 실행, 키 주입, headless 렌더, PNG 저장                                                                                                                                                                                                                            |
| `play.sh`     | `ssh -Y` 직접 플레이: run 디렉터리와 사용자별 저장 디렉터리 준비 후 `wasm-direct run`으로 exec                                                                                                                                                                                                                                         |
| `polydoom.sh` | `build` / `play-build` / `runtime` / `cpu` / `play` / `play-stage` / `viewer` 명령                                                                                                                                                                                                                                                     |

이 디렉터리의 크레이트는 저장소 루트 cargo 워크스페이스의 멤버다 (루트 `Cargo.toml`의 `members`, `[workspace.dependencies]`, `[patch.crates-io]`, 루트 `Cargo.lock`).
각 `Cargo.toml`은 `crates/wasm-direct-core`의 패턴을 따른다: `[package]` 필드는 모두 `{ workspace = true }`, `[lints] workspace = true`, 의존성은 루트 `[workspace.dependencies]` 항목을 `{ workspace = true }`로 가져온다.
`engine/Cargo.toml`만 업스트림 라이선스 `license = "GPL-2.0-only"`를 직접 적는다. 할당은 `wasm-direct-core`의 `alloc` 기능이 맡는다.
각 크레이트의 상수는 그 크레이트의 `src/consts.rs` 한 곳에 있고, 진단 출력은 `wasm_direct_core::tracing` 이벤트로 간다(`wasm-direct-core/tracing` 기능을 켠 빌드에서 기록된다).
work의 결과(DOOM 콘솔, guest의 `polydoom-bench:` 결과 줄)는 stdout으로, 네이티브 도구의 결과 줄(`polydoom-bench`, 뷰어의 `snap`·요약 줄)은 info 이벤트로 간다.

guest는 하나다: `./polydoom.sh play-build`가 polyasm-stage1 툴체인(cranelift, `-Zbuild-std=core,alloc`)으로 빌드한
`/mnt/build/polydoom/target-play/polyasm32-unknown-unknown/release/polydoom_guest.poly`를 런타임 `wasm-direct-production`(play, `cpu`, `viewer`)이 읽는다.

## 직접 플레이 (ssh -Y, wasm-direct run)

게임 프로세스는 원격 호스트의 `wasm-direct run` 하나다. play.sh가 guest의 표준 입력으로 `-display $DISPLAY -xauth ${XAUTHORITY:-$HOME/.Xauthority}`를 넘기고, guest 안의 X11 클라이언트(`../wasm-direct-x11` 크레이트, guest 쪽 연결 `guest/src/screen.rs`)가 그 두 값으로
sshd의 X11 포워딩 포트(`localhost:10.0` = TCP 127.0.0.1:6010)에 MIT-MAGIC-COOKIE-1로 접속해 PC 화면에 `polydoom (wasm-direct run)` 창을 연다.
프레임은 변한 행만 320x200 픽스맵으로 가고 PC의 X 서버가 RENDER로 확대한다. 키는 keysym으로, 마우스는 DOOM 마우스 이벤트로 guest 입력 링에 들어간다.

PC 준비: Windows는 MobaXterm SSH 세션(X11-forwarding 켬) 또는 VcXsrv(XLaunch "Multiple windows") 뒤 `ssh -Y -C`, macOS는 XQuartz 실행 뒤 `ssh -Y -C`, Linux는 `ssh -Y -C`로 접속한다.

```sh
ssh -Y -C ubuntu@10.38.36.5 /mnt/build/polydoom/play.sh --warp 1 1                    # NPU 노드 (play-stage 사본)
ssh -Y -C h@10.38.36.88 ~/Library/Connected-Data-Lake/contrib/polydoom/play.sh        # 워크스테이션
ssh -Y -C -J h@10.38.36.88 ubuntu@10.38.36.5 /mnt/build/polydoom/play.sh --wad freedoom2 --warp 7
```

`play.sh [--wad doom1|freedoom1|freedoom2|<경로>] [--warp E M | --warp M] [--skill N] [--scale N] [--fps N] [--aspect] [--mouse] [-- DOOM 인자]`는
DISPLAY를 확인하고 `/tmp/polydoom-play-$USER/run.*`에 run 디렉터리를 만들고 조작표를 출력한 뒤
`wasm-direct-production run --namespace polydoom --name play polydoom_guest.poly`로 exec하며 인자 문자열을 표준 입력으로 넘긴다(eDMA는 기본값 io-uring). 기본값은 doom1, 640x400 창, 35 fps다.

저장: play.sh는 `-polydoom-store`로 사용자별 영구 wasm-direct-fs 저장소 `POLYDOOM_SAVES`(기본 `/mnt/build/polydoom/saves/$USER`, 워크스테이션과 노드 모두 같은 경로)를 넘긴다.
guest는 IWAD를 run 디렉터리에서 그 저장소로 한 번 들여오고, 부팅 전에 엔진의 저장 디렉터리 `.savegame/`(`guest/src/consts.rs` `SAVE_DIR`)의 `doomsav0.dsg`–`doomsav7.dsg`를 저장소에서 읽어 memfs에 올리며,
F2로 저장한 파일을 같은 이름으로 저장소에 쓴다. 그래서 한 세션의 F2 저장을 다른 세션의 F3 메뉴가 그대로 불러온다. play.sh는 `RUN/.savegame`을 같은 디렉터리로 이어, 그곳의 일반 파일 저장을 첫 읽기에서 저장소로 들여온다. 배너의 `saves` 줄이 저장소와 채운 슬롯 수를 알린다.

런타임은 machine-host AOT 레인 `wasm-direct-production`(워크스테이션 `/mnt/build/polydoom/bin/wasm-direct-production`, 노드 `/mnt/build/polydoom/wasm-direct-production`)이다. 실행마다 guest를 한 번 방출하고(약 3.5 s) 그 공유 객체를 돌린다.
play와 bench는 네 진입점을 평범한 함수 호출로 부르고, 각 호출이 도는 장치는 런타임의 placement가 정한다.
guest 크레이트의 호스트 빌드는 examples/*/guest와 같은 선택 기능을 켠다: `cargo check -p polydoom-guest --features unwind`(`no_std`, wasm-direct-core의 unwinder) 또는 `--features std`(링크된 `std`가 `panic_impl`과 할당기를 가짐). guest lib의 harness 대상은 0개다.

| 키            | 동작                                                                                               | 키               | 동작                 |
|---------------|----------------------------------------------------------------------------------------------------|------------------|----------------------|
| 화살표        | 이동, 회전                                                                                         | Ctrl / Space     | 발사 / 사용, 문 열기 |
| Shift / Alt   | 달리기 / 옆걸음                                                                                    | , .              | 왼쪽, 오른쪽 옆걸음  |
| 1-7 / Tab     | 무기 / 자동 지도                                                                                   | Esc, Enter, Y, N | 메뉴, 선택, 응답     |
| F2 F3 F10 F11 | 저장, 불러오기, 종료, 감마                                                                         | - =              | 화면 크기            |
| 마우스        | 왼쪽 발사, 오른쪽 옆걸음, 가운데 전진, 버튼을 누르고 끌어 회전 (`--mouse`: 포인터 이동만으로 회전) | F10 → Y, 창 닫기 | 게임 종료            |

`NODE=<ssh 호스트> ./polydoom.sh play-stage`가 play.sh, 런타임(`WASM_DIRECT`), guest(`PLAY_POLY`), doom1/freedoom1/freedoom2 WAD를 그 호스트의 `/mnt/build/polydoom`에 둔다.
F10 → Y, 창 닫기(창 관리자의 WM_DELETE_WINDOW 또는 창 파괴), X 서버 연결 종료, `-polydoom-tics N`은 모두 창·소켓·파일을 닫고 exit 0으로 끝난다.
IWAD 읽기가 실패한 run은 창을 열기 전에 error 이벤트 `polydoom: IWAD <이름> failed to load (...), the run ends`를 남기고 exit 101로 끝난다.
`-polydoom-link PATH`는 PATH에서 기다리는 표시 쪽(뷰어, watch)으로 프레임을 보내고, 창과 링크 0개로 도는 run은 마지막 프레임을 저장소 파일 `final.frame`에 남긴다.
RENDER를 갖춘 X 서버는 서버에서 확대하고, 그 밖의 X 서버는 CPU로 확대한 스트라이프를 받는다. 무입력 345 프레임(9.8 s) 스트림은 X 서버로 2,013,052 B(204,828 B/s), 서버에서 22,628 B이고 guest CPU는 1 %다.
창의 통계 이벤트(`polydoom-x11:`)가 쓰는 프로세스 CPU 시간은 구독자가 info 수준을 기록할 때만 `/proc/self/stat`에서 읽는다.

## 빌드

x86_64 도구(뷰어, `polydoom-bench`)와 런타임은 `/mnt/build/polydoom/target`에, guest는 `/mnt/build/polydoom/target-play`에 둔다.
모든 빌드는 저장소 루트에서 루트 워크스페이스의 `-p <크레이트>`로 돈다. `polydoom.sh`의 `cargo_release`가 같은 명령을 `--manifest-path <루트>/Cargo.toml`로 부른다.

```sh
# 저장소 루트에서. polydoom.sh의 릴리스 설정 (루트 [profile.release] 위에 얹는다)
R=(CARGO_PROFILE_RELEASE_PANIC=abort CARGO_PROFILE_RELEASE_OPT_LEVEL=3 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
   CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=false CARGO_PROFILE_RELEASE_DEBUG=false CARGO_PROFILE_RELEASE_STRIP=debuginfo)
# guest: polyasm32 .poly (cranelift 백엔드, polyasm-stage1 툴체인, core/alloc 재빌드) = polydoom.sh play-build
env "${R[@]}" CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS='-Zcodegen-backend=cranelift' \
    cargo +polyasm-stage1 build --release --target-dir /mnt/build/polydoom/target-play --lib -p polydoom-guest \
    --target polyasm32-unknown-unknown -Zbuild-std=core,alloc
# 뷰어 (기본 nightly) = polydoom.sh build 의 둘째 단계
env "${R[@]}" cargo build --release --target-dir /mnt/build/polydoom/target -p polydoom-viewer
# 런타임: machine-host AOT 레인 = polydoom.sh runtime (산출물을 bin/wasm-direct-production 으로 복사)
cargo build --profile production --target-dir /mnt/build/polydoom/target -p wasm-direct --no-default-features \
    --features dylib-polytime,machine-targets,runtime-interpreter,runtime-jit
```

polyasm-stage1 툴체인은 `3rd/rust/build/x86_64-unknown-linux-gnu/lane-cranelift`(Cranelift 레인)이다. sysroot를 다시 채우는 명령:

```sh
cd 3rd/rust
python3 x.py build --config ../../../bootstrap.toml --stage 1 library --target x86_64-unknown-linux-gnu
```

guest의 할당기는 `wasm-direct-core`의 `alloc` 기능 하나다: `__rust_alloc`, `__rust_dealloc`, `__rust_realloc`, `__rust_alloc_zeroed`가 한 벌 있고,
모두 `wasm_direct_core`가 인스턴스화한 dlmalloc으로 이어지며, `.poly` 기호 표의 전역 할당기 static은 `wasm_direct_core::alloc::GLOBAL_ALLOC` 하나다.

## 실행: CPU (wasm-direct 단독)

```sh
mkdir -p RUN && cd RUN
ln -s /mnt/build/polydoom/wad/doom1.wad doom1.wad
/mnt/build/polydoom/bin/wasm-direct-production run \
    --namespace polydoom --name play /mnt/build/polydoom/target-play/polyasm32-unknown-unknown/release/polydoom_guest.poly \
    <<<"-iwad doom1.wad -warp 1 1 -polydoom-tics 350"
/mnt/build/polydoom/target/release/polydoom-viewer snap --store . final.frame last.png
```

`./polydoom.sh cpu -warp 1 1 -polydoom-tics 70`이 같은 순서를 실행하고, 틱 한도에서 info 이벤트
`polydoom: tic limit at gametic 70, 107 frames, 34.98 frames/s, ...`를 남긴 뒤 exit 0으로 끝난다.

guest의 파일은 모두 wasm-direct-fs 저장소(`-polydoom-store DIR`, 기본 run 디렉터리)를 거친다. 저장소가 처음 읽는 이름은 run 디렉터리의 같은 이름에서 먼저 들여온다.
오래 쓰는 소켓(링크, watch의 수신 소켓, X11 소켓)은 `into_raw_fd()`로 원시 디스크립터로 들고, 성공·오류 모든 경로에서 닫은 뒤 결과를 돌려준다.

## 실행: GPU 뷰어

```sh
V=/mnt/build/polydoom/target/release/polydoom-viewer
# headless (로컬은 lavapipe)
$V play --wasm-direct /mnt/build/polydoom/bin/wasm-direct-production \
    --poly /mnt/build/polydoom/target-play/polyasm32-unknown-unknown/release/polydoom_guest.poly \
    --iwad /mnt/build/polydoom/wad/doom1.wad --args '-warp 1 1 -polydoom-tics 330' \
    --headless --scale 2 --shot-dir /mnt/build/polydoom/shots/warp --shot-every 30 \
    --inject '30:up:down,100:up:up,105:fire:down,110:fire:up,115:right:down,135:right:up'
# 창 모드 (디스플레이 서버가 필요하면 xvfb-run -a 로 감싼다)
xvfb-run -a $V play ... --scale 2 --aspect
```

- `--args`는 `-iwad <이름>` 뒤에 붙는 DOOM 인자다 (`-warp E M`, `-timedemo demo1`, `-skill N`, `-polydoom-tics N`).
- `--frames N`은 seq N에서 뷰어를 멈추고 guest를 종료한다. `--inject`는 `틱:키:down|up` 목록이다.
- `--present auto|surface`: `auto`는 원격 DISPLAY(`ssh -Y`의 `localhost:10.0`)에서 guest 자체 X11 창(play.sh)을 안내하고, 로컬 디스플레이에서 winit 창의 wgpu 표면으로 그린다. `surface`는 언제나 wgpu 표면으로 그린다.
- 창 모드에서 화살표, Ctrl(발사), Space(사용), Shift(달리기), Esc, Enter, 문자와 숫자 키를 guest로 보낸다. 키 코드는 `polydoom_pure::keys`가 guest와 함께 쓰는 값이다.
- `snap`과 `play`의 요약 줄은 info 이벤트로 간다. `play --store DIR`은 guest 파일의 저장소(기본 run 디렉터리)이고, `snap --store DIR`은 그 저장소의 프레임 파일을 읽는다.
- 로컬 lavapipe는 `VK_ICD_FILENAMES=/usr/share/vulkan/icd.d/lvp_icd.json`으로 고른다.

| 실행                                     | 결과                                                  |
|------------------------------------------|-------------------------------------------------------|
| 로컬 headless lavapipe, 타이틀/데모 루프 | 700 프레임, 타이틀 → demo1 장면, 게임 진행 35 fps     |
| 로컬 headless, `-warp 1 1` + 입력 18건   | guest 35.00 frames/s, 전진·발사(탄약 50→48)·회전 반영 |
| 로컬 headless, freedoom1.wad             | Freedoom Phase 1 타이틀과 데모 장면                   |
| 로컬 창 모드 (Xvfb, 4:3, sRGB 표면)      | freedoom1 E1M1, 입력 반영, 35.00 frames/s             |

## 성능 비교 (native / polyasm)

작업: W1 `-warp 1 1 -skill 3` 무입력 2100 tic, W2 `-timedemo demo1` 5024 tic. guest의 work `polydoom/bench`와 네이티브 `polydoom-bench`가 같은 진입점 본문을 같은 순서로 부른다.
타이머는 host I/O를 뺀 tic 루프만 감싸고, eDMA는 기본값 io-uring이다. 결과 줄(`polydoom-bench: w0 ...`, `polydoom-bench: w1|w2 ...`)은 stdout으로, 최종 프레임은 저장소 파일 `w1-final.frame`·`w2-final.frame`으로 간다.
값은 ms/tic 중앙값 [최소–최대]이고, native 대비 배수는 같은 측정 묶음의 native 최소값(W1 0.1222, W2 0.1574; JIT는 0.1227, 0.1572)과의 비다.
native 레인의 기록은 `benchmarks/bench-llvmaot-recheck-*/`에, 그 밖의 레인의 원자료는 `/mnt/build/polydoom/scratch/bench/`에 있다.

| 변형                                                 | W1 ms/tic              | W2 ms/tic              | native 대비 배수 W1 / W2 | 부트 ms              | DOOM W2 줄                        | 방출                        |
|------------------------------------------------------|------------------------|------------------------|--------------------------|----------------------|-----------------------------------|-----------------------------|
| native executable (x86_64 `polydoom-bench`)          | 0.1627 [0.1222–0.2300] | 0.1627 [0.1593–0.3038] | 1 / 1                    | 4.10 [3.63–10.26]    | 2586.9 fps 3회, 2549.4, 1891.5    | —                           |
| polyasm, machine-host AOT (`wasm-direct-production`) | 0.8057 [0.8042–0.8170] | 1.2963 [1.2764–1.3063] | 6.59 / 8.24              | 32.87 [17.59–166.75] | 264–269 realtics, 653.9–666.3 fps | 실행마다 3.46 s             |
| wasm32 (Rust→wasm32 `.cwasm`, Wasmtime)              | 0.1996 [0.1994–0.1997] | 0.2548 [0.2545–0.2568] | 1.63 / 1.62              | 5.49 [5.33–5.71]     | 84–85 realtics, 2069.5–2094.2 fps | `build --emit cwasm` 2.73 s |
| polytime polyasm (JIT)                               | 229.76 [228.25–236.15] | 319.31 [317.82–320.49] | 1872 / 2031              | 3660 [3615–3756]     | 56186 realtics, 3.13 fps          | —                           |

- native executable: nightly rustc 09ee43b2d(LLVM 22.1.8)로 빌드한 `polydoom-bench`가 기준선이다.
- machine-host AOT: 같은 guest를 실행마다 3.46 s에 방출하고, 프로세스 전체는 W1 5.45 s, W2 10.23 s다. resident bank의 `lands()`(`polytime-machine-host`)가 착지마다 `Home::Register` 좌석을 새 값으로 두므로 demo1이 끝까지 native와 같은 최종 프레임을 낸다.
- wasm32: `cargo +nightly build --release --lib -p polydoom-guest --target wasm32-unknown-unknown`(`+simd128`) → `wasm-direct build --emit cwasm` → `wasm-direct run`(Wasmtime을 담은 빌드). 최대 메모리 36.9 MB이고, 프로세스 전체는 W1 0.43 s, W2 1.29 s다.
- JIT: 물리 코어 10개에서 동시에 10회 돈 값이다(부하 1.7 → 약 12). `--polytime-interpreter`를 붙여도 231.3 ms/tic으로 같은 속도다.
- 부트는 선형 메모리 첫 접근의 페이지 폴트를 품고, 여유 메모리와 스왑 상태에 따라 흔들린다. 레인별 최소값이 계산 시간이다.
- DOOM의 realtics는 루프 앞 화면 전환 약 39 tic을 함께 세므로 W2 배수는 벽시계 tics/s로 계산한다.

## RNGD NPU 상태

DOOM은 CPU 위에서 돈다. 네 진입점 호출은 모두 CPU 본문으로 돌고, RNGD 카드에 DOOM을 올리는 경로는 아래 다섯 항목으로 선다.

- 경로: 네 진입점은 간접 호출(`Box<dyn DoomPlatform>`, `DOOM_LOOP_INTERFACE.run_tic`), 쓰기 가능한 static, 함수 주소를 품고 mailbox 포인터 하나를 레지스터로 받는다. 그래서 런타임의 오프로드 발견(`crates/wasm-direct-dylib-polytime/src/offload/discover.rs`)은 이 진입점을 linear 클래스로 분류한다([LINEAR_OFFLOAD.md](../polytime-machine-npu/docs/furiosa/rngd/LINEAR_OFFLOAD.md)). linear 클래스는 콜리 클로저 전체를 AArch64 text로 내려(`polytime_machine_npu::compiler::linear`) RNGD PE 코어에서 guest linear block 위에 실행하고(`crates/wasm-direct-dylib-polytime/src/offload/linear.rs`), 콜리마다 첫 장치 호출을 PolyASM 인터프리터 결과와 byte 단위로 견주어 승인한다. 런타임, 컴파일러, 드라이버의 DOOM 전용 코드는 0줄이다.
- 기록: `benchmarks/doom-npu-*/`는 실제 카드 1장의 VFIO VM에서 `polydoom_boot`과 `polydoom_frame`이 승인되어 카드에서 돈 실행을 담는다(W1 15.9 ms/frame, W2 20.6 ms/frame, 최종 프레임 본문이 native와 같음). 그 기록의 런타임 레인(`polytime-llvm-aot`)과 VM 스크립트(`npu-vm.sh`, `play-npu.sh`)는 저장소 밖에 있다.
- DOOM의 NPU 실행에 드는 일:
  1. 발견: `offload/discover.rs`는 linear 클래스를 배치 힌트가 이름 지은 루트에 연다. guest는 힌트 0개의 평범한 Rust이므로, linear 클래스 루트를 warm-up 프로필과 정적 작업량으로 고르는 발견 규칙이 DOOM 콜리를 장치 배치에 올린다.
  2. 레인: `crates/wasm-direct-dylib-polytime/src/lane.rs`의 `emit`이 `linear = false`로 오프로드 모듈을 연다. linear 호출 규약(인자 레지스터 전체를 넘기는 호출)을 가진 레인이 machine-host 레인에 서면 DOOM 콜리가 장치 배치에 오른다.
  3. 장치 명령: linear 클래스는 DOOM 클로저를 PE의 AArch64 코어에서 스칼라 코드로 돌린다. NPU가 가속하는 기능은 NPU 명령(DPE·vector·tensor 유닛의 TUC EXEC, DMA_W)으로 간다는 규칙에 맞추려면, polytime이 렌더러의 컬럼·스팬 그리기 같은 패턴을 찾아 장치 명령으로 내리는 하강이 필요하다.
  4. 실행 도구: 노드의 모든 측정은 `examples/furiosa-npu-driver-rngd` 러너의 `experiment` 하나로 돈다. 그 `experiment`가 `wasm-direct run`의 `.poly` work(링크 소켓, `-polydoom-watch` 창)를 카드 위에서 돌리는 모드를 갖추면 DOOM 측정이 그 러너로 돈다.
  5. 하드웨어: 노드의 모든 NPU 카드가 쓰임새에 열려 있고, 카드 선택은 polylogy 가용성이, 한 실행이 받을 카드는 러너의 `--available`이 정한다.
- 실행 경로: polydoom의 크레이트와 스크립트는 CPU 경로와 실제 카드 경로만 쓴다. 승인의 기준 결과는 PolyASM 인터프리터가 낸다.

## 프로토콜 요약

정수는 모두 little-endian이다. run 디렉터리 `RUN`이 guest의 작업 디렉터리다.

- 표준 입력: 공백으로 나눈 DOOM 인자. 빈 입력이면 guest는 `-iwad doom1.wad`로 시작한다. `-polydoom-tics N`과 `-polydoom-split`(프레임마다 `polydoom_tic` + `polydoom_render` 호출)은 guest가 직접 소비한다.
  guest 선택지(`guest/src/screen.rs` `Options`): `-display HOST:N`(X11 창의 유일한 디스플레이 출처), `-xauth PATH`(MIT-MAGIC-COOKIE-1을 읽는 Xauthority 파일), `-polydoom-scale N`(1–8, 기본 2), `-polydoom-aspect`, `-polydoom-fps N`(1–1000, 기본 35), `-polydoom-mouse`, `-polydoom-link PATH`, `-polydoom-watch PATH`, `-polydoom-store DIR`(기본 `.`).
- 링크(`polydoom_pure::protocol`): 표시 쪽(뷰어, `-polydoom-watch` run)이 unix 도메인 소켓 PATH에서 기다리고, 게임이 `-polydoom-link PATH`로 접속한다.
  게임은 루프 한 걸음마다 메시지 하나를 보낸다: `u32` 길이(0 또는 65032), 이어서 그 길이의 프레임 이미지: 0 `u32 seq`, 4 `u32 gametic`, 8 팔레트 256 x RGBA8, 1032 팔레트 인덱스 320x200 (행 우선).
  표시 쪽은 메시지마다 곧바로 답한다: `u32` 워드 수, 이어서 `u16` 입력 이벤트. 게임은 답의 이벤트를 mailbox 입력 링에 붙이고 자체 `read_count`로 소비한다.
  키 이벤트는 하위 8비트 DOOM 키 코드, 비트 15(`INPUT_RELEASE` 0x8000) = 뗌이다. 마우스 이벤트는 비트 14(`INPUT_MOUSE` 0x4000)를 켜고, 비트 10–12에 버튼(왼쪽, 오른쪽, 가운데), 비트 13에 축(0 x, 1 y), 비트 0–9에 부호 있는 이동량을 담는다.
  run이 끝나면 게임이 소켓을 닫고, 표시 쪽은 스트림 끝에서 마지막 프레임을 둔 채 닫는다.
- 키 코드(`polydoom_pure::keys`): →0xae ←0xac ↑0xad ↓0xaf, Enter 13, Esc 27, 발사 0xa3, 사용 0xa2, RShift 0xb6, Tab 9, 문자·숫자는 ASCII 소문자.
- guest는 종료 확인(`y`), `-polydoom-tics N`, timedemo 끝에서 work를 정상 종료한다.
- 저장소 파일: IWAD·PWAD·데모 파일(첫 읽기에서 run 디렉터리의 같은 이름으로부터 들여옴), `.savegame/doomsav0.dsg`–`doomsav7.dsg`(엔진이 쓴 저장), 창과 링크 0개로 도는 run의 `final.frame`, work `polydoom/bench`의 `w1-final.frame`·`w2-final.frame`.

## Mailbox 배치 (guest ↔ 백엔드)

`pure/src/mailbox.rs`(`polydoom_pure::mailbox`)의 `#[repr(C, align(64))] Mailbox`(69696 B = 64 x 1089)가 CPU work, 네이티브 bench, 오프로드된 진입점 호출이 공유하는 유일한 경계다. guest, `polydoom-bench`, 뷰어가 모두 이 모듈과 `polydoom_pure::protocol`에서 오프셋과 크기를 가져온다.
모든 필드는 little-endian, 자연 정렬이고 오프셋 상수 `OFF_*`, 크기 `MAILBOX_BYTES`를 함께 둔다(정의는 `pure/src/consts.rs`).

| 오프셋                 | 필드                                                                                                     | 쓰는 쪽                       |
|------------------------|----------------------------------------------------------------------------------------------------------|-------------------------------|
| 0 / 4                  | `magic` = 0x4d44_4f50 (`PODM`) / `layout` = 1                                                            | 백엔드                        |
| 8 / 12                 | `state`(GameState 포인터, 부팅 전 0) / `status`(0 진행, 1 종료 확인, 2 틱 한도·timedemo 끝, 3 부팅 실패) | guest                         |
| 16 / 20 / 24           | `clock_ms`(단조 증가 벽시계) / `tic_limit`(0 = 한도 해제) / `gametic`                                    | 백엔드 / 백엔드·guest / guest |
| 28 / 32                | `wad_ptr` / `wad_len`: 선형 메모리의 IWAD 바이트                                                         | 백엔드                        |
| 36 / 40                | `args_ptr` / `args_len`: UTF-8 DOOM 인자                                                                 | 백엔드                        |
| 44 / 48 / 560          | `input_write` / `input_ring[u16; 256]` / `input_read`                                                    | 백엔드 / 백엔드 / guest       |
| 564 / 568 / 572 / 1596 | `frame_seq` / `frame_tic` / `frame_palette[1024]` RGBA8 / `frame_pixels[64000]`                          | guest                         |
| 65596 / 65600          | `console_len` / `console[4096]` (백엔드가 비우고 0으로 되돌림)                                           | guest                         |

바이트 `[564, 65596)`은 링크 메시지의 프레임 이미지와 같은 배치다.

순수 진입점 (호스트 호출 0회, async 0개, 모두 `pub extern "C" fn(*mut Mailbox) -> i32`, 본문은 `polydoom_pure::{boot, tic, render, frame}`이고 네이티브 `polydoom-bench`가 같은 본문을 네이티브 포인터로 부른다):

- `polydoom_boot`: IWAD를 `wad_ptr`/`wad_len` 제자리에서 서비스하는 memfs, 인자 파싱, `init_game_state` + `doomgeneric_create`, `state` 기록. 성공 시 0.
- `polydoom_frame` = `polydoom_tic` 후 `polydoom_render`. 반환값은 `status`.
- `polydoom_tic`: 가상 시계를 `clock_ms`에 맞추고 `doomgeneric_tic`을 돌린 뒤 엔진의 종료 요청을 판정한다. 엔진의 `check_demo_status`가 timedemo 끝에서 `timed ...` 줄을 쓰고 `GGameState::timedemo_finished`를 세우면 2, 그 밖의 종료(종료 확인, `-playdemo` 끝, 녹화 데모 저장)는 1이다.
- `polydoom_render`: `doomgeneric_render`, 그린 프레임을 `frame_tic` → `frame_seq + 1` 순서로 게시, `gametic >= tic_limit`이면 `status = 2`.

CPU work는 네 진입점을 모두 평범한 함수 호출로 부른다.
CPU work는 부팅 전에 저장소의 PWAD, 데모 파일, `.savegame/doomsav*.dsg`를 `memfs::stage`로 올리고, 엔진이 쓴 파일(저장, 녹화 데모)을 프레임마다 저장소에 쓰며, mailbox 콘솔의 DOOM 출력을 stdout으로 옮긴다.

## 라이선스와 출처

엔진의 출처는 Doom2Rust(`rust-doomgeneric`, GPL-2.0)이고, Doom2Rust는 id Software linuxdoom, Chocolate Doom, doomgeneric의 코드를 Rust로 옮긴 결과물이다.
`engine/LICENSE`에 GPL-2.0 전문을, `engine/README.md`에 출처와 로컬 변경 목록을 둔다. polydoom 전체가 GPL-2.0-only로 배포된다.
DOOM 로고와 WAD 데이터는 각 WAD 배포 조건을 따른다 (doom1.wad 1.9, Freedoom 0.13.0 BSD).
