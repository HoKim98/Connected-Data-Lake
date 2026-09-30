# polydoom

polydoom은 Doom2Rust 기반 Rust DOOM을 커스텀 rustc 타깃 `polyasm32-unknown-unknown`으로 빌드해
`.poly` 바이트코드로 만들고, wasm-direct(polytime) 런타임의 work `polydoom/play`로 실행한다.
게임 프레임은 run 디렉터리의 파일 프로토콜로 GPU 뷰어에 전달되고, 뷰어는 WGSL 셰이더로 팔레트를 펼쳐 화면과 PNG로 출력한다.
다음 단계에서 프레임 커널을 Furiosa RNGD NPU로 옮긴다.

## 구성

| 경로 | 내용 |
|---|---|
| `engine/` | `polydoom-engine`: Doom2Rust `rust_doomgeneric` 엔진 (`no_std` + `alloc`, GPL-2.0, `LICENSE`, 출처는 `engine/README.md`) |
| `guest/` | `polydoom-guest`: cdylib → `polydoom_guest.poly`, 순수 진입점 `polydoom_boot/frame/tic/render(*mut Mailbox)`, work `polydoom/play`(X11 창 또는 파일 I/O ↔ mailbox), X11 클라이언트 `guest/src/x11/`, 인메모리 WAD 파일시스템 |
| `viewer/` | `polydoom-viewer`: x86_64 네이티브 뷰어 (wgpu Vulkan + winit), guest 실행, 키 주입, headless 렌더, PNG 저장 |
| `play.sh` | `ssh -Y` 직접 플레이: run 디렉터리 준비 후 `wasm-direct run`으로 exec, `--npu emulate\|device`는 `play-npu.sh`로 이어진다 |
| `play-npu.sh` | play.sh가 읽어 들이는 NPU 경로: 백그라운드 `polydoom-rngd`(에뮬레이트 PE) 또는 `run-polydoom-rngd-vm.sh serve`(실제 카드) + 전경 watch 창 |
| `polydoom.sh` | `build` / `lean` / `play-build` / `cpu` / `play` / `play-stage` / `viewer` / `node` 편의 명령 |

이 디렉터리는 독립 cargo 워크스페이스다 (`[workspace]`, 저장소 `3rd/contrib` 패치 블록, 자체 `Cargo.lock`).

## 직접 플레이 (ssh -Y, wasm-direct run)

게임 프로세스는 원격 호스트의 `wasm-direct run` 하나다. guest 안의 X11 클라이언트(`guest/src/x11/`)가 `/proc/self/environ`에서 `DISPLAY`와 `XAUTHORITY`를 읽고,
sshd의 X11 포워딩 포트(`localhost:10.0` = TCP 127.0.0.1:6010)에 MIT-MAGIC-COOKIE-1로 접속해 PC 화면에 `polydoom (wasm-direct run)` 창을 연다.
프레임은 변한 행만 320x200 픽스맵으로 가고 PC의 X 서버가 RENDER로 확대한다. 키는 keysym으로, 마우스는 DOOM 마우스 이벤트로 guest 입력 링에 들어간다.

PC 준비: Windows는 MobaXterm SSH 세션(X11-forwarding 켬) 또는 VcXsrv(XLaunch "Multiple windows") 뒤 `ssh -Y -C`, macOS는 XQuartz 실행 뒤 `ssh -Y -C`, Linux는 `ssh -Y -C`로 접속한다.
```sh
ssh -Y -C ubuntu@10.38.36.5 /mnt/build/polydoom/play.sh --warp 1 1                    # NPU 노드
ssh -Y -C h@10.38.36.88 ~/Library/Connected-Data-Lake/contrib/polydoom/play.sh        # 워크스테이션
ssh -Y -C -J h@10.38.36.88 ubuntu@10.38.36.5 /mnt/build/polydoom/play.sh --wad freedoom2 --warp 7
```

`play.sh [--wad doom1|freedoom1|freedoom2|<경로>] [--warp E M | --warp M] [--skill N] [--scale N] [--fps N] [--aspect] [--mouse] [-- DOOM 인자]`는
DISPLAY를 확인하고 `/tmp/polydoom-play-$USER/run.*`에 run 디렉터리와 `polydoom.args`를 만들고 조작표를 출력한 뒤
`POLYTIME_EMITTER=llvm wasm-direct-llvm run --namespace polydoom --name play polydoom_guest.poly`로 exec한다(eDMA는 기본값 io-uring). 기본값은 doom1, 640x400 창, 35 fps다.
`--npu emulate|device`를 더하면 같은 옵션으로 DOOM을 RNGD PE에서 돌린다(아래 "NPU로 플레이").

런타임은 LLVM AOT 레인 `wasm-direct-llvm`(워크스테이션 `/mnt/build/polydoom/bin/wasm-direct-llvm`, 노드 `/mnt/build/polydoom/wasm-direct-llvm`)이고 play.sh가 `POLYTIME_EMITTER=llvm`과 `POLYTIME_LLVM_AOT_CACHE`(호스트의 `llvmaot-cache`)를 export한다.
guest는 `./polydoom.sh play-build`가 polyasm-stage1-current(cranelift, `-Zbuild-std=core,alloc`)로 이 소스 그대로 빌드한 `polydoom_guest.poly`(워크스테이션 `/mnt/build/polydoom/target-play/polyasm32-unknown-unknown/release/`, 노드 `/mnt/build/polydoom/`)다. NPU 표시 호출은 `guest/src/lib.rs`의 `#[inline(never)]` 도우미 `boot_marked`, `frame_marked`, `tic_marked`, `render_marked`에 있고, 각 도우미 본문은 `marker::<Accelerator, arch::Npu, _>(entry)(mailbox)` 한 줄이라 표시 바로 다음 블록이 직접 호출이다. play, bench, station은 이 도우미를 부르고, `rngd-compile`이 stage1-current 이미지에서도 네 진입점을 NPU 표시 진입점으로 찾는다.
새 `.poly`나 새 런타임의 첫 실행이 LLVM 21로 `.so`를 한 번 컴파일하고(호출 그래프로 나눈 조각 136개를 모든 코어가 나눠 컴파일한다: 워크스테이션 48 스레드 4.5 s, 노드 128 스레드 1.8 s) 캐시에 두며, 이후 실행은 3 ms 안에 캐시를 읽는다. `play-stage`가 노드에서 이 컴파일을 미리 끝낸다.
`WASM_DIRECT=/mnt/build/polydoom/bin/wasm-direct-fixed POLY=<09bf guest>`는 machine-host AOT 레인(현재 트리 + x86_64 AOT resident bank 한 줄 수정)을 고른다.
production AOT는 `polytime-machine-host` resident bank의 `lands()`가 `Home::Register` 좌석을 옛 값으로 남겨 demo1을 어긋나게 진행했고, 수정본은 native와 같은 최종 프레임을 낸다.
`wasm-direct-production`은 `POLYTIME_MACHINE_NATIVE_RESIDENT_BANK=false`와 함께 쓴다(`WASM_DIRECT=.../wasm-direct-production`이면 play.sh가 이 값을 export한다). 수정본이 bank를 끈 production보다 W1 1.52배, W2 1.27배 빠르다.

| 키 | 동작 | 키 | 동작 |
|---|---|---|---|
| 화살표 | 이동, 회전 | Ctrl / Space | 발사 / 사용, 문 열기 |
| Shift / Alt | 달리기 / 옆걸음 | , . | 왼쪽, 오른쪽 옆걸음 |
| 1-7 / Tab | 무기 / 자동 지도 | Esc, Enter, Y, N | 메뉴, 선택, 응답 |
| F2 F3 F10 F11 | 저장, 불러오기, 종료, 감마 | - = | 화면 크기 |
| 마우스 | 왼쪽 발사, 오른쪽 옆걸음, 가운데 전진, 버튼을 누르고 끌어 회전 (`--mouse`: 포인터 이동만으로 회전) | F10 → Y, 창 닫기 | 게임 종료 |

`./polydoom.sh play-stage`가 play.sh, 런타임(`PLAY_WASM_DIRECT`, 기본 `wasm-direct-llvm`), guest(`PLAY_POLY`), doom1/freedoom1/freedoom2 WAD를 노드 `/mnt/build/polydoom`에 두고, 노드에서 `wasm-direct-llvm build --emit so`로 LLVM AOT 캐시를 채운다(노드 CPU znver5용, `cc` + libgcc 링크, LLVM은 런타임에 정적으로 들어 있다).
F10 → Y, 창 닫기(창 관리자의 WM_DELETE_WINDOW 또는 창 파괴), X 서버 연결 종료, `-polydoom-tics N`은 모두 창·소켓·파일을 닫고 exit 0으로 끝난다.
IWAD를 읽지 못한 run은 창을 열기 전에 `polydoom: IWAD <경로> failed to load (...)`를 출력하고 exit 101로 끝난다.
io-uring 측정(2026-09-29, Xvfb :88): X11 300틱 35.00 frames/s exit 0, F10 → Y 뒤 0.07 s에 exit 0, 노드 `ssh -Y -C` play.sh 140틱 35.01 frames/s exit 0.
`wasm-direct-fixed` 측정(2026-09-29 08:19Z, PC = Xvfb :90 + openbox, `DISPLAY=:90 ssh -Y -C <호스트> <play.sh> --warp 1 1 -- -polydoom-tics 350`):
워크스테이션과 노드 모두 345 frames / 9.8 s = 35.10 frames/s, exit 0, 창은 실행 뒤 3.6 s(워크스테이션)·2.3 s(노드)에 열리고 두 호스트의 E1M1 화면 캡처가 바이트 단위로 같다.
F10 → Y는 워크스테이션 0.088 s, 노드 0.096 s 뒤 exit 0이다(35.01 frames/s). 스크립트와 결과는 `experiments/play-runtime-20260929T0818Z/`에 있다.
`wasm-direct-llvm` 측정(2026-09-29 12:48Z, PC = Xvfb :91 + openbox, 같은 명령, 캐시 채움): 워크스테이션과 노드 모두 345 frames / 9.8 s = 35.10 frames/s, guest CPU 1 %, exit 0.
실행에서 첫 프레임까지 워크스테이션 0.87 s·0.49 s, 노드 0.59 s·0.43 s(ssh 접속 포함)이고, 두 호스트의 E1M1 캡처가 바이트 단위로 같다. F10 → Y는 워크스테이션 0.079 s, 노드 0.084 s 뒤 exit 0이다.
스크립트와 결과는 `experiments/play-llvmaot-20260929T1300Z/`에 있다.
도우미 배치 guest 측정(2026-09-29 13:08Z, PC = Xvfb :94 -listen tcp + openbox, `--warp 1 1 -- -polydoom-tics 210`): 워크스테이션과 노드 모두 205 frames / 5.8 s = 35.18 frames/s, exit 0, 노드 `--npu emulate -- -polydoom-tics 70`은 PE 17 frames(PE frame 114 ms, boot 2.05 s), exit 0이고 세 캡처 모두 E1M1이다.
LLVM AOT bench는 W1 0.1365 ms/tic, W2 0.1700 ms/tic이고 최종 프레임이 native `w1-final.frame` `[8, 65032)`·`w2-final.frame` 전체와 같다. 스크립트와 결과는 `experiments/play-markerfix-20260929T1310Z/`에 있다.
병합 런타임 측정(2026-09-29 14:50Z, PC = Xvfb :95 -listen tcp + openbox, `--warp 1 1 -- -polydoom-tics 210`): `play-stage`가 5 s에 끝나고(노드 컴파일 1.77 s), 워크스테이션 35.18·노드 35.17 frames/s(205 frames / 5.8 s), 창은 실행 뒤 0.89 s·0.56 s에 열리고 exit 0, 두 캡처 모두 E1M1이다. 스크립트와 결과는 `/mnt/build/polydoom/scratch/aot_merge/`(`play.sh`, `play/`)에 있다.
`-polydoom-files`는 파일 프로토콜(뷰어, headless)을 고른다.
측정(워크스테이션 Xvfb :83을 PC로 삼은 `ssh -Y -C`): 표시 34.8 frames/s, guest CPU 4~13%, X11 스트림 평균 2.4 MB/s(보행 중 5.5 MB/s), ssh -C 압축 링크 0.5 MB/s.
RENDER를 갖춘 X 서버는 서버에서 확대하고, 그 밖의 X 서버는 CPU로 확대한 스트라이프를 받는다.

### NPU로 플레이 (`play.sh --npu emulate|device`)

`--npu`를 붙이면 DOOM 본체는 RNGD PE 러너 `polydoom-rngd`가 같은 `.poly`의 AArch64 이미지(`rngd-compile`)로 돌리고, 전경의 `wasm-direct run`은 guest watch 모드(`-polydoom-watch RUN`)로 창을 맡는다.
창은 러너가 쓰는 `RUN/frame`을 그리고 창의 키·마우스를 `RUN/input` 링에 넣는다. 러너는 프레임마다 이 링을 mailbox로 옮긴다.
러너가 끝나면(틱 한도, F10 → Y) `RUN/frame` 끝 워드(65032..65036)가 0이 아닌 값이 되고 창이 마지막 프레임을 그린 뒤 닫힌다. 창을 먼저 닫으면 play.sh의 trap이 러너를 멈춘다. 두 경로 모두 exit 0이다.

```sh
ssh -Y -C h@10.38.36.88 ~/Library/Connected-Data-Lake/contrib/polydoom/play.sh --npu emulate --warp 1 1   # 워크스테이션, 에뮬레이트 PE
ssh -Y -C ubuntu@10.38.36.5 /mnt/build/polydoom/play.sh --npu emulate --warp 1 1                        # 노드, 에뮬레이트 PE
ssh -Y -C ubuntu@10.38.36.5 /mnt/build/polydoom/play.sh --npu device --warp 1 1                         # 노드, 실제 RNGD 카드 1장
```

| 모드 | 호스트 | DOOM을 돌리는 쪽 | 창 |
|---|---|---|---|
| `--npu emulate` | 워크스테이션, 노드 | play.sh가 백그라운드로 띄우는 `polydoom-rngd --backend emulate --no-count`(Unicorn PE 에뮬레이터, 35 Hz 벽시계 페이싱, 로그 `RUN/rngd.log`) | 같은 호스트의 `wasm-direct run` watch, `RUN` = `/tmp/polydoom-play-$USER/npu.*/run` |
| `--npu device` | 노드 | `sudo -n run-polydoom-rngd-vm.sh serve`(카드 1장 VFIO VM 안 `polydoom-rngd --backend device`, `POLYDOOM_RNGD_TICS=0`) | 노드의 `wasm-direct run` watch, `RUN` = `/mnt/build/polydoom-rngd-vm/work/trace/run` |

- 짝 맞춤: 노드는 `/mnt/build/polydoom-rngd-vm/stage`의 `polydoom-rngd`, `polydoom_guest.poly`, `program/`, WAD를 한 묶음으로 쓴다(`./polydoom.sh rngd-stage`가 채우고 `.poly` mtime을 초 단위로 맞춘다). 워크스테이션은 `/mnt/build/polydoom/target/release/polydoom-rngd`, target `.poly`, `/mnt/build/polydoom/rngd-cache/polydoom_guest.frame.union`을 쓴다. 프로그램 캐시 키는 `.poly` 경로·크기·mtime이고, 키가 바뀐 `.poly`는 첫 실행에서 한 번 컴파일한다(약 100–135 s). 배너의 `program ... (cached)`가 캐시 상태를 알린다. watch 창은 play.sh의 런타임과 `.poly`(CPU 플레이와 같은 파일)로 돈다.
- device 모드는 먼저 `/proc/locks`에서 카드 잠금 `/run/lock/polytime-rngd-{9d,9e,e3,e4}-vm.lock`을 읽기 전용으로 살핀다. 네 개가 모두 잡혀 있으면 `sudo -n fuser`로 찾은 보유 프로세스(pid, 사용자, 경과 시간, 명령)를 출력하고 exit 1로 끝난다. 빈 카드가 있으면 serve를 백그라운드로 띄우고, serve가 `work/serving`을 만든 뒤 창을 연다. 창을 닫거나 Ctrl-C를 누르면 play.sh가 `sudo -n kill -TERM`으로 serve를 멈추고, serve가 VM을 끄고 카드를 `furiosa_rngd`로 되돌린다. VM 상한은 `POLYDOOM_RNGD_RUN_SECONDS`(play 기본 3600 s)다. VM은 stage만 붙이므로 WAD는 stage 파일(doom1 → `doom.wad`, freedoom1/2)을 쓴다. 워크스테이션의 `--npu device`는 노드 명령을 안내하고 exit 1로 끝난다.
- 배너: 백엔드, 러너, `.poly`, 프로그램 캐시, IWAD, DOOM 인자, run 디렉터리를 먼저 출력하고, 러너가 6프레임을 넘기면 `==> npu emulate: PE frame time ...`을, 끝에 `rngd summary`와 전체 평균 프레임 시간을 출력한다. `RUN/shots/`에 첫 프레임과 마지막 프레임 PNG가 남는다.
- 노브: `POLYDOOM_RNGD_ROOT`, `RNGD`, `RNGD_POLY`, `RNGD_CACHE`, `POLYDOOM_NPU_RUNNER_EXTRA`(러너 추가 옵션, 예: `--split`).
- 측정(2026-09-29 12:22–12:27Z, 로컬 Xvfb :92 `-listen tcp` + openbox, `DISPLAY=:92`, guest X11 클라이언트는 TCP 6092로 접속):

| 실행 | 결과 |
|---|---|
| 워크스테이션 `--npu emulate --warp 1 1 -- -polydoom-tics 70` | 창 3.8 s, boot 4.88 s(320.82 M 명령), PE 프레임 291–296 ms(3.4 frames/s), 14 프레임 표시, 끝 워드 0x102(틱 한도), exit 0, 전체 10.3 s, 잔여 프로세스 0 |
| 워크스테이션 키 입력 | xdotool ↑ 3 s(전진), Ctrl 1.5 s(탄약 50 → 48), F10(종료 확인 문구), y → 끝 워드 0x101, y 뒤 1.17 s에 exit 0, 키 이벤트 8건, 25 프레임, 잔여 프로세스 0 |
| 워크스테이션 창 닫기(seq 3) | 0.18 s 뒤 러너 정지(끝 워드 0x28f = 0x200 + 143), exit 0, 잔여 프로세스 0 |
| 노드 `DISPLAY=:92 ssh -Y -C` `--npu emulate --warp 1 1 -- -polydoom-tics 70` | stage 프로그램 cached, boot 2.11 s, PE 프레임 114–116 ms(8.7 frames/s), 17 프레임, 끝 워드 0x102, exit 0, 전체 4.8 s |
| 노드 `--npu device`(카드 4장 모두 다른 VM이 보유) | pid 3947 `run-stage2-own-gpt-fxb-vm.sh runtime`, pid 4023 `qemu-system-x86_64`를 카드마다 출력, VM 0개, exit 1 |

## 빌드

빌드 산출물은 모두 `/mnt/build/polydoom/target`에 둔다.

```sh
cd contrib/polydoom
# guest: polyasm32 .poly (cranelift 백엔드, polyasm-09bf-npuarch 툴체인)
env CARGO_TARGET_DIR=/mnt/build/polydoom/target \
    CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS='-Zcodegen-backend=cranelift' \
    cargo +polyasm-09bf-npuarch build --release --lib -p polydoom-guest --target polyasm32-unknown-unknown
# viewer: x86_64 (기본 nightly)
env CARGO_TARGET_DIR=/mnt/build/polydoom/target cargo build --release -p polydoom-viewer
# 두 단계를 한 번에
./polydoom.sh build
```

산출물: `/mnt/build/polydoom/target/polyasm32-unknown-unknown/release/polydoom_guest.poly` (약 7.4 MB),
`/mnt/build/polydoom/target/release/polydoom-viewer`.

장치용 lean 빌드는 `core`/`alloc`을 `panic=immediate-abort`로 다시 빌드해 패닉 경로에서 `core::fmt`를 걷어 낸다
(`./polydoom.sh lean`, 약 36초, 산출물 `/mnt/build/polydoom/target-lean/polyasm32-unknown-unknown/release/polydoom_guest.poly`, 약 7.1 MB):

```sh
env CARGO_TARGET_DIR=/mnt/build/polydoom/target-lean \
    CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS='-Zcodegen-backend=cranelift -Zunstable-options -Cpanic=immediate-abort' \
    cargo +polyasm-09bf-npuarch build --release --lib -p polydoom-guest --target polyasm32-unknown-unknown -Zbuild-std=core,alloc
```

## 실행: CPU (wasm-direct 단독)

```sh
mkdir -p RUN && cd RUN
ln -s /mnt/build/polydoom/wad/doom1.wad doom1.wad
echo "-iwad doom1.wad -warp 1 1 -polydoom-tics 350 -polydoom-files" > polydoom.args
head -c 516 /dev/zero > input
/mnt/build/polydoom/bin/wasm-direct-production run \
    --namespace polydoom --name play /mnt/build/polydoom/target/polyasm32-unknown-unknown/release/polydoom_guest.poly
/mnt/build/polydoom/target/release/polydoom-viewer snap frame last.png
```

wasm-direct는 기본 eDMA인 io-uring으로 실행하고 명령은 `wasm-direct-production run ...` 형태로 쓴다. io-uring의 표준 출력 쓰기는 일반 파일의 오프셋 0에 놓이므로,
로그를 파일로 남길 때는 `wasm-direct-production run ... 2>&1 | tee run.log`처럼 파이프를 거친다. `./polydoom.sh cpu -warp 1 2 -polydoom-tics 140`이 같은 순서를 실행한다.

guest의 파일과 소켓은 io-uring 규칙을 따른다. 오래 쓰는 디스크립터(`RUN/input`, `RUN/frame`, watch의 `DIR/frame`·`DIR/input`, X11 소켓)는
`File::forget()`·`into_raw_fd()`로 원시 디스크립터로 들고, 성공·오류 모든 경로에서 `close().await`로 닫은 뒤 결과를 돌려준다.
짧게 쓰는 파일(인자, WAD, DOOM 저장 파일, Xauthority, `/proc/self/environ`)은 열기 → 작업 → `close().await` → 작업 결과 순서를 지킨다.
io-uring eDMA는 `O_CREAT`가 붙은 열기에만 열기 플래그를 커널로 전달하므로, 쓰기용 열기는 `create()`를 함께 붙인다(watch의 `DIR/input`은 `read_write().create()`).

## 실행: GPU 뷰어

```sh
V=/mnt/build/polydoom/target/release/polydoom-viewer
# headless (로컬은 lavapipe, 노드는 NVIDIA Vulkan)
$V play --wasm-direct /mnt/build/polydoom/bin/wasm-direct-production \
    --poly /mnt/build/polydoom/target/polyasm32-unknown-unknown/release/polydoom_guest.poly \
    --iwad /mnt/build/polydoom/wad/doom1.wad --args '-warp 1 1 -polydoom-tics 330' \
    --headless --scale 2 --shot-dir /mnt/build/polydoom/shots/warp --shot-every 30 \
    --inject '30:up:down,100:up:up,105:fire:down,110:fire:up,115:right:down,135:right:up'
# 창 모드 (디스플레이 서버가 필요하면 xvfb-run -a 로 감싼다)
xvfb-run -a $V play ... --scale 2 --aspect
```

- `--args`는 `-iwad <이름>` 뒤에 붙는 DOOM 인자다 (`-warp E M`, `-timedemo demo1`, `-skill N`, `-polydoom-tics N`).
- `--frames N`은 seq N에서 뷰어를 멈추고 guest를 종료한다. `--inject`는 `틱:키:down|up` 목록이다.
- 창 모드에서 화살표, Ctrl(발사), Space(사용), Shift(달리기), Esc, Enter, 문자와 숫자 키를 guest로 보낸다.
- 로컬 lavapipe는 `VK_ICD_FILENAMES=/usr/share/vulkan/icd.d/lvp_icd.json`으로 고른다.

NPU 노드(`furiosa-npu-sandbox`, RTX PRO 6000 x2)는 NVIDIA ICD(`/etc/vulkan/icd.d/nvidia_icd.json`)를 갖추고
Vulkan 로더 `libvulkan.so.1`을 따로 요구한다. `./polydoom.sh node -warp 1 3 -polydoom-tics 210`이
뷰어, 런타임, `.poly`, WAD, 로더를 `/mnt/build/polydoom/`로 복사하고 `LD_LIBRARY_PATH=lib`로 headless 실행 후 PNG를 `shots/node/`로 가져온다.

## 실행: X11 화면 (CPU 게임 + GPU 그리기)

`./polydoom.sh x11 local`은 로컬 X11 화면을 띄운다.
- 자체 Xvfb(`:57`부터 빈 디스플레이, 1280x1024x24), openbox, `top` xterm을 띄우고 뷰어를 창 모드(`--scale 3 --aspect`, `-warp 1 1`)로 실행한다.
- guest는 wasm-direct가 CPU에서 돌린다. 뷰어는 wgpu 팔레트 셰이더로 X11 창에 그리고 창 제목에 GPU 어댑터를 표시한다.
- xdotool이 실제 X11 키 이벤트(Up, Ctrl 발사, Right, Space, Esc 메뉴 열기/닫기)를 보낸다. 키는 X11 → winit → 뷰어 → `RUN/input` → guest 순서로 흐른다.
- 단계마다 `xwd -root` 전체 화면을 PNG로 저장하고, 하단 캡션에 디스플레이, 창 id, 포커스, 입력 이벤트 수, wasm-direct pid, GPU 어댑터, gametic을 적는다.
- 결과는 `/mnt/build/polydoom/shots/x11/local/`에 모인다(PNG 7장, xwininfo 트리, 뷰어/guest 로그, ps).
- 로컬 GPU는 Mesa lavapipe(llvmpipe, CPU 코어 위 소프트웨어 Vulkan)다. xdotool은 `/mnt/build/polydoom/x11-tools`에 .deb를 풀어 쓴다.

`./polydoom.sh x11 node`(`x11/node.sh`)는 NPU 노드의 NVIDIA 화면을 워크스테이션에서 구동한다.
- 준비: 뷰어, 런타임, `.poly`, WAD를 노드 `/mnt/build/polydoom/x11/stage`로 복사한다. `apt-get download` + `dpkg -x`로 X.Org 21.1, Xvfb, xkbcomp, xwd, xdotool, Vulkan 로더를 `x11/root`에 풀고, 시스템 패키지는 그대로 둔다.
- X 서버: 기본 경로는 `sudo -n` X.Org `:92` + 전용 `xorg.conf`(nvidia_drv, BusID `PCI:3:0:0`, 1280x1024, 입력 장치 0개, `-sharevts -novtswitch -nolisten tcp`)다. `setxkbmap -rules evdev`로 키코드를 winit 기준에 맞춘다.
- 실행: 뷰어는 `NVIDIA RTX PRO 6000 Blackwell Server Edition (DiscreteGpu, Vulkan, driver 595.84)`로 창에 그리고, guest는 노드 CPU의 wasm-direct에서 35.00 frames/s로 돈다.
- 캡처: xdotool이 Up, Ctrl, Right, Esc를 보내고 `xwd -root`가 6장을 찍는다.
- 결과: 캡션(X 서버, GPU 어댑터, CPU pid/%CPU, gametic)을 단 PNG, `nvidia-smi.txt`(Xorg G, polydoom-viewer C+G), `xorg-nvidia.txt`가 `/mnt/build/polydoom/shots/x11/node/nvidia/`에 모인다.
- `./x11/node.sh xvfb`는 Xvfb + NVIDIA ICD 경로를 기록한다. 이 경로는 `Xlib: extension "GLX" missing` 뒤 SIGSEGV(139)로 끝나므로 NVIDIA 표시는 X.Org 경로가 맡는다.

## 측정값 (2026-09-29)

| 실행 | 결과 |
|---|---|
| 로컬 headless lavapipe, 타이틀/데모 루프 | 700 프레임, 타이틀 → demo1 장면, 게임 진행 35 fps |
| 로컬 headless, `-warp 1 1` + 입력 18건 | guest 35.00 frames/s, 전진·발사(탄약 50→48)·회전 반영 |
| 로컬 headless, freedoom1.wad | Freedoom Phase 1 타이틀과 데모 장면 |
| 로컬 창 모드 (Xvfb, 4:3, sRGB 표면) | freedoom1 E1M1, 입력 반영, 35.00 frames/s |
| 노드 NVIDIA RTX PRO 6000 headless | 어댑터 `NVIDIA RTX PRO 6000 Blackwell Server Edition (Vulkan, 595.84)` |
| 노드 `-timedemo demo1` | `timed 5026 gametics in 153 realtics (1149.738525 fps)` |

## 성능 비교 (native / polyasm)

방법: 워크스테이션(Xeon Silver 4310)의 코어 20 하나에 고정하고 레인을 번갈아 5회 돌려 중앙값 [최소–최대]를 적는다(2026-09-29 12:43–12:47Z, 부하 평균 4–17, 여유 메모리 8 GiB). 타이머는 host I/O를 뺀 tic 루프만 감싼다 (W0 부트, W1 `-warp 1 1 -skill 3` 무입력 2100 tic, W2 `-timedemo demo1` 5024 tic). eDMA는 기본값 io-uring이다.

| 변형 | W0 부트 ms | W1 ms/tic | W1 tics/s | W2 ms/tic | W2 tics/s | DOOM W2 줄 | 방출 cold / warm | native 대비 배수 (부트 / W1 / W2) |
|---|---|---|---|---|---|---|---|---|
| native executable (x86_64 `polydoom-bench`) | 3.70 [3.62–4.03] | 0.1222 [0.1218–0.1230] | 8183 | 0.1574 [0.1569–0.1605] | 6353 | 67–68 realtics, 2586.9–2625.5 fps | — | 1 / 1 / 1 |
| native polyasm, LLVM AOT (`wasm-direct-llvm`, `POLYTIME_EMITTER=llvm`, 14:49Z) | 5.32 [5.06–8.67] | 0.1267 [0.1259–0.1274] | 7893 | 0.1608 [0.1599–0.2484] | 6219 | 68–71 realtics, 2477.6–2586.9 fps | 4.51 s / 0.002 s | 1.42 / 1.04 / 1.02 |
| native polyasm, machine-host AOT (`wasm-direct-fixed`) | 32.87 [17.59–166.75] | 0.8057 [0.8042–0.8170] | 1241 | 1.2963 [1.2764–1.3063] | 771 | 264–269 realtics, 653.9–666.3 fps | 3.46 s / 3.46 s (실행마다 방출) | 8.88 / 6.59 / 8.24 |
| wasm32 (Rust→wasm32 `.cwasm`, `wasm-direct-fixed` Wasmtime) | 5.49 [5.33–5.71] | 0.1996 [0.1994–0.1997] | 5010 | 0.2548 [0.2545–0.2568] | 3925 | 84–85 realtics, 2069.5–2094.2 fps | 2.73 s / `.cwasm` 적재 | 1.48 / 1.63 / 1.62 |
| polytime polyasm (JIT, 07Z 측정값) | 3660 [3615–3756] | 229.76 [228.25–236.15] | 4.35 | 319.31 [317.82–320.49] | 3.13 | 56186 realtics, 3.13 fps | — | 1036 / 1872 / 2031 |

- native executable: nightly rustc 09ee43b2d(LLVM 22.1.8)로 빌드한 `polydoom-bench`가 기준선이다.
- LLVM AOT: `contrib/polytime-llvm-aot`가 레코드마다 LLVM 함수 하나를 만들고 `default<O3>` + 인라인 문턱 1000, 호스트 CPU(icelake-server)로 `.so`를 방출한다. guest는 polyasm-stage1-current(cranelift) `guest-cl.poly`다.
  - 행 값: 2026-09-29 14:48–14:50Z, 코어 12(형제 36 한가함)에 고정해 native·이전 런타임(`wasm-direct-llvm-prev`)과 번갈아 5회, 배수는 같은 회차 native(부트 3.74, W1 0.1222, W2 0.1581) 기준이다. 이전 런타임은 같은 회차에 부트 4.92, W1 0.1398(1.14배), W2 0.1749(1.11배)다.
  - 코드: 32 비트 덧셈이 만든 주소를 64 비트 합으로 접근에 넘기고(넘친 합은 `polytime-machine-host`가 창 뒤에 예약한 2^36 B PROT_NONE 구역에서 SIGSEGV로 멈춘다), 같은 레지스터의 작은 즉치 걸음을 64 비트 유도 변수 하나로 잇고, `memcpy`를 `.so` 안에서 CPU에 맞는 `memmove`로 넘긴다. 스팬 반복은 픽셀당 16 명령(native 16), 컬럼 반복은 20 명령(native 19)이다.
  - 컴파일: 호출 그래프로 모듈을 조각 136개로 나눠 48 스레드가 컴파일한다. 첫 실행 컴파일 4.51 s [4.31–4.52](한 모듈 한 스레드 61.9 s, 이전 런타임 66.6 s)이고, 조각 객체는 `llvmaot-cache/parts/`에, `.so`는 캐시에 두어 0.002 s에 다시 쓴다. 공유 객체 열쇠는 요청한 나누기 선택지로 만들어 한 코어에 묶인 실행도 조각 `.so`를 연다. 조각 `.so`와 한 모듈 `.so`는 W1 0.1268 / 0.1273, W2 0.1615 / 0.1628로 같은 속도다.
  - 프로세스 전체는 W1 0.51 s, W2 0.98 s(native 0.30 s, 0.81 s)다. 차이는 guest 앞 준비(이미지 두 번 읽기·해독·적재 약 0.13 s)와 첫 io-uring 완료 대기 약 0.1 s(커널 안 THP 직접 compaction 18회, 모두 실패)다.
- machine-host AOT: 같은 `guest-cl.poly`를 실행마다 3.46 s에 방출하고, 프로세스 전체는 W1 5.45 s, W2 10.23 s다.
- wasm32: `build --emit cwasm` 2.73 s로 만든 `.cwasm`을 읽어 돌고, 프로세스 전체는 W1 0.43 s, W2 1.29 s다.
- JIT: 런타임이 그대로이므로 07Z 측정값(09bf guest, 물리 코어 10개 동시)을 쓰고, 배수는 그때의 native(3.53 / 0.1227 / 0.1572) 기준이다.
- 부트: 두 AOT 레인의 W0는 선형 메모리 첫 접근의 페이지 폴트를 품고, 여유 메모리 8 GiB·스왑 55 GiB 사용 상태에서 4–167 ms로 흔들린다. LLVM AOT의 조용한 반복(4.15–5.13 ms, 조율 측정 3.94 ms)이 계산 시간이다.
- 다른 입력 `guest-llvm.poly`(rustc LLVM 백엔드): LLVM AOT는 1250 레코드를 컴파일한 뒤 부트에서 `trap kind 1 record 483 pc 653181`(SIGILL)로 멈추고, machine-host는 SIGSEGV로 멈춘다. record 483 본문이 이미지 안에서 Trap 한 단계로 적힌 toolchain(polyasm-llvm-emit) 결함이므로 표는 `guest-cl.poly`를 쓴다.
- 최종 프레임 (`cmp`): native, LLVM AOT, machine-host AOT, wasm32 40회 모두 W1 바이트 `[8, 65032)`와 W2 65032 B 전체가 native `w1-final.frame`·`w2-final.frame`과 같다. 14:49Z 회차(native·이전·병합 런타임 30회)와 조각/한 모듈 비교 20회도 모두 같다.
- 런타임 빌드와 선택: 기본 방출기는 machine-host이고 `POLYTIME_EMITTER=llvm` 또는 `--polytime-emitter llvm`이 LLVM AOT를 고른다. 캐시 열쇠는 `.poly` 경로·크기·mtime, 런타임 실행 파일, CPU, 방출 선택지이고 노브는 `POLYTIME_LLVM_AOT_CACHE`(`off`), `_CPU`, `_INLINE`, `_LEVEL`, `_TRAP`, `_SPLIT`(`off`, `import=`, `target=` 등), `_WIDE`, `_CHAIN`, `_EXPLAIN`이다.

```sh
env CARGO_TARGET_DIR=/mnt/build/polydoom/target-llvmaot LLVM_SYS_211_PREFIX=/usr/lib/llvm-21 \
    cargo build --release -p wasm-direct --no-default-features --features dylib-full,runtime-jit,wasm-direct-dylib-polytime/llvm
cp /mnt/build/polydoom/target-llvmaot/release/wasm-direct /mnt/build/polydoom/bin/wasm-direct-llvm
POLYTIME_EMITTER=llvm /mnt/build/polydoom/bin/wasm-direct-llvm run --namespace polydoom --name bench guest.poly
```

- AOT 결함과 수정: x86_64 AOT lane의 resident bank(`polytime-machine-host`)에서 `lands()`가 `Home::Register` 좌석을 옛 값으로 남겨 production AOT가 demo1을 어긋나게 돌렸다 (W2 최종 프레임 52195 B 차이, 1.1025 ms/tic). `wasm-direct-fixed`는 현재 트리에 한 줄 수정을 더한 AOT lane이다. 어긋난 데모가 일을 덜 했으므로 W2 값은 1.2924 ms/tic가 맞는 값이다.
- production은 `POLYTIME_MACHINE_NATIVE_RESIDENT_BANK=false`로 native와 같은 최종 프레임 20장을 낸다: W0 22.58 [22.48–22.91], W1 1.2304 [1.2183–1.2342], W2 1.6421 [1.6349–1.6452] ms/tic (native 대비 6.40 / 10.03 / 10.45, 2026-09-25 빌드). `wasm-direct-fixed`가 W1 1.52배, W2 1.27배, 부트 1.27배 빠르다.
- JIT는 `--polytime-interpreter`를 붙여도 231.3 ms/tic으로 같은 속도다. JIT 10회는 서로 다른 물리 코어 10개에서 동시에 돌았다 (부하 1.7 → 약 12).
- wasm32: `cargo +nightly build --release --lib -p polydoom-guest --target wasm32-unknown-unknown` (`+simd128`, rustc 09ee43b2d, LLVM 22.1.8) → `wasm-direct-fixed build --emit cwasm` (2.72 s) → `wasm-direct-fixed run`. 프로세스 전체 W1 0.43 s, W2 1.29 s, 최대 메모리 36.9 MB이고, AOT 대비 W1 4.06배, W2 5.07배 빠르다. `wasm-direct-production`은 wasm 엔진을 빼고 빌드되어 있다 (`crates/wasm-direct/src/run.rs:371`).
- polyasm→wasm32: guest `wall_ns`가 원시 시계를 읽어 jiff `Arc`의 `AtomicFence`를 걷어 내고 `build --emit wasm`이 성공한다. 실행은 `R_Init`의 `release_lump_name("TEXTURE1")`에서 polyasm→wasm32 lowering의 결과값 결함으로 trap하므로 이 lane은 표에서 빠진다 (원자료 `/mnt/build/polydoom/scratch/bench/wasm32/`).
- DOOM의 realtics는 루프 앞 화면 전환 약 39 tic을 함께 세므로 W2 배수는 벽시계 tics/s로 계산한다. DOOM fps 기준 배수는 LLVM AOT 1.04–1.10, machine-host AOT 3.9–4.0, wasm32 1.25, JIT 839다.
- 툴체인: native·wasm32는 nightly 09ee43b2d, machine-host·JIT 07Z 값의 guest는 `polyasm-09bf-npuarch`(stage1 2026-09-24), LLVM AOT와 machine-host 표 값의 guest는 `polyasm-stage1-current`(stage1 2026-09-27, `-Zbuild-std=core,alloc`, `guest-cl.poly` 8,581,933 B)다.
- 재실행 스크립트와 원자료: 이 표는 `experiments/bench-llvmaot-20260929T1250Z/`(원자료 `/mnt/build/polydoom/scratch/llvmaot_bench/run-a/`), 07Z 표는 `experiments/bench-20260929T0700Z/`, 최종 프레임 기준은 `/mnt/build/polydoom/scratch/bench/native/w{1,2}-final.frame`이다.

## 프로토콜 요약

정수는 모두 little-endian이다. run 디렉터리 `RUN`이 guest의 작업 디렉터리다.

- `RUN/polydoom.args`: 공백으로 나눈 DOOM 인자. 이 파일이 부재할 때 guest는 `-iwad doom1.wad`로 시작한다. `-polydoom-tics N`과 `-polydoom-split`(프레임마다 `polydoom_tic` + `polydoom_render` 호출)은 guest가 직접 소비한다.
- `RUN/input` (516 B): 오프셋 0 `u32 write_count`, 오프셋 4부터 `u16` 이벤트 256개 링. 하위 8비트 DOOM 키 코드, 비트 15 = 뗌.
  뷰어가 `ring[write_count % 256]`에 쓰고 `write_count`를 올린다. guest는 자체 `read_count`로 `[read_count, write_count)`를 소비한다.
- `RUN/frame` (65032 B): 0 `u32 seq`, 4 `u32 gametic`, 8 팔레트 256 x RGBA8, 1032 팔레트 인덱스 320x200 (행 우선).
  guest는 `[4..65032)`를 먼저 쓰고 마지막에 `seq`를 쓴다. 뷰어는 본문 앞뒤의 seq가 같을 때 프레임을 채택한다.
- 키 코드: →0xae ←0xac ↑0xad ↓0xaf, Enter 13, Esc 27, 발사 0xa3, 사용 0xa2, RShift 0xb6, Tab 9, 문자·숫자는 ASCII 소문자.
- guest는 종료 확인(`y`), `-polydoom-tics N`, timedemo 끝에서 work를 정상 종료한다.
- `RUN/frame` 65032..65036: watch 대상 백엔드의 끝 워드. 실행 중 0(또는 파일 길이 65032)이고, `polydoom-rngd`가 끝에서 `0x100 | status`(오류 `0x1ff`)를 쓰고, 러너를 띄운 play.sh가 러너 종료 뒤에도 0이면 `0x200 | 종료 코드`를 쓴다. `-polydoom-watch` 창은 0이 아닌 끝 워드를 본 다음 읽기에서 마지막 프레임을 그리고 닫는다.

## 라이선스와 출처

엔진은 Doom2Rust(`rust-doomgeneric`, GPL-2.0)에서 왔고, Doom2Rust는 id Software linuxdoom, Chocolate Doom, doomgeneric 계보의 코드를 Rust로 옮긴 결과물이다.
`engine/LICENSE`에 GPL-2.0 전문을, `engine/README.md`에 출처와 로컬 변경 목록을 둔다. polydoom 전체가 GPL-2.0-only로 배포된다.
DOOM 로고와 WAD 데이터는 각 WAD 배포 조건을 따른다 (doom1.wad 1.9, Freedoom 0.13.0 BSD).

## Mailbox 계약 (guest ↔ 백엔드)

`guest/src/mailbox.rs`의 `#[repr(C, align(64))] Mailbox`(69696 B = 64 x 1089)가 CPU work, PE 에뮬레이터, 실제 RNGD PE가 공유하는 유일한 경계다.
모든 필드는 little-endian, 자연 정렬이고 오프셋 상수 `OFF_*`, 크기 `MAILBOX_BYTES`를 함께 둔다.

| 오프셋 | 필드 | 쓰는 쪽 |
|---|---|---|
| 0 / 4 | `magic` = 0x4d44_4f50 (`PODM`) / `layout` = 1 | 백엔드 |
| 8 / 12 | `state`(GameState 포인터, 부팅 전 0) / `status`(0 진행, 1 종료 확인, 2 틱 한도·timedemo 끝, 3 부팅 실패) | guest |
| 16 / 20 / 24 | `clock_ms`(단조 증가 벽시계) / `tic_limit`(0 = 없음) / `gametic` | 백엔드 / 백엔드·guest / guest |
| 28 / 32 | `wad_ptr` / `wad_len`: 선형 메모리의 IWAD 바이트 | 백엔드 |
| 36 / 40 | `args_ptr` / `args_len`: UTF-8 DOOM 인자 | 백엔드 |
| 44 / 48 / 560 | `input_write` / `input_ring[u16; 256]` / `input_read` | 백엔드 / 백엔드 / guest |
| 564 / 568 / 572 / 1596 | `frame_seq` / `frame_tic` / `frame_palette[1024]` RGBA8 / `frame_pixels[64000]` | guest |
| 65596 / 65600 | `console_len` / `console[4096]` (백엔드가 비우고 0으로 되돌림) | guest |

바이트 `[44, 560)`은 `RUN/input` 이미지, `[564, 65596)`은 `RUN/frame` 이미지와 같은 배치다.

순수 진입점 (호스트 호출 0회, async 0개, 모두 `#[inline(never)] pub extern "C" fn(*mut Mailbox) -> i32`):

- `polydoom_boot`: IWAD를 `wad_ptr`/`wad_len` 제자리에서 서비스하는 memfs, 인자 파싱, `init_game_state` + `doomgeneric_create`, `state` 기록. 성공 시 0.
- `polydoom_frame` = `polydoom_tic` 후 `polydoom_render`. 반환값은 `status`.
- `polydoom_tic`: 가상 시계를 `clock_ms`에 맞추고, 종료 확인(1)과 timedemo 끝(2, 콘솔에 `timed ...` 줄)을 판정한 뒤 `doomgeneric_tic`.
- `polydoom_render`: `doomgeneric_render`, 그린 프레임을 `frame_tic` → `frame_seq + 1` 순서로 게시, `gametic >= tic_limit`이면 `status = 2`.

CPU work는 네 진입점을 모두 도우미 `boot_marked`/`frame_marked`/`tic_marked`/`render_marked`의 `polyasm::property::marker::<Accelerator, arch::Npu, _>(f)(mailbox)`로 호출한다.
09bf 툴체인은 이 요청을 callee 함수 헤더에 기록하고(`rngd-measure` `function_request`), stage1-current 이미지에서도 `rngd-compile`이 네 진입점을 NPU 표시 진입점으로 고른다.
저장(savegame 등)은 guest 메모리에 남고 CPU work가 `RUN`으로 내보낸다. PWAD와 데모 파일은 CPU work가 `memfs::stage`로 부팅 전에 올린다.

## RNGD 오프로드 방향

- 백엔드는 WAD, 인자, mailbox를 선형 메모리에 두고 `clock_ms`와 입력 링을 갱신한 뒤 boot 1회, 프레임마다 frame(또는 tic + render)을 호출하고 프레임과 콘솔 필드를 읽는다.
- 렌더러의 컬럼/스팬 함수 포인터는 `match` 디스패치 enum이고, 렌더 경로의 `NetUpdate` 폴링은 제거했다.
- tic + render 클로저가 PE 텍스트 예산(약 900 KiB)을 넘으면 `polydoom_tic`과 `polydoom_render`를 따로 올린다.
- 뷰어와 파일 프로토콜은 그대로 유지하므로 CPU, GPU, NPU 경로가 같은 PNG 출력 흐름을 공유한다.

## RNGD 컴파일러 (`rngd-compile`)

`polydoom-rngd-compile`은 `polydoom_guest.poly`의 NPU 표시 진입점을 RNGD PE용 AArch64 이미지로 내린다(라이브러리 `polydoom_rngd_compile::compile`).

```sh
./polydoom.sh rngd-compile                         # NPU 표시 진입점 전부 → /mnt/build/polydoom/rngd
polydoom-rngd-compile IN.poly --out DIR [--linear-mib 256] [--text-budget 0xE0000] \
    [--data-functions union|vtables|reached|all] [--no-compact] [--entry NAME|@CREATOR|+TARGET|+*FRAGMENT]...
```

산출물: `DIR/manifest.json`(진입점별 record, entry_offset, 크기, register_file_bytes, native_stack_bytes, guest_stack_top, 간접 표 위치, 호스트 스텁), 진입점별 `NAME.text`, 선형 메모리 초기 이미지 `data.bin`.

처리 순서:

1. 실행 섹션을 계약 헤더(32 B 함수 헤더)로 다시 인코딩한다.
2. 호스트 import를 정의 함수 뒤로 옮기고(`~~host_import.` 이름) 함수 재배치 번호를 새로 매긴다. `Bodies`는 정의 함수만 담고 raw 하강은 레코드 번호를 본문 위치로 읽으므로 이 순서가 두 번호를 일치시킨다. guest PC, 데이터 배치, 데이터 바이트는 원본 링크와 같다.
3. 진입점은 함수 헤더의 `Architecture::Npu` 요청과 호출 지점 요청에서 찾거나 `--entry` 이름(짧은 Rust 경로 이름 또는 전체 심볼)으로 고른다.
4. 진입점마다 합성 루트 `~a.polydoom_rngd_root.NN.NAME`을 넣는다: `Call entry`, 주소 취득 함수마다 `Xpcadd r16, f`, `Ret`. 하강 워크가 `Xpcadd`를 따라가므로 vtable, 함수 테이블, 다른 진입점이 저장한 함수 포인터의 대상이 CallIndirect 디스패치 표에 들어간다.
5. 호스트 서비스 레코드(`CallIndirectHost`, ePipe, runtime work)는 28 B 트랩 스텁이 된다: R0 = 0xD0, R1 = 레코드 번호, 상태 1.
6. 진입점마다 `Aarch64GuestStack::LinearMemory`로 병렬 하강한 뒤 압축한다: 같은 즉치 시퀀스의 0 `movk`를 지우고, 호출 뒤 상태 검사 `movz x9,#0; cmp w0,w9; b.eq`를 `cbz w0`로 접고, 분기, 디스패처 오프셋, 간접 표를 다시 연결한다(텍스트 약 25% 감소).

`--data-functions`: `union`(기본)은 선택한 진입점과 `@CREATOR`가 주소를 취하는 함수 전부를 모든 루트에 넣는다(boot가 만든 `Box<dyn DoomPlatform>`, `DOOM_LOOP_INTERFACE.run_tic`을 tic이 호출). `reached`는 진입점 자신이 닿는 함수만 넣고, `+TARGET`/`+*FRAGMENT`로 대상을 더한다. `vtables`는 `reached`에 정적 데이터가 가리키는 함수 합집합을 더한다. `all`은 이미지 전체 정적 데이터를 넣는다.

진입 ABI: X0 = PolyASM 레지스터 파일(1032 B, R0 = mailbox 포인터, 반환 i32도 R0), X1 = 선형 메모리 베이스, AAPCS64 네이티브 스택. X0 반환 0 = 정상, 1 = 트랩. CallIndirect가 있는 클로저의 네이티브 스택은 동적이므로 백엔드가 1 MiB 스택을 준다.

선형 메모리 배치(L = 256 MiB): `[0, data)` 정적 데이터, `[heap_base, heap_end)` 힙(`heap_end` = L − L/8 = 0xE000000), `[heap_end, guest_stack_top)` guest 프레임(R30 시작점, 재귀 초과분은 힙 꼭대기 쪽으로 자란다), `[host_area.0, L)` 백엔드 영역(mailbox, 인자, WAD). 백엔드는 블록을 0으로 채우고 `data.bin`을 0에 올린다.

측정값(guest 03:27, 텍스트 예산 917,504 B, 압축 후 텍스트):

| 구성 | tic | render | frame | boot |
|---|---|---|---|---|
| union, 기본 guest | 2,565,424 | 2,928,560 | 3,064,896 | 4,144,864 |
| reached, 기본 guest | 291,888 | 900,992 | 1,070,368 | — |
| reached, lean guest (`immediate-abort`) | 239,040 | 762,368 | 925,744 | — |
| lean, reached + 플랫폼·memfs·루프 대상 | 2,035,552 | 1,004,608 | — | — |

압축 전 하강 텍스트는 각각 약 1.33배다. union 4개 진입점 컴파일은 97 s(병렬), reached 3개는 6.5 s다.

## RNGD PE 실행 (`polydoom-rngd`)

`polydoom-rngd`(`rngd/`)는 CPU가 돌리는 같은 `polydoom_guest.poly`의 `polydoom_boot`, `polydoom_frame`을 `rngd-compile`로 AArch64 PE 이미지로 내리고,
에뮬레이트 PE(`rngd-emulate`, Unicorn) 또는 실제 PE(`rngd-device`, 자체 `furiosa_rngd` 드라이버)에서 mailbox 계약 그대로 실행한다.

```sh
./polydoom.sh rngd-emulate                 # -warp 1 1, 40 틱, PNG 10 프레임마다 → $SHOTS/rngd-emulate
R=/mnt/build/polydoom/target/release/polydoom-rngd
$R --poly $POLY --iwad /mnt/build/polydoom/wad/doom1.wad --args '-warp 1 1' --run-dir RUN \
   --tics 105 --fast --no-count --png shots --png-every 25      # RUN/input 링 → mailbox, 프레임 → RUN/frame
$R --poly $POLY --iwad doom.wad --backend device --devfs /dev/rngd --chip 0 \
   --bootloader bootloader.signed --firmware firmware.bin        # 실제 PE, 카드를 확보한 세션에서
/mnt/build/polydoom/target/release/polydoom-viewer snap RUN/frame out.png
```

- 옵션: `--backend emulate|device`, `--tics N`(tic_limit), `--frames N`, `--fast`(가상 35 Hz 시계로 연속 호출, 기본은 35 Hz 벽시계 페이싱), `--split`(tic + render),
  `--mode union|reached|vtables|all`, `--linear-mib`(기본 4096), `--memory cached|device`, `--no-count`, `--png DIR --png-every N`, `--cache DIR`, `--program DIR`, `--compile-only`.
- 프로그램 캐시는 `/mnt/build/polydoom/rngd-cache/<guest>.<frame|split>.<mode>/`(`program.txt`, `data.bin`, `<entry>.text`)이고 키는 `.poly` 경로, 크기, mtime, 컴파일 설정이다. union 컴파일은 1회 97–135 s가 걸리고 이후 실행은 캐시를 곧바로 쓴다.
- 선형 메모리는 4 GiB다. 링크된 guest 스택 포인터가 0xff80_0000 근처에서 출발하므로 256 MiB 창은 boot 중 0xff7fefdc 쓰기에서 멈춘다. 실제 사용량은 정적 데이터 225 KB, 힙 최고점 6 MiB, WAD 4.2 MB, guest 프레임이다.
- 아레나(HBM): `[0, 4 GiB)` 선형 메모리(host area에 호출 블록 64 B, mailbox, 인자, WAD), `[4 GiB, +2 MiB)` 레지스터 파일과 네이티브 스택, 그 위에 64 KiB 정렬 진입점 텍스트.

### 로더 (`rngd/asm/launch.S` → `rngd/src/launch.rs`, 436 B)

own bootstrap이 Run마다 PE-local 0에 복사하고 X0 = 발사 워드(0x2a0018), SP = 0xe8000으로 진입시키는 상주 태스크다. 에뮬레이터와 실제 PE가 같은 바이트를 실행한다.

1. 아레나가 걸친 HBM GiB마다 WB 별칭 L1 항목 `0x212a00 + 8k` = `((768+k)<<30)|0x405`(VA = PA + 0x10_0000_0000)를 break-before-make로 설치한다. 같은 값이 이미 있으면 그대로 둔다.
2. 플래그: bit0 `ic iallu`, bit1 범위 `dc ivac`, bit2 범위 `dc civac`, bit3 본문 생략. 준비 단계는 본문 생략 발사 2회로 정적 데이터·힙 시작, host area~텍스트 범위를 무효화하고 I-cache를 비운다.
3. 호출: 동기 범위(호출 블록 + mailbox) `dc civac`, 레지스터 파일 0 채움, 정수 레지스터 R0 = mailbox guest 포인터, X0 = 레지스터 파일, X1 = 선형 별칭 베이스, SP = 네이티브 스택 꼭대기, `blr` 텍스트 별칭 + entry_offset.
4. 복귀 후 호출 블록에 (네이티브 상태, R0, R1)을 쓰고 동기 범위 `dc civac`, `dsb sy` 뒤 `[0xfb000+0x4fc0]` 트램펄린으로 상태 0 종료한다.

텍스트(boot 4.1 MB, frame 3.1 MB)는 HBM에 상주하고 별칭으로 실행되므로 1 MiB 프로그램 창에는 로더만 올라간다. 레지스터 파일, 네이티브 스택, guest 프레임, 힙이 모두 WB 별칭을 지나 PE 캐시에 머문다.

### 에뮬레이터 (`rngd-emulate`)

PE-local 0..0x400000(SCM, own bootstrap 페이지 테이블, 발사 워드, 런타임 상태), TUC 페이지, HBM Device 창 0xc0_0000_0000(정렬 규칙과 접근 계수 훅),
같은 호스트 바이트를 한 번 더 매핑한 WB 별칭 0xd0_0000_0000(RWX, 훅 0개), 종료 센티널을 매핑한다.
태스크는 EL1h, DAIF 마스크, CPACR FP 허용 상태로 시작하므로 `dc`/`ic`/`tlbi`/`dsb`/`isb`/`msr`가 PE와 같게 실행된다. `PeEmulator::launch(program, entry, words, cap)`가 bootstrap의 Run 한 번을 재현한다.

### 측정값 (2026-09-29, 에뮬레이트 PE, union 모드, guest 03:29)

| 항목 | 값 |
|---|---|
| 로더 준비 (발사 2회) | 1,365,715 명령, 5.7 ms |
| boot | 320.81 M 명령, 4.99 s (`--no-count`, 64 M 명령/s), 7.3 s (계수 훅) |
| 프레임, `-warp 1 1` 입력 0건 | 15.5–15.7 M 명령, 280.8 ms (`--no-count`, 56 M 명령/s), 433.7 ms (계수 훅, 36 M 명령/s) |
| 프레임, 전진 + 발사 유지 | 16.1–24.8 M 명령, 평균 19.18 M, 360.5 ms |
| HBM Device 접근 (cached) | 0회, 코드와 데이터가 모두 WB 별칭을 지난다 |
| CPU와 비교 | gametic 40(seq 35)과 gametic 105(seq 100, ↑ + 발사 유지)에서 `RUN/frame` 65,032 B가 CPU wasm-direct 실행과 바이트 단위로 같다 |
| 실제 PE 추정 | 프레임 15.5 M 명령: 1 GHz·IPC 1에서 15.5 ms(64 fps), IPC 0.5에서 31 ms(32 fps). boot 0.32–0.64 s. 발사마다 로더 복사 436 B와 mailbox PDMA 약 70 KB가 더해진다 |

`--memory device`(별칭 대신 Device HBM)는 boot 8,806 명령째 `polydoom_boot text+0x4b260`의 8바이트 접근(0xc0ff9cadfc, 4바이트 정렬)에서 정렬 규칙으로 멈춘다. 그래서 실제 PE 경로는 WB 별칭을 기본으로 쓴다.

### `wasm-direct run` 으로 RNGD에 올리는 길

- `/mnt/build/polydoom/bin/wasm-direct-production`(09-25)과 노드의 `/mnt/build/polytime-*-vm/stage/wasm-direct`(09-24~26)는 `POLYTIME_NPU_PCI`/`POLYTIME_NPU_BOOTLOADER`/`POLYTIME_NPU_FIRMWARE`/`POLYTIME_NPU_MODEL_NATIVE` 환경 변수의 "RNGD placement" 경로와 `--machine-npu-*` 텐서 주소 플래그를 제공한다. 이 경로는 모델 텐서 커널(matmul, silu, reduction) 호출 지점을 VM 안 virt-pci/vfio 세션에 붙인다.
- `/mnt/build/connected-data-lake/target/release/wasm-direct`(09-29)는 `run --polytime-mode aot --polytime-npu-deployment FILE`(`POLYTIME_NPU_DEPLOYMENT`)을 제공한다. 배치 JSON은 `model`(체크포인트 디렉터리), `layout`(DescriptorLowering), `loader_identity`, `calls`/`calls_file`(word_count, dynamic_words, inputs/outputs 범위, device_writable_inputs, index_inputs, mask_input), `device`(`module`, `chips[{chip, pe_mask, ring_entries, hbm_base, hbm_size, devfs, sq_thread_idle}]`, `ats`)다. 표시 호출은 `prepare_offloads`가 만든 FXB/EDF 텐서 스테이지로 가고, 호출 지점은 `resident_call(file, memory, context)`가 인자 워드 배열의 텐서 포트를 복사해 실행한다.
- DOOM이 이 경로에서 PE로 가려면 `linear_mirror` 배치 종류가 필요하다: (1) `rngd-compile`과 같은 raw AArch64 하강(LinearMemory guest 스택, 주소 취득 함수 union, 호스트 호출 트랩 스텁, import 재번호), (2) 이 로더를 상주 태스크로 올리고 텍스트를 HBM 아레나에 두는 적재기, (3) 첫 호출 전에 사용 중인 선형 메모리(정적 데이터, 힙, WAD)를 4 GiB 아레나로 올리고, 호출마다 R0 기준 선언 범위만 주고받는 호출 규약(입력 `[16,24)` 시계·tic_limit, `[44,560)` 입력 링; 출력 `[8,28)` state·status·gametic, `[560,69696)` input_read·프레임·콘솔), (4) 장치 R0(상태)를 guest R0로 돌려주는 반환 처리. 이 네 가지를 갖춘 wasm-direct를 `--polytime-npu-deployment polydoom-rngd.json`으로 실행하면 `polydoom/play` work가 그대로 `polydoom_frame`을 PE로 보낸다.

## RNGD 실제 카드

구조: CPU가 돌리는 같은 `polydoom_guest.poly`를 자체 컴파일러(`rngd-compile`)가 AArch64 PE 이미지로 내리고, 자체 드라이버(`furiosa_rngd` own r13 모듈 + `rngd-device` `PeDevice`)가 PE 하나를 올려 1 GiB 경계 HBM 영역 하나에 선형 메모리 4 GiB, 레지스터 파일과 네이티브 스택 2 MiB, 진입점 텍스트를 PDMA로 싣고, 436 B 스텁을 상주 태스크 1번으로 한 번 적재한 뒤 진입점마다 발사 워드로 Run 한다. 스텁은 HBM WB 별칭(VA = PA + 64 GiB, L1 `0x212a00 + 8k`)을 설치하고 텍스트를 HBM에서 곧바로 실행한다.

`PeDevice`: `open`(부트스트랩, INIT, 영역 예약) · `write_linear` / `read_linear` · `load_stub` · `call(words) → RunStatus`(0 Completed, -5 TaskException: ESR/FAR는 PE-local 0x2b00b0/0x2b00b8, -22 Rejected, 그 밖의 errno Failed) · `read_call_block`(native status, R0, R1) · `read_frame`(mailbox `[564, 65596)` = `RUN/frame` 65,032 B, PDMA 1회) · `alias_gigabytes`.

```sh
./polydoom.sh rngd-stage     # 워크스테이션: scp만 한다. 노드 /mnt/build/polydoom-rngd-vm/stage 에 적재
ssh furiosa-npu-sandbox sudo /mnt/build/polydoom-rngd-vm/run-polydoom-rngd-vm.sh serve     # 카드 1장 VM 실행
ssh -Y -C furiosa-npu-sandbox /mnt/build/polydoom-rngd-vm/run-polydoom-rngd-vm.sh watch    # PC 창에 NPU 프레임, 키·마우스는 NPU 런으로
ssh furiosa-npu-sandbox sudo env POLYDOOM_RNGD_TICS=0 /mnt/build/polydoom-rngd-vm/run-polydoom-rngd-vm.sh serve   # 틱 한도 해제: F10 → Y까지 플레이
```

- serve 전제: 카드 4장 중 1장의 `/run/lock/polytime-rngd-<bus>-vm.lock`이 비어 있고, 그 카드가 `furiosa_rngd`에 묶여 있고, `/dev/rngd/*`를 여는 호스트 프로세스가 0개여야 한다.
- serve 순서: prepare(initramfs) → flock → `driver_override` = vfio-pci → VM(4 vCPU, 4 GiB) → VM 안 `insmod furiosa_rngd.ko` →
  `polydoom-rngd --backend device --poly $stage/polydoom_guest.poly --cache $stage/program --iwad $stage/doom.wad --args '-warp 1 1' --tics 350 --run-dir /trace/run --png /trace/shots --png-every 70`
  → `POLYDOOM_RNGD_EXIT rc=N` → `furiosa_rngd` 복원 → `work/trace/rngd-last.png`(`polydoom-viewer snap`).
- 공유: stage를 노드와 같은 경로에 읽기 전용 9p로, `work/trace`를 `/trace`에 읽기·쓰기 9p로 붙인다. stage의 `.poly` mtime을 초 단위로 맞춰 VM 안 러너가 program 캐시(키: 경로, 크기, mtime)를 곧바로 쓴다. 노드에서 같은 명령이 `(cached)`를 출력한다.
- `play.sh --npu device`가 serve(백그라운드)와 watch(전경)를 한 명령으로 묶는다(위 "NPU로 플레이").
- watch: guest의 `-polydoom-watch DIR` 모드를 `wasm-direct run`으로 실행한다. `DIR/frame`에서 seq가 바뀐 프레임을 X11 창에 그리고 창의 키·마우스를 `DIR/input` 링에 쓴다. 러너가 매 프레임 이 링을 mailbox로 옮기므로 PC에서 NPU 위 DOOM을 직접 조작한다.
- 환경 변수: `POLYDOOM_RNGD_TICS`(350), `_ARGS`(-warp 1 1), `_CHIP`(0), `_PE_MASK`(1), `_MEMORY`(cached), `_GUEST_MEM`(4G), `_RUN_SECONDS`(900), `_EXTRA`(러너 추가 옵션).
- 워크스테이션 측정(에뮬레이트 PE + watch, Xvfb): 195 프레임 전부 창에 표시, X11 키 7건이 입력 링을 지나 전진·발사(탄약 50→49)·회전으로 반영, 2.2–3.6 frames/s(에뮬레이터 속도).

`wasm-direct run` 격차: `polydoom/play` work의 `polydoom_frame(*mut Mailbox)` 호출은 지금 CPU에서 실행된다.
`wasm-direct-production`(09-25)과 노드 `polytime-*-vm/stage/wasm-direct`는 "RNGD placement"(`POLYTIME_NPU_PCI`/`_BOOTLOADER`/`_FIRMWARE`/`_MODEL_NATIVE`/`_CACHE_TASKS`, `--machine-npu-*` 텐서 주소 플래그, virt-pci/vfio 모델 텐서 커널)를,
`/mnt/build/connected-data-lake/target/release/wasm-direct`(09-29)는 `run --polytime-mode aot --polytime-npu-deployment FILE`(`prepare_offloads`가 표시 호출을 텐서 스테이지로 컴파일하고 `resident_call`이 R0 인자 워드 배열의 텐서 포트를 복사)을 제공한다.
두 경로 모두 텐서 포트 모양의 호출을 받으므로 mailbox 포인터 하나를 받는 `polydoom_frame`은 CPU에 머문다. 이 격차를 닫는 `linear_mirror` 배치 종류의 네 요소:
(1) `rngd-compile`과 같은 raw AArch64 하강, (2) 이 스텁을 상주 태스크로, 텍스트를 HBM 영역에, (3) 첫 호출 전 정적 데이터·힙·WAD를 4 GiB 영역에 1회 적재하고 호출마다 R0 기준 입력 `[16,24)`·`[44,560)`, 출력 `[8,28)`·`[560,69696)`만 전송, (4) 장치 R0(상태)를 guest R0로 반환.
