# polydoom

polydoom은 Doom2Rust 기반 Rust DOOM을 커스텀 rustc 타깃 `polyasm32-unknown-unknown`으로 빌드해
`.poly` 바이트코드로 만들고, wasm-direct(polytime) 런타임의 work `polydoom/play`로 실행한다.
게임 프레임은 guest의 X11 창으로 가거나, run 디렉터리의 파일 프로토콜로 GPU 뷰어에 전달되고, 뷰어는 WGSL 셰이더로 팔레트를 펼쳐 화면과 PNG로 출력한다.
같은 `.poly`의 프레임 진입점은 Furiosa RNGD PE(에뮬레이트 PE와 실제 카드)에서도 돈다(`polydoom-rngd`).

## 구성

| 경로 | 내용 |
|---|---|
| `engine/` | `polydoom-engine`: Doom2Rust `rust_doomgeneric` 엔진 (`no_std` + `alloc`, GPL-2.0, `LICENSE`, 출처는 `engine/README.md`) |
| `pure/` | `polydoom-pure`: 호스트 호출 0개인 공용 층 (mailbox, 파일 프로토콜, 인자, 인메모리 WAD 파일시스템, 엔진 플랫폼, 네 진입점 본문 `boot/tic/render/frame`, PNG 인코더). guest와 네이티브 도구(`bench`, `rngd`, `rngd-device`, `viewer`)가 함께 쓴다 |
| `guest/` | `polydoom-guest`: cdylib → `polydoom_guest.poly`, 순수 진입점 `polydoom_boot/frame/tic/render(*mut Mailbox)`(본문은 `polydoom-pure`), work `polydoom/play`(X11 창 또는 파일 I/O ↔ mailbox), X11 창 `guest/src/screen.rs`(X11 클라이언트는 `../wasm-direct-x11`), DOOM 키 표 `guest/src/keys.rs`, 인메모리 WAD 파일시스템 |
| `viewer/` | `polydoom-viewer`: x86_64 네이티브 뷰어 (wgpu Vulkan + winit), guest 실행, 키 주입, headless 렌더, PNG 저장 |
| `play.sh` | `ssh -Y` 직접 플레이: run 디렉터리와 사용자별 저장 디렉터리 준비 후 `wasm-direct run`으로 exec, `--npu emulate\|device`는 `play-npu.sh`로 이어진다 |
| `play-npu.sh` | play.sh가 읽어 들이는 NPU 경로: 백그라운드 `polydoom-rngd`(에뮬레이트 PE) 또는 `run-polydoom-rngd-vm.sh serve`(실제 카드) + 전경 watch 창 |
| `polydoom.sh` | `build` / `lean` / `play-build` / `cpu` / `play` / `play-stage` / `viewer` / `node` / `rngd-compile` / `rngd-emulate` / `rngd-stage` / `rngd-watch` / `x11` 편의 명령 |

이 디렉터리의 크레이트는 저장소 루트 cargo 워크스페이스의 멤버다 (루트 `Cargo.toml`의 `members`, `[workspace.dependencies]`, `[patch.crates-io]`, 루트 `Cargo.lock`).
각 `Cargo.toml`은 `crates/wasm-direct-core`의 패턴을 따른다: `[package]` 필드는 모두 `{ workspace = true }`, `[lints] workspace = true`, 의존성은 루트 `[workspace.dependencies]` 항목을 `{ workspace = true }`로 가져온다.
`engine/Cargo.toml`만 업스트림 라이선스 `license = "GPL-2.0-only"`를 직접 적는다. 할당은 `wasm-direct-core`의 `alloc` 기능이 맡는다.
릴리스 빌드 설정(`panic=abort`, `opt-level=3`, `codegen-units=16`, `overflow-checks=false`, `debug=false`, `strip=debuginfo`)은 `polydoom.sh`가 `CARGO_PROFILE_RELEASE_*` 환경 변수로 루트 `[profile.release]` 위에 얹는다.

guest는 하나다: `./polydoom.sh play-build`가 polyasm-stage1-current 툴체인(cranelift, `-Zbuild-std=core,alloc`)으로 빌드한
`/mnt/build/polydoom/target-play/polyasm32-unknown-unknown/release/polydoom_guest.poly`를 `wasm-direct-llvm`(play), `wasm-direct-production`(`cpu`, `viewer`, `node`, `x11`),
`polydoom-rngd-compile`과 `polydoom-rngd`(`rngd-compile`, `rngd-emulate`, `rngd-stage`, `play.sh --npu`)가 모두 읽는다.

## 직접 플레이 (ssh -Y, wasm-direct run)

게임 프로세스는 원격 호스트의 `wasm-direct run` 하나다. play.sh가 `RUN/polydoom.args`에 `-display $DISPLAY -xauth ${XAUTHORITY:-$HOME/.Xauthority}`를 쓰고, guest 안의 X11 클라이언트(`../wasm-direct-x11` 크레이트, guest 쪽 연결 `guest/src/screen.rs`)가 그 두 값으로
sshd의 X11 포워딩 포트(`localhost:10.0` = TCP 127.0.0.1:6010)에 MIT-MAGIC-COOKIE-1로 접속해 PC 화면에 `polydoom (wasm-direct run)` 창을 연다.
프레임은 변한 행만 320x200 픽스맵으로 가고 PC의 X 서버가 RENDER로 확대한다. 키는 keysym으로, 마우스는 DOOM 마우스 이벤트로 guest 입력 링에 들어간다.

PC 준비: Windows는 MobaXterm SSH 세션(X11-forwarding 켬) 또는 VcXsrv(XLaunch "Multiple windows") 뒤 `ssh -Y -C`, macOS는 XQuartz 실행 뒤 `ssh -Y -C`, Linux는 `ssh -Y -C`로 접속한다.
```sh
ssh -Y -C ubuntu@10.38.36.5 /mnt/build/polydoom/play.sh --warp 1 1                    # NPU 노드
ssh -Y -C h@10.38.36.88 ~/Library/Connected-Data-Lake/contrib/polydoom/play.sh        # 워크스테이션
ssh -Y -C -J h@10.38.36.88 ubuntu@10.38.36.5 /mnt/build/polydoom/play.sh --wad freedoom2 --warp 7
```

`play.sh [--wad doom1|freedoom1|freedoom2|<경로>] [--warp E M | --warp M] [--skill N] [--scale N] [--fps N] [--aspect] [--mouse] [--npu emulate|device] [-- DOOM 인자]`는
DISPLAY를 확인하고 `/tmp/polydoom-play-$USER/run.*`에 run 디렉터리와 `polydoom.args`를 만들고 조작표를 출력한 뒤
`POLYTIME_EMITTER=llvm wasm-direct-llvm run --namespace polydoom --name play polydoom_guest.poly`로 exec한다(eDMA는 기본값 io-uring). 기본값은 doom1, 640x400 창, 35 fps다.
`--npu emulate|device`를 더하면 같은 옵션으로 DOOM을 RNGD PE에서 돌린다(아래 "NPU로 플레이").

저장: 엔진의 저장 디렉터리는 run 디렉터리의 `.savegame/`(`guest/src/lib.rs` `SAVE_DIR`)이고, play.sh는 run마다 `RUN/.savegame`을 사용자별 영구 디렉터리
`POLYDOOM_SAVES`(기본 `/mnt/build/polydoom/saves/$USER`, 워크스테이션과 노드 모두 같은 경로)로 잇는다. guest는 부팅 전에 `.savegame/doomsav0.dsg`–`doomsav7.dsg`를 읽어 memfs에 올리고,
F2로 저장한 파일을 같은 이름으로 `RUN`에 내보낸다. 그래서 한 세션의 F2 저장을 다른 세션의 F3 메뉴가 그대로 불러온다. 배너의 `saves` 줄이 디렉터리와 채운 슬롯 수를 알린다.

런타임은 LLVM AOT 레인 `wasm-direct-llvm`(워크스테이션 `/mnt/build/polydoom/bin/wasm-direct-llvm`, 노드 `/mnt/build/polydoom/wasm-direct-llvm`)이고 play.sh가 `POLYTIME_EMITTER=llvm`과 `POLYTIME_LLVM_AOT_CACHE`(호스트의 `llvmaot-cache`)를 export한다.
guest는 `./polydoom.sh play-build`가 빌드한 `polydoom_guest.poly`(워크스테이션 `/mnt/build/polydoom/target-play/polyasm32-unknown-unknown/release/`, 노드 `/mnt/build/polydoom/`)다. NPU 표시 호출은 `guest/src/lib.rs`의 `#[inline(never)]` 도우미 `boot_marked`, `frame_marked`, `tic_marked`, `render_marked`에 있고, 각 도우미 본문은 `marker::<Accelerator, arch::Npu, _>(entry)(mailbox)` 한 줄이라 표시 바로 다음 블록이 직접 호출이다. play와 bench가 이 도우미를 부르고, `rngd-compile`이 이 이미지에서 네 진입점을 NPU 표시 진입점으로 찾는다.
guest 크레이트의 호스트 빌드는 examples/*/guest와 같은 선택 기능을 켠다: `cargo check -p polydoom-guest --features unwind`(`no_std`, wasm-direct-core의 unwinder) 또는 `--features std`(링크된 `std`가 `panic_impl`과 할당기를 가짐). guest lib의 harness 대상은 0개다(`test = false`, `bench = false`).
LLVM AOT 캐시에 맞는 `.so`가 비어 있는 실행이 LLVM 21로 `.so`를 한 번 컴파일하고(호출 그래프로 나눈 조각 136개를 모든 코어가 나눠 컴파일한다: 워크스테이션 48 스레드 4.1–4.9 s, 노드 128 스레드 약 1.8 s) 캐시에 두며, 열쇠가 맞는 실행은 3 ms 안에 캐시를 읽는다. `play-stage`가 노드에서 이 컴파일을 끝내 둔다.
`WASM_DIRECT=/mnt/build/polydoom/bin/wasm-direct-production`은 같은 guest로 machine-host AOT 레인을 고른다.
`polytime-machine-host` resident bank의 `lands()`는 착지마다 `Home::Register` 좌석을 새 값으로 두고, 저장소 트리로 빌드한 `wasm-direct-production`(`cargo build --profile production -p wasm-direct --no-default-features --features dylib-polytime,machine-targets,runtime-interpreter,runtime-jit`)도 resident bank를 켠 채 demo1을 끝까지 돌려 native와 같은 최종 프레임을 낸다.

| 키 | 동작 | 키 | 동작 |
|---|---|---|---|
| 화살표 | 이동, 회전 | Ctrl / Space | 발사 / 사용, 문 열기 |
| Shift / Alt | 달리기 / 옆걸음 | , . | 왼쪽, 오른쪽 옆걸음 |
| 1-7 / Tab | 무기 / 자동 지도 | Esc, Enter, Y, N | 메뉴, 선택, 응답 |
| F2 F3 F10 F11 | 저장, 불러오기, 종료, 감마 | - = | 화면 크기 |
| 마우스 | 왼쪽 발사, 오른쪽 옆걸음, 가운데 전진, 버튼을 누르고 끌어 회전 (`--mouse`: 포인터 이동만으로 회전) | F10 → Y, 창 닫기 | 게임 종료 |

`./polydoom.sh play-stage`가 play.sh, play-npu.sh, 런타임(`PLAY_WASM_DIRECT`, 기본 `wasm-direct-llvm`), guest(`PLAY_POLY`), doom1/freedoom1/freedoom2 WAD를 노드 `/mnt/build/polydoom`에 두고, 노드에서 `wasm-direct-llvm build --emit so`로 LLVM AOT 캐시를 채운다(노드 CPU znver5용, `cc`가 libc와 libgcc로 링크, LLVM은 런타임에 정적으로 들어 있다).
F10 → Y, 창 닫기(창 관리자의 WM_DELETE_WINDOW 또는 창 파괴), X 서버 연결 종료, `-polydoom-tics N`은 모두 창·소켓·파일을 닫고 exit 0으로 끝난다.
IWAD 읽기가 실패한 run은 창을 열기 전에 `polydoom: IWAD <경로> failed to load (...)`를 출력하고 exit 101로 끝난다.
`-polydoom-files`는 파일 프로토콜(뷰어, headless)을 고른다.
RENDER를 갖춘 X 서버는 서버에서 확대하고, 그 밖의 X 서버는 CPU로 확대한 스트라이프를 받는다. 무입력 345 프레임(9.8 s) 스트림은 X 서버로 2,013,052 B(204,828 B/s), 서버에서 22,628 B이고 guest CPU는 1 %다.

저장 이월 실행: 가짜 PC(Xvfb `-listen tcp` + openbox)에서 `ssh -Y -C`로 워크스테이션과 노드에 한 세션씩 `play.sh --warp 1 1`을 열어 전진 → F2 → Enter → 이름 `g7` → Enter → F10 → Y로 끝내고,
둘째 세션(`play.sh`, 타이틀 화면)에서 F3 → Enter를 누르면 두 호스트 모두 다음과 같다.
- 저장 파일 `doomsav0.dsg` 25,350 B가 `/mnt/build/polydoom/saves/$USER`에 남는다.
- 둘째 세션의 guest 출력에 `polydoom: loaded .savegame/doomsav0.dsg (25350 bytes)`가 찍히고, 불러온 E1M1 화면이 저장 직전 화면과 같다.
- 네 세션 모두 exit 0이고, F10 → Y 뒤 0.42–0.43 s에 끝난다.

### NPU로 플레이 (`play.sh --npu emulate|device`)

`--npu`를 붙이면 DOOM 본체는 RNGD PE 러너 `polydoom-rngd`가 같은 `.poly`의 AArch64 이미지(`rngd-compile`)로 돌리고, 전경의 `wasm-direct run`은 guest watch 모드(`-polydoom-watch RUN`)로 창을 맡는다.
창은 러너가 쓰는 `RUN/frame`을 그리고 창의 키·마우스를 `RUN/input` 링에 넣는다. 러너는 프레임마다 이 링을 mailbox로 옮긴다.
러너가 끝나면(틱 한도, F10 → Y) `RUN/frame` 끝 워드(65032..65036)가 0과 다른 값이 되고 창이 마지막 프레임을 그린 뒤 닫힌다. 러너 실행 중 창을 닫으면 play.sh의 trap이 러너를 멈춘다. 두 경로 모두 exit 0이다.

```sh
ssh -Y -C h@10.38.36.88 ~/Library/Connected-Data-Lake/contrib/polydoom/play.sh --npu emulate --warp 1 1   # 워크스테이션, 에뮬레이트 PE
ssh -Y -C ubuntu@10.38.36.5 /mnt/build/polydoom/play.sh --npu emulate --warp 1 1                        # 노드, 에뮬레이트 PE
ssh -Y -C ubuntu@10.38.36.5 /mnt/build/polydoom/play.sh --npu device --warp 1 1                         # 노드, 실제 RNGD 카드 1장
```

| 모드 | 호스트 | DOOM을 돌리는 쪽 | 창 |
|---|---|---|---|
| `--npu emulate` | 워크스테이션, 노드 | play.sh가 백그라운드로 띄우는 `polydoom-rngd --backend emulate --no-count`(Unicorn PE 에뮬레이터, 35 Hz 벽시계 페이싱, 로그 `RUN/rngd.log`) | 같은 호스트의 `wasm-direct run` watch, `RUN` = `/tmp/polydoom-play-$USER/npu.*/run` |
| `--npu device` | 노드 | `sudo -n run-polydoom-rngd-vm.sh serve`(카드 1장 VFIO VM 안 `polydoom-rngd --backend device`, `POLYDOOM_RNGD_TICS=0`) | 노드의 `wasm-direct run` watch, `RUN` = `/mnt/build/polydoom-rngd-vm/work/trace/run` |

- 짝 맞춤: 노드는 `/mnt/build/polydoom-rngd-vm/stage`의 `polydoom-rngd`, `polydoom_guest.poly`, `program/`, WAD를 한 묶음으로 쓴다(`./polydoom.sh rngd-stage`가 채우고 `.poly` mtime을 초 단위로 맞춘다). 워크스테이션은 `/mnt/build/polydoom/target/release/polydoom-rngd`, play-build `.poly`(`/mnt/build/polydoom/target-play/polyasm32-unknown-unknown/release/polydoom_guest.poly`), `/mnt/build/polydoom/rngd-cache/polydoom_guest.frame`을 쓴다. 프로그램 캐시 키는 `.poly` 경로·크기·mtime과 러너 실행 파일의 크기·mtime이고, 키가 바뀐 조합은 러너 시작 때 한 번 컴파일한다(play-build guest boot + frame 66 s). 배너의 `program ... (cached)`가 캐시 상태를 알린다. watch 창은 play.sh의 런타임과 `.poly`(CPU 플레이와 같은 파일)로 돈다.
- device 모드의 사전 점검(`play-npu.sh` `npu_device`, 모두 읽기 전용이고 조건 하나가 어긋나면 이유를 출력하고 exit 1로 끝난다):
  1. 호스트가 RNGD 카드(PCI vendor 0x1ed2)를 갖춘 노드이고 `/mnt/build/polydoom-rngd-vm/run-polydoom-rngd-vm.sh`가 실행 가능하다. 워크스테이션은 노드 명령과 `--npu emulate`를 안내한다.
  2. `work/serve.lock`의 flock이 비어 있다(`/proc/locks`). 다른 serve가 잡고 있으면 그 pid와 `work/serving` 내용을 출력한다.
  3. 카드 9d, 9e, e3, e4 가운데 `furiosa_rngd`에 묶이고, `driver_override`가 비고, `/dev/vfio/<group>`이 닫혀 있고, `/run/lock/polytime-rngd-<bus>-vm.lock`의 flock이 빈 카드가 하나 있다(serve의 `select_card`와 같은 기준). 네 장이 모두 잡혀 있으면 카드마다 이유(`driver=`, `driver_override=`, `vfio-group=`, `lock=`)와 보유 프로세스(`sudo -n fuser`로 찾은 group·잠금 보유자, `/proc/locks`의 pid, 카드를 이름에 담은 qemu 명령줄; pid마다 사용자, 경과 시간, 명령)를 출력한다.
  4. `sudo -n true`가 통과한다(serve는 NOPASSWD sudo 규칙으로 root가 된다).
  5. IWAD가 stage 안에 있다(doom1 → `doom.wad`, freedoom1/2). VM은 stage만 붙인다.

  점검을 통과하면 serve를 백그라운드로 띄우고(`POLYDOOM_RNGD_OWNER_PID` = play.sh pid), serve가 `work/serving`을 만든 뒤 창을 연다. 창을 닫거나 Ctrl-C를 누르면 play.sh가 `sudo -n kill -TERM`으로 serve를 멈추고, serve가 VM을 끄고 카드를 `furiosa_rngd`로 되돌린다. VM 상한은 `POLYDOOM_RNGD_RUN_SECONDS`(play 기본 3600 s)다.
- 배너: 백엔드, 러너, `.poly`, 프로그램 캐시, IWAD, DOOM 인자, run 디렉터리를 출력하고, 러너가 6프레임을 넘기면 `==> npu emulate: PE frame time ...`을, 끝에 `rngd summary`와 전체 평균 프레임 시간을 출력한다. `RUN/shots/`에 첫 프레임과 마지막 프레임 PNG가 남는다.
- 노브: `POLYDOOM_RNGD_ROOT`, `RNGD`, `RNGD_POLY`, `RNGD_CACHE`, `POLYDOOM_NPU_RUNNER_EXTRA`(러너 추가 옵션, 예: `--split`), `POLYDOOM_RNGD_RUN_SECONDS`.
- 실행 결과(play-build guest):

| 실행 | 결과 |
|---|---|
| 노드 `--npu emulate --warp 1 1 -- -polydoom-tics 350`, 가짜 PC(Xvfb :98 `-listen tcp` + openbox)에서 `ssh -Y -C` | stage 프로그램 cached, boot 1.39 s, PE 프레임 68.6 ms(14.59 frames/s) 73 프레임, 창의 ↑ 유지와 F10 → Y가 입력 링을 지나 PE run을 끝낸다(끝 워드 0x101, status 1 quit), polydoom-rngd rc 0, wasm-direct rc 0, 남은 polydoom 프로세스 0개 |
| 워크스테이션 `./polydoom.sh rngd-emulate`(`RNGD_TICS=70`, `--fast`, 계수 훅 켬) | 프로그램 컴파일 118.8 s, boot 199.82 M 명령 4.88 s, 스텝 평균 10.51 M 명령 293.6 ms(E1M1 프레임 15.5 M 명령 약 440 ms), 107 프레임, status 2(틱 한도), rc 0 |

## 빌드

x86_64 도구(뷰어, `polydoom-rngd`, `polydoom-rngd-compile`)는 `/mnt/build/polydoom/target`에, guest는 `/mnt/build/polydoom/target-play`에 둔다.
모든 빌드는 저장소 루트에서 루트 워크스페이스의 `-p <크레이트>`로 돈다. `polydoom.sh`의 `cargo_release`가 같은 명령을 `--manifest-path <루트>/Cargo.toml`로 부른다.

```sh
# 저장소 루트에서. polydoom.sh의 릴리스 설정 (루트 [profile.release] 위에 얹는다)
R=(CARGO_PROFILE_RELEASE_PANIC=abort CARGO_PROFILE_RELEASE_OPT_LEVEL=3 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
   CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=false CARGO_PROFILE_RELEASE_DEBUG=false CARGO_PROFILE_RELEASE_STRIP=debuginfo)
# guest: polyasm32 .poly (cranelift 백엔드, polyasm-stage1-current 툴체인, core/alloc 재빌드) = polydoom.sh play-build
env "${R[@]}" CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS='-Zcodegen-backend=cranelift' \
    cargo +polyasm-stage1-current build --release --target-dir /mnt/build/polydoom/target-play --lib -p polydoom-guest \
    --target polyasm32-unknown-unknown -Zbuild-std=core,alloc
# x86_64 도구 (기본 nightly): polydoom.sh가 명령마다 부르는 -p 하나씩 그대로 쓰면 cargo가 빌드를 재사용한다
env "${R[@]}" cargo build --release --target-dir /mnt/build/polydoom/target -p polydoom-viewer        # build, viewer, node, x11
env "${R[@]}" cargo build --release --target-dir /mnt/build/polydoom/target -p polydoom-rngd-compile # rngd-compile
env "${R[@]}" cargo build --release --target-dir /mnt/build/polydoom/target -p polydoom-rngd         # rngd-emulate, rngd-stage, play.sh --npu
# guest와 뷰어를 한 번에: contrib/polydoom/polydoom.sh build
```

polyasm-stage1-current 툴체인은 `3rd/contrib/rust/build/x86_64-unknown-linux-gnu/stage1`이다. sysroot를 다시 채우는 명령:

```sh
cd 3rd/contrib/rust
python3 x.py build --config ../../../bootstrap.toml --stage 1 library --target x86_64-unknown-linux-gnu
```

산출물: `/mnt/build/polydoom/target-play/polyasm32-unknown-unknown/release/polydoom_guest.poly` (8,881,318 B),
`/mnt/build/polydoom/target/release/polydoom-viewer`, `polydoom-rngd`, `polydoom-rngd-compile`.
guest의 할당기는 `wasm-direct-core`의 `alloc` 기능 하나다: LLVM AOT 비트코드(`POLYTIME_LLVM_AOT_KEEP_IR`)의 `llvm-nm`에 `__rust_alloc`, `__rust_dealloc`, `__rust_realloc`, `__rust_alloc_zeroed`가 한 벌 있고,
모두 `wasm_direct_core`가 인스턴스화한 dlmalloc으로 이어지며, `.poly` 기호 표의 전역 할당기 static은 `wasm_direct_core::alloc::GLOBAL_ALLOC` 하나다.

장치용 lean 빌드는 같은 툴체인에서 `core`/`alloc`을 `panic=immediate-abort`로 다시 빌드해 패닉 경로에서 `core::fmt`를 걷어 낸다
(`./polydoom.sh lean`, 산출물 `/mnt/build/polydoom/target-lean/polyasm32-unknown-unknown/release/polydoom_guest.poly`, 8,648,237 B):

```sh
# 저장소 루트에서, R은 위 릴리스 설정
env "${R[@]}" CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS='-Zcodegen-backend=cranelift -Zunstable-options -Cpanic=immediate-abort' \
    cargo +polyasm-stage1-current build --release --target-dir /mnt/build/polydoom/target-lean --lib -p polydoom-guest \
    --target polyasm32-unknown-unknown -Zbuild-std=core,alloc
```

## 실행: CPU (wasm-direct 단독)

```sh
mkdir -p RUN && cd RUN
ln -s /mnt/build/polydoom/wad/doom1.wad doom1.wad
echo "-iwad doom1.wad -warp 1 1 -polydoom-tics 350 -polydoom-files" > polydoom.args
head -c 516 /dev/zero > input
/mnt/build/polydoom/bin/wasm-direct-production run \
    --namespace polydoom --name play /mnt/build/polydoom/target-play/polyasm32-unknown-unknown/release/polydoom_guest.poly
/mnt/build/polydoom/target/release/polydoom-viewer snap frame last.png
```

wasm-direct는 기본 eDMA인 io-uring으로 실행하고 명령은 `wasm-direct-production run ...` 형태로 쓴다. `./polydoom.sh cpu -warp 1 1 -polydoom-tics 70`이 같은 순서를 실행하고
`polydoom: tic limit at gametic 70, 107 frames, 34.98 frames/s`를 출력한 뒤 exit 0으로 끝난다.

guest의 파일과 소켓은 io-uring 규칙을 따른다. 오래 쓰는 디스크립터(`RUN/input`, `RUN/frame`, watch의 `DIR/frame`·`DIR/input`, X11 소켓)는
`File::forget()`·`into_raw_fd()`로 원시 디스크립터로 들고, 성공·오류 모든 경로에서 `close().await`로 닫은 뒤 결과를 돌려준다.
짧게 쓰는 파일(인자, WAD, DOOM 저장 파일, Xauthority, `/etc/hosts`, `/proc/self/stat`)은 열기 → 작업 → `close().await` → 작업 결과 순서를 지킨다.
io-uring eDMA는 `O_CREAT`가 붙은 열기에만 열기 플래그를 커널로 전달하므로, 쓰기용 열기는 `create()`를 함께 붙인다.
watch의 `DIR/frame`은 `read_only()`로, `DIR/input`은 `read_write().create()`로 연다. 링을 만드는 쪽은 모두 호출한 계정의 uid로 `DIR/input`을 만든다(`play-npu.sh`, device run의 serve는 `run-polydoom-rngd-vm.sh`의 `reset_run_dir`가 `SUDO_UID:SUDO_GID`로 넘긴다).

## 실행: GPU 뷰어

```sh
V=/mnt/build/polydoom/target/release/polydoom-viewer
# headless (로컬은 lavapipe, 노드는 NVIDIA Vulkan)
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
- 창 모드에서 화살표, Ctrl(발사), Space(사용), Shift(달리기), Esc, Enter, 문자와 숫자 키를 guest로 보낸다.
- 로컬 lavapipe는 `VK_ICD_FILENAMES=/usr/share/vulkan/icd.d/lvp_icd.json`으로 고른다.

NPU 노드(`furiosa-npu-sandbox`, RTX PRO 6000 x2)는 NVIDIA ICD(`/etc/vulkan/icd.d/nvidia_icd.json`)를 갖추고
Vulkan 로더 `libvulkan.so.1`을 따로 요구한다. `./polydoom.sh node -warp 1 3 -polydoom-tics 210`이
뷰어, 런타임(`WASM_DIRECT`, 기본 `wasm-direct-production`), guest `.poly`(`POLY`, 기본 play-build 산출물), WAD, 로더를 노드 `/mnt/build/polydoom/viewer-node/`로 복사하고 `LD_LIBRARY_PATH=lib`로 headless 실행 후 PNG를 `shots/node/`로 가져온다. 이 사본은 `play-stage`가 두는 `/mnt/build/polydoom/polydoom_guest.poly`와 따로 선다.

## 실행: X11 화면 (CPU 게임 + GPU 그리기)

`./polydoom.sh x11 local`은 로컬 X11 화면을 띄운다.
- 자체 Xvfb(`:57`부터 빈 디스플레이, 1280x1024x24), openbox, `top` xterm을 띄우고 뷰어를 창 모드(`--scale 3 --aspect`, `-warp 1 1`)로 실행한다.
- guest(`POLY`, 기본 play-build 산출물)는 wasm-direct가 CPU에서 돌린다. 뷰어는 wgpu 팔레트 셰이더로 X11 창에 그리고 창 제목에 GPU 어댑터를 표시한다.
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

## 측정값

| 실행 | 결과 |
|---|---|
| 로컬 headless lavapipe, 타이틀/데모 루프 | 700 프레임, 타이틀 → demo1 장면, 게임 진행 35 fps |
| 로컬 headless, `-warp 1 1` + 입력 18건 | guest 35.00 frames/s, 전진·발사(탄약 50→48)·회전 반영 |
| 로컬 headless, freedoom1.wad | Freedoom Phase 1 타이틀과 데모 장면 |
| 로컬 창 모드 (Xvfb, 4:3, sRGB 표면) | freedoom1 E1M1, 입력 반영, 35.00 frames/s |
| 노드 NVIDIA RTX PRO 6000 headless | 어댑터 `NVIDIA RTX PRO 6000 Blackwell Server Edition (Vulkan, 595.84)` |
| 노드 `-timedemo demo1` | `timed 5026 gametics in 153 realtics (1149.738525 fps)` |

## 성능 비교 (native / polyasm)

기록 폴더(스크립트 하나와 결과):
- [`benchmarks/bench-llvmaot-recheck-20260930T015920/`](../../benchmarks/bench-llvmaot-recheck-20260930T015920/): 워크스테이션 코어 12 고정, 레인 native · prev2 · new · knobs · regwide · oldw를 번갈아 5회. new 레인은 aot 수정 런타임 `wasm-direct-llvm`(76,567,096 B)이다.
- [`benchmarks/bench-llvmaot-abi-20260930T023131/`](../../benchmarks/bench-llvmaot-abi-20260930T023131/): `image.rs` `declared_mask`가 공유 슬롯 번호(polyasm-llvm-emit)와 뱅크별 번호(cranelift guest)의 합집합을 쓰는 `wasm-direct-llvm`의 W2, W1 1회씩(코어 자유 배치).

작업: W1 `-warp 1 1 -skill 3` 무입력 2100 tic, W2 `-timedemo demo1` 5024 tic. 타이머는 host I/O를 뺀 tic 루프만 감싸고, eDMA는 기본값 io-uring이다.
값은 ms/tic 중앙값 [최소–최대]이고, native 대비 배수는 레인별 최소값의 비다(최소값이 다른 세션의 부하 파동에서 가장 멀다).

| 변형 | W1 ms/tic | W2 ms/tic | native 대비 배수 W1 / W2 | 부트 ms | DOOM W2 줄 | 방출 cold / warm | 기록 |
|---|---|---|---|---|---|---|---|
| native executable (x86_64 `polydoom-bench`) | 0.1627 [0.1222–0.2300] | 0.1627 [0.1593–0.3038] | 1 / 1 | 4.10 [3.63–10.26] | 2586.9 fps 3회, 2549.4, 1891.5 | — | recheck |
| native polyasm, LLVM AOT (`wasm-direct-llvm`, `POLYTIME_EMITTER=llvm`) | 0.1368 [0.1344–0.2719] | 0.1706 [0.1670–0.3028] | 1.100 / 1.048 | 5.35 [3.28–18.36] | 4397.75 fps 4회, 3319.1 | 4.86 s / 0.002 s | recheck (new) |
| LLVM AOT, `declared_mask` 합집합 | 0.1373 (1회) | 0.2179 (1회) | 1.12 / 1.37 | — | `timed 5026 gametics in 40 realtics (4397.750000 fps)` | 캐시 비움 | abi |
| native polyasm, machine-host AOT | 0.8057 [0.8042–0.8170] | 1.2963 [1.2764–1.3063] | 6.59 / 8.24 | 32.87 [17.59–166.75] | 264–269 realtics, 653.9–666.3 fps | 3.46 s / 3.46 s (실행마다 방출) | 폴더 밖 원자료 |
| wasm32 (Rust→wasm32 `.cwasm`, Wasmtime) | 0.1996 [0.1994–0.1997] | 0.2548 [0.2545–0.2568] | 1.63 / 1.62 | 5.49 [5.33–5.71] | 84–85 realtics, 2069.5–2094.2 fps | 2.73 s / `.cwasm` 적재 | 폴더 밖 원자료 |
| polytime polyasm (JIT) | 229.76 [228.25–236.15] | 319.31 [317.82–320.49] | 1872 / 2031 | 3660 [3615–3756] | 56186 realtics, 3.13 fps | — | 폴더 밖 원자료 |

- 같은 recheck 폴더의 제한 비용: aot-3 제한(블록 지역 경계, knobs vs regwide) W1 +10.20 %, W2 +7.89 %; aot-3 제한(확장 경계, new vs regwide) W1 +5.41 %, W2 +4.64 %; aot-3 + aot-5 제한(knobs vs oldw) W1 +11.24 %, W2 +8.17 %; new vs prev2 W1 +6.58 %, W2 +4.44 %.
- machine-host AOT, wasm32, JIT 행의 배수는 각 행과 같은 측정 묶음의 native(W1 0.1222, W2 0.1574; JIT는 0.1227, 0.1572) 기준이고, 원자료는 `/mnt/build/polydoom/scratch/llvmaot_bench/run-a/`와 `/mnt/build/polydoom/scratch/bench/`에 있다.
- native executable: nightly rustc 09ee43b2d(LLVM 22.1.8)로 빌드한 `polydoom-bench`가 기준선이다.
- LLVM AOT: `contrib/polytime-llvm-aot`가 레코드마다 LLVM 함수 하나를 만들고 `default<O3>` + 인라인 문턱 1000, 호스트 CPU(icelake-server)로 `.so`를 방출한다. guest는 play-build `polydoom_guest.poly`(8,651,019 B)다.
  - 코드: 4 바이트 주소 접근은 machine-host와 같은 `zext32(base) + sext(disp)` 주소를 쓴다. `.so`는 `cc`가 libc와 libgcc로 링크해 `memcpy`가 libc의 기본 기호 판 `memcpy@GLIBC_2.14`에 묶인다. 몸체의 선언 인자와 답은 계약의 뱅크별 슬롯(x 슬롯과 f 슬롯을 따로 센다)으로 읽는다.
  - 컴파일: 호출 그래프로 모듈을 조각 136개로 나눠 48 스레드가 컴파일한다(4456 레코드, 2185 프레임 이동, 814 특수화, 4.1–4.9 s). 조각 객체는 `llvmaot-cache/parts/`에, `.so`는 캐시에 두어 0.002 s에 다시 쓴다. 공유 객체 열쇠는 요청한 나누기 선택지로 만들어 한 코어에 묶인 실행도 조각 `.so`를 연다.
  - 프로세스 전체 시간과 부트의 차이는 guest 앞 준비(이미지 두 번 읽기·해독·적재 약 0.13 s)와 첫 io-uring 완료 대기 약 0.1 s다. 가장 긴 `io_uring_enter` 0.115 s 동안 `/proc/vmstat`의 `compact_stall`과 `compact_fail`이 함께 18 늘었다(THP 직접 compaction 18회가 모두 실패).
- machine-host AOT: 같은 guest를 실행마다 3.46 s에 방출하고, 프로세스 전체는 W1 5.45 s, W2 10.23 s다.
- wasm32: `build --emit cwasm` 2.73 s로 만든 `.cwasm`을 읽어 돌고, 프로세스 전체는 W1 0.43 s, W2 1.29 s다.
- JIT: 물리 코어 10개에서 동시에 10회 돈 값이다(부하 1.7 → 약 12). `--polytime-interpreter`를 붙여도 231.3 ms/tic으로 같은 속도다.
- 부트: 두 AOT 레인의 부트는 선형 메모리 첫 접근의 페이지 폴트를 품고, 여유 메모리와 스왑 상태에 따라 흔들린다(recheck 레인 전체 3.27–383.45 ms). 레인별 최소값(LLVM AOT 3.28 ms, native 3.63 ms)이 계산 시간이다.
- 다른 입력 `guest-llvm.poly`(rustc LLVM 백엔드): LLVM AOT는 1250 레코드를 컴파일한 뒤 부트에서 `trap kind 1 record 483 pc 653181`(SIGILL)로 멈추고, machine-host는 SIGSEGV로 멈춘다. record 483 본문이 이미지 안에서 Trap 한 단계로 적힌 toolchain(polyasm-llvm-emit) 결함이므로 표는 cranelift guest를 쓴다.
- 최종 프레임 (`cmp`): recheck의 모든 레인 60회에서 프레임 본문 `[8, 65032)`가 native `w1-final.frame`·`w2-final.frame`과 같다. 머리 8 B(seq, gametic)는 native W1 2095/2100, W2 5024/5026이고 LLVM AOT 레인 W1 2142/2101, W2 5065/5026이다. abi 폴더의 W1, W2 본문도 native와 같다.
- 런타임 빌드와 선택: 기본 방출기는 machine-host이고 `POLYTIME_EMITTER=llvm` 또는 `--polytime-emitter llvm`이 LLVM AOT를 고른다.
- LLVM AOT 캐시(`contrib/polytime-llvm-aot/src/cache.rs`, `lib.rs`):
  - 디렉터리: `POLYTIME_LLVM_AOT_CACHE`가 경로면 그 경로, `off`나 `0`이면 캐시 끔. 변수가 비면 `$XDG_CACHE_HOME/polytime-llvm-aot`, 그다음 `$HOME/.cache/polytime-llvm-aot`를 쓴다. 두 변수가 모두 비면 캐시를 끄고, `parts/` 만들기가 실패한 디렉터리도 캐시를 끈 채 컴파일한다.
  - `.so` 열쇠: `<guest 이름>-<16진 열쇠>.so`. 열쇠는 `.poly`의 정규 경로·크기·mtime(ns), 런타임 실행 파일의 정규 경로·크기·mtime, 방출 선택지(코드 생성 판, CPU 이름과 기능, `default<O3>` 파이프라인과 인라인 문턱, 평면 파이프라인, 상태 값, 스택 geometry, `_TRAP`, `_OPTIONS`, `_GUEST_FRAMES`, 조율 선택지, 나누기 선택지, `_LEVEL`, `_FROM_IR` 경로와 길이)를 FNV-1a로 접은 값이다. 상주 오프로드 호출이 있는 방출은 `.so` 캐시를 건너뛴다.
  - 조각 객체: `<캐시>/parts/`에 조각 문장, CPU 이름과 기능, `_OPTIONS`, 코드 생성 판, 파이프라인에서 나온 지문으로 둔다. 방출기나 guest가 바뀌어도 문장이 같은 조각은 다시 쓰고, 다시 쓴 조각의 mtime을 갱신한다. 파일이 8192개를 넘으면 mtime 오름차순으로 지워 6144개로 줄인다.
  - 노브: `POLYTIME_LLVM_AOT_CACHE`, `_CPU`, `_FEATURES`, `_LEVEL`(기본 `default<O3>`), `_FLAT`(기본 `default<O1>`), `_FLAT_CODEGEN`(기본 0), `_SPLIT`(`off`, `import=`, `target=` 등), `_INLINE`(기본 1000, `off`면 LLVM 기본 225), `_ALWAYS`, `_MEMORY`, `_ZERO`, `_TAINT`, `_TRAP`(`status`), `_OPTIONS`, `_GUEST_FRAMES`, `_KEEP_IR`, `_KEEP_OPT`, `_KEEP_PARTS`, `_EXPLAIN`(`2`면 큰 단위 목록까지), `_FROM_IR`. 스레드가 4개보다 적으면 모듈 한 개로 컴파일한다.

```sh
env CARGO_TARGET_DIR=/mnt/build/polydoom/target-llvmaot LLVM_SYS_211_PREFIX=/usr/lib/llvm-21 \
    cargo build --release -p wasm-direct --no-default-features --features dylib-full,runtime-jit,wasm-direct-dylib-polytime/llvm
cp /mnt/build/polydoom/target-llvmaot/release/wasm-direct /mnt/build/polydoom/bin/wasm-direct-llvm
POLYTIME_EMITTER=llvm /mnt/build/polydoom/bin/wasm-direct-llvm run --namespace polydoom --name bench guest.poly
```

- AOT resident bank: x86_64 AOT lane(`polytime-machine-host`)의 `lands()`는 착지에서 `Home::Register` 좌석을 새 값으로 둔다. 반환이나 멈춤 뒤의 죽은 흐름이 남긴 낡은 상태가 착지로 새면 `PopFrame`의 freshen이 호출자 칸을 살아 있는 레지스터 위에 다시 읽어 demo1이 어긋난다(W2 최종 프레임 52195 B 차이). 저장소 트리로 빌드한 `wasm-direct-production`이 이 착지 규칙을 담고, W2 값은 1.2924 ms/tic다.
- wasm32: `cargo +nightly build --release --lib -p polydoom-guest --target wasm32-unknown-unknown` (`+simd128`, rustc 09ee43b2d, LLVM 22.1.8) → `wasm-direct build --emit cwasm` (2.72 s) → `wasm-direct run`(Wasmtime을 담은 빌드, 기본 기능). 최대 메모리 36.9 MB이고, machine-host AOT 대비 W1 4.06배, W2 5.07배 빠르다.
- polyasm→wasm32: `contrib/polytime-machine-wasm`이 `atomic.fence`와 바이트·little-endian 원자 load, store, 읽기-수정-쓰기, compare-exchange를 threads 명령으로 내므로, jiff 벽시계를 읽는 guest 전체가 `build --emit wasm`으로 내려간다. 이 모듈은 호스트 호출 레코드를 닫힌 seam으로 두어 `wasm-direct run`의 파일·시계 서비스 밖에 서고, `R_Init`의 `release_lump_name("TEXTURE1")`에서 결과값 결함으로 trap한다. 두 결함 모두 `polytime-machine-wasm`의 몫이고 이 lane은 표 밖에 둔다 (원자료 `/mnt/build/polydoom/scratch/bench/wasm32/`).
- DOOM의 realtics는 루프 앞 화면 전환 약 39 tic을 함께 세므로 W2 배수는 벽시계 tics/s로 계산한다.

## 프로토콜 요약

정수는 모두 little-endian이다. run 디렉터리 `RUN`이 guest의 작업 디렉터리다.

- `RUN/polydoom.args`: 공백으로 나눈 DOOM 인자. 이 파일이 부재할 때 guest는 `-iwad doom1.wad`로 시작한다. `-polydoom-tics N`과 `-polydoom-split`(프레임마다 `polydoom_tic` + `polydoom_render` 호출)은 guest가 직접 소비한다.
  X11과 watch 선택지(`guest/src/screen.rs` `Options`): `-display HOST:N`(X11 창의 유일한 디스플레이 출처, 비면 파일 프로토콜), `-xauth PATH`(MIT-MAGIC-COOKIE-1을 읽는 Xauthority 파일), `-polydoom-scale N`(1–8, 기본 2), `-polydoom-aspect`, `-polydoom-fps N`(1–1000, 기본 35), `-polydoom-mouse`, `-polydoom-watch DIR`, `-polydoom-files`.
- `RUN/input` (516 B): 오프셋 0 `u32 write_count`, 오프셋 4부터 `u16` 이벤트 256개 링.
  키 이벤트는 하위 8비트 DOOM 키 코드, 비트 15 = 뗌이다. 마우스 이벤트는 비트 14(`INPUT_MOUSE` 0x4000)를 켜고, 비트 10–12에 버튼(왼쪽, 오른쪽, 가운데), 비트 13에 축(0 x, 1 y), 비트 0–9에 부호 있는 이동량을 담는다.
  뷰어와 watch 창이 `ring[write_count % 256]`에 쓰고 `write_count`를 올린다. guest는 자체 `read_count`로 `[read_count, write_count)`를 소비한다.
- `RUN/frame` (65032 B): 0 `u32 seq`, 4 `u32 gametic`, 8 팔레트 256 x RGBA8, 1032 팔레트 인덱스 320x200 (행 우선).
  guest는 `[4..65032)`를 쓰고 마지막에 `seq`를 쓴다. 뷰어와 watch 창은 본문 앞뒤의 seq가 같을 때 프레임을 채택한다.
- 키 코드: →0xae ←0xac ↑0xad ↓0xaf, Enter 13, Esc 27, 발사 0xa3, 사용 0xa2, RShift 0xb6, Tab 9, 문자·숫자는 ASCII 소문자.
- guest는 종료 확인(`y`), `-polydoom-tics N`, timedemo 끝에서 work를 정상 종료한다.
- `RUN/frame` 65032..65036: watch 대상 백엔드의 끝 워드. 실행 중 0(또는 파일 길이 65032)이고, `polydoom-rngd`가 끝에서 `0x100 | status`(오류 `0x1ff`)를 쓰고, 러너를 띄운 play.sh가 러너 종료 뒤에도 0이면 `0x200 | 종료 코드`를 쓴다. `-polydoom-watch` 창은 0과 다른 끝 워드를 본 다음 읽기에서 마지막 프레임을 그리고 닫는다.
- `RUN/.savegame/doomsav0.dsg`–`doomsav7.dsg`: 저장 파일. guest가 부팅 전에 읽고 엔진이 쓴 저장을 같은 경로로 내보낸다. play.sh는 `RUN/.savegame`을 `POLYDOOM_SAVES`로 잇는다.

## 라이선스와 출처

엔진은 Doom2Rust(`rust-doomgeneric`, GPL-2.0)에서 왔고, Doom2Rust는 id Software linuxdoom, Chocolate Doom, doomgeneric 계보의 코드를 Rust로 옮긴 결과물이다.
`engine/LICENSE`에 GPL-2.0 전문을, `engine/README.md`에 출처와 로컬 변경 목록을 둔다. polydoom 전체가 GPL-2.0-only로 배포된다.
DOOM 로고와 WAD 데이터는 각 WAD 배포 조건을 따른다 (doom1.wad 1.9, Freedoom 0.13.0 BSD).

## Mailbox 계약 (guest ↔ 백엔드)

`pure/src/mailbox.rs`(`polydoom_pure::mailbox`)의 `#[repr(C, align(64))] Mailbox`(69696 B = 64 x 1089)가 CPU work, PE 에뮬레이터, 실제 RNGD PE가 공유하는 유일한 경계다. guest, `polydoom-bench`, `polydoom-rngd`, `polydoom-rngd-device`, 뷰어가 모두 이 모듈과 `polydoom_pure::protocol`에서 오프셋과 크기를 가져온다.
모든 필드는 little-endian, 자연 정렬이고 오프셋 상수 `OFF_*`, 크기 `MAILBOX_BYTES`를 함께 둔다.

| 오프셋 | 필드 | 쓰는 쪽 |
|---|---|---|
| 0 / 4 | `magic` = 0x4d44_4f50 (`PODM`) / `layout` = 1 | 백엔드 |
| 8 / 12 | `state`(GameState 포인터, 부팅 전 0) / `status`(0 진행, 1 종료 확인, 2 틱 한도·timedemo 끝, 3 부팅 실패) | guest |
| 16 / 20 / 24 | `clock_ms`(단조 증가 벽시계) / `tic_limit`(0 = 한도 해제) / `gametic` | 백엔드 / 백엔드·guest / guest |
| 28 / 32 | `wad_ptr` / `wad_len`: 선형 메모리의 IWAD 바이트 | 백엔드 |
| 36 / 40 | `args_ptr` / `args_len`: UTF-8 DOOM 인자 | 백엔드 |
| 44 / 48 / 560 | `input_write` / `input_ring[u16; 256]` / `input_read` | 백엔드 / 백엔드 / guest |
| 564 / 568 / 572 / 1596 | `frame_seq` / `frame_tic` / `frame_palette[1024]` RGBA8 / `frame_pixels[64000]` | guest |
| 65596 / 65600 | `console_len` / `console[4096]` (백엔드가 비우고 0으로 되돌림) | guest |

바이트 `[44, 560)`은 `RUN/input` 이미지, `[564, 65596)`은 `RUN/frame` 이미지와 같은 배치다.

순수 진입점 (호스트 호출 0회, async 0개, 모두 `#[inline(never)] pub extern "C" fn(*mut Mailbox) -> i32`, 본문은 `polydoom_pure::{boot, tic, render, frame}`이고 네이티브 `polydoom-bench`가 같은 본문을 네이티브 포인터로 부른다):

- `polydoom_boot`: IWAD를 `wad_ptr`/`wad_len` 제자리에서 서비스하는 memfs, 인자 파싱, `init_game_state` + `doomgeneric_create`, `state` 기록. 성공 시 0.
- `polydoom_frame` = `polydoom_tic` 후 `polydoom_render`. 반환값은 `status`.
- `polydoom_tic`: 가상 시계를 `clock_ms`에 맞추고 `doomgeneric_tic`을 돌린 뒤 엔진의 종료 요청을 판정한다. 엔진의 `check_demo_status`가 timedemo 끝에서 `timed ...` 줄을 쓰고 `GGameState::timedemo_finished`를 세우면 2, 그 밖의 종료(종료 확인, `-playdemo` 끝, 녹화 데모 저장)는 1이다.
- `polydoom_render`: `doomgeneric_render`, 그린 프레임을 `frame_tic` → `frame_seq + 1` 순서로 게시, `gametic >= tic_limit`이면 `status = 2`.

CPU work는 네 진입점을 모두 도우미 `boot_marked`/`frame_marked`/`tic_marked`/`render_marked`의 `polyasm::property::marker::<Accelerator, arch::Npu, _>(f)(mailbox)`로 호출하고,
`rngd-compile`은 play-build 이미지에서 이 표시로 네 진입점을 NPU 표시 진입점으로 고른다.
CPU work는 부팅 전에 PWAD, 데모 파일, `RUN/.savegame/doomsav*.dsg`를 `memfs::stage`로 올리고, 엔진이 쓴 파일(저장, 녹화 데모)을 프레임마다 `RUN`으로 내보낸다.

## RNGD 오프로드 방향

- 백엔드는 WAD, 인자, mailbox를 선형 메모리에 두고 `clock_ms`와 입력 링을 갱신한 뒤 boot 1회, 프레임마다 frame(또는 tic + render)을 호출하고 프레임과 콘솔 필드를 읽는다.
- 렌더러의 컬럼/스팬 함수 포인터는 `match` 디스패치 enum이고, 렌더 경로의 `NetUpdate` 폴링은 0회다.
- tic + render 클로저가 PE 텍스트 예산(약 900 KiB)을 넘으면 `polydoom_tic`과 `polydoom_render`를 따로 올린다.
- 뷰어와 파일 프로토콜은 그대로 두므로 CPU, GPU, NPU 경로가 같은 PNG 출력 흐름을 공유한다.

## RNGD 컴파일러 (`rngd-compile`)

`polydoom-rngd-compile`은 `polydoom_guest.poly`의 NPU 표시 진입점을 RNGD PE용 AArch64 이미지로 내린다(라이브러리 `polydoom_rngd_compile::compile`).

```sh
./polydoom.sh rngd-compile                         # play-build guest의 NPU 표시 진입점 전부 → /mnt/build/polydoom/rngd
polydoom-rngd-compile IN.poly --out DIR [--linear-mib 4096] [--text-budget 0xE0000] [--entry NAME]...
```

산출물: `DIR/manifest.json`(진입점별 record, entry_offset, 크기, register_file_bytes, native_stack_bytes, guest_stack_top, 간접 표 위치, 호스트 스텁), 진입점별 `NAME.text`, 선형 메모리 초기 이미지 `data.bin`.

처리 순서:

1. 진입점은 함수 헤더의 `Architecture::Npu` 요청과 호출 지점 요청에서 찾거나 `--entry` 이름(짧은 Rust 경로 이름 또는 전체 심볼)으로 고른다.
2. 컨테이너는 실행 섹션과 work lifecycle 표를 포함한 모든 섹션을 그대로 싣고, 헤더의 `memory_bytes`를 장치 힙 끝(선형 블록 − 16 MiB)으로 바꾼다. 하강은 데이터 이미지와 모든 본문을 이 힙 끝으로 링크한다(`Bodies::open_with_heap_end`).
3. 호스트 서비스 레코드(`CallIndirectHost`, ePipe, runtime work)는 28 B 트랩 스텁이 된다: R0 = 0xD0, R1 = 레코드 번호, 상태 1.
4. 진입점 레코드마다 `polytime-machine-host`의 `raw::aarch64_with_replacements`로 `Aarch64GuestStack::LinearMemory` 하강을 병렬로 돌린다. 하강 클로저는 진입점이 호출하거나 주소를 취하는 레코드 전부이고, 클로저에 CallIndirect가 있으면 이미지가 주소를 취하는 함수 전부(정적 데이터의 함수 포인터, 모든 `FunctionAddress`·`Xpcadd` 대상)가 더해진다. 그래서 boot가 만든 `Box<dyn DoomPlatform>`과 `DOOM_LOOP_INTERFACE.run_tic`이 frame의 CallIndirect 디스패치 표에 들어간다. 즉치는 가장 짧은 `movz`/`movn`/`movk` 열로, 호출 뒤 상태 검사는 `cbz w0`로 나온다.

진입 ABI: X0 = PolyASM 레지스터 파일(1032 B, R0 = mailbox 포인터, 반환 i32도 R0), X1 = 선형 메모리 베이스, AAPCS64 네이티브 스택. X0 반환 0 = 정상, 1 = 트랩. CallIndirect가 있는 클로저의 네이티브 스택은 동적이므로 `polydoom-rngd`는 레지스터 파일(첫 4 KiB)과 네이티브 스택에 2 MiB 블록을 준다.

선형 메모리 배치(기본 L = 4 GiB = polyasm32 주소 공간 전체, `--linear-mib`로 64 MiB–4 GiB): `[0, data)` 정적 데이터, `[heap_base, heap_end)` 힙(`heap_end` = L − 16 MiB), `[heap_end, guest_stack_top)` guest 프레임(R30 시작점, 재귀 초과분은 힙 꼭대기 쪽으로 자란다), `[host_area.0, L)` 백엔드 영역(`guest_stack_top` 위 64 KiB 경계부터, mailbox, 인자, WAD). 백엔드는 블록을 0으로 채우고 `data.bin`을 0에 올린다.
play-build guest의 boot + frame 프로그램: 정적 데이터 236,508 B, 힙 `[0x39c00, 0xff000000)`, guest 프레임 0xff177ec0까지, 백엔드 영역 `[0xff180000, 0x100000000)`(WAD 4.2 MB가 이 영역에 들어간다).

측정값(play-build guest, 워크스테이션, boot + frame 병렬 컴파일 66 s):

| 진입점 | 하강 레코드 | 텍스트 B | guest 프레임 예약 B | 간접 표 항목 | 호스트 스텁 |
|---|---|---|---|---|---|
| boot | 3,292 | 3,928,832 | 1,539,776 | 3,292 | 9 |
| frame | 2,630 | 2,863,568 | 177,728 | 2,630 | 9 |

## RNGD PE 실행 (`polydoom-rngd`)

`polydoom-rngd`(`rngd/`)는 CPU가 돌리는 같은 `polydoom_guest.poly`의 `polydoom_boot`, `polydoom_frame`을 `rngd-compile`로 AArch64 PE 이미지로 내리고,
에뮬레이트 PE(`rngd-emulate`, Unicorn) 또는 실제 PE(`rngd-device`, 자체 `furiosa_rngd` 드라이버)에서 mailbox 계약 그대로 실행한다.

```sh
./polydoom.sh rngd-emulate                 # play-build guest, -warp 1 1, 40 틱(RNGD_TICS), PNG 10 프레임마다 → $SHOTS/rngd-emulate
R=/mnt/build/polydoom/target/release/polydoom-rngd
POLY=/mnt/build/polydoom/target-play/polyasm32-unknown-unknown/release/polydoom_guest.poly
$R --poly $POLY --iwad /mnt/build/polydoom/wad/doom1.wad --args '-warp 1 1' --run-dir RUN \
   --tics 105 --fast --no-count --png shots --png-every 25      # RUN/input 링 → mailbox, 프레임 → RUN/frame
$R --poly $POLY --iwad doom.wad --backend device --devfs /dev/rngd --chip 0 \
   --bootloader bootloader.signed --firmware firmware.bin        # 실제 PE, 카드를 확보한 세션에서
/mnt/build/polydoom/target/release/polydoom-viewer snap RUN/frame out.png
```

- 옵션: `--backend emulate|device`, `--tics N`(tic_limit), `--frames N`, `--fast`(가상 35 Hz 시계로 연속 호출, 기본은 35 Hz 벽시계 페이싱), `--split`(tic + render),
  `--linear-mib N`(기본 4096), `--memory cached|device`, `--no-count`, `--count-alias`, `--max-instructions N`, `--zero-mib N`(device 기본 512),
  `--png DIR --png-every N`(기본 35), `--cache DIR`, `--program DIR`(저장한 프로그램을 `--poly` 대신 실행), `--compile-only`, `--devfs`, `--chip`, `--pe-mask`, `--bootloader`, `--firmware`, `--timeout-ms`(기본 60000). run 디렉터리 기본값은 `$POLYDOOM_RUN`이다.
- 프로그램 캐시: `--cache DIR`, 기본은 `$POLYDOOM_RNGD_CACHE` 또는 `/mnt/build/polydoom/rngd-cache` 아래 `<guest>.<frame|split>/`(`program.txt`, `data.bin`, `<entry>.text`). 키는 `.poly` 정규 경로·크기·mtime(ns), 러너 실행 파일의 크기·mtime(ns), 선형 메모리 크기, 진입점 목록이다. 저장은 형제 디렉터리를 채운 뒤 이름을 바꾸므로 읽는 쪽은 온전한 프로그램 하나를 본다. play-build guest의 boot + frame 컴파일은 66 s이고, 키가 맞는 실행은 캐시를 곧바로 쓴다.
- 선형 메모리는 기본 4 GiB이고 힙 끝은 그 꼭대기에서 16 MiB 아래(0xff000000)다. 실제 사용량은 정적 데이터 236,508 B, 힙 최고점 약 6 MiB, WAD 4.2 MB, guest 프레임이다.
- 아레나(HBM): `[0, 4 GiB)` 선형 메모리(host area에 호출 블록 64 B, mailbox, 인자, WAD), `[4 GiB, +2 MiB)` 레지스터 파일과 네이티브 스택, 그 위에 64 KiB 정렬 진입점 텍스트.

### 로더 (`rngd/asm/launch.S` → `rngd/src/launch.rs`, 340 B)

own bootstrap이 Run마다 PE-local 0에 복사하고 X0 = 발사 워드(0x2a0018), SP = 0xe8000으로 진입시키는 상주 태스크다. 에뮬레이터와 실제 PE가 같은 바이트를 실행한다.
own bootstrap(`polytime-machine-npu` `runtime/pe_bootstrap.rs`)의 변환 표가 HBM 48 GiB 전체에 WB 별칭(VA = PA + `HBM_WRITE_BACK_ALIAS` = PA + 0x10_0000_0000, MAIR 1 Normal write-back, 1 GiB 블록)을 매핑하므로, 로더는 발사 워드의 별칭 주소를 곧바로 쓴다.

1. 플래그: bit0 `ic iallu`, bit1 범위 `dc ivac`, bit2 범위 `dc civac`, bit3 본문 생략. 준비 단계는 본문 생략 발사 2회로 정적 데이터·힙 시작, host area~텍스트 범위를 무효화하고 I-cache를 비운다.
2. 호출: 동기 범위(호출 블록 + mailbox) `dc civac`, 레지스터 파일 0 채움, 정수 레지스터 R0 = mailbox guest 포인터, X0 = 레지스터 파일, X1 = 선형 별칭 베이스, SP = 네이티브 스택 꼭대기, `blr` 텍스트 별칭 + entry_offset.
3. 복귀 후 호출 블록에 (네이티브 상태, R0, R1)을 쓰고 동기 범위 `dc civac`, `dsb sy` 뒤 `[0xfb000+0x4fc0]` 트램펄린으로 상태 0 종료한다.

텍스트(play-build guest boot 3.9 MB, frame 2.9 MB)는 HBM에 상주하고 별칭으로 실행되므로 1 MiB 프로그램 창에는 로더만 올라간다. 레지스터 파일, 네이티브 스택, guest 프레임, 힙이 모두 WB 별칭을 지나 PE 캐시에 머문다.

### 에뮬레이터 (`rngd-emulate`)

PE-local 0..0x400000(SCM, own bootstrap 페이지 테이블, 발사 워드, 런타임 상태), TUC 페이지, HBM Device 창 0xc0_0000_0000(정렬 규칙과 접근 계수 훅),
같은 호스트 바이트를 한 번 더 매핑한 WB 별칭 0xd0_0000_0000(RWX, 훅 0개, own bootstrap 표가 매핑하는 별칭과 같다), 종료 센티널을 매핑한다. PE-local 0x212000의 L1 표에는 bootstrap과 같은 identity Device 블록과 WB 별칭 블록이 미리 들어 있다.
태스크는 EL1h, DAIF 마스크, CPACR FP 허용 상태로 시작하므로 `dc`/`ic`/`tlbi`/`dsb`/`isb`/`msr`가 PE와 같게 실행된다. `PeEmulator::launch(program, entry, words, cap)`가 bootstrap의 Run 한 번을 그대로 따른다.

### 측정값 (에뮬레이트 PE)

| 항목 | 값 |
|---|---|
| 로더 준비 (발사 2회) | 2,047,413 명령, 8.4 ms |
| boot, play-build guest | 186.50 M 명령, 4.55 s (계수 훅, 41 M 명령/s, 워크스테이션) |
| 프레임, `-warp 1 1` 입력 0건, play-build guest | E1M1 프레임 14.9 M 명령, 약 430 ms (계수 훅, 35 M 명령/s, 워크스테이션). 40 tic 실행 77 스텝 평균 8.30 M 명령, 229.6 ms, status 2(틱 한도) |
| HBM Device 접근 (cached) | 0회, 코드와 데이터가 모두 WB 별칭을 지난다 |
| 실제 PE 추정 | 프레임 14.9 M 명령: 1 GHz·IPC 1에서 14.9 ms(67 fps), IPC 0.5에서 30 ms(33 fps). 발사마다 로더 복사 340 B와 mailbox PDMA 약 70 KB가 더해진다 |

`--memory device`(별칭 대신 Device HBM)는 boot 8,024 명령째 `polydoom_boot text+0x38e0`의 접근(0xc0ff1776dc)에서 Device 메모리 정렬 규칙으로 멈춘다. 그래서 실제 PE 경로는 WB 별칭을 기본으로 쓴다.

### `wasm-direct run` 으로 RNGD에 올리는 길

- `/mnt/build/polydoom/bin/wasm-direct-production`과 노드의 `/mnt/build/polytime-*-vm/stage/wasm-direct`는 `POLYTIME_NPU_PCI`/`POLYTIME_NPU_BOOTLOADER`/`POLYTIME_NPU_FIRMWARE`/`POLYTIME_NPU_MODEL_NATIVE` 환경 변수의 "RNGD placement" 경로와 `--machine-npu-*` 텐서 주소 플래그를 제공한다. 이 경로는 모델 텐서 커널(matmul, silu, reduction) 호출 지점을 VM 안 virt-pci/vfio 세션에 붙인다.
- `/mnt/build/connected-data-lake/target/release/wasm-direct`는 `run --polytime-mode aot --polytime-npu-deployment FILE`(`POLYTIME_NPU_DEPLOYMENT`)을 제공한다. 배치 JSON은 `model`(체크포인트 디렉터리), `layout`(DescriptorLowering), `loader_identity`, `calls`/`calls_file`(word_count, dynamic_words, inputs/outputs 범위, device_writable_inputs, index_inputs, mask_input), `device`(`module`, `chips[{chip, pe_mask, ring_entries, hbm_base, hbm_size, devfs, sq_thread_idle}]`, `ats`)다. 표시 호출은 `prepare_offloads`가 만든 FXB/EDF 텐서 스테이지로 가고, 호출 지점은 `resident_call(file, memory, context)`가 인자 워드 배열의 텐서 포트를 복사해 실행한다.
- DOOM이 이 경로에서 PE로 가려면 `linear_mirror` 배치 종류가 필요하다: (1) `rngd-compile`과 같은 raw AArch64 하강(LinearMemory guest 스택, 주소 취득 함수 전부를 담는 간접 표, 호스트 호출 트랩 스텁), (2) 이 로더를 상주 태스크로 올리고 텍스트를 HBM 아레나에 두는 적재기, (3) 첫 호출 전에 사용 중인 선형 메모리(정적 데이터, 힙, WAD)를 4 GiB 아레나로 올리고, 호출마다 R0 기준 선언 범위만 주고받는 호출 규약(입력 `[16,24)` 시계·tic_limit, `[44,560)` 입력 링; 출력 `[8,28)` state·status·gametic, `[560,69696)` input_read·프레임·콘솔), (4) 장치 R0(상태)를 guest R0로 돌려주는 반환 처리. 이 네 가지를 갖춘 wasm-direct를 `--polytime-npu-deployment polydoom-rngd.json`으로 실행하면 `polydoom/play` work가 그대로 `polydoom_frame`을 PE로 보낸다.

## RNGD 실제 카드

구조: CPU가 돌리는 같은 `polydoom_guest.poly`를 자체 컴파일러(`rngd-compile`)가 AArch64 PE 이미지로 내리고, 자체 드라이버(`furiosa_rngd` own r13 모듈 + `rngd-device` `PeDevice`)가 PE 하나를 올려 2 MiB 정렬 HBM 영역 하나에 선형 메모리 4 GiB, 레지스터 파일과 네이티브 스택 2 MiB, 진입점 텍스트를 PDMA로 싣고, 340 B 스텁을 상주 태스크 1번으로 한 번 적재한 뒤 진입점마다 발사 워드로 Run 한다. 스텁은 own bootstrap이 매핑한 HBM WB 별칭(VA = PA + 64 GiB)으로 텍스트를 HBM에서 곧바로 실행한다.

`PeDevice`: `open`(부트스트랩, INIT, 영역 예약) · `write_linear` / `read_linear` · `load_stub` · `call(words) → RunStatus`(0 Completed, -5 TaskException: ESR/FAR는 PE-local 0x2b00b0/0x2b00b8, -22 Rejected, 그 밖의 errno Failed) · `read_call_block`(native status, R0, R1) · `read_frame`(mailbox `[564, 65596)` = `RUN/frame` 65,032 B, PDMA 1회).

```sh
./polydoom.sh rngd-stage     # 워크스테이션: 러너 빌드, stage 미러에서 프로그램 컴파일(--compile-only), scp로 노드 /mnt/build/polydoom-rngd-vm/stage 에 적재
ssh furiosa-npu-sandbox sudo /mnt/build/polydoom-rngd-vm/run-polydoom-rngd-vm.sh serve     # 카드 1장 VM 실행
ssh -Y -C furiosa-npu-sandbox /mnt/build/polydoom-rngd-vm/run-polydoom-rngd-vm.sh watch    # PC 창에 NPU 프레임, 키·마우스는 NPU 런으로
ssh furiosa-npu-sandbox sudo env POLYDOOM_RNGD_TICS=0 /mnt/build/polydoom-rngd-vm/run-polydoom-rngd-vm.sh serve   # 틱 한도 해제: F10 → Y까지 플레이
```

- stage 입력(워크스테이션): `POLYDOOM_RNGD_LOCAL_BINARY`(`/mnt/build/polydoom/target/release/polydoom-rngd`), `POLY`(play-build `.poly`), `POLYDOOM_VIEWER`, `WASM_DIRECT`(`wasm-direct-production`, stage에서 `wasm-direct`로 링크), `POLYDOOM_WAD_DIR`, `RNGD_FIRMWARE_DIR`, `RNGD_MODULE`, `RNGD_KERNEL_STAGE`. 워크스테이션 미러 `/mnt/build/polydoom-rngd-vm/stage`가 노드와 같은 경로와 초 단위 mtime을 가지므로 미러에서 만든 `program/`의 키가 노드의 키와 같다.
- serve 전제: 카드 4장 중 1장이 `furiosa_rngd`에 묶여 있고 `driver_override`가 비고 `/dev/vfio/<group>`이 닫혀 있고 `/run/lock/polytime-rngd-<bus>-vm.lock`이 비어 있으며, `/dev/rngd/*`를 여는 호스트 프로세스가 0개이고, MemAvailable이 VM 메모리 + `POLYDOOM_RNGD_MEM_MARGIN_MIB`(2048)보다 크다.
- serve 순서: prepare(initramfs) → flock → `driver_override` = vfio-pci → VM(4 vCPU, `POLYDOOM_RNGD_GUEST_MEM` 기본 2 GiB) → VM 안 `insmod furiosa_rngd.ko` →
  `polydoom-rngd --backend device --memory cached --devfs /dev/rngd --chip 0 --pe-mask 1 --bootloader $stage/bootloader.signed --firmware $stage/firmware.bin --timeout-ms 60000 --poly $stage/polydoom_guest.poly --program $stage/program --iwad $stage/doom.wad --args '-warp 1 1' --tics 350 --run-dir /trace/run --png /trace/shots --png-every 70`
  → `POLYDOOM_RNGD_EXIT rc=N` → `furiosa_rngd` 복원 → `work/trace/rngd-last.png`(`polydoom-viewer snap`).
- 공유: stage를 노드와 같은 경로에 읽기 전용 9p로, `work/trace`를 `/trace`에 읽기·쓰기 9p로 붙인다. stage가 읽기 전용이므로 VM 안 러너는 `--program $stage/program`으로 저장한 프로그램을 그대로 실행하고, `program.txt`의 키 줄이 그 출처를 적는다. prepare가 stage `.poly`와 러너의 키를 맞춰 보고, 키가 어긋나면 `program key differs ...`를 출력한다(`rngd-stage`를 다시 돌리면 맞는 프로그램이 들어간다).
- `play.sh --npu device`가 serve(백그라운드)와 watch(전경)를 한 명령으로 묶는다(위 "NPU로 플레이").
- watch: `$stage/wasm-direct run`이 stage `.poly`를 guest의 `-polydoom-watch DIR -polydoom-scale N` 모드로 실행한다(`POLYDOOM_WATCH_SCALE` 기본 2, `POLYDOOM_WATCH_ARGS`로 `-polydoom-fps N`, `-polydoom-aspect`, `-polydoom-mouse`를 더한다). `DIR/frame`에서 seq가 본문 앞뒤로 같은 새 프레임을 X11 창에 그리고 창의 키·마우스를 `DIR/input` 링에 쓴다. 러너가 매 프레임 이 링을 mailbox로 옮기므로 PC에서 NPU 위 DOOM을 직접 조작한다.
- 환경 변수: `POLYDOOM_RNGD_TICS`(350), `_ARGS`(-warp 1 1), `_WAD`(`$stage/doom.wad`), `_CHIP`(0), `_PE_MASK`(1), `_TIMEOUT_MS`(60000), `_MEMORY`(cached), `_PNG_EVERY`(70), `_GUEST_MEM`(2G), `_RUN_SECONDS`(900), `_MEM_MARGIN_MIB`(2048), `_OWNER_PID`, `_EXTRA`(러너 추가 옵션), `_ROOT`(`/mnt/build/polydoom-rngd-vm`), `_REMOTE`(`furiosa-npu-sandbox`).
- 워크스테이션 측정(에뮬레이트 PE + watch, Xvfb): 195 프레임 전부 창에 표시, X11 키 7건이 입력 링을 지나 전진·발사(탄약 50→49)·회전으로 반영, 2.2–3.6 frames/s(에뮬레이터 속도).

`wasm-direct run` 격차: `polydoom/play` work의 `polydoom_frame(*mut Mailbox)` 호출은 CPU에서 실행된다.
`wasm-direct-production`과 노드 `polytime-*-vm/stage/wasm-direct`는 "RNGD placement"(`POLYTIME_NPU_PCI`/`_BOOTLOADER`/`_FIRMWARE`/`_MODEL_NATIVE`/`_CACHE_TASKS`, `--machine-npu-*` 텐서 주소 플래그, virt-pci/vfio 모델 텐서 커널)를,
`/mnt/build/connected-data-lake/target/release/wasm-direct`는 `run --polytime-mode aot --polytime-npu-deployment FILE`(`prepare_offloads`가 표시 호출을 텐서 스테이지로 컴파일하고 `resident_call`이 R0 인자 워드 배열의 텐서 포트를 복사)을 제공한다.
두 경로 모두 텐서 포트 모양의 호출을 받으므로 mailbox 포인터 하나를 받는 `polydoom_frame`은 CPU에 머문다. 이 격차를 닫는 `linear_mirror` 배치 종류의 네 요소:
(1) `rngd-compile`과 같은 raw AArch64 하강, (2) 이 스텁을 상주 태스크로, 텍스트를 HBM 영역에, (3) 첫 호출 전 정적 데이터·힙·WAD를 4 GiB 영역에 1회 적재하고 호출마다 R0 기준 입력 `[16,24)`·`[44,560)`, 출력 `[8,28)`·`[560,69696)`만 전송, (4) 장치 R0(상태)를 guest R0로 반환.
