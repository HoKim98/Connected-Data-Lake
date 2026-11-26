# 확장 명령어 최적화 패턴

이 문서는 성능 목표에 도달한 확장 명령어 가운데 벡터 명령어를 쓰는 것 전체에서 얻은 최적화 패턴과, 측정이 느리다고 보이는 형태(실패 패턴)를 모은다. 대상은 벡터 확장 명령어셋(`contrib/polyasm-plugin-vector`), 그 명령어를 부르는 dense, tensor, matrix, memory, lane 확장 명령어셋, 그리고 벡터 명령어를 기계 명령으로 쓰는 네이티브 표기(`contrib/polytime-frontend-llvm/src/write.rs`)다. 새 패턴이 측정으로 드러나면 그 패턴을 이 문서의 맞는 절에 측정값과 함께 더한다. 이 갱신은 원칙이다.

## 1. 확장 명령어의 구성

- 확장 명령어마다 자기만의 역할 하나를 둔다. 역할이 겹치는 두 명령어 가운데 쓰임이 남은 쪽 하나만 둔다(gated SiLU 는 두 pass 명령어 `Bf16x64SiluRaise`, `Bf16x64SiluGated` 만 둔다).
- 두 명령어에 같은 실행 로직이 보이면 그 로직을 새 명령어로 떼어 내고, 두 명령어가 새 명령어를 부르게 한다. 기존 명령어의 실행 로직은 그대로 같게 둔다. 코드를 줄이는 컴파일 시점 로직(매크로, const generic, `cfg_select!`)은 명령어 안에 둔다.
- 모든 명령어를 trait 의 특수화 impl(`Map`, `Zip`, `Fused`, `Coded`, `Raised`, `GatedRaised`, `Layers` 등)에 등록해 사용자가 `Trait::<{ Name::X }>::f(...)` 로 부르게 한다. 연산 종류는 const generic enum 매개변수로 고른다.
- 각 명령어의 주석에 RNGD 실기기에서 부르는 방식(장치 유닛, TUC opcode, SFR route, DMA_W 디스크립터, Wait)과 예상 결과(비트 같음, 또는 합 순서의 반올림 범위 안)를 적는다. 호스트가 한 번의 카드 호출보다 싸게 끝내는 크기는 그 이유를 같은 주석에 적는다.
- 폴백(본체)은 다른 확장 명령어셋의 명령어를 조합해 쓴다(`bf16x64_silu_raise` 의 본체: `f32x16_load_bf16`, `f32x16_sub`, `f32x16_exp`, `f32x16_store_partial`). 네이티브 표기는 본체와 같은 비트를 내고, 그 비트를 본체와 대조한다.

## 2. 측정과 판정

- 판정의 기준은 기존 실험 체계다: polyasm-bench(Wasmtime 이상, native 이상), tensor(native, Wasmtime, OpenBLAS, MKL), operators, 레이어 행(ggml 기준값 `layer-all.txt`). 비율은 중앙값끼리 비교한다.
- 바뀐 코드가 닿는 행만 잰다. 한 후보에 한 번의 기준 측정을 둔다. 부분 실험의 모든 행이 기준을 채운 뒤에 전체 실험을 돈다.
- 측정이 빠르다고 보이는 변경만 남긴다. 같은 수준이거나 느린 변경은 되돌린다. 비율은 소수 셋째 자리까지 읽는다(1.005 는 열린 행이다).
- 서로 다른 AOT 빌드의 이미지는 코드 변경이 0인 행도 몇 퍼센트 벌어진다: 함수 배치와 정렬이 앞 레코드의 크기를 따라 움직이고, 짧은 루프의 행은 빌드 사이에 최대 2배 벌어진다. 두 후보는 같은 조건에서 연달아 재고, 몇 퍼센트 안의 차이는 같은 수준으로 읽는다.
- 이미지가 컴파일되는 동안 보낸 소스는 그 이미지에 들어갔는지가 흐려진다. 소스 전송과 이미지 빌드의 선후를 함께 적는다.
- 프로세스 하나는 NUMA 노드 하나에 묶는다(cpu 와 memory 를 같은 노드에). 다른 세션의 부하가 같은 코어나 형제 스레드에 오면 시간이 2배까지 벌어지므로, 조용한 코어를 골라 쓰고 가장 낮은 구간을 읽는다. 노드마다 메모리 복사 대역폭이 다르면 DRAM 에 묶인 행을 같은 노드끼리 비교한다.
- `Status::Done` 이외의 답을 내는 행에서 criterion 은 실패한 호출의 시간을 잰다. 격자의 모든 모양에 그 정확한 view 에서 `Done` 을 내는 dense 대조를 둔다.
- 길(road)의 비트는 조합(composition)의 비트와 같다. 대조에는 BF16 전 범위의 비트(부정규수, 두 부호의 0, NaN, 무한대)를 쓰고, 단항 BF16 길은 65,536 개의 모든 BF16 값을 쓴다. 조합이 여러 경로(join 의 각 부분, 각 길)를 지나면 그 경로 하나하나에 대조한다.

## 3. 최적화 패턴

### 3.1 길 고르기와 진입

- 길이 받는 형태(rank, extent, stride, 인코딩, 겹침)를 진입에서 한 번 판정하고, 그 밖의 형태는 조합으로 보낸다. 판정 조건은 `served` 같은 식 하나로 모은다.
- 연산 종류와 상수(alpha == 1, scale == 1, bias 유무)는 루프 밖에서 한 번 골라 형태마다 루프를 따로 둔다(dense `zipped`, `cells`). 루프 안의 분기는 데이터가 정하는 것만 둔다.
- 조합 폴백을 `#[inline(never)]` 함수로 떼면 확장 명령어의 프레임에 길 하나만 남는다(affine 의 `affine_composed`: elementwise-affine-1 1.23 배에서 0.84 배로). 이 분리의 효과는 길마다 다르므로 행마다 잰다(cache update 의 같은 분리는 cache-update-128 을 1.056 배 늦춘다).
- 범위 검사는 진입에서 끝 주소로 한 번 하고, 넘으면 쓰기 전에 trap 한다(tensor `product_wide` 의 `end`). 루프 안에서는 `get_unchecked` 와 `hint::assert_unchecked(depth > 0)` 로 검사를 지운다.
- 문턱값(행 수, 깊이, 바이트)은 이름 있는 상수로 두고 근거가 된 측정을 상수의 주석에 적는다(tensor `LINED`, `FOURS`, `QUADS`, `PACKED`, `DEEP`, `RESIDENT`, `STRIDED`, `PEELED`, `BOUNDED`; matrix `DOTTED`, `SUMMED`, `DISTANT`, `WIDE`; dense `BANDED`, `STEP`, `CHUNK`, `GROUP`, `CROSS`).

### 3.2 선형 메모리 읽기와 쓰기

- 런은 주소와 개수를 받는 슬라이스 기반 벡터 명령어로 읽고 쓴다(`F32x16LoadPartial`, `F32x16StorePartial`, `F32x16LoadBf16`, `F32x16StoreBf16`, `I32x16LoadPartial`). 네이티브 표기는 이를 masked load 나 store 하나로 쓴다.
- 길이가 정확히 한 벡터인 슬라이스(`<&F32x16>::try_from` 의 성공, `get_unchecked(start..start + L)`)를 넘기면 개수가 상수로 접혀 일반 load 와 store 가 된다(dense `padded`, tensor `block`). 개수가 남는 런은 마지막 런 하나다.
- 레인 값은 값으로 주고받고, 선형 메모리의 `[f32; 16]` 은 벡터 명령어로 읽는다.
- 같은 루프가 쓰기를 하는 곳에서 LLVM 은 `view.base()` 를 매 쓰기 뒤에 다시 읽는다. 베이스를 루프 앞에서 배열 하나로 한 번 읽어 인라인 함수의 명시 인자로 넘기면 빨라진다(affine 의 `bases`: affine-128 0.85 배, -512 0.86 배). 베이스를 클로저 상태나 루프의 값으로 늘리는 형태는 레지스터를 더 써서 느려지기도 하므로(affine 1.09 배, cache 1.02 배) 길마다 잰다.
- BF16 쌍 단어(32비트에 BF16 둘)는 정수 곱(`I32x16Mul` 의 `1 << 16`)으로 낮은 반을, `F32x16Bitselect` 로 높은 반을 binary32 로 편다(dense `widened`, `strip`, `chains`). 짝수와 홀수 원소는 `I32x16Evens`, `I32x16Odds` 의 shuffle 하나로 가른다.
- 열이 stride 로 떨어진 패널은 `U32x16Gather` 로 모으고, 한 벡터를 채우는 연속 런은 일반 load 로 읽어 gather 는 꼬리에만 쓴다(dense `rowed`).
- 큰 이동과 채움은 처음과 끝의 두 벡터를 모든 쓰기보다 먼저 읽고, 그 사이는 목적지의 벡터 경계에서 시작하는 벡터 쌍으로 쓴다(write.rs `stream`: `LANES` 32바이트, `BULK` 2048바이트 아래는 자체 벡터, `HELD` 범위의 복사도 자체 벡터).
- 바이트 탐색과 비교는 64바이트 런 하나를 mask 단어 하나로 만들고(`I8x64EqMask`, `I8x64NeMask`, memory `RUN`), 비교는 256바이트(`WIDE`)를 64바이트(`LINE`) 벡터로 돈다. 차이의 OR 는 `vpternlogq` 하나로 모은다.
- 루프는 reducible 로 쓴다: 짧은 경로가 루프의 판정 블록으로 들어가면 LLVM 이 그 루프를 모든 루프 패스에서 빼고, 상수 splat 이 루프 안에 남는다(memory 의 find, find_substring).

### 3.3 루프 형태와 레지스터

- 뜨거운 누산기는 이름 있는 값으로 둔다. 합 배열은 통째로 펼쳐지는 루프가 색인하게 둔다: 펼쳐짐이 멈춘 루프가 색인하는 배열은 alloca 로 남아 매 fma 가 선형 메모리를 읽고 쓴다(`attend_quad`: 4행 × 64채널의 합 16개를 이름 있는 값으로).
- 합을 자기 프레임에 둔 `#[inline(never)]` 함수가 루프 전체를 돌고 끝에 벡터 명령어로 한 번 써 내면, 루프 안의 합이 레지스터에 머문다(dense `chains`).
- 뜨거운 루프는 지역 상태 위의 평범한 `for` 나 `while` 루프로 쓰고, 루프 몸은 명시 인자를 받는 `#[inline(always)]` 함수로 뗀다(`affine_run`).
- 큰 함수 안의 `Iterator::all` 클로저는 함수 밖 호출로 빠지기도 하므로 `while` 루프로 쓴다(dense `same`, `same_but`, `filled`).
- 레지스터 타일은 행 묶음 G × 벡터 N 으로 두고, 행 묶음을 두 반으로 나눈 루프 둘로 써서 각 루프가 통째로 펼쳐지게 한다(tensor `block`). 각 행의 시작 주소를 따로 들고 한 걸음에 덧셈 하나로 주소를 옮긴다.
- 행 꼬리는 마지막 행을 다시 읽는 덮어쓰기 블록으로 채운다: 블록이 남은 행을 넘으면 넘는 행이 마지막 행을 읽고 같은 합을 두 번 쓴다(tensor `band`, `block`, `attend_quad`).
- 루프 불변 판정(개수 0, extent 비교)은 루프 앞에서 한 번 한다. 네이티브 파이프라인의 unswitch 는 trivial 판정만 루프 밖으로 옮기므로, 빈 개수의 판정을 루프 안에 두면 매 pass 가 판정과 분기를 돈다(dot 0-1000-x: 한 pass 0.43 ns). 바깥 루프가 매 pass 프레임에서 extent 를 다시 읽는 형태(fused-f-64-0-1000-x)는 extent 를 지역 값으로 든다.
- 적은 셀의 곱이 많은 디코더 걸음은 작은 프레임의 길로 보낸다(dense `CROSS`). 큰 패널 프레임의 prologue(정렬, 16 KiB 프레임의 probe, 모양의 spill)가 작은 곱의 시간 대부분을 차지한다(matmul-f-64-aligned-wide-8 의 22%).
- 네이티브 표기의 루프는 구간마다 블록 이름을 두고 phi 로 색인을 잇는다. 분기를 내는 연산(`brains`, `exponent`)을 품는 본체는 latch 블록을 따로 두어 back edge 의 선행 블록을 하나로 한다(`Writer::steps`).

### 3.4 연쇄와 명령어 수준 병렬성

- 한 셀의 합은 16레인 × 여러 벡터의 사슬로 나눈다(matrix `CHAINS`, dense `paired_dot` 의 16 사슬). 사슬을 합치는 순서는 고정된 나무로 둔다(dense `total`: 8, 4, 2, 1 레인 너머와 더한다).
- 긴 연쇄를 품은 연산(지수, 나눗셈)은 블록 단위의 두 pass 로 나눈다: 블록의 모든 지수를 먼저, 그다음 몫과 곱을. 같은 연산이 같은 순서로 돌고 각 사슬이 짧아진다(gated SiLU: 16원소 한 pass 3.05 배, 두 pass 2.46 배; 64레인 두 pass 1.66-1.93 배).
- 64레인 한 함수로 합치면 명령어 수가 반이 되지만(16원소 한 런에 105 대 53) 네 개의 긴 사슬이 한 호출에 묶여 IPC 가 떨어진다(5.07 대 2.84). 그 함수를 두 pass 로 나누면 병렬성이 돌아온다.
- 연산 수에 묶인 길에서 나눗셈을 역수 근사와 FMA 보정으로 바꾸면 사슬이 길어져 1.2 배 느리다. Zen 5 의 `vdivps zmm` 하나는 약 2.7 사이클(0.62 ns)이다.

### 3.5 네이티브 표기의 빠른 경로

- 드문 입력에 비싼 처리가 드는 연산은 벡터 전체의 판정 하나로 빠른 경로를 고른다. BF16 좁히기는 `vcvtneps2bf16` 하나와 `vfpclassps 0xA1`(QNaN, SNaN, 부정규수) 판정 하나로 가고, 레인 하나라도 걸리면 비트 경로(`rounded_bits`)로 간다(rms-norm 10%, affine 5-7% 빠름). 지수는 모든 레인의 크기가 87 아래면 거듭제곱 하나(`2^k`)로, 그 밖에는 두 거듭제곱으로 간다. 64레인은 판정 mask 를 OR 로 모아 분기 하나로 고른다.
- 프로세서 기능(`+avx512bf16`)이 있는 곳에서 그 명령을 쓰고, 그 밖에서는 같은 비트의 정수 경로로 쓴다. 두 경로를 두 호스트(Intel 개발 호스트, AMD NPU 기계)에서 모두 본체와 대조한다.
- 레인별 연산은 이름 표(`lanewise`, `compared`)로 일반 표기를 쓰고, 일반 표기와 비트가 다른 연산(BF16 변환, E2M1, E4M3, 쌍 내적, 지수)에 전용 writer 를 둔다.
- 한 호출이 적은 레인을 다루면 호출마다 개수 비교, mask 계산, 슬라이스 범위 검사 넷, 호출 준비가 레인 작업만큼 든다(gated SiLU 의 64레인 호출: 16원소 한 런의 명령 69개 가운데 벡터 연산 약 41개). 이런 명령어는 슬라이스 전체를 받아 네이티브 루프로 64레인씩 돌고, 범위 검사를 슬라이스 전체에 한 번 하고, mask 를 마지막 걸음에만 쓴다(`Writer::steps`, `loaded64`, `stored64`).
- 16비트 masked store(`vmovdqu16 {k}`)와 그 앞의 좁히기에 표본이 가장 많이 모인다. 온전한 걸음은 일반 load 와 store 로 쓴다.
- `{1toN}` 메모리 broadcast 를 품은 fused 단계는 Zen 에서 uop 둘이다. 같은 값을 여러 번 쓰면 레지스터에 한 번 broadcast 한다.
- 다항식의 계산 순서(Horner, Estrin)는 비트의 일부다. 본체의 순서(`vector::consts::EXP_SERIES` 의 Horner)를 그대로 쓴다. 짝을 묶는 Estrin 은 사슬을 줄이지만 다른 비트를 낸다(exp-1000 에서 7326 ulp).
- binary32 함수는 binary32 표기로 쓴다. binary64 로 편 지수는 16 원소에 zmm 둘과 변환 둘이 들어 0.79 ns 이고, binary32 표기의 지수 루프는 16레인 한 pass 에 벡터 명령 18개, 원소 하나 0.298 ns 다.
- 최댓값 누적의 `f32::max` 는 maxnum 의 NaN 보정(비교, setp, masked move 셋, `vpternlogd`)이 원소마다 사슬 하나에 열 개 남짓 든다. 크기의 최댓값은 부호 뒤 비트의 정수 최댓값으로 구한다(dense `MAGNITUDE`).

### 3.6 합 순서를 지키는 벡터화

- 여러 셀의 고정 나무 합은 레인 짝을 옆으로 모으는 전치로 벡터화한다: 나무의 각 단계가 벡터 덧셈 하나가 되고 셀마다 `total` 의 비트를 지킨다(dense `sixteen`, `totals`, `halves`, `quarters`, `eighths`, `sixteenths`).
- 조합이 깊이를 늘어놓는 순서(블록마다 짝수 깊이, 그다음 홀수 깊이)를 그대로 따르는 길이 그 비트를 지킨다(dense `banded`, `widened`). 8행 이상, 32 배수 깊이에서 조합의 반올림 순서가 순차 FMA 사슬과 갈리므로, 그 형태는 조합의 순서를 따르는 길로 보낸다(`attend_banded`).
- 0 만 더하는 걸음(그 깊이의 행이 모두 0)은 합을 그대로 두므로 건너뛴다(dense `banded`).
- tiny 곱은 조합의 반올림과 같게 곱과 덧셈을 따로 둔다(`F32x16Mul` 뒤 `F32x16Add`). FMA 는 조합이 FMA 로 반올림하는 곳(rms 의 제곱합, attend 의 `weight · value`)에 쓴다.

### 3.7 캐시와 메모리 계층

- 깊은 곱은 패널로 묶는다: 오른쪽 행렬의 런을 한 패널로 복사하거나 binary32 로 펴 두고(`PACKED`, `DEEP`, dense `STEP`, `Panel`), 행은 덩어리(`BAND`, `CHUNK`)로, 열은 블록(`WIDE`, `VECTORS`)으로 나눈다.
- gemm 의 타일은 모양으로 고른다: 8행 × 3벡터(MKL 의 커널 모양)는 넓은 곱에서, 4행 × 4벡터(OpenBLAS 의 타일)는 좁은 곱에서 빠르다. 띠는 R, R/2, …, 1 행의 탐욕 분할로 채운다. 8행 묶음의 k 걸음 하나는 b 의 load 둘, broadcast 여덟, fused 단계 열여섯, 사슬로 이은 행 주소의 정수 단계 몇 개로 약 33 uop 다.
- 다음 패널의 단어는 지금 블록이 도는 동안 미리 가져온다(dense `banded` 의 `ahead`, `crossed` 의 다음 열). dot 루프 안의 한 줄마다 prefetch 하나는 모든 크기에서 느리므로, prefetch 는 측정이 거리와 크기를 정한 곳에 둔다(tensor `AHEAD`, `STREAMED`; matrix `DISTANT`, `RESIDENT`; memory `AHEAD`, `FETCHED`).
- 줄 경계에서 한 원소 떨어진 슬라이스는 모든 64바이트 load 가 두 줄에 걸쳐 2배 느리다. 경계까지 머리를 따로 더하고 나머지를 경계 위에서 읽는다(tensor `PEELED`, `BOUNDED`; matrix `FAR`).
- 출력의 낮은 12비트가 입력과 같으면 load 가 4 KiB aliasing 으로 막힌다(elementary-exp-4096: 벡터 여섯에 하나). 64 KiB 경계마다 놓인 덩어리 머리는 한 캐시 set 에 모인다(dlmalloc `PAGE_RUN_ALIGN`). 버퍼의 상대 위치는 낮은 12비트가 엇갈리게 둔다.
- 겹치는 두 단어로 상수를 복사하면 store forwarding 이 막힌다(regex-stage-2 1.25 배). 한 필드는 한 단어로 읽고 쓴다.

### 3.8 프레임과 할당

- 호출마다 수백 KiB 의 `Tensor::empty` 임시를 만들면 호스트가 매 호출 페이지 폴트를 낸다(attention-scores-128 의 20-25%가 커널). 비트가 같은 곳은 제자리에서 조합한다(gemm 을 답에 바로, `y == a` 인 zip, 자기 점수 위의 softmax, head-major view 에 바로 쓰는 attend).
- 큰 스택 버퍼(band, streamed, crossed 의 576-840 KiB)는 매 작업 새 스택 페이지를 폴트한다. 이런 버퍼는 확장 명령어셋이 들고 있는 `Scratch` 에 둔다(attention-128 970 us 대 562 us). 작은 형태는 스택 배열로 둔다(crossed 의 작은 형태를 scratch 에 두면 attention-scores-1-512 가 0.83 배에서 1.01 배가 된다).
- 0으로 초기화하는 스택 버퍼는 호출이 쓰는 크기로 잡는다(softmax 의 HELD 16 KiB 대신 짧은 행에 SOFT 256).
- 버퍼 여럿은 `#[repr(C)]` 구조체 하나로 묶어 한 덩어리로 둔다(dense `Bands`, `Streams`).

### 3.9 순위와 선택

- 작은 k(4)의 top-k 는 네 순위를 네 지역 값과 네 열로 들고, 마지막 순위 이하의 원소를 비교 하나로 걸러 낸다. 나머지 원소는 위에서부터 자리를 찾아 뒤 순위를 하나씩 민다(dense `largest_four`: route-experts-1 0.85 배).
- 분기를 뺀 순위망과 일반화한 `ranked::<4>` 는 느리다(router-1 1.04 배 대 1.23 배, router-128 1.24 배 대 1.59 배). 마지막 순위 비교의 변형은 같은 수준이다.

### 3.10 코드 생성기 설정

- 네이티브 파이프라인은 `default<O2>` 뒤에 `slp-vectorizer` 를 둔다. O3 는 행마다 엇갈린다(dot 0-1000-x 544 ns 대 21 ns, matmul-i-32 square 56 us 대 68 us). SLP 를 끈 표기는 attention, fused, cube 에서 느리다.
- 게스트의 벡터화와 펼치기를 켜 둔다(펼치기를 끈 이미지: hypercube 38.6 us, matmul 510 ns). 게스트 inline 문턱을 올린 이미지는 attention 이 느리다(4668 ns 대 6104 ns).
- 레코드는 noinline 으로 둔다(noinline 을 뺀 호스트는 같거나 느리다).
- 하드웨어 gather 를 쓴다(prefer-no-gather 는 gather 행을 1.6-2.0 배 늦춘다). 256비트 선호를 둔다(512비트 선호는 256비트 메모리 코드 옆에서 느리다).
- 범위 검사는 guard 페이지(fence)로 하드웨어에 맡긴다(검사 명령이 regex 시간의 35-40%를 차지한다).
- 컴파일 뒤 남은 compile 스레드의 메모리는 trim 한다(835 MB 상주가 NUMA balancing 의 페이지 순회를 부른다).

## 4. 실패 패턴과 대체 형태

각 줄은 측정이 느리다고 보이는 형태, 그 비용, 대신 쓰는 형태다.

| 느린 형태 | 측정 | 대신 쓰는 형태 |
| --- | --- | --- |
| 슬라이스나 배열의 `==` (extent, stride 비교) | 게스트의 memcmp 가 한 바이트씩 도는 루프: cache-update-1 의 18.7% | 원소를 하나씩 비교하는 `while` 루프(`same`) |
| 선형 메모리의 `[f32; 16]` 복사(`read()`, `try_from`, `*to = lanes`) | 스칼라 load 16개 또는 조각과 permute | `LoadPartial`, `StorePartial`, 레인의 값 전달 |
| 런 상태 위의 `FnMut` 클로저, 뜨거운 루프의 `array::from_fn` | affine 2-3 배, gated 1.1-1.4 배 | 평범한 `for` 루프와 명시 인자의 인라인 함수 |
| `U32x16Gather` 표 조회(gated SiLU 의 256 KiB 표) | 2.48 배 대 3.04 배 | 지수와 나눗셈의 계산 |
| 역수 근사와 FMA 보정의 몫 | 1.2 배(연산 수와 사슬에 묶인 길) | `fdiv` |
| 상수 개수의 온전한 블록 형태(SiLU) | 1.19-1.28 배 | 블록 하나의 한 몸체 |
| 긴 사슬 넷을 묶은 64레인 한 호출 | IPC 5.07 대 2.84 | 지수 pass 와 몫 pass |
| 루프 값이나 클로저 상태로 올린 베이스 | affine 1.09 배, cache 1.02 배 | 배열 하나로 한 번 읽어 인자로 전달하고 행마다 측정 |
| `#[inline(never)]` 로 뗀 cache update 조합 | cache-update-128 1.056 배 | 두 `cache_rows` 의 직접 호출 |
| 분기를 뺀 순위망, `ranked::<4>` | router 1.23-1.59 배 | `largest_four` 의 삽입 |
| 라우터의 lane 읽기와 직접 쓰기 | route 2.8-3.2 배 대 2.4-2.7 배 | 한 pass 순위와 런 읽기 |
| 측정 하니스의 view 생성기 인라인 | cache-update-128 1.089 배, embedding-1 1.067 배 | 하니스 그대로 |
| 호출마다 큰 `Tensor::empty` | 커널 페이지 폴트 20-25% | 제자리 조합 |
| 최악 크기의 0 초기화 스택 버퍼, 큰 스택 프레임 | 매 호출 초기화, 새 스택 페이지 폴트 54% | 호출 크기 버퍼, `Scratch` |
| scratch 에 둔 작은 형태의 버퍼 | attention-scores-1-512 0.83 배 대 1.01 배 | 작은 형태의 스택 배열 |
| 한 축 extent 1 과 홀수 stride 의 view 를 잇는 run join | 틀린 복사와 그 복사로 만든 기준 문장 | join 의 각 부분마다 대조 |
| `Done` 이외의 답을 내는 행의 측정 | 실패 호출의 시간 | 격자의 모든 모양에 `Done` 대조 |
| 좁은 생성기의 대조 입력 | 8행 이상의 반올림 순서 차이가 숨음 | BF16 전 범위의 비트 |
| dot 루프의 한 줄마다 prefetch | 모든 크기에서 느림 | 측정이 정한 거리와 크기의 prefetch |
| 매 걸음 b 의 masked load | 포트 0, 5 의 uop(5232 대 4425) | 온전한 런은 일반 load, 마지막 런만 mask |
| `{1toN}` 메모리 broadcast 의 fused 단계 | uop 둘 | 레지스터 broadcast 한 번 |
| 줄 경계에서 한 원소 떨어진 읽기 | 2 배 | 경계까지 떼어 낸 머리와 경계 위의 읽기 |
| 출력과 입력의 낮은 12비트가 같은 배치 | load 여섯에 하나가 막힘 | 엇갈린 버퍼 위치 |
| 겹치는 두 단어의 상수 복사 | store forwarding 차단, 1.25 배 | 필드 하나에 단어 하나 |
| O3, SLP 끄기, 펼치기 끄기, 게스트 벡터화 끄기, inline 문턱 올리기 | 행마다 엇갈리거나 느림 | O2 + SLP, 게스트 설정 그대로 |
| prefer-no-gather, 512비트 선호 | gather 행 1.6-2.0 배, regex 느림 | 하드웨어 gather, 256비트 선호 |
| 레코드마다 범위 검사 명령 | regex 35-40% | guard 페이지 |
| 서로 다른 빌드의 이미지로 한 변경을 판정 | 코드 변경 0 행도 몇 퍼센트, 짧은 루프 행은 2 배까지 | 같은 조건에서 연달아 측정, 몇 퍼센트 안은 같은 수준 |
| 이미지 컴파일 중의 소스 전송 | 이미지에 든 소스가 흐려짐 | 소스 전송과 이미지 빌드의 선후 기록 |
| 1.005 를 1.00 으로 반올림한 판정 | 열린 행을 닫힌 행으로 셈 | 소수 셋째 자리까지 읽는 판정 |
| 다른 세션이 쓰는 코어, 노드를 가로지른 메모리 | 2 배까지 벌어짐 | 조용한 코어, 한 노드 고정, 가장 낮은 구간 |
