1. NVMe 벤치마킹 스크립트 업데이트
   - [ ] fio/epoll
   - [ ] fio/io-uring
   - [x] fio/io-uring-cmd
   - [x] fio/spdk
   - [x] fio/wasm-direct -> spdk 와 동급
2. 연구 가설 수립
   - 연구 주제, 실험 가설 설정 및 논문 흐름 구성이 필요함
   - 목표 저널: IEEE Access
     1. 실험이 명확하고 간단하며 새로운 접근이 포함되어야 함
     2. 실험 목적이 논문을 명확히 소개하고, 실험 가설과 결과 및 분석만 보고도 논문을 온전히 작성할 수 있어야 하며, 보장 범위와 한계점을 서술할 수 있어야 함
     3. 기존 개념의 조합을 지양하고, 기존 개념을 파괴해 해체 분석해서 질문을 던져야 함
     4. QUIC 같이 단위 개념이 무수히 조합되어 기여점이 모호하고 밑바닥부터 구현하기 까다로운 것을 사용하면 안 되며, 그 반대로 가야 할 수 있음
     5. 실험을 돌리지 않은 상태에서도 접근법과 가설 수립의 가치가 인정되어야 함
     6. 모든 코드는 Rust 로 작성하며, libc 나 널리 인정되는 -sys 계열 라이브러리, ebpf 관련 라이브러리 및 벤치마킹 관련 라이브러리 외에 다른 어떠한 외부 코드를 사용할 수 없음
     7. 너무 광범위한 내용은 없어야 한다. 학술적 실험을 위해선 실험의 결과를 보고 사람들이 결론을 당연하게 받아들일 수 있어야 한다. 입증하기 어려운 내용은 보장 범위와 한계점을 명확히 해야 하며, 이는 다른 분야의 전문가 독자들에게 후속 연구를 남기는 긍정적인 면도 있다.
     8. 실용성 실험은 (1) 참신함 (2) 실용성 (3) 연구의 핵심 주장에 정합 (4) 결과가 비자명 (5) Limitations 없음 (6) 연구의 핵심 가설을 증명하는 실험이 아님을 모두 만족해야 한다.
   - 데이터 레이크는 개념일 뿐이며, 학술적 목적에서 이 용어를 사용하지 않을 것
   - 아이디어 1: Connected Data Lake 의 확장
     - "compute-pulls-data" (Pull) 방식은 들어오는 데이터보다 연산량이 적을 때 유리
     - "compute-over-storage" (Push) 방식은 들어오는 데이터보다 연산량이 많을 때 유리
     - Q1. 그렇다면 두 방식의 효율이 교차하는 지점은 어디인가?
     - Q2. 그 지점을 사전에 (VirtualPlan) 탐지할 수 있는가? 혹은 메타데이터 조회 등 초기 단계에 (VP->PP) 탐지할 수 있는가? 아니면 런타임에 (PhysicalPlan) 탐지할 수 있는가 하는가?
     - Q3.
   - 아이디어 2: Rust: 웹소켓 오프로딩을 AF_XDP 와 RDMA 로 100Gbps 급으로 할 수 있는가? 연결 수립부터 시작해서 상태 관리까지. UDP 처럼만 사용할 것이기 때문에 커스텀 헤더 값은 무시. 서버 측에서는 TCP 나 UDP 등에서 구현이 편한 쪽을 채택. 전달되는 패킷 순서는 고려하지 않고 사용자에게 맡김. 즉, 외부에서 들어오는 웹소켓 패킷을 내부에 raw 형태로 양방향 전달해주기만 하면 되며, 외부에서 볼 때는 ws 프로토콜처럼 보여서 브라우저에서 접근이 가능해야 함. 적어도 데이터 송수신은 오프로딩이 가능해야 함.
     - Q1. Type1 bridge 개발 (외부 프로토콜을 qp 화): ws<->qp, nvme<->qp, rdma<->qp
     - Q2. Type2 bridge 개발 (두 qp 를 접합하여 중간 과정을 생략 혹은 오프로딩): qp A tx->qp B rx
     - Q3. Type3 bridge 개발 (연산 오프로딩): qp A tx->{native or wasm or xdp}()->qp B rx
   - 아이디어 3
     - 기존 한계점: wasm, wasi 등은 NVMe qp 에 직접 접근할 수 없고, eDMA 조차 장치 메모리 영역을 직접 제공하지 않음. 즉, '어떻게 게스트를 장치에 가깝게 만들 것인가' 아니면 '어떻게 게스트가 안전하면서도 빠르게 호스트와 상호작용할 수 있는가'에 대해 고민함.
     - 해결책 "ePipe": 신뢰할 수 있는 native 연산을 concurrent task 로 제출할 수 있게 하고, 이를 활용해 파이프라인 단위로 wasm 에서 제출. 즉, 게스트가 장치에 도달하지 않아도 되는 최소한의 실행 단위는 무엇인가'에 대해 탐구함 -> io-uring 개념을 비동기 컴퓨팅 및 파이프라인 오프로딩 런타임으로 해석하면, XDP, acceleration, scheduling 과의 경계가 모호해진다. 어떤 개념이 중복인지, 개념을 더 세분화 및 분리할 수 있는지. 당연해보이는 개념도 자명하지 않다면 해체해봐야 한다. 마치 io-uring-cmd 가 추가된 것처럼. 마치 SPDK 조차 최고 성능이 아닌 것처럼. 마치 이러한 변화조차 상당한 혁신처럼 여겨지는 것처럼.
       - concurrent task 예시: "nvmesrc nqn={nqn_1} ! splitlines ! grep pattern='ERROR' ! interpolate sep='\n' ! nvmesink nqn={nqn_2}"
       - concurrent qp 예시: "splitlines ! grep pattern='ERROR' ! interpolate sep='\n'"
       - 응용 예시:
       ```rust
       link!("nvmesink", "grep", "interpolate", "ws2rdma", "try"); // static 값을 wasm 바이트코드에 등록. host 에서 인스턴스화할 때 사용되고, 이 단계에서 정의되지 않은 ePipe 연산은 사용할 수 없음. eDMA 의 경우 각 함수가 extern fn import 로 등록되므로 사용자가 별도로 정의하지 않아도 됨. 따라서 이 라인은 실행 오버헤드가 없음.
       let nvme1 = create_virtual_epipe("nvmesink nqn=.. loop=true driver=io_uring")?; // 기 구현됨
       let nvme2 = create_virtual_epipe("nvmesink nqn=.. loop=true driver=spdk")?; // 기 구현됨
       let splitlines = define_pipe(my_splitlines_fn as impl AsyncFn(Bytes) -> impl Stream<Item=Result<Bytes>>)?; // 기 구현됨: "call id=1"
       let filter = splitlines.chain(create_virtual_epipe("grep pattern='ERROR' ! interpolate sep='\n'")?)?; // 기 구현됨
       let offload = create_virtual_epipe("ws2rdma")?.inverse(); // 구현 필요
       let ws = request.upgrade_ws().await?.wrap(offload)?; // 기 구현됨
       let (tx, rx) = ws.split()?; // 기 구현됨
       let stateful_tx = tx.chain(nvme1)?; // 기 구현됨
       let stateful_rx = nvme2.chain(rx)?; // 기 구현됨
       let task = stateful_tx.chain(filter)?.chain(stateful_rx)?.spawn().await?; // 기 구현됨. 파이프라인 문법과 메타데이터는 host 가 검증해야 함
       let fold = task.chain(create_virtual_epipe("try")?)?; // guest 의 wake 횟수를 (작업 성공 시) 1회로 단축 (splitlines 함수가 없는 경우에 한해)
       let () = task.try_collect().await?; // 기 구현됨
       // fdsrc fd=.. ! splitlines ! grep pattern='ERROR' ! interpolate sep='\n' ! fdsink fd=..
       // fdsrc fd=.. ! guest id=0 ! grep pattern='ERROR' ! interpolate sep='\n' ! fdsink fd=..
       // fdsrc fd=.. ! nvmesink nqn=.. loop=true driver=io_uring ! guest id=0 ! grep pattern='ERROR' ! interpolate sep='\n' ! nvmesink nqn=.. loop=true driver=spdk ! fdsink fd=..
       // fdsrc fd=.. ! ws2rdma ! nvmesink nqn=.. loop=true driver=io_uring ! guest id=0 ! grep pattern='ERROR' ! interpolate sep='\n' ! nvmesink nqn=.. loop=true driver=spdk ! rdma2ws ! fdsink fd=..
       ```
       - native 연산은 Ops 에서 직접 제공할 수도 있고, Dev 가 제출한 wasm 바이트코드를 정적 검증을 거쳐 native 바이너리로 트랜스컴파일한 것일 수도 있음. 사용자를 신뢰하는 경우엔 Ops 가 Dev 의 native 바이너리를 검증 없이 등록할 수도 있음.
       - 파이프라인 최적화는 Dev 의 역량에 달림. Ops 는 H/W 및 eDMA 의 공급, ePipe 보급과 실행 보장만 하고, 내부 비효율은 고려하지 않음.
     - SPDK 의 enqueue 오버헤드는 약 140ns 로 측정됨. 반면, Connected Data Lake 엔진인 wasm-direct 의 native mode NVMe enqueue 오버헤드는 약 70ns 로 측정됨. getevents 성능은 동일함.
     - eBPF 가 커널에서 I/O 를 직접 실행할 수 있게 하였다면, ePipe 는 커널에서 I/O + Computing + Offloading 을 직접 실행할 수 있는 안전한 창구가 될 수 있을까?
3. 할 일
   - [x] 연구계획서 보고
     - [x] 연구계획서 초안 보고
     - [x] 연구계획서 최종본 보고
   - [x] `create_virtual_epipe` 구현: spawn(submit? 용어 확립 안됨) 시 `Box<[dyn Stream]>`
     - [x] 작업 spawn
     - [x] 메모리 바운더리 검사 (1회만 하면 됨, guest 메모리 크기는 줄지 않음, 내부 메모리 제어 실패는 guest 에서 처리됨)
       - [x] `wrap_func` 시 메모리 바운더리 검사 로직 추가 -> `memory_guard`
     - [x] guest 작업 등록 및 실행: 신뢰할 수 없는 경계를 건너므로 데이터는 항상 복사해야 함..
   - [x] 기존 파이프 연동
   - [ ] NVMe 파이프 신설
     - [ ] (u)blk -> `File`
     - [ ] io-uring -> `io_uring` eDMA? 신설?
     - [ ] io-uring-cmd -> `io_uring` eDMA? 신설?
     - [ ] wasm-direct
     - [ ] spdk -> rust wrapper 검색
   - [ ] 이전 논문 리뷰 마감
     - [ ] diff pdf 제출
   - [ ] 실험 시나리오 구현
   - [ ] 실험 데이터 수집
   - [ ] 실험 데이터 분석
   - [ ] 특허 출원 진행: "Connected Data Lake + ePipe" 의 data plane 해체 및 재구성에 관한 특허 1건을 논문 제출과 동시에 신청

## ePipe 개요

- `ePipe`란 `eBPF` 의 오프로딩 기법과 `io-uring` 의 일괄 I/O 작업 관리 기법을 결합하여, `io-uring` 이 I/O 작업 뿐만 아니라 커널-사용자 간에 격리된 green thread 를 일괄 스케줄링하는 기법이다.
- 커널의 work thread 와 사용자의 task 를 동일한 `work` 개념으로 통일한다.
- 하나의 `ePipe` 는 반드시 하나의 thread 에서만 동작한다. 즉, 원자적 연산과 상호 배제를 고려하지 않아도 된다.
  - spectre 취약점과 같이 캐시를 비우는 일을 커널에서 담당한다.
- `ePipe` 의 커널 work 는 `eBPF` 나 `webassembly` 등의 형태로 직접 실행될 수 있다.
  - `native` 코드도 실행할 순 있지만, 실행 전 커널에 해당 코드가 안전하다는 것을 사용자가 명시적으로 밝혀야 한다. 그렇지 않은 모든 코드는 `unsafe` 하다고 간주한다.
- `ePipe` 는 사용자 공간의 버퍼 리스트를 커널에 전달하고 상호작용할 수 있다.
  - `mmap` 을 통해 IOVA 등의 DMA 가능한 형태의 메모리 주소를 확보해 사용할 수 있다.
  - NVMe 등 H/W 의 고속 상호작용에 유용하다.
  - SPDK 의 NVMe 명령어 제출 오버헤드는 약 140ns, `native` 코드의 ePipe 기반 NVMe 명령어 제출 오버헤드는 약 70ns, `webassembly` 의 자체 (no-op) 격리 오버헤드는 약 40ns 정도로 정확하게 측정되었다. 즉, `webassembly` 코드의 ePipe 제출 오버헤드는 SPDK 와 유사하다. 그 이유는 모든 가능성을 분기해야 하는 SPDK 와 달리, 사용자가 제출한 NVMe 제어 코드는 사용자에게 필요한 기능만 인스턴스화해 사용할 수 있기 때문으로 추정된다.
    - 동일한 `grep` 및 `sha256sum` 연산에 대해 `webassembly` 코드는 `native` 보다 20% 가량 느린 것으로 정확하게 측정되었다. 즉, 고성능 연산을 위해선 CPU-집약적 연산을 `webassembly` 샌드박스 외부에서도 어느정도 돌릴 수 있어야 한다.
  - 각 버퍼는 slab 메타데이터를 보유한다. 즉, 커널과 사용자 모두 동일한 사용자 버퍼에 대해 할당할 수 있다.
    - 사용자가 버퍼 상태를 조작할 수 있지만, 커널에는 아무런 영향을 주지 않고 사용자의 작업에만 영향을 주어야 한다.
    - 즉, 커널은 사용자 버퍼 slab 상태를 신뢰하지 않아야 한다.
  - 각 버퍼 엔트리는 참조 카운트 메타데이터를 보유한다. 참조 카운트가 0이 되면 버퍼 slab 에서 다시 할당해 사용할 수 있다.
    - 마찬가지로 사용자가 참조 카운트를 조작할 수 있지만, 커널에는 아무런 영향을 주지 않아야 한다.
  - 버퍼 slab 이 가득 차있는 상태에서는 work 는 리소스를 이양하고 다음을 기약한다.
- `ePipe` 는 메모리 사용량이 강하게 제약된다.
  - 컴파일 시점에 메모리 사용량을 정적 검증하는 `eBPF` 와 달리, `ePipe` 는 heap 할당이 가능하므로 이러한 제약이 붙는다.
  - `k8s` 등 프로비저닝 엔진과의 호환성을 고려하여, `k8s` 의 기본 리소스 정책이 `ePipe` 에 그대로 반영될 수 있어야 한다. 즉, CPU, 메모리, 임시 저장 공간 제약을 붙일 수 있다. 그중에서 메모리 제약은 필수 조건이다.
  - 커널에서 동작하는 경우, CPU 제약 또한 필수이다. 이를 통해 기아 상태를 방지할 수 있다.
  - 즉, 커널에 작업을 일괄 실행하고 싶다면, 사용하려는 리소스 사용량을 잘 정의해야 한다. 그렇지 않으면 `ePipe` 작업이 강제 중단될 수 있다.
  - 리소스의 요구량과 최대치가 동일한 경우, SMT 정렬된 상태로 실행할 수 있다.
- `ePipe` 는 시스템 프로그래밍에서 쓰이는 것을 고려했지만, 범용 프로그래밍 환경에서도 사용할 수 있다.
  - `tokio` 등 Rust 비동기 런타임을 대신해 사용할 수 있다. 이 경우, `wasmtime` 등 guest 런타임과 host 가 상호작용하는 통로로 사용할 수 있다.
    - `tokio` 런타임 호환성을 선택적으로 제공한다. 컴파일 옵션에 `edma-tokio` 를 활성화하면 된다.
    - `eDMA` 란 guest 공간에서 host 와 상호작용할 수 있는 비동기 함수 집합이다. `libc` 의 비동기 버전이라고 이해할 수 있다. 마찬가지로, `WASI` 와 달리 guest 메모리 포인터의 host 로의 노출을 허용하여 성능을 높인다.
      - `ePipe` 와 동일한 제약조건을 갖는다.
      - `eDMA` 가 단일 비동기 명령이라면, `ePipe` 는 batching 비동기 스트림으로 비유할 수 있다.
      - `eDMA` 을 사용하면 `native` 와 `webassembly` 가 같은 소스 코드에서 컴파일될 수 있다.
      - `eDMA` 의 구현체로는 `blocking`, `tokio`, `io-uring` 이 있다. 기본값으로 `io-uring` 을 사용한다.
      - `eDMA` 를 활용해 구현한 객체 스토리지가 `MinIO` 범용 객체 스토리지보다 더 적은 자원으로 더 빠른 성능을 `webassembly` guest 에서 달성하였음을 학술적으로 입증하였다.
        - 그 과정에서 발견한 것이 `native` 와 `webassembly` 간 성능 차이였고, 현재의 `eDMA` 접근법으로는 `NVMe` 드라이버 수준의 고성능과 실시간성에 도달하기 어려움을 확인하였다.
  - 일반적인 `webassembly` guest 개발에 있어서 host 가 guest 메모리에 직접 접근하는 것은 바람직한 개발 패턴이 아니라고 간주된다. 대표적으로, host 와 guest 간 상호작용 방법을 사전 정의해 참조자 없이 상호작용하는 `WASI` 가 있다.
  - 하지만, `ePipe` 는 guest 가 host 의 work 을 생성하고 상호작용하는 것을 허용한다. 그 과정에서 host work 는 guest 가 제출한 버퍼 공간을 사용할 수 있다.
  - host work 는 guest 에게 작업 핸들러 id 를 제출 큐에 제출하고 guest 를 깨우면, guest 가 완료 큐에서 이를 수신해 작업을 비동기 처리하고 제출 큐에 제출하고 host 를 다시 깨우면, host work 가 완료 큐에서 완료된 작업 목록을 보고 다음 단계로 넘어가는 것을 반복한다.
  - 메모리 요구사항이 강하게 제약되어있으므로, `webassembly` guest 메모리 주소는 고정된다.
- guest work 에서 host work 로 넘어갈 때와 달리, host work 는 guest work 가 제출한 버퍼 목록와 완료 큐 entry 를 신뢰하지 말아야 한다. 유효하지 않은 입력이 들어오면 작업을 중단할 수 있다.
  - 제출되지 않은 작업 핸들러 id 의 완료 큐 수신
  - 유효하지 않은 버퍼 slab 상태
- `ePipe` 는 `gstreamer` 문법에서 영감을 받아, 아래와 같이 작업을 일괄 제출할 수 있다.
  ```rust
  link!("nvmesink", "grep", "interpolate", "try");
  let nvme1 = create_virtual_epipe("nvmesink nqn=.. loop=true driver=io_uring")?;
  let nvme2 = create_virtual_epipe("nvmesink nqn=.. loop=true driver=spdk")?;
  let splitlines = define_pipe(my_splitlines_fn as impl Element)?;
  let filter = splitlines.chain(create_virtual_epipe("grep pattern='ERROR' ! interpolate sep='\n'")?)?; // 기 구현됨
  let ws = request.upgrade_ws().await?;
  let (tx, rx) = ws.split()?; // 익명 element 쌍 생성 (= handle 쌍 등록)
  let stateful_tx = tx.chain(nvme1)?;
  let stateful_rx = nvme2.chain(rx)?;
  let task = stateful_tx.chain(filter)?.chain(stateful_rx)?.spawn().await?;
  let fold = task.chain(create_virtual_epipe("try")?)?; // guest 의 wake 횟수를 (작업 성공 시) 1회로 단축, 완료 이벤트만 수신
  let epipe = fold.spawn()?;
  let () = epipe.await?;
  ```
  - 위의 예시에서 각 element 는 work 로 인스턴스화된다. command 로 제출한 것은 커널에서, `define_pipe` 로 정의한 것은 사용자 공간에서 인스턴스화된다.
  - work ID 체계는 공유된다.
  - `define_pipe` 한 element 는 중복으로 사용할 수 없다. 즉, 동일한 기능의 work 를 여러개 제출하려면 `define_pipe` 를 각각 호출해야 한다.
  - 위의 예시에서 `try` element 를 사용하면 context switching 횟수를 최소 2번으로 줄일 수 있다.
    - 만약 `define_pipe` 없이 command 로만 구성한 경우, 모든 work 가 커널에서 인스턴스화되므로 context switching 횟수도 2번으로 압축된다.
      - 작업 제출 단계에서 1회, 최초 wake 에서 1회
    - 다만, 커널 work thread 의 경우와 달리, 사용자 공간에서 해당 `ePipe` 를 명시적으로 한번 깨우고 CPU 리소스를 양보해야 작동한다. 이 과정에서 context switching 이 1회 발생한다.
    - 사용자 공간 에서도 별도의 백그라운드 작업이 계속해서 돌아갈 수 있으며, 이 경우 작업 qpair 를 통해 `ePipe` 와 상호작용할 수 있다. 다만, `ePipe` 를 반복적으로 깨워야 한다.
    - 커널이 아닌 Rust 비동기 런타임 환경에서는 context switching 대신 waker 가 사용된다.
- 한계점
  - `eBPF` 수준의 종료성과 안정성을 제공하지 않는다. `eBPF` 는 이러한 장점을 제공하기 위해 결정론적 튜링 기계의 특성을 포기하였다.
    - `ePipe` 의 각 work 는 결정론적 튜링 기계일 필요는 없지만, `ePipe` 자체는 결정론적 튜링 기계여야 한다. 사용자 공간과의 상호작용 결과는 사전에 예측할 수 없기 때문이다.

## ePipe 연구 관련 개인 의견

- 2022년 쯤부터 사람들이 커널과 사용자 공간의 모호함을 발견하였다. 다시 말해, 커널 work thread 와 사용자 프로세스가 서로 완전히 격리된 채 syscall 로 상호작용하는 기존의 방식이, `eBPF` 와 `io-uring` 의 등장으로 그 경계를 이론적으로 명확히 하지 못하는 문제가 발생하였다.
- 최근에는 AI 의 발전으로 무수히 많은 AI Slop 이 등장하였고, 이것이 학계에도 큰 영향을 끼치고 있다. AI 결과물의 특징으로는, 이미 신뢰할 수 있는 기존의 기술을 조합해 새로 이름을 붙이는 것이 있다.
  - 즉, 단순 조립과 결합에 가까운 결과물들이 우후죽순 나오고 있지만, 이것이 학술적으로는 아무런 가치가 없다. 즉, AI 는 아직 학술적 연구를 할 준비가 되어있지 않다.
  - 반면, 기존 개념을 의심하고 재평가하며 해체하려는 접근법은 AI 가 취하지 않는다. 데이터셋 상의 상식에 반하는 접근법이고, 성공 가능성이 낮기 때문이다.
  - 앞으로는 모든 것을 의심하고, 다시 한 번 검증하며, 이름이 달린 모든 기술을 해체해야 한다.

## ePipe 버퍼 관리

- host 의 경우 바로 `DMABuf::anonymous` 호출하여 DMA 접근 가능한 메모리 할당
- guest 의 경우 정렬된 빈 공간을 heap 이나 stack 에 할당, 이후 host 가 해당 주소를 `DMABuf::from_owned` 호출하여 `mmap` DMA 메모리로 변환
  - 즉, guest 가 buffer pool 을 미리 등록해둔 경우, host 에서 zero-copy 로 데이터를 입출력할 수 있다.
  - guest 가 제출한 buffer pool 메모리 공간은 lock 되며, 임의로 free 할 수 없다. 즉, 수명주기가 보장된다.
- buffer pool 은 slab queue 를 활용해 공간을 균일한 크기로 분할해 관리한다.
  - 내부 단편화가 발생할 수 있다.
  - guest 가 제출한 buffer pool 의 queue 상태는 host 와 guest 모두 접근할 수 있다.
    - guest 또한 자신이 제출한 buffer pool 에서 버퍼를 할당할 수 있다.
  - pool 고갈 시, `yield_now` 호출로 컴퓨팅 리소스를 양보해야 한다.
    - 모든 element 가 작업이 진행되지 않는 경우, ePipe 는 강제 중단된다.
      - 매 iteration 별로 최소한 하나의 element 는 `wake` 혹은 `yield` 해야 한다.
- 각 ePipe 는 반드시 `single-thread` 모드로 동작한다. 즉, 서로 다른 element 가 동시에 한 메모리 공간에 접근할 수 없다.
  - 메모리 접근 및 관리를 위해 atomic 연산을 사용할 필요가 없다.
- cuda, CXL, memfd 등 이기종 메모리에 대한 서로 다른 요구사항을 충족할 수 있다.
- 각 buffer pool 은 고유한 ID 를 가지고 있으며, element 의 edge(src,sink) 별로 하나의 ID 를 가질 수 있다.
  - 해당 ID 에 속한 buffer pool 에 자원을 할당하는 방식
  - `clone(&self)` helper function: 동일한 ID 내 zero-copy 메모리 복사를 지원
    - `Bytes` 객체는 항상 zero-copy 임
  - `move_to(self, id)` helper function: 서로 다른 ID 간 메모리 이동을 지원
    - 동일한 ID 인 경우 no-op
    - 기존 ID 의 메모리 공간은 해제됨
- element 의 내부 상태 관리용 버퍼는 자유롭게 관리할 수 있다. 데이터 입출력을 위해선 반드시 buffer pool 을 활용해야 한다.
  - element 의 sink yield 시, 버퍼의 포인터와 크기만 제출한다. ID 는 이미 아는 값이므로 생략한다.
  - element 의 src poll 시, 유효하지 않은 포인터와 크기를 마주할 수 있는데, runtime 빌드 시 이는 생략된다.
- `nvmecmd` 는 nvme command 를 직접 송수신할 수 있는 element 이다.
