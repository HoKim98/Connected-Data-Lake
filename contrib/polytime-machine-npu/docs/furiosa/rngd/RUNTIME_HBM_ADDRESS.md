# PE·PDMA·HBM 주소 변환

`runtime/driver.rs`는 `HBM_BASE=0xc000000000`, `PE_MEMORY_BASE=0xc020000000`, `PF_HBM_OFFSET=0x10000000`을 정의한다. `DeviceBuffer`는 PE-visible `address`와 channel-local `dma_address`를 함께 보관한다. `A=DriverConfig.hbm_base`, `O=arena offset`인 resident block은 아래 주소를 갖는다.

| 소유자                                | 주소식           |
| ------------------------------------- | ---------------- |
| PE local HBM VA                       | `0xc020000000+O` |
| PE private argv offset                | `0x20000000+O`   |
| 관리 ioctl3 HBM base                  | `A`              |
| channel descriptor의 PF-local address | `A+O`            |
| kernel이 더한 physical HBM address    | `A+O+0x10000000` |

`DeviceBuffer::task_offset`은 PE address에서 `HBM_BASE`를 뺀다. `RngdSession::dma_address`는 PE address에서 `PE_MEMORY_BASE`를 빼고 `A`를 더한다. 기본 `A=PE_MEMORY_BASE`; kernel `node.rs::PF_HBM_OFFSET`이 channel local address에 256MiB를 더한다. `DriverConfig.hbm_size`는 resident arena의 byte 한도다.

다중 chip의 `NpuDramShared`는 `reserve_shared_arena`가 `min(hbm_size,2^32−0x20000000)` 길이로 확보한다. shared task offset은 `0x20000000..0xffffffff`, 일반 arena offset은 `0x100000000` 이상이다. `allocate_shared/allocate`는 `(cursor+alignment−1)&~(alignment−1)`로 시작점을 정렬하고 `end=start+bytes`를 각 한도 안에 둔다. 단일 chip은 같은 일반 arena를 사용한다.

card 수 `N`, 목적 virtual ID `V`의 remote base는 `(0x80+N+V*((16−N)/N))<<32`다. shared block의 32bit task offset을 이 base에 더한다. peer outbound ATU는 목적 BAR4와 PF 예약 영역을 연결한다. 세부 register는 [PE_PEER_HBM.md](PE_PEER_HBM.md)에 있다. 관리 footer의 peer 수 슬롯은 `0xfff80`, virtual ID는 `0xfffe0`이다.

SPM task registry는 `SPM+0x2c0010`의 `{address:u64,bytes:u32,entry:u32}`, Run payload는 `SPM+0x2a0000`의 24B header와 argv words를 사용한다. `resident.rs`의 stage registry와 `driver.rs::run_tasks`가 이 주소를 소비한다.

```sh
rg -n 'HBM_BASE|PE_MEMORY_BASE|PF_HBM_OFFSET|task_offset|reserve_shared_arena|allocate_shared|fn dma_address' contrib/polytime-machine-npu/src/runtime/driver.rs
rg -n 'PF_HBM_OFFSET|program_atu' examples/furiosa-npu-driver-rngd/guest/src/kmod/{node,peer}.rs
```
