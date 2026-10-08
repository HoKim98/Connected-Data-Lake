# Gateway 장치 바이트의 host 가시성

장치 호출의 출력과 제자리 쓰기 행은 장치 할당에 남는다(`offload.rs`). `DirtyOutput`이 guest 범위·stage·port를, `offload/protect.rs::PageTable`이 page마다 기록 수, tensor 시작 기록 수, 상태(OPEN·CLOSED·SEALED), 노출 순번(`opened_at`)을 둔다.

## Page 보호

- 기록이 걸친 page는 `PROT_NONE`이다. runtime 연산 끝의 `settle`이 보호와 기록 수가 다른 page만 맞추고, 열린 채 끝나는 page에 다음 순번을 찍는다. 같은 주소의 decode 출력은 보호 변경 0회다.
- page table은 page를 닫거나 봉인할 때 kernel보다 먼저, 열 때 kernel 다음에 바뀐다. 그래서 table이 연 page의 fault는 page가 열리기 전에 접근한 것이고 그 접근은 다시 실행된다(같은 주소 연속 2회까지, 그 뒤는 이전 handler). 한 기록의 page들에 여러 guest thread가 함께 fault를 내고 그중 하나가 기록을 가져오는 동안에도 나머지는 다시 실행으로 끝난다.
- CPU 접근은 SIGSEGV로 들어온다. 열린 page만 쓰는 guest 코드는 fault 0회로 실행된다.
- 기록 바이트에 닿는 접근은 `resolve_fault`가 그 page의 기록을 D2H 한 번(`download_pieces`)으로 되돌리고 page를 연다.
- 기록 밖 이웃 접근(heap 경계 tag, 이웃 버퍼)은 x86-64 trap flag 한 단계로 실행하고 다시 닫는다. 접근 폭은 부호화가 정한다(opcode 8, 0F 16, VEX 32, EVEX 64). string·gather·x87 저장은 D2H로 간다. page마다 장치 호출 사이 8단계가 상한이다.
- 이웃 접근이 난 page는 그 work의 hot page다. 그 work의 D2H 제출마다 hot page 위 기록 조각이 함께 실려 그 page를 연다. work 응답이 목록을 비운다([GATEWAY_PAGE_SHARING.md](GATEWAY_PAGE_SHARING.md)).
- runtime(`Busy`) 안의 fault는 page를 열고 `settle`·`reclose`가 닫는다. driver DMA 범위는 runtime이 먼저 연다.

## LLVM AOT 게이트 (`lower.rs::observe_guest_range`)

| 단계 | 표지 | 동작 |
|---|---|---|
| 2048 B 이상 복사 원본 | bit 60 | 교집합 D2H, 범위 열기 |
| 2048 B 이상 쓰기 대상 | bit 63·60 | 덮인 기록 삭제, 걸친 기록 D2H, 범위 열기 |
| 복사·채우기 직후 | bit 61 | `settle` |
| heap 해제 호출 | bit 62 | 시작 page 카운터가 양수이면 그 tensor 기록 삭제 |
| ePipe host 실행 | 전체 | 모든 기록 D2H |

해제 호출은 `heap_dealloc` 레코드와 `__rust_dealloc`이다(frontend `keep_heap_release`).

## 입력 감시

상수 입력 page는 첫 호출 끝에 `PROT_READ`가 된다. 쓰기는 fault 한 번으로 page를 열고 seal epoch를 올린다. 입력을 읽은 지점에 모든 page가 닫힌 host 입력은 감시 대상이다. 그 지점보다 큰 guest 노출 순번이 0개면 다음 호출이 `InputPort::unwritten`으로 write watch와 host 비교를 건너뛴다(`resident.rs::input_current`). runtime의 D2H·copy-back은 덮은 바이트의 감시를 지운다(`forget`).

## Host 연산 (`gate_host_call`)

`dispatch.rs::host_call`이 `host_call_ranges`의 page 전체를 되돌리고 그 page를 연다. 그 범위는 guest work 응답까지 host 공유이고, 그 범위에 놓이는 기록은 호출 끝에 D2H된다. 표 밖 연산은 모든 기록을 되돌린다.

## 상태 tensor

KV cache는 한 장치 할당에 머문다: `StagePlan::mutable_extents`·`derive_held`가 port 용량을 맞추고, `Mutable` 입력은 `can_reuse_mutable_input`으로 출력 기록을 이어받고, 인접 행 기록은 하나로 합쳐지고, padding은 첫 재사용에서 한 번 지운다.
