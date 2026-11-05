# 장치 레코드·boot layout·녹화

자체 모듈은 관리 장치 `rngd!npu{N}mgmt`에 카드가 답하는 값을 싣는다. polylogy class의 `record_attributes`가 lease snapshot 이름을 정하고, `runtime/target.rs`가 레코드로 `Target`을 만들어 컴파일러에 설치한다.

| 속성             | 원천                                        | 형식                                                                            |
| ---------------- | ------------------------------------------- | ------------------------------------------------------------------------------- |
| `hbm_bytes`      | doorbell `0x40`(HBM MiB) − firmware 512 MiB | 십진수                                                                          |
| `pe_count`       | 설정 word 1(PE bitmap)의 bit 수             | 십진수                                                                          |
| `peer_windows`   | BAR2·BAR4 bus 창                            | `bar2=S+L bar4=S+L`                                                             |
| `atu_state`      | 모듈이 프로그램한 group·창                  | `vid nnpu ats own peer oatu pe`                                                 |
| `firmware_slots` | PE runtime image loader                     | `release= page= <cell>=<offset>`                                                |
| `boot_layout`    | image loader, firmware release 서술         | `release= silicon= nec= state= reserved= pec= core= sram_resource= pec_enable=` |
| `capture`        | 녹화(binary)                                | 아래                                                                            |

`boot_layout`: raw PE 준비(`native_boot.rs`)는 명령 113의 release로 시작하는 서술을 쓴다. runtime은 PE 준비 전에 store 파일 `firmware/rngd/<release>/boot_layout`, 그다음 `rngd::BOOT_LAYOUTS`를 써 넣는다. 새 release는 store 파일 하나로 붙는다.

녹화: `capture`에 `arm <bytes>`를 쓰면 완료된 scatter 전송마다 장치 주소·길이·바이트가, PE 요청마다 요청 바이트가 쌓이고 `disarm`이 비운다. 레코드는 48B LE header(`RCAP`, header 길이, sequence, ns, kind 0 전송·1 PE 요청, 방향 0 장치로·1 host로, 장치 주소, 길이)와 payload다. serve harness의 `--capture-bytes`는 첫 own-driver block에서 한 요청을 녹화해 wasm-direct-fs `captures/<served>/<function>/{capture.rcap,index.json}`에 둔다. goal-2 binder가 공식 port 버퍼를 여기서 읽는다.

group 형성: `set_group`은 peer마다의 명령 5에 더해 자기 virtual id의 BAR2·BAR4 창(명령 5)과 default slave(명령 6, function id, 64B host buffer)를 프로그램하고, offload runtime은 카드 하나의 group도 형성한다. 이 프로그램 아래에서 furiosa-llm serve는 카드 하나의 group(9d·9e·e3·e4 각각)과 4-card group 모두에서 vendor module과 같은 token id를 낸다(`serve-*`).

함수 표: 함수별 상태는 `kmod/table.rs`의 64-entry page로 PCI segment 함수 공간 전체를 덮고, probe가 가장 낮은 빈 instance 번호를 잡는다.

```sh
rg -n 'fn (hbm_bytes|pe_count|element_memory|store_layout|own_window|record|arm)\b' examples/furiosa-npu-driver-rngd/guest/src/kmod
rg -n 'fn (of_lease|of_records|ensure_boot_layout|write_record)' contrib/polytime-machine-npu/src/runtime
```
