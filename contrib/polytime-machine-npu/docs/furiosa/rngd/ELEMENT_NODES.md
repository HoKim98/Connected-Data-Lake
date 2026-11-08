# PE element node 집합

원형 드라이버는 함수의 PE 수 `n`에 맞춘 문자열로 `/dev/rngd/npu{N}pe*` 노드를 만든다(`npu_pe_ncdev.c:46-49`, `npu_pe_list_build`). 집합은 정렬된 2의 거듭제곱 PE 묶음 가운데 폭 4 이하 전부다.

| `n` | 노드                                                               |
| --- | ------------------------------------------------------------------ |
| 8   | `pe0`..`pe7`, `pe0-1`, `pe2-3`, `pe4-5`, `pe6-7`, `pe0-3`, `pe4-7` |
| 4   | `pe0`..`pe3`, `pe0-1`, `pe2-3`, `pe0-3`                            |
| 2   | `pe0`, `pe1`, `pe0-1`                                              |
| 1   | `pe0`                                                              |

`furiosa-llm`의 장치 표기 `npu:X:a-b`는 폭 4 이하의 묶음을 그 노드로 열고, `npu:X:0-7`은 `pe0-3`(mask `0xf`)과 `pe4-7`(mask `0xf0`) 두 묶음을 연다.

## 자체 드라이버

`examples/furiosa-npu-driver-rngd/guest/src/node.rs`는 같은 규칙으로 표를 만든다.

| 상수            | 값  | 의미                          |
| --------------- | --- | ----------------------------- |
| `ELEMENTS`      | 8   | 함수 하나의 PE 수             |
| `FUSION`        | 4   | 노드 하나가 묶는 PE 수의 상한 |
| `ELEMENT_NODES` | 14  | 폭 1, 2, 4 묶음 수 8 + 4 + 2  |
| `NODES`         | 36  | 고정 노드 22 + 원소 노드 14   |

`element_nodes_table`은 고정 노드 뒤에 폭 1부터 폭 `FUSION`까지, 각 폭에서 PE 0부터 차례로 원소 노드를 놓는다. 원소 노드의 suffix는 `pe`이고, `put_suffix`가 bitmap의 첫 PE와 마지막 PE로 이름을 완성한다(`pe{lead}` 또는 `pe{lead}-{last}`). 커널 절반의 `kmod/node.rs` `NODES`는 같은 36을 쓰고 `rngd_node_count`가 답하는 수만큼 노드를 publish한다.

원소 노드를 여는 쪽은 bitmap의 PE 전부를 점유하고, 겹치는 bitmap의 노드는 `EBUSY`를 받는다.

```sh
ssh furiosa-npu-sandbox 'grep -n "ids_string\[\]" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pe_ncdev.c'
rg -n 'FUSION|ELEMENT_NODES|fn element_nodes_table|fn put_suffix' examples/furiosa-npu-driver-rngd/guest/src/node.rs
```
