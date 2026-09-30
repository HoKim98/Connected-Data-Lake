# BF16 확률 목록의 동점 순서

2026-09-29. 공통 구현은 `services/ai-inference/protocol/src/sampling.rs`다.
원형 ELF는 `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so`다.
주소는 VA이며 text 파일 위치는 VA−0x1000이다.
문자열56a173은 `furiosa-generator/src/frontend/logprobs.rs`다.
RELATIVE a578338/a578350/a578368은 이 소스 위치를 가리킨다.

`2b0606e`는 BF16 확률을 생성하고 `2b060a7`은 `2b06140`을 호출한다.
`2b06354`는 확률 iterator와 요청 k를 `2882350`에 전달한다.
확률을 비교하므로 BF16의 저장 경계가 동점도 결정한다.

| PC | 순서 |
|---|---|
|28823e0→2699040|처음 k개의 (index, BF16확률)을 배열에 수집|
|28823ef..2882426|k/2부터0까지 최소 힙 구성|
|2882480..28824e3|뒤 원소의 확률이 root보다 클 때 root 교체|
|2882540..2882593|오른쪽 확률이 왼쪽보다 작을 때 오른쪽 선택; 동점은 왼쪽|
|28825df..28825e9|선택 자식이 부모보다 작을 때 swap|
|2882640..288266c|root와 끝 원소 swap; 남은 prefix의 root 내려보내기|
|2885290..28853d6|공통 최소 힙 내려보내기; 같은 비교 순서|
|2b06454..2b0646e|선택 토큰을 응답 첫 원소에 배치|
|2b06541..2b065a2|정렬 목록에서 선택 토큰을 건너뛰며 이어 배치|

일반 index 오름차순 순회와 최소 힙 교환이 동점 순서를 만든다.
비교 키는 확률이며 토큰 index는 이동하는 payload다.
k=0은 빈 목록, k=1은 첫 최대 확률을 유지한다.
자체 구현은 BF16 exp 저장→FP32 합→BF16 확률을 만든 뒤 같은 힙을 사용한다.
응답에는 선택 토큰과 후속 목록을 합쳐 요청한 k개를 쓴다.

```sh
objdump -d --start-address=0x2b0632b --stop-address=0x2b065b2 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x2882350 --stop-address=0x2882683 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x2885290 --stop-address=0x28853d7 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
```
