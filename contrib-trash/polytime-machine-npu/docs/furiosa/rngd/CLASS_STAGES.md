# Class stage

runtime word 하나가 값 구간 `low..=high`의 class를 이루는 callee(`StagePlan::derive_classes`)는 class마다 stage 하나를 갖고, 그 replay는 class 용량 `high`의 call이다.

- 법칙(`trace::replay_laws`): 같은 path의 traced call replay(서로 다른 word 값 4개 이상)는 event 수·종류·operand·base·frame 상수·allocation 수가 같고, 값이 다른 field마다 word의 `ExtentLaw` 하나를 따른다. 대상은 descriptor word, binary64 정수 descriptor 값(`Fill` start), relocation offset, allocation byte, 4·8 byte store의 정수다.
- copy: call 자신의 code가 옮긴 byte(`replay_copied`)는 포인터 cell 사이의 run마다 store 하나와 포인터마다 pointer store 하나가 된다. 버퍼 주소가 call마다 다른 descriptor(Vec·tensor header)도 같은 run byte를 남긴다. pointer store는 run time에 재배치 주소를 쓰므로 그 정수는 법칙 밖이다.
- exact 대체: class stage에 unit program 밖의 row나 법칙 밖의 field가 남는 callee는 traced call을 exact bucket으로 갖고 plan을 다시 만든다(`npu_deployment`의 `held`).
- 메모리 한계: class의 `high`는 용량 call의 argument-buffer operand가 모두 그 port 안에 놓이는 가장 큰 값으로 줄어든다(`class_bound`, 법칙이 word와 함께 자라는 이분 탐색). 값 `low`의 call이 capture의 port 밖에 닿는 class는 plan 밖에 남고 그 값의 call은 CPU body로 돌며, capture가 담는 class는 그대로 serve한다.
- stage: template replay의 법칙 field를 `high`에서 평가한 `replay`, `replay_class {word, reader, low, high, laws}`, runtime port 주소를 담는 argument word `reader`(call의 word·fresh port 다음)를 갖는다. allocation은 법칙의 `high` 값 byte다.
- 용량 replay: temporary의 extent·stride·offset이 모두 `high`의 값이라 layout이 call 하나의 layout 그대로다. argument buffer의 view는 stride·offset이 class 전체에서 한 값이고 extent만 word를 따르며 읽기 전용이다.
- runtime 값: start가 word 자체인 원소 하나 I64 `Fill`(KV cache position)은 runtime port 8 byte의 `Convert`가 된다(`runtime_starts`).
- 위치(`Planned::pad`): class의 word 값 v마다 temporary의 runtime 축(그 축을 따라 쓰는 첫 row의 view에서 stride byte, 바깥 축 stride가 정하는 위치 수, origin)을 따라 각 용량 위치가 담는 call 위치를 run(용량 위치, call 위치, 길이)으로 row 순서대로 잇는다. argument buffer 읽기는 `[0, extent(v))`, 원소별 row(`MapUnary`·`MapBinary`·`MapTernary`·`Select`·`Gated`·`Convert`·`Fill`)는 입력 run의 교집합, `Gemm`의 M·N·batch 축은 A·B의 run, 접는 축 밖의 축에서 `Reduce`·`Softmax`·`TopK`·`Scan`은 입력 run을 잇는다. 용량 위치 `high`에 쓰인 sink 열은 call 위치 `v`를 담는다.
- 축소: word 축을 접는 `Reduce`(Sum·Max·Min·Prod·SumSquares·Any·All·ArgMax·ArgMin·LogSumExp), 가장 안쪽 축의 `Softmax`·`TopK`, 깊이가 word를 따르는 `Gemm`은 operand run이 call 위치 `0..extent(v)`를 한 번씩 담을 때 성립한다. 위치마다 그 위치를 담는 word 값은 구간 `[first, last]` 하나다(union-find 두 번, 값별 위치 수 대조).
- mask: stage entry의 `MapBinary` Lt(I32 표 `first − 1`, runtime port의 I32 broadcast), 필요하면 Gt(`last + 1`)와 Bool8 And가 mask를 계산하고, 축소 row 바로 앞 in-place `Select`가 mask 밖 위치에 fold의 항등값(−inf, +inf, 0, 1)을 쓴다. `Gemm`은 temporary factor에 0을 쓰고, argument buffer의 `Convert`만 쓰는 factor의 용량 위치는 유한한 guest byte다.
- attention: attention rewrite는 class pass 뒤에 돈다. 사슬 temporary 위의 class `Select`(Max·ArgMax·Softmax 앞의 −inf, `P·V` A의 0)는 모든 word 값에서 같은 key를 남기고 key 뒤 위치(sink 열)를 모든 값에서 남길 때 사슬과 함께 `Attend`가 대신한다: `Attend`의 mask는 사슬 mask의 FP32 행(`Convert`, mask가 없으면 0 `Fill`)에 class key mask 밖 −inf를 쓰는 `Select`이고, temporary K는 call key 밖 위치에 0을 받는다. `Attend`는 V를 `P·V`의 B view 그대로 읽는다(`Planned::key_mask`, `class_select`).
- 그 밖의 row 종류가 word 축에 닿는 stage, view 하나가 두 축 이상으로 word를 따르는 stage, 위치마다 word 값이 여러 구간인 stage는 `plans`가 그 이유를 돌려주고 callee는 exact bucket이나 CPU body로 돈다.

상위 문서: [REPLAY_STAGES.md](REPLAY_STAGES.md).
