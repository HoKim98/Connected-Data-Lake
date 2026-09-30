# Fresh source의 자체 greedy EDF 묶음

일반 Rust 본체는 `examples/ai-inference/gpt-oss-120b/serving/src/model.rs::gpt_greedy_sample`이다.
`serving/src/lib.rs::invoke`의 stage5 호출자가 NPU 힌트를 붙인다.
`gpt-source-sampler-clamp.poly`는8,332,062B·marked source6개를 담는다.
자체 emitter의 5word ABI·BF16 maximum·chip 배치는 `PE_OBJECT_NATIVE_GREEDY.md`를 따른다.

```sh
g=/mnt/build/polytime-goal2-gpt
/mnt/build/connected-data-lake/target/release/polytime-fxb compile --polyasm "$g/gpt-source-sampler-clamp.poly" --model /mnt/build/models/furiosa-ai/gpt-oss-120b --layout "$g/layout-pe-object-legacy-mixed-tokenwise.json" --loader-identity "$g/loader-legacy.json" --output "$g/compiled-gpt-sampler-clamp-native-greedy-tokenwise.fxb"
```

결과FXB는949,237,561B·EDF304개·manifest1개다.
297개 tensor EDF는Apache-2.0 PE 객체에 공개ABI를 연결한다.
7개 greedy EDF는자체 Rust emitter가T4/8/16/256/32/64/512 bucket마다 생성한다.
manifest의`argmax` role0는같은tokenwise bucket을 선택한다.
SDK3의실제token선택은CPUargmax이며, role0호출편입은SDK integration 경계다.
호출주소·공개tensor의계약은 `NATIVE_GREEDY_SDK3.md`에 기록한다.
실제105회 실행과같은결과의묶음은 `compiled-gpt-sampler-clamp-legacy.fxb`이며 `GPT_RESULTS.md`를 따른다.
이greedy304 묶음은컴파일 산출물로 준비했다. NPU 제출 수치는SDK caller 연결 뒤 기록한다.
