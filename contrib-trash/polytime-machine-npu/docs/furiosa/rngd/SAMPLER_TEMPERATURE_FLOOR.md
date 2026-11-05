# GPT sampler의 temperature 분모

공급 GPT RC0 FXB의 `edfs/random_sample_sampler4.edf`는 PE image를 EDF byte 60에 둔다. Main SPM `0x1e160`의 Logic mode는 `+0x258=0x10000231`, FP32 scalar는 `+0x260=0x2edbe6ff`다. PE의 Branch mode `0x311`은 condition enable1, Float1, Greater3이다. 그래서 log bit0은 `temperature>epsilon`이다. Equal2/ID0/mask1 predicate는 그 비교가 거짓인 cell을 선택하고 `[1,1]` AND가 epsilon bit를 쓴다. 유한 입력의 division 분모는 `max(temperature,epsilon)`이다.

Public temperature는 DMA로 SRAM `0xfd00`에 놓이고 Main Copy는 `0xfb00`에 둔다. SFR descriptor `0x136800000800fb00`은 `0xfb00`의 8 byte를 Main `+0x368` FPU scalar에 연결한다. Predicate tuple과 AND 선택은 [BRANCH_LOGIC.md](BRANCH_LOGIC.md), 분모의 score scaling 관계는 [SAMPLER_THRESHOLDS.md](SAMPLER_THRESHOLDS.md), Logic·Branch offset은 [VECTOR_FIELDS.md](VECTOR_FIELDS.md)에 있다.

EDF byte 위치는 `60+SPM+field`다. 아래 명령은 `10000231 00000000 2edbe6ff`를 출력한다.

```sh
unzip -p /mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb edfs/random_sample_sampler4.edf | od -Ax -tx4 -j $((60+0x1e160+0x258)) -N 12
```
