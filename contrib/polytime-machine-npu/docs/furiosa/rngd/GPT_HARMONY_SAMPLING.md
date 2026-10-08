# GPT Harmony token 제약과 응답 채널

모델 crate `models/ai-inference`(`cdl-model-ai-inference`)의 `src/template/harmony.rs::HarmonyGrammar`는 상태별 허용 token 집합을 정한다. 집합의 token ID는 checkpoint의 `tokenizer.json`에서 Harmony 제어 token과 단어를 찾아 정한다. `allowed`는 그 집합을 BOOL8 vocabulary 행으로 쓰고, `src/generate.rs::Generation::step`은 집합 밖 logits를 BF16 `−∞`(`0xff80`)로 바꾼 행에서 `op::argmax`로 token을 고르고 `Bf16Table::report`로 확률을 보고한다. `advance(token)`은 선택 token으로 상태를 이동한다. `services/ai-inference/gpt-oss-120b`는 `serve!` 호출의 template으로 `template::Harmony`를 지정한다.

GPT-OSS-120B tokenizer의 허용 token ID는 다음과 같다. 일반 text는 가장 작은 Harmony 제어 token `<|return|>`(200002) 미만의 ID다.

| 상태                                  | 허용 token ID                                 |
| ------------------------------------- | --------------------------------------------- |
| ChannelMarker                         | 200005                                        |
| Channel                               | 35644 analysis, 17196 final, 12606 commentary |
| Spelling(commentary) / CommentaryTail | 815 / 316 또는 200008                         |
| RecipientEquals / RecipientName       | 28 / 44580                                    |
| FunctionStart                         | 200002 미만                                   |
| FunctionName                          | 200002 미만, 200003, 200008                   |
| Format / Message                      | 4108 / 200008                                 |
| Body                                  | 200002 미만, 200007, 200002, 200012           |
| Start / Assistant                     | 200006 / 173781                               |

ChannelMarker→Channel은 200005, Channel의 commentary 값 12606은 Spelling(commentary)의 815를 거쳐 CommentaryTail, 나머지 두 channel 값은 Message로 이동한다. 여러 token으로 이루어진 단어는 `Spelling` 상태가 남은 token을 차례로 허용한다. CommentaryTail의 316은 recipient 이름 경로, 200008은 Body 경로다. Body의 200007/200002/200012는 Start로 이동하고 Start의 200006은 Assistant로 이동한다. 일반 Body token은 Body를 유지한다. 이 표와 `HarmonyGrammar::advance`가 헤더·본문의 token 순서를 정한다.

`src/template/harmony.rs::HarmonyReader`는 `<|channel|>` 뒤 이름이 `final`인 본문과 channel 표시를 생략한 본문을 content로, `analysis`인 본문을 reasoning으로 나눈다. `src/serve.rs`의 `Service::handle`은 `src/response.rs::write_json_with_reasoning`으로 analysis를 `message.reasoning`, final을 `message.content`, 요청한 token 확률을 `logprobs.content`에 기록한다. NaN·무한대 log 확률의 JSON 숫자는 `−9999.0`이다. BF16 순위·동률의 scalar 연산은 [BF16_ORDERED_SELECTION.md](BF16_ORDERED_SELECTION.md), source stage의 샘플링 필드는 [SAMPLER_EDF_ABI.md](SAMPLER_EDF_ABI.md)에 있다.
