# GPT Harmony token 제약과 응답 채널

`examples/ai-inference/gpt-oss-120b/guest/src/harmony.rs::Harmony`는 BF16 vocabulary logits에 허용 token 집합을 적용한다. `mask`는 상태별 허용 집합 밖의 값을 BF16 `−∞` bit `0xff80`으로 바꾼다. `advance(token)`은 선택 token으로 상태를 이동한다. model 출력은 mask 입력 logits이고 `engine.rs`는 선택 token ID를 기록한다.

| 상태                              | 허용 token ID                                 |
| --------------------------------- | --------------------------------------------- |
| ChannelMarker                     | 200005                                        |
| Channel                           | 35644 analysis, 17196 final, 12606 commentary |
| CommentarySuffix / CommentaryTail | 815 / 316 또는 200008                         |
| RecipientEquals / RecipientName   | 28 / 44580                                    |
| FunctionStart                     | 200000 미만                                   |
| FunctionName                      | 200000 미만, 200003, 200008                   |
| Format / Message                  | 4108 / 200008                                 |
| Body                              | 200000 미만, 200007, 200002, 200012           |
| Start / Assistant                 | 200006 / 173781                               |

ChannelMarker→Channel은 200005, Channel의 commentary 값 12606은 CommentarySuffix, 나머지 두 channel 값은 Message로 이동한다. CommentaryTail의 316은 recipient 이름 경로, 200008은 Body 경로다. Body의 200007/200002/200012는 Start로 이동하고 Start의 200006은 Assistant로 이동한다. 일반 Body token은 Body를 유지한다. 이 표와 `harmony.rs::advance`가 헤더·본문의 token 순서를 정한다.

`guest/src/lib.rs`는 `tokenizer.channel_deltas(ids,b"analysis")`와 `channel_deltas(ids,b"final")`로 channel byte를 구분한다. `services/ai-inference/protocol/src/response.rs::write_json_with_reasoning`은 analysis를 `message.reasoning`, final을 `message.content`, 요청한 token 확률을 `logprobs.content`에 기록한다. NaN·무한대 log 확률의 JSON 숫자는 `−9999.0`이다. BF16 순위·동률의 scalar 연산은 [BF16_ORDERED_SELECTION.md](BF16_ORDERED_SELECTION.md), source stage의 샘플링 필드는 [SAMPLER_EDF_ABI.md](SAMPLER_EDF_ABI.md)에 있다.
