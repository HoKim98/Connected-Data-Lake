1. `just example <name>` 명령을 입력하면 `examples/<name>/runner` 를 실행할 수 있게 하라. 인자를 뒤에 붙여 사용한다. `--release` 프로필을 사용한다.
2. `just example-web <name>` 명령을 입력하면 `examples/web/<name>/runner` 를 실행할 수 있게 하라. 이하동문.
3. 두 명령 모두 뒤에 인자를 붙이지 않아도 정상 동작해야만 한다. 기본값이 없는 인자엔 적절한 기본값을 취하라. 민감하거나 로컬 정보를 필요로 하는 것들은 모두 `.env` 로 숨겨라.
4. 레포지토리 내에서 개인 빌드·홈 경로 등 로컬 정보, 민감 정보, 연구 정보와 관련된 모든 내용을 제거하라. 대체가 필요한 정보는 환경변수로 표현하고, 해당 값들을 `.env` 로 모아라. `3rd` 외부 라이브러리는 예외로 한다.
5. 실험 스크립트를 제거하지 마라.
6. 모든 runner 는 clap 을 통해 인자를 받아야만 한다. 모든 환경변수 또한 clap 을 통해 받아야만 하며, std::env 사용을 금지한다.
7. 모든 example 는 `examples/README.md` 의 표에 설명이 있어야 한다. web 에 있는 예제들도 모두 `examples/README.md` 의 표에 설명이 있어야 한다.
8. `just example` 와 `just example-web` 는 `examples` 에 있는 **모든** 예제에 대한 실행을 보장해야 한다.
