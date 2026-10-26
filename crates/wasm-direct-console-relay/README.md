# 콘솔 릴레이

`/relay/session` WebSocket이 머신 UUID별 연결을 소유한다. `GET /relay`는
사용자 토큰을 각 연결의 `/v1/relay`로 전달하고 응답한 컨트롤러만 반환한다.
`/relay/<uuid>/v1` 요청의 인증은 대상 컨트롤러에서 수행한다.

## 실행 확인 — 2026-10-26

`cargo build --release -p wasm-direct-console-relay --features server`로 기존
nightly 및 target-dir 설정을 사용했다. 원래 ring 의존성 경로로 빌드했다.
새 테스트 코드는 작성하지 않았다. 아래 항목은 loopback에서 빌드한 바이너리와
Rust 기반 websocat, curl을 실행하여 확인했다.

- RFC 6455의 샘플 nonce에 HTTP 101과 올바른 `Sec-WebSocket-Accept`를 반환했다.
- 실제 Keycloak 서비스 계정 JWT로 등록했고, 전달된 Authorization 헤더가
  원문과 일치했다. 응답하지 않는 연결은 5.000605초 후 목록에서 제외됐다.
- WebSocket 종료 뒤 목록은 0.000352초에 빈 목록을 반환했다.
- 발급한 서명 바인딩으로 토큰 없이 다시 연결했다. 같은 머신의 새 연결은
  기존 연결을 닫았으며, 기존 연결의 종료 처리가 새 연결의 경로를 보존했다.
- 새 연결에서 스트림 CLOSE를 보내자 목록 요청은 25.199ms에 완료됐다.
  변조 JWT와 다른 사용자로 변경한 서명 바인딩은 등록되지 않았다.
- 서버 종료 시 활성 WebSocket은 91ms 안에 닫혔고 클라이언트는 정상 종료했다.
  리스너도 닫혔다. 검증 프로세스와 임시 키·설정·파이프를 정리했다.

이 결과는 프로토콜과 세션 생애주기 확인이다. `ho.kim` 로그인과 실제 Windows
컨트롤러의 전체 HTTP/WS API, 원격 접속 및 VPN 실행은 아직 확인하지 못했다.
확인 당시 Windows 컨트롤러 포트는 닫혀 있었고, 현재 Keycloak 관리자 Secret은
실제 로그인에 실패했으며 token-exchange grant도 비활성 상태였다. headless
Chrome에서 `console.mobilex.kr`의 미로그인 환영 화면까지 확인했다.
Deployment·Ingress·인증 설정은 변경하지 않았다.
