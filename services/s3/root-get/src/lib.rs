use cdl::ConnectedDataLake;
use cdl_model_s3::{api::list_buckets::ListAllMyBucketsResult, user::BucketOwner};
use wasm_direct_sdk::{prelude::*, proto::http::*};

#[rpc(route = r"^/?$", method = "GET", arch = "CPU", protocol = "L7/http")]
fn handle(request: Request, response: Response) -> Result<Response> {
    // Login
    let cdl = ConnectedDataLake::login(&request)?;
    let options = EntryOptions {
        max_entries: 1000,
        prefix: None,
        recursive: false,
        sorted: true,
    };
    let buckets = cdl.list_buckets(&options)?;

    // 아래와 같이 L7 payload 를 직접 생성하는 경우, eBPF/XDP 와는 자동으로 호환되지 않음
    // 만약, 함수 앞의 #[rpc(arch = "eBPF/XDP")] 를 정의했을 경우 컴파일 에러를 냄
    // 다만, 여기서의 arch 는 컴파일 힌트일 뿐 실제로 오프로딩될지는 컨트롤러와 스케줄러가 결정함
    // 이는 즉 arch 힌트를 넣지 않은 아키텍처에서도 작동될 수 있고, 사용자가 제공한 힌트는 컴파일이 끝나면 버려진다는 말임
    let body = ListAllMyBucketsResult {
        owner: BucketOwner {
            id: cdl.into_access_key(),
            display_name: None,
        },
        buckets,
    };

    // I/O 형식은 제공된 컴포넌트를 활용해야만 함
    // 컴포넌트 기능만을 활용하고 std::fs 와 같은 WASI std 기능은 전혀 사용할 수 없음
    // 이는 즉 C/C++, Java, 심지어 파이썬으로도 고성능 연산을 정의하고 배포할 수 있다는 말임

    // 이제 백엔드 개발자는 분리형 아키텍처를 활용하기 위해 하드웨어 (ISA), 데이터센터, 네트워크 패브릭을 고려하며 코드를 작성해야 함
    // 이 제안하는 개발 환경은 백엔드 개발자가 친숙한 개발 방식으로 HPC 수준 프로그램을 작성할 수 있도록 도와줌
    // 다르게 말하면 LLM 코더의 환각, 정형행동, 보안결함을 유발하는 행위를 예방할 수 있다는 말임
    // 이를 통해 바이브 코딩과 같은 방식으로 기존의 C/C++ 중심 HPC 연구환경의 AI 도입을 촉진할 수 있을 것으로 생각함
    response.with_body(&body, FileType::Xml)
}
