from wasm_direct_sdk import *


@rpc(globals(), route = r"^/?$", methods = ['GET'], arch = "CPU", protocol = "L7/http")
def handle(request: http.Request, response: http.Response) -> http.Response:
    # Login
    cdl = ConnectedDataLake(request)
    options = EntryOptions(
        max_entries=1000,
        prefix=None,
        recursive=False,
        sorted=True,
    )
    buckets = cdl.list_buckets(options)

    # 아래와 같이 L7 payload 를 직접 생성하는 경우, eBPF/XDP 와는 자동으로 호환되지 않음
    # 만약, 함수 앞의 @rpc(arch = "eBPF/XDP") 를 정의했을 경우 컴파일 에러를 냄
    # 다만, 여기서의 arch 는 컴파일 힌트일 뿐 실제로 오프로딩될지는 컨트롤러와 스케줄러가 결정함
    # 이는 즉 arch 힌트를 넣지 않은 아키텍처에서도 작동될 수 있고, 사용자가 제공한 힌트는 컴파일이 끝나면 버려진다는 말임
    body = f'''<ListAllMyBucketsResult>
    <Owner>
        <ID>{cdl.access_key}</ID>
    </Owner>
    <Buckets>
        {buckets}
    </Buckets>
</ListAllMyBucketsResult>'''

    # I/O 형식은 제공된 컴포넌트를 활용해야만 함
    # 컴포넌트 기능만을 활용하고 std::fs 와 같은 WASI std 기능은 호환성을 위해 제공되나 빠르지 않음
    # 이는 즉 C/C++, Java, 심지어 파이썬으로도 고성능 연산을 정의하고 배포할 수 있다는 말임
    response.body(File.from_bytes(body.encode('utf-8')))
    return response
