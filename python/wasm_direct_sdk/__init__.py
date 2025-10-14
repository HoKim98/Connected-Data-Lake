from dataclasses import dataclass
import json
from typing import Any, Callable, Literal, Protocol, override

from wasm_direct_bindgen import exports
from wasm_direct_bindgen.imports import http, http_metadata
from wasm_direct_bindgen.imports.filesystem import EntryOptions, File, FileEntry, FileEntry_Dir, Filesystem


_Func_Rpc = Callable[[http.Request, http.Response], http.Response]

_Rpc_Method = Literal['GET']
_RPC_METHOD_MAP: dict[_Rpc_Method, http_metadata.Method] = {
    'GET': http_metadata.Method.GET,
}


@dataclass
class rpc(Protocol):
    def __init__(
        self, globals: dict[str, Any], /, *,
        arch: str = 'CPU',
        methods: list[_Rpc_Method],
        protocol: str,
        route: str,
    ) -> None:
        self._arch = arch
        self._globals = globals
        self._methods = [_RPC_METHOD_MAP[method] for method in methods]
        self._protocol = protocol
        self._route = route

    @override
    def __call__(self, func: _Func_Rpc) -> None:
        spec = self

        class Metadata(exports.Metadata):
            @override
            def get_metadata(self) -> exports.metadata.Metadata:
                return exports.metadata.Metadata(
                    constraints=exports.metadata.Constraints(
                        max_fuel=1 << 20,
                    ),
                    kind=exports.metadata.Kind.HTTP,
                    path=exports.metadata.Path(
                        name='wasm-direct-service-python-hello-world',
                        namespace='default',
                    ),
                )


        class HttpEntrypoint(exports.HttpEntrypoint):
            @override
            def get_metadata(self) -> http_metadata.Metadata:
                return http_metadata.Metadata(
                    methods=spec._methods,
                    route=spec._route,
                )

            @override
            def entrypoint(self, request: http.Request, response: http.Response) -> http.Response:
                return func(request, response)

        self._globals['Metadata'] = Metadata
        self._globals['HttpEntrypoint'] = HttpEntrypoint


TABLE_BUCKETS = 'buckets'
TABLE_OBJECTS = 'objects'

def _is_dir(mode: int) -> bool:
    S_IFDIR = 0o4_0000
    return mode & S_IFDIR == S_IFDIR


def _is_file(mode: int) -> bool:
    S_IFREG = 0o10_0000
    return mode & S_IFREG == S_IFREG



class BucketInfo:
    def __init__(self, name: str, creation_date: str) -> None:
        self.name = name
        self.creation_date = creation_date

    @override
    def __str__(self) -> str:
        return f'''<Bucket>
    <Name>{self.name}</Name>
    <CreationDate>{self.creation_date}</CreationDate>
</Bucket>'''


class BucketContainer:
    def __init__(self, buckets: list[BucketInfo], /) -> None:
        self.buckets = buckets

    @override
    def __str__(self) -> str:
        return ''.join(str(bucket) for bucket in self.buckets)


class ConnectedDataLake:
    def __init__(self, request: http.Request, /) -> None:
        # auth = request.s3v4()
        
        # self._access_key = auth.access_key()
        self._access_key = 'admin'
        self._fs = Filesystem.current()
        self._request = request

    @property
    def access_key(self) -> str:
        return self._access_key

    def list_buckets(self, options: EntryOptions) -> BucketContainer:
        # Get bucket root
        access_key = self.access_key
        key = f'{TABLE_BUCKETS}/{access_key}'

        # List buckets
        entry = self._fs.entry(key, options)
        if isinstance(entry, FileEntry_Dir):
            buckets = [
                BucketInfo(
                    name=metadata.key.split('/')[-1],
                    creation_date=json.loads(self._fs.get(metadata.key).read_to_end())['CreationDate'].replace('+0000', 'Z')
                )
                for metadata in entry.value
                if _is_file(metadata.mode)
            ]
        else:
            raise NotADirectoryError()

        return BucketContainer(buckets)
