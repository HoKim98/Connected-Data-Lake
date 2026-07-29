# Project API — request and response

Routing is standard; source-to-operation binding is explicit. The request names
one bound source, one registered operation, and parameters. Storage layout and
module filenames stay hidden behind operator-controlled references.

## Request

```http
POST /v1/operations/run
content-type: application/json

{
  "sourceRef": "input-volume",
  "operationRef": "select-v1",
  "parameters": {"columns": ["id", "score"]}
}
```

## Response

```http
HTTP/1.1 200 OK
content-type: application/octet-stream
x-operation: select-v1
x-result-bytes: 6962545

<result bytes>
```

## Client call (scenario route)

```console
$ BASE=https://api.data.example.com
$ curl -sS -X POST \
  "$BASE/scenario/log-filter/wasm?path=/data/Thunderbird.log&pattern=ERROR" \
  -o ERROR.log
```

- The 6.64 MiB filtered result returns — not the 29.61 GiB input.
- `path=/etc/passwd` → `403`. A source reference must resolve to the mounted
  claim, and the operation must exist in the registry.

## Request admission

| | ALLOWED | DENIED |
|---|---|---|
| sourceRef | `input-volume` (bound claim) | `host-root` (no bound claim) |
| operationRef | `select-v1` (registry match) | unknown ref |
| outcome | `200` · result | `403` rejected / `404` unknown — the runtime never starts |

Source binding is checked before module execution.
