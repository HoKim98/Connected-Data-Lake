# Shared runner support

`runner/` provides clap-based CLI and environment parsing, release guest builds,
and fresh directories for generated example inputs.

```sh
just example base --help
just render-env path/to/template.sql
just with-env ./hack/cxl-experiments/run.sh list
```

Set machine-specific values in `.env`. Templates use `@ENV{NAME}@` placeholders.
Rendered configurations can contain credentials; keep them outside tracked files.
