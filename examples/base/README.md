# Shared runner support

`runner/` provides the repository root, release builds into a target directory
the caller names, host facts and path-list helpers. Each runner parses its own
settings through clap and hands the values to these helpers as parameters.

The `render` utility fills `@ENV{NAME}@` placeholders from its own clap
options; each option reads the variable of the placeholder name.

```sh
just example base --help
just render-env path/to/template.sql
just with-env ./hack/cxl-experiments/run.sh list
```

Set machine-specific values in `.env`. Templates use `@ENV{NAME}@` placeholders.
Rendered configurations can contain credentials; keep them outside tracked files.
