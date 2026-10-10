# Shared runner support

`runner/` provides the repository root, release builds into a target directory
the caller names, host facts and path-list helpers. Each runner parses its own
settings through clap and hands the values to these helpers as parameters.

The `render` utility fills `@ENV{NAME}@` placeholders from its own clap
options, each option reading the variable of the placeholder name, and writes
the rendered template to the output path it receives.

```sh
just example base --help
just example base render path/to/template.sql /path/outside/the/repository/rendered.sql
```

Machine-specific values live in `.env`, and templates name them through
`@ENV{NAME}@` placeholders. Rendered configurations carry credentials and stay
outside tracked files.
