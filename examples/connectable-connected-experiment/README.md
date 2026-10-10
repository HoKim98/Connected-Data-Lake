# Connected execution

Generates an input dataset and runs a local campaign over loopback TCP. The `generate`, `manifest`, `schedule`, `holder`, `gateway`, `client` and `campaign` commands run each step on its own. Every trial records its timing and the payload, wire and frame counts of each link in `trials.csv`, and its nodes and endpoints in `placements.csv`.

```sh
just example connectable-connected-experiment
just example connectable-connected-experiment --help
```

Local settings belong in the ignored `.env` file. See [the configuration template](../../.env.example).
