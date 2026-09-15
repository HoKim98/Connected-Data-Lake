# Parquet input adapter

Generates two small Parquet inputs and writes a join snapshot. Use --left, --right and projection flags for your own files.

```sh
just example placement-cost-parquet
just example placement-cost-parquet --help
```

Local settings belong in the ignored `.env` file. See [the configuration template](../../.env.example).
