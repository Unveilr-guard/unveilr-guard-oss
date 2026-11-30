# Public scenarios

The twenty scenarios are executable tests in `internal/scenarios/suite_test.go`.
Each case has an identifier, an objective, a threat, and a limitation.

Run them with:

```console
go test ./internal/scenarios
```

They use synthetic files and the AWS example key prefix `AKIAIOSFODNN7EXAMPLE`.
They do not call cloud APIs or customer systems.

`S20` checks that a local deny still comes from the local engine when no
Enterprise token is set. If `UNVEILR_API_TOKEN` is present in the environment,
that one case skips.
