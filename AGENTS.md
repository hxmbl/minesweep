# Working on MineSweep

By default, terminal, CI annotations, JSON and SARIF must point to the finding without reproducing the secret. Keep the opt-in raw output separate from default reporting. Use synthetic fixtures from `internal/fixtures`. Keep tests for findings and tests for CLI failure distinct: downstream callers rely on both the format and the exit status.

Start at [docs/MAP.md](docs/MAP.md) for scan input, detector, output and action code.

## Verify

Use the Go version in `go.mod`. For a localized change, test the owning package: for example, `go test ./report -run '^(TestCensorValue|TestCensorReportIsTheSingleBoundaryAndCorrelatesValues)$'` for the redaction helper and report boundary. For behavior changes, run `go build ./cmd/minesweep`, `go test -race ./...`, `go test -count=3 ./...` and `golangci-lint run`, matching the [CI jobs](.github/workflows/ci.yml). Test the CLI boundary too if flags, exit codes or report formats changed.

Be professionally curious: understand why the code is this way before changing it.
