# Where everything lives

| Area | First stop | Related notes |
| --- | --- | --- |
| CLI and integration | [`cmd/minesweep`](../cmd/minesweep) for flags, defaults, exit behavior and the benchmark command; [`action.yml`](../action.yml) for the GitHub Action | [Docker action release](docker-action-release.md) |
| Scan orchestration and inputs | [`engine`](../engine), [`filesystem`](../filesystem), [`git`](../git) | Engine tests cover git scope, concurrency and deterministic budgets. |
| Detection and policy | [`detectors`](../detectors), [`rules`](../rules), [`findings`](../findings) and [`policy`](../policy) | Use [`internal/fixtures`](../internal/fixtures) for synthetic values. Keep matching and scoring tests in their owning packages. |
| Output contracts | [`report`](../report) and CLI output/exit tests in [`cmd/minesweep`](../cmd/minesweep) | [Redaction and reporting](report/redaction.md) |
| Performance | [`benchmark`](../benchmark) | [Corpus and recorded baseline](../benchmark/README.md) |

## Verification

Use the Go version in `go.mod`. Run `go build ./cmd/minesweep`, `go test ./...`, `go test -race ./...` and `golangci-lint run`. [CI](../.github/workflows/ci.yml) pins golangci-lint v2 and also repeats the suite (`go test -count=3 ./...`). Use temp repositories to test scan scope, never a developer's real workspace.
