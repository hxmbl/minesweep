# Why default reports redact secrets

Scanner reports often outlive the scan: shells save output, CI posts annotations and SARIF, and scripts store JSON. By default the CLI calls `report.CensorReport` before handing the report to output writers. Keep the explicit raw-output mode separate so normal reporting cannot leak the original value.

When changing [`report/`](../../report) or [`findings/`](../../findings), check the affected output formats (not only terminal output) and keep the redaction assertions. Use synthetic fixtures from [`internal/fixtures`](../../internal/fixtures), never real credentials. For a CLI change, verify the exit status as well as the report format so CI can still distinguish a finding from a failed scan.
