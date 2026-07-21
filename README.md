# Bulko Email Domain Health Check

A dependency-free GitHub Action that checks the email infrastructure of a domain before DNS or deployment changes reach production.

It checks MX, SPF, DMARC, DKIM selectors, MTA-STS TXT and HTTPS policy, and TLS-RPT. The result is shown in the job summary and exposed as structured outputs for later workflow steps.

## Usage

```yaml
name: Email domain health

on:
  workflow_dispatch:
  schedule:
    - cron: '17 7 * * 1'

jobs:
  health:
    runs-on: ubuntu-latest
    steps:
      - uses: blureshot/bulko-email-domain-health-check@v1
        id: email-health
        with:
          domain: example.com
          dkim-selectors: mail,google,selector1
          fail-on: critical

      - run: echo "Score ${{ steps.email-health.outputs.score }}/100"
```

## Inputs

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `domain` | Yes | — | Domain only, without a protocol, path, or email address. |
| `dkim-selectors` | No | `default,selector1,selector2,google` | Selectors to query. Set to an empty value to skip DKIM. |
| `fail-on` | No | `critical` | `critical`, `warning`, or `never`. |
| `report-file` | No | empty | Optional path for a formatted JSON report. |

Missing or unusable MX is critical. Missing or weak policy records are warnings, so the default threshold catches broken mail routing without blocking a deployment merely because an optional hardening policy is absent.

## Outputs

| Output | Description |
| --- | --- |
| `status` | `pass`, `warning`, or `fail`. |
| `score` | Configuration score from 0 to 100. |
| `report` | Full JSON report. |
| `mx-hosts` | Comma-separated usable MX hosts. |

## Why Bulko publishes this

[Bulko](https://bulko.io/en/?utm_source=github&utm_medium=action&utm_campaign=domain_health) helps teams run permission-based email campaigns. A repeatable domain check makes DNS changes visible in pull requests and scheduled monitoring, before a configuration issue affects delivery.

This action reads public DNS and the public MTA-STS policy only. It does not send email or require a Bulko account.

## Development

```bash
npm test
npm run check
```

There are no npm runtime dependencies and no build artifact to regenerate.

## License

MIT
