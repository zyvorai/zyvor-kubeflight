<div align="center">

<img src="docs/assets/hero.svg" width="100%" alt="KubeFlight: know what may break before you deploy. A local Kubernetes preflight simulator.">

[![CI](https://github.com/zyvorai/zyvor-kubeflight/actions/workflows/ci.yml/badge.svg)](https://github.com/zyvorai/zyvor-kubeflight/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/zyvorai/zyvor-kubeflight?label=release&color=0071e3)](https://github.com/zyvorai/zyvor-kubeflight/releases)
[![License: Zyvor Production Licence v2.0](https://img.shields.io/badge/license-Zyvor_Production_Licence_v2.0-0071e3)](LICENSE)

[Quickstart](#quickstart) &nbsp;·&nbsp; [Documentation](https://zyvorai.github.io/zyvor-kubeflight/) &nbsp;·&nbsp; [Guide](docs/GUIDE.md) &nbsp;·&nbsp; [Rules](docs/RULES.md)

</div>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/ux/console-dark.jpg">
  <img alt="The KubeFlight console: a safety score, findings with fixes, scheduling and cost." src="docs/ux/console-light.jpg">
</picture>

KubeFlight simulates placement, checks security, estimates cost and shows the blast radius of a Kubernetes change. Deterministic and local-first: no LLM decides whether your deploy is safe.

<a id="take-off-in-one-command"></a>

## Quickstart

On your machine or in CI (Python 3.11+):

```bash
git clone https://github.com/zyvorai/zyvor-kubeflight.git
cd zyvor-kubeflight
python -m venv .venv && source .venv/bin/activate
pip install .

kubeflight check examples/demo/app.yaml \
  --baseline examples/demo/baseline.yaml \
  --cluster-snapshot examples/demo/cluster-snapshot.json \
  --fail-on never
```

Prebuilt binaries (Linux x86_64, macOS arm64, Windows), a wheel and the chart are on the [releases page](https://github.com/zyvorai/zyvor-kubeflight/releases).

On a cluster, `./scripts/install.sh --print-token` installs the chart, generates the sign-in token and prints the console address. All options: [Guide](docs/GUIDE.md#quickstart).

## What you get

| Feature | What it does |
|---|---|
| **A verdict** | A 0-100 score, `SAFE`, `REVIEW REQUIRED` or `BLOCK`, with evidence and a fix for every finding. |
| **Placement simulation** | Every replica placed on real allocatable capacity minus existing Pods, with taints, affinity and topology spread. |
| **Security, network and RBAC** | Restricted security checks, ingress and egress NetworkPolicy isolation and RBAC permission contracts. [Rules](docs/RULES.md) |
| **Blast radius and cost** | Deletion-aware dependency graphs and a provider-neutral cost delta. |
| **Your own rules** | Policy as YAML, and checks for APIs removed in a target Kubernetes version. [Custom rules](docs/CUSTOM_RULES.md) |
| **CI reports** | Text, JSON, HTML, Markdown and SARIF, a GitHub Action and a fail-on gate. [CI](docs/CI_INTEGRATION.md) |

A preflight simulator, not an admission controller: unknown facts are reported conservatively, and server dry-run remains authoritative when enabled.

## How it works

![One preflight: render and schema, security, RBAC and network, scheduler and graph, cost, score and report](docs/ux/readme-how-it-works.jpg)

## Documentation

| Topic | Pages |
|---|---|
| Start | [Guide](docs/GUIDE.md) · [FAQ](docs/FAQ.md) · [Troubleshooting](docs/TROUBLESHOOTING.md) |
| Run it | [Deployment](docs/DEPLOYMENT.md) · [CI integration](docs/CI_INTEGRATION.md) |
| Design | [Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) |
| Project | [Changelog](CHANGELOG.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) |

## Maturity

**Maturity, stated honestly**: KubeFlight is a **preflight simulator**, not a byte-for-byte implementation of kube-scheduler plugins, admission webhooks, CNI dataplanes, or production traffic. Unknown facts are reported conservatively rather than invented. For an authoritative check beyond simulation, it explicitly defers to `kubectl apply --dry-run=server` as an opt-in feature requiring a real cluster. Release validation: [`TEST_RESULTS.md`](TEST_RESULTS.md).

## Support

Under the [Free Use Addendum](FREE-USE-ADDENDUM.md), evaluation is free for 60 days on any number of nodes (no production use), and use on up to 3 nodes for your own internal operations, production included, is free; beyond that a paid Order is needed. If it helps you, you can donate any amount you like: <https://rzp.io/rzp/utwdYh3>. A donation is voluntary and supports development and maintenance. It is not a purchase: it buys no support, SLA, features, priority or license, and it is not tax-deductible (Zyvor AI Labs Private Limited is a company, not a charity). Support contracts are separate: [sales@zyvor.dev](mailto:sales@zyvor.dev).

## License

**Free, with no order** ([KubeFlight Free Use Addendum](FREE-USE-ADDENDUM.md)): evaluate on any number of nodes for 60 days (no production use), or run up to 3 nodes, production included. This applies where other text here says a paid order is needed.

KubeFlight is source-available under the **[Zyvor Production Licence v2.0](LICENSE)** (SPDX `LicenseRef-Zyvor-Production-2.0`, also in [LICENSES/](LICENSES/LicenseRef-Zyvor-Production-2.0.txt); see [NOTICE](NOTICE)).

- **Evaluation:** Under the [Free Use Addendum](FREE-USE-ADDENDUM.md), evaluation is free for 60 days on any number of nodes (no production use), and use on up to 3 nodes for your own internal operations, production included, is free; beyond that a paid Order is needed.
- **Use beyond the free grants of the [Free Use Addendum](FREE-USE-ADDENDUM.md) needs a paid Order** under the Zyvor Production Licence v2.0. Buy / get a quote: [zyvor.dev/buy](https://zyvor.dev/buy) · [sales@zyvor.dev](mailto:sales@zyvor.dev).
- **Price:** INR 19,999 per cluster per year incl. 18% GST in India; US$202 per cluster per year excl. tax elsewhere. Buy: [zyvor.dev/buy](https://zyvor.dev/buy). Orders of USD 5,000 or more and quotes are invoiced in USD through Skydo.

**Zyvor Enterprise** adds what production teams ask for: supported releases, deployment and upgrade guidance, priority incident triage, a named technical contact and 24x7 critical intake. Plans and terms: [docs/SUBSCRIPTION-MODEL.md](docs/SUBSCRIPTION-MODEL.md) · [Pricing](https://zyvor.dev/pricing?utm_source=github&utm_medium=kubeflight&utm_campaign=readme_license) · [Buy / get a quote](https://zyvor.dev/buy) · [sales@zyvor.dev](mailto:sales@zyvor.dev).
