<div align="center">

<img src="docs/assets/hero.svg" width="100%" alt="KubeFlight: know what may break before you deploy. A local Kubernetes preflight simulator.">

[![CI](https://github.com/zyvorai/zyvor-kubeflight/actions/workflows/ci.yml/badge.svg)](https://github.com/zyvorai/zyvor-kubeflight/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/zyvorai/zyvor-kubeflight?label=release&color=0071e3)](https://github.com/zyvorai/zyvor-kubeflight/releases)
[![License: Zyvor Production Licence v2.0](https://img.shields.io/badge/license-Zyvor_Production_Licence_v2.0-0071e3)](LICENSE)

[Quickstart](#quickstart) &nbsp;·&nbsp; [Documentation](https://zyvorai.github.io/zyvor-kubeflight/) &nbsp;·&nbsp; [Guide](docs/GUIDE.md) &nbsp;·&nbsp; [Rules](docs/RULES.md)

</div>

**Break it in the simulator, not in production.**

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

<table>
<tr>
<td width="33%" valign="top">

**A verdict**

A 0-100 score, `SAFE`, `REVIEW REQUIRED` or `BLOCK`, with evidence and a fix for every finding.

</td>
<td width="33%" valign="top">

**Placement simulation**

Every replica placed on real allocatable capacity minus existing Pods, with taints, affinity and topology spread.

</td>
<td width="33%" valign="top">

**Security, network and RBAC**

Restricted security checks, ingress and egress NetworkPolicy isolation and RBAC permission contracts. [Rules](docs/RULES.md)

</td>
</tr>
<tr>
<td width="33%" valign="top">

**Blast radius and cost**

Deletion-aware dependency graphs and a provider-neutral cost delta.

</td>
<td width="33%" valign="top">

**Your own rules**

Policy as YAML, and checks for APIs removed in a target Kubernetes version. [Custom rules](docs/CUSTOM_RULES.md)

</td>
<td width="33%" valign="top">

**CI reports**

Text, JSON, HTML, Markdown and SARIF, a GitHub Action and a fail-on gate. [CI](docs/CI_INTEGRATION.md)

</td>
</tr>
</table>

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

## Licence

**Free** on up to 3 nodes for your own use, production included.\
**Free to evaluate** for 60 days on any number of nodes (not for production).\
**Anything else** needs a paid order: [pricing](https://zyvor.dev/pricing) · sales@zyvor.dev

Source-available under the [Zyvor Production Licence v2.0](LICENSE) with the
[Free Use Addendum](FREE-USE-ADDENDUM.md). Those files are the terms; this is a summary.
Earlier releases keep the licence they shipped with.
