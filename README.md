<div align="center">

<img src="docs/social/kubeflight-mark.svg" width="88" alt="KubeFlight">

# KubeFlight

## Know what will break.<br>Before you deploy.

**Simulate placement, check security, estimate cost and see the blast radius of a Kubernetes change, in one preflight.**<br>
Deterministic. Local-first. No LLM decides whether your deploy is safe.

[Get started](#take-off-in-one-command) &nbsp;&nbsp;·&nbsp;&nbsp; [Documentation](https://zyvorai.github.io/zyvor-kubeflight/) &nbsp;&nbsp;·&nbsp;&nbsp; [Book a demo](https://zyvor.dev/schedule?utm_source=github&utm_medium=kubeflight&utm_campaign=readme_hero)

[![CI](https://github.com/zyvorai/zyvor-kubeflight/actions/workflows/ci.yml/badge.svg)](https://github.com/zyvorai/zyvor-kubeflight/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/version-0.3.1-informational)](CHANGELOG.md)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)
[![License: Zyvor Production](https://img.shields.io/badge/license-Zyvor%20Production%20Licence%20v2.0-blue.svg)](LICENSE)

<br>

![KubeFlight: Know what will break. Before you deploy.](docs/social/kubeflight-hero-dark.jpg)

</div>

<br>

---

<div align="center">

## Take off in one command.

</div>

```bash
./scripts/install.sh --print-token
```

That is the whole install. It puts KubeFlight on your cluster, **generates the sign-in token**, publishes the console through the **Setura** Gateway API controller when your cluster has one, and prints the address. Open it, paste the token, run the demo.

```bash
kubectl -n kubeflight get secret kubeflight-auth -o jsonpath='{.data.token}' | base64 -d; echo
```

Not on Kubernetes? `pip install .` and `kubeflight serve`, or `kubeflight plan` in CI. More in [Quickstart](#quickstart).

<br>

---

<div align="center">

## See the whole flight.

A console that is dark by default, light when you ask, and never calls out to anyone.

<picture>
  <source media="(prefers-color-scheme: light)" srcset="docs/ux/console-light.jpg">
  <img src="docs/ux/console-dark.jpg" alt="The KubeFlight console: safety score 80, review required, findings with fixes, scheduling and cost" width="900">
</picture>

</div>

| | |
|---|---|
| **A verdict you can act on** | A 0-100 score, `SAFE`, `REVIEW REQUIRED` or `BLOCK`, and every finding with its evidence and its fix. |
| **Your own cluster** | Upload a snapshot to simulate placement on real capacity, or paste a Helm `values.yaml` for a values-only check. |
| **Ready for review** | Export JSON, SARIF or Markdown for the pull request, and see whether your gate would fail. |
| **Yours to run** | Token sign-in, no external assets, nothing leaves the instance. |

<br>

---

## What's new

Version 0.3.1 ([CHANGELOG.md](CHANGELOG.md)): a redesigned console and a one-command install.

- **Redesigned console**: dark by default (light toggle), its own logo, no external assets, a token login screen that shows how to read the token, a results dashboard (score ring, severity bar, filters), Rules and Profiles pages, run history with compare, and JSON / SARIF / Markdown / print export.
- **More in the console**: a **Helm values** mode, upload of **your own cluster snapshot** for placement simulation, **Advanced** options (custom rules, allowed registries, field check), a **fail-on gate** verdict like the CI gate, and Ctrl/Cmd+Enter to run.
- **One-command install**: [`scripts/install.sh`](scripts/install.sh) installs the chart, generates the sign-in token, uses the **Setura** Gateway API controller when the cluster has one, and prints the URL. **Breaking for Helm installs:** a token is now required by default (`auth.enabled=false` restores the old behaviour).

Engine features from 0.2.0 that this builds on:

| | |
|---|---|
| **Real scheduler simulation** | Existing non-terminal Pods are deducted, every replica is placed, with taints/tolerations, required affinity/anti-affinity and hard topology spread. |
| **Correct request accounting** | App, init and native-sidecar containers, RuntimeClass overhead, ephemeral storage and extended resources such as GPUs. |
| **Deletion-aware blast radius** | Baseline and proposed dependency graphs are combined, so a deleted Service keeps its former dependents. |
| **Ingress and egress NetworkPolicy** | Both directions evaluated, with selectors and ports. |
| **RBAC permission contracts** | API groups, verbs and resourceNames, checked against submitted Roles and bindings. |
| **`kubeflight plan`, Markdown and SARIF** | Auto-detects deployment roots and Helm/Kustomize renderers; the GitHub Action emits JSON, SARIF and a step summary. |
| **Safer defaults** | No service-account token mounted by default; live-cluster mode is explicit, read-only and needs bearer auth. |

### Since 0.2.0: your own rules, typo catching, version-aware API removals

- **Custom rules** (`--rules rules.yaml`, `kubeflight rules test rules.yaml`): policy as YAML with a safe expression language, no Rego and no code execution. [Guide](docs/CUSTOM_RULES.md).
- **Field validation** (`KF-FLD-001/002`): catches `replica:` for `replicas:` and `value: 8080` in env, offline.
- **`--target-kubernetes 1.30`**: flags APIs deprecated or removed as of that version, with the replacement (`KF-UPG-010/011`).

```bash
kubeflight check examples/typos/typos.yaml --target-kubernetes 1.30
kubeflight rules test examples/rules/custom-rules.yaml
kubeflight check examples/unsafe/unsafe.yaml --rules examples/rules/custom-rules.yaml
```

---

## Why KubeFlight

A valid manifest can still fail in production because of node capacity, existing Pods, taints, affinity, NetworkPolicy, missing RBAC, removed APIs, cost growth, availability constraints, or downstream dependencies. KubeFlight puts those signals into one repeatable preflight.

| When this happens… | KubeFlight gives you… |
|---|---|
| The manifest passes lint and the Pods sit in `Pending` | **Placement simulation** on real allocatable minus existing Pods, with taints, affinity and topology spread |
| A deploy needs permissions nobody wrote down | **RBAC contracts** in an annotation, evaluated against the Roles and bindings you submit |
| A new NetworkPolicy silently cuts off a dependency | **Ingress and egress NetworkPolicy isolation** against statically inferred Service dependencies |
| Deleting a Service breaks something three hops away | **Deletion-aware blast radius** across baseline and proposed dependency graphs |
| A change quietly doubles the requests bill | **Provider-neutral cost delta** against the baseline, with rates you calibrate |
| Reviewers want proof, not a vibe | **Evidence and remediation with every finding**, a 0-100 score, and text, JSON, HTML, Markdown or SARIF reports |

![Capabilities at a glance: Render, Simulate, Evaluate, Ship](docs/ux/readme-capabilities.jpg)

---

## Is this for you?

KubeFlight is a small, source-available (Zyvor Production Licence v2.0), local-first, deterministic preflight simulator, not an admission controller; run it in CI before the cluster ever sees the change. It's not a cost-monitoring dashboard, not a general-purpose policy engine, and not an AI-assisted deployment advisor.

---

## How it fits together

![One preflight, nine deterministic stages: render and schema, security/RBAC/network, scheduler and graph, cost/score/report](docs/ux/readme-how-it-works.jpg)

KubeFlight is a deterministic preflight pipeline ([docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)):

`input -> render/parse -> structural/schema checks -> security/RBAC/network -> scheduler simulation -> change graph -> cost -> scoring -> reports`

**Design principles**: deterministic first · evidence and remediation with every finding · local-first, no SaaS dependency · no cluster credentials in the default deployment · unknown is not the same as safe or blocked · server dry-run/admission remains authoritative when enabled · simulation limitations are part of the output contract.

---

## Quickstart

### One command on a cluster

```bash
./scripts/install.sh --print-token     # add --install-setura on a cluster with no Gateway API controller
```

It installs the chart, generates the sign-in token (kept across upgrades), uses the Setura gateway when the cluster
has one and falls back to a port-forward otherwise, then prints the URL. Open it, paste the token, and run the demo.

Requires **Python 3.11+**.

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e .

kubeflight check examples/demo/app.yaml \
  --baseline examples/demo/baseline.yaml \
  --cluster-snapshot examples/demo/cluster-snapshot.json \
  --fail-on never
```

Or auto-detect a conventional Kubernetes/Helm/Kustomize path:

```bash
kubeflight plan
```

Reports: `kubeflight check <path> --format json|html|markdown|sarif --output <file>`. Add `--min-severity high` to show only findings at or above a severity (the score and `--fail-on` gate still use every finding). SARIF carries rule help, `security-severity` and file/line locations for manifest files. `kubeflight explain KF-SEC-030` prints why a check exists and how to fix it (`kubeflight explain --list` lists them all). Optional authoritative validation: `kubeflight check <path> --server-dry-run` shells out to `kubectl apply --dry-run=server` against a configured cluster.

New here? [`docs/FAQ.md`](docs/FAQ.md) covers licensing, support, and production-readiness questions; [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md) covers real operational issues with their documented fix.

### Profiles, supply chain and CI

```bash
kubeflight check deploy/ --profile restricted                      # which findings count (docs/PROFILES.md)
kubeflight check deploy/ --sbom app.cdx.json --advisories adv.yaml --allow-registry 'ghcr.io/acme/*'   # offline, not a scanner (docs/SUPPLY_CHAIN.md)
kubeflight values charts/app/values.yaml                           # raw Helm values hygiene
kubeflight check deploy/ --baseline-report base.json --fail-on-new high --format pr-comment   # only new findings (docs/CI_INTEGRATION.md)
kubeflight diff-report old.json new.json
```

### Dashboard

```bash
kubeflight serve --host 0.0.0.0 --port 8080   # http://localhost:8080, API docs at /api/docs
```

With `KUBEFLIGHT_API_TOKEN` set, the console opens on a sign-in screen and sends the token as a bearer header; it is kept in that browser tab only. Installed on Kubernetes with `scripts/install.sh` or Helm, read the generated token with:

```bash
kubectl -n kubeflight get secret kubeflight-auth -o jsonpath='{.data.token}' | base64 -d; echo
```

The login screen shows the same command. Using another namespace or release name? Change `-n` and the secret name (`<release>-auth`). Without a token set the console is open, so keep such an instance on localhost or behind your own authentication.

In the console: **Manifests** or **Helm values** mode; an optional baseline; your own cluster **snapshot** (JSON) to simulate placement; **Advanced** for custom rules (`KF-CUS-xxx`), allowed registries and the offline field check; a **fail-on** setting that shows whether the gate would fail; **Copy Markdown** for a PR; and Ctrl/Cmd+Enter to run. The live-cluster switch appears only when the operator enabled `KUBEFLIGHT_LIVE_CLUSTER`.

The browser sends manifests only to the KubeFlight instance you opened — no external SaaS or AI call. Do not send Secrets to an untrusted/shared deployment.

### Kubernetes

Default mode mounts **no service-account token** and grants no cluster-wide RBAC:

```bash
kubectl apply -k deploy/kubernetes
kubectl -n kubeflight rollout status deployment/kubeflight
```

Helm: `./scripts/install.sh` (or `helm upgrade --install kubeflight charts/kubeflight --namespace kubeflight --create-namespace`) generates a sign-in token, keeps it across upgrades, and fronts the app with the Setura Gateway API controller when the cluster has one. Docker: `docker run --rm -p 8080:8080 --read-only --cap-drop ALL kubeflight:local` runs with no token. Neither grants cluster-wide RBAC; exposure and Pod Security details are in [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md).

### Opt-in live-cluster snapshot mode

```bash
kubectl -n kubeflight create secret generic kubeflight-api \
  --from-literal=token='replace-with-a-long-random-token'
kubectl apply -k deploy/kubernetes/live-cluster
```

Grants read-only `get/list` for Nodes, Namespaces, Pods, ServiceAccounts, StorageClasses and RuntimeClasses only — never Secrets, logs, exec, or writes. Clients authenticate to `/api/check` with `Authorization: Bearer <token>`.

### Remote deploy

Cross-ships source and installs KubeFlight as a systemd service over SSH:

```bash
./scripts/deploy-remote.sh <host> <user> --port 27754   # or KUBEFLIGHT_PORT=27754, or omit to reuse .deploy-last
./scripts/smoke-remote.sh --port 27754                  # or KUBEFLIGHT_URL=...
./scripts/deploy-remote.sh <host> <user> --uninstall     # remove
```

## What ships

- **RBAC contracts** — annotate a manifest (`kubeflight.io/requires-rbac: |` with a YAML list of `apiGroup`/`resource`/`verbs`/`resourceNames`) and KubeFlight evaluates it against submitted Roles/ClusterRoles/RoleBindings/ClusterRoleBindings.
- **GitHub Action** — `uses: zyvorai/zyvor-kubeflight@main` (no release tag is published yet; pin a commit SHA for reproducible CI) with `path`/`baseline`/`fail-on` inputs, a JSON/SARIF/Markdown output triple, and a step-summary write; exit codes `0` (pass), `2` (input error), `3` (threshold crossed), `4` (dry-run failed).
- **Cost model** — normalized reference rates you calibrate (`KUBEFLIGHT_COST_CPU_MONTH`, `_GIB_MONTH`, `_GIB_STORAGE_MONTH`, `_GPU_MONTH`), not a cloud bill forecast.
- **API security** — `KUBEFLIGHT_API_TOKEN`, `KUBEFLIGHT_LIVE_CLUSTER` (default `false`), body/concurrency/rate-limit guards (`KUBEFLIGHT_MAX_BODY_BYTES`, `_MAX_CONCURRENT`, `_RATE_PER_MINUTE`); live-cluster requests require both a token and the flag.
- **Offline cluster snapshot** — a JSON document of `nodes`/`pods`/`namespaces`/`serviceaccounts`/`storageclasses`/`runtimeclasses`; existing non-terminal Pods are deducted from allocatable resources before proposed replicas are placed.
- **Release checks** — `./scripts/release_check.sh` runs compile, tests, API smoke, Kubernetes self-analysis, YAML validation, and wheel build/install smoke locally; CI adds Helm, Kustomize, Docker and kind checks.

## Project layout

```text
kubeflight/
├── kubeflight/             # parser, deterministic engine, API, CLI, embedded UI
├── tests/                  # unit/API/CLI + v0.2 regression tests
├── examples/               # demo + intentionally unsafe manifests
├── deploy/kubernetes/      # restricted default install + opt-in live overlay
├── charts/kubeflight/      # Helm chart
├── scripts/                # smoke/self-analysis/release checks
├── docs/                   # architecture, rules, deployment, threat model
├── action.yml              # GitHub composite action
└── .github/workflows/      # CI, kind E2E, release/SBOM/provenance
```


## Docs map

| Topic | Doc |
| --- | --- |
| Architecture, pipeline stages, trust boundaries | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| Severities and what triggers each | [`docs/RULES.md`](docs/RULES.md) |
| Deployment modes, exposure, Pod Security | [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) |
| Assets, defaults, non-goals | [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) |
| Licensing, support, production-readiness | [`docs/FAQ.md`](docs/FAQ.md) |
| Real issues with their documented fix | [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md) |
| Rendered documentation site | <https://zyvorai.github.io/zyvor-kubeflight/> |


## v0.3.0 capabilities

| Area | Checks |
| --- | --- |
| Parsing/rendering | multi-document YAML/JSON, Kubernetes `List`, Helm auto-render, Kustomize auto-render, repo path auto-detection |
| Schema baseline | object identity, structural checks, selector/template consistency, removed APIs; optional authoritative `kubectl --dry-run=server` |
| Quantities | Kubernetes-style DecimalSI/BinarySI/scientific quantities; invalid quantities fail closed instead of becoming zero |
| Restricted security | host namespaces, hostPath, privileged, capabilities, seccomp, non-root/UID 0, SELinux, AppArmor, Windows HostProcess, probe/lifecycle host fields |
| Scheduling | existing Pod reservations, every replica, app/init/native-sidecar accounting, RuntimeClass overhead, GPU/extended resources, taints/tolerations, required affinity/anti-affinity, hard topology spread |
| Reliability | requests/limits, readiness/liveness, PDB coverage, image pinning |
| Network | statically inferred Service dependencies, ingress + egress NetworkPolicy isolation |
| RBAC | ServiceAccount presence plus explicit API group/resource/subresource/verb/resourceName contracts via annotation |
| Change impact | baseline/proposed resource diff, dependency graphs, deletion-aware reverse blast radius |
| Cost | provider-neutral request/storage estimate and baseline delta |
| Reports | text, JSON, HTML, Markdown/PR summary, SARIF |
| API/UI | FastAPI REST API, OpenAPI docs, embedded dark-default console (token login, Helm values mode, snapshot upload, history and compare, JSON/SARIF/Markdown export), request-size/concurrency/rate guards, bearer auth (generated token on Helm installs) |
| Kubernetes | hardened raw manifests, Kustomize, Helm, opt-in live-cluster RBAC, restricted Pod Security namespace |
| GitHub | composite Action, SARIF upload, Helm/Kustomize checks, container build, kind E2E, multi-arch release |

## Security

See [`SECURITY.md`](SECURITY.md) and [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for the asset/trust model and vulnerability reporting.

## Contributing

Build/test commands and PR expectations are in [`CONTRIBUTING.md`](CONTRIBUTING.md); community conduct in [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md). Release history: [`CHANGELOG.md`](CHANGELOG.md).

---

## Maturity

**Maturity, stated honestly**: current version is 0.3.0 ([`CHANGELOG.md`](CHANGELOG.md)). KubeFlight is a **preflight simulator**, not a byte-for-byte implementation of kube-scheduler plugins, admission webhooks, CNI dataplanes, or production traffic. Unknown facts are reported conservatively rather than invented. For an authoritative check beyond simulation, it explicitly defers to `kubectl apply --dry-run=server` as an opt-in feature requiring a real cluster.

Release validation ([`TEST_RESULTS.md`](TEST_RESULTS.md)): 35/35 unit/API/CLI/regression tests pass, a demo preflight scores 84/100 (review required — the demo manifest is intentionally imperfect), and KubeFlight's own Kubernetes deployment self-analyzes at 100/100 with zero high/critical findings.

---

## Part of the Zyvor stack

| Product | Role next to KubeFlight |
|---|---|
| **KubeFlight** | Deterministic Kubernetes preflight: before the deploy |
| **[Netra](https://github.com/zyvorai/zyvor-netra)** | Pairs with KubeFlight after the deploy: eBPF network observability and emergency control on any CNI |
| **[Paqtra](https://github.com/zyvorai/zyvor-paqtra)** | Pairs with KubeFlight on Cilium clusters: Hubble flow tracing, drop explanations and policy preview |
| **[Argus](https://zyvorai.github.io/zyvor-argus-site/)** | Next to KubeFlight in the pipeline: generated Playwright tests that run on every deploy |

→ [zyvor.dev](https://zyvor.dev)

---

## Support

A 30-day trial is available on request from sales@zyvor.dev (a paid evaluation Order at no charge); production and any other use needs a paid Order under the Zyvor Production Licence v2.0. If it helps you, you can donate any amount you like: <https://rzp.io/rzp/utwdYh3>. A donation is voluntary and supports development and maintenance. It is not a purchase: it buys no support, SLA, features, priority or license, and it is not tax-deductible (Zyvor AI Labs Private Limited is a company, not a charity). Support contracts are separate: [sales@zyvor.dev](mailto:sales@zyvor.dev).

## License

**Free, with no order** ([KubeFlight Free Use Addendum](FREE-USE-ADDENDUM.md)): evaluate on any number of nodes for 60 days (no production use), or run up to 3 nodes, production included. This applies where other text here says a paid order is needed.

KubeFlight is source-available under the **[Zyvor Production Licence v2.0](LICENSE)** (SPDX `LicenseRef-Zyvor-Production-2.0`, also in [LICENSES/](LICENSES/LicenseRef-Zyvor-Production-2.0.txt); see [NOTICE](NOTICE)).

- **Trial:** a 30-day trial is available on request from [sales@zyvor.dev](mailto:sales@zyvor.dev) (a paid evaluation Order at no charge).
- **Production and any other use needs a paid Order** under the Zyvor Production Licence v2.0. Buy / get a quote: [zyvor.dev/buy](https://zyvor.dev/buy) · [sales@zyvor.dev](mailto:sales@zyvor.dev).
- **Price:** INR 19,999 per cluster per year incl. 18% GST in India; US$202 per cluster per year excl. tax elsewhere. Buy: [zyvor.dev/buy](https://zyvor.dev/buy). Orders of USD 5,000 or more and quotes are invoiced in USD through Skydo.

**Zyvor Enterprise** adds what production teams ask for: supported releases, deployment and upgrade guidance, priority incident triage, a named technical contact and 24x7 critical intake. Plans and terms: [docs/SUBSCRIPTION-MODEL.md](docs/SUBSCRIPTION-MODEL.md) · [Pricing](https://zyvor.dev/pricing?utm_source=github&utm_medium=kubeflight&utm_campaign=readme_license) · [Buy / get a quote](https://zyvor.dev/buy) · [sales@zyvor.dev](mailto:sales@zyvor.dev).

---

<div align="center">

### Make every deploy a preflight

[![Book a demo](https://img.shields.io/badge/Book_a_demo-0071e3?style=for-the-badge)](https://zyvor.dev/schedule?utm_source=github&utm_medium=kubeflight&utm_campaign=readme_footer)
[![30-day PoC](https://img.shields.io/badge/Start_a_30--day_PoC-000000?style=for-the-badge)](https://zyvor.dev/poc?utm_source=github&utm_medium=kubeflight&utm_campaign=readme_footer)
[![Pricing](https://img.shields.io/badge/Pricing-1d1d1f?style=for-the-badge)](https://zyvor.dev/pricing?utm_source=github&utm_medium=kubeflight&utm_campaign=readme_footer)
[![Contact sales](https://img.shields.io/badge/Contact_sales-30d158?style=for-the-badge)](mailto:sales@zyvor.dev?subject=KubeFlight)
[![Star on GitHub](https://img.shields.io/github/stars/zyvorai/zyvor-kubeflight?style=for-the-badge&logo=github&label=Star&color=2997ff)](https://github.com/zyvorai/zyvor-kubeflight)

</div>

## Gateway API (Setura)

On a cluster with the [Setura](https://github.com/zyvorai/zyvor-setura-gateway) controller, the chart publishes the console through a Gateway and one HTTPRoute by itself: `gateway.enabled` defaults to `auto` and renders them when the `setura` GatewayClass exists. `scripts/install.sh --install-setura` installs the controller first.

```sh
helm upgrade --install kubeflight charts/kubeflight --namespace kubeflight --create-namespace   # auto
helm upgrade --install kubeflight charts/kubeflight --set gateway.enabled=false --set ingress.enabled=true   # Ingress instead
```

Set `gateway.hostnames` to route by Host header (empty matches the gateway address), and `gateway.tls.enabled` with `gateway.tls.secretName` to add an HTTPS listener. Use the Gateway or the Ingress, not both.
