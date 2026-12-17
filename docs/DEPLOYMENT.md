---
hero:
  eyebrow: DEPLOYMENT
  title: Deployment
---

## One command

```bash
./scripts/install.sh --print-token        # add --install-setura on a cluster with no Gateway API controller
```

It installs the chart into the `kubeflight` namespace, generates a sign-in token, uses the **Setura** Gateway API controller when the cluster has a `setura` GatewayClass (it publishes the console through a Gateway and an HTTPRoute) and falls back to a port-forward otherwise, then prints `KubeFlight is ready: http://<address>`. Flags: `--namespace`, `--hostname`, `--image`, `--pull-policy`, `--install-setura`, `--no-gateway`, `--print-token`.

## Sign-in token

The chart creates a Secret named `<release>-auth` (`kubeflight-auth` for the default release) with a generated 40-character `token`. It is kept across `helm upgrade` and `helm uninstall` (`helm.sh/resource-policy: keep`). Read it with:

```bash
kubectl -n kubeflight get secret kubeflight-auth -o jsonpath='{.data.token}' | base64 -d; echo
```

Values: `auth.enabled` (default `true`), `auth.existingSecret` and `auth.secretKey` to bring your own Secret. Set `auth.enabled=false` for the old open behaviour only when something in front of KubeFlight authenticates callers. To rotate the token, delete the Secret, run `helm upgrade` (it generates a new one) and restart the Deployment so the pods read it.

## Gateway API

`gateway.enabled` is `auto` by default: the chart renders a Gateway and a single HTTPRoute only when a GatewayClass exists (`gateway.className`, default `setura`). Set `gateway.hostnames` to match a host name; otherwise the route answers on the gateway address. `--no-gateway` in the installer, or `gateway.enabled=false`, skips it. The Gateway listens on plain HTTP by default; set `gateway.tls.enabled=true` and `gateway.tls.secretName` to add an HTTPS listener.

## Recommended default

Use `deploy/kubernetes` or the default Helm values. This mode does not mount a Kubernetes API token and creates no ClusterRole.

## Live cluster metadata mode

Use `deploy/kubernetes/live-cluster` or `liveCluster.enabled=true` in Helm only when scheduling against live cluster facts is required. Protect the API with `KUBEFLIGHT_API_TOKEN`; the included live RBAC is read-only and intentionally excludes Secrets, logs, exec and writes.

## Exposure

KubeFlight can receive proprietary manifests and environment values. Do not expose an unauthenticated instance to the public internet. Put it behind your existing ingress authentication/SSO or use the built-in bearer token.

## Pod Security

The raw namespace labels enforce Restricted v1.37. The shipped Pod runs as UID 10001, non-root, read-only root filesystem, RuntimeDefault seccomp, no privilege escalation, and drops all Linux capabilities.
