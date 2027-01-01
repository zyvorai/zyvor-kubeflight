#!/usr/bin/env bash
# Copyright 2027 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
#
# One-command install of KubeFlight into the cluster kubectl points at.
#   ./scripts/install.sh                      # chart defaults: generated token, Setura gateway when present
#   ./scripts/install.sh --print-token        # also print the sign-in token at the end
#   ./scripts/install.sh --install-setura     # install the Setura controller first when no GatewayClass exists
set -euo pipefail

NS=kubeflight; REL=kubeflight; HOSTNAME_=""; IMAGE=""; PULL=""; INSTALL_SETURA=0; PRINT_TOKEN=0; NO_GATEWAY=0
SETURA_IMAGE="${SETURA_IMAGE:-ghcr.io/zyvorai/zyvor-setura-gateway:0.10.0}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() { sed -n '4,8p' "$0" | sed 's/^# \{0,1\}//'; cat <<'U'

Options:
  --namespace N      target namespace (default kubeflight)
  --hostname H       route by this Host header instead of any host
  --image REPO:TAG   use this image; pair with --pull-policy Never for a locally built one
  --pull-policy P    Always | IfNotPresent | Never
  --install-setura   install the Setura controller when the cluster has none (needs the `setura` CLI)
  --no-gateway       skip the Gateway API front door (use a port-forward)
  --print-token      print the sign-in token at the end
U
}
while [ $# -gt 0 ]; do
  case "$1" in
    --namespace) NS="$2"; shift 2 ;; --hostname) HOSTNAME_="$2"; shift 2 ;;
    --image) IMAGE="$2"; shift 2 ;; --pull-policy) PULL="$2"; shift 2 ;;
    --install-setura) INSTALL_SETURA=1; shift ;; --no-gateway) NO_GATEWAY=1; shift ;;
    --print-token) PRINT_TOKEN=1; shift ;; -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

need() { command -v "$1" >/dev/null 2>&1 || { echo "KubeFlight install needs '$1' on PATH." >&2; exit 1; }; }
need kubectl; need helm
kubectl version --request-timeout=10s >/dev/null 2>&1 || { echo "kubectl cannot reach a cluster. Check your kubeconfig." >&2; exit 1; }

GW_ARGS=()
if [ "$NO_GATEWAY" = 1 ]; then
  GW_ARGS+=(--set gateway.enabled=false)
else
  if ! kubectl get gatewayclass setura >/dev/null 2>&1; then
    if [ "$INSTALL_SETURA" = 1 ]; then
      need setura
      echo "Installing the Setura gateway controller..."
      setura gateway install --image "$SETURA_IMAGE" --namespace setura-system | kubectl apply -f -
      kubectl -n setura-system rollout status deploy/setura-gateway --timeout=180s >/dev/null 2>&1 || true
    else
      echo "No Setura GatewayClass found: installing with a port-forward front door. Add --install-setura to set one up."
    fi
  fi
  [ -n "$HOSTNAME_" ] && GW_ARGS+=(--set "gateway.hostnames[0]=$HOSTNAME_")
fi
IMG_ARGS=()
if [ -n "$IMAGE" ]; then IMG_ARGS+=(--set "image.repository=${IMAGE%:*}" --set "image.tag=${IMAGE##*:}"); fi
if [ -n "$PULL" ]; then IMG_ARGS+=(--set "image.pullPolicy=$PULL"); fi

echo "Installing KubeFlight into namespace $NS..."
helm upgrade --install "$REL" "$HERE/charts/kubeflight" --namespace "$NS" --create-namespace \
  "${IMG_ARGS[@]+"${IMG_ARGS[@]}"}" "${GW_ARGS[@]+"${GW_ARGS[@]}"}" --wait --timeout 180s

ADDR="$(kubectl -n "$NS" get gateway "$REL" -o jsonpath='{.status.addresses[0].value}' 2>/dev/null || true)"
if [ -n "$ADDR" ]; then echo; echo "KubeFlight is ready: http://$ADDR"; fi
if [ "$PRINT_TOKEN" = 1 ]; then
  echo; echo "Token:"; kubectl -n "$NS" get secret "$REL-auth" -o jsonpath='{.data.token}' | base64 -d; echo
fi
