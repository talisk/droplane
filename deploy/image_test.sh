#!/usr/bin/env bash
# Run against the local Docker daemon only. No registry push or published ports.
set -euo pipefail
cd "$(dirname "$0")/.."
image="droplane-smoke:$(openssl rand -hex 8)"
container=""
cleanup() {
  if [[ -n "$container" ]]; then docker rm -fv "$container" >/dev/null; fi
  docker image rm "$image" >/dev/null
}
docker build --build-arg VERSION=smoke --build-arg COMMIT=local -t "$image" .
trap cleanup EXIT
docker run --rm "$image" version | grep -F 'droplane smoke (local, linux/'
export DROPLANE_ADMIN_TOKEN
DROPLANE_ADMIN_TOKEN="$(openssl rand -hex 24)"
container="$(docker run -d --env DROPLANE_ADMIN_TOKEN "$image")"
for _ in {1..20}; do
  if docker exec "$container" wget -qO- http://127.0.0.1:8090/healthz | grep -q '"status":"ok"'; then
    echo 'Docker image started, initialized storage and passed /healthz.'
    exit 0
  fi
  sleep 1
done
echo 'Image failed the startup check' >&2
exit 1
