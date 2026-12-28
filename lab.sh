#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077
export PATH="$PWD/.tools:$PATH"
export KUBECONFIG="$PWD/.state/config"
read_name() {
  name=$(cat .state/name)
  [[ "$name" =~ ^parcel-[0-9a-f]{12}$ ]] || { echo "Invalid lab identity"; exit 1; }
}
case ${1:-} in
  check)
    go vet ./...
    go test -race ./...
    python3 -m unittest -v
    python3 checks.py offline
    ;;
  up)
    for tool in docker kind kubectl go openssl trivy python3 jq;do command -v "$tool" >/dev/null;done
    docker info >/dev/null
    mkdir -p build
    CGO_ENABLED=0 GOOS=linux go build -trimpath -o build/parcel .
    revision=$(git rev-parse HEAD)
    image="parcel.local/api:rev-${revision:0:12}"
    docker build -t "$image" .
    image_id=$(docker image inspect "$image" --format '{{.Id}}')
    trivy image --image-src docker --scanners vuln --severity HIGH,CRITICAL --exit-code 1 \
      --no-progress --format json --output build/trivy.json "$image"
    jq -e --arg id "$image_id" '.Metadata.ImageID==$id and any(.Results[]; .Type=="gobinary")' build/trivy.json >/dev/null
    trivy image --image-src docker --scanners vuln --skip-db-update --format cyclonedx --output build/sbom.cdx.json "$image"
    jq -e '.bomFormat=="CycloneDX" and (.components|length)>0' build/sbom.cdx.json >/dev/null
    echo "PASS Trivy and CycloneDX for $image_id"
    mkdir .state || { echo "Lab already exists. Check .state/name."; exit 1; }
    name="parcel-$(openssl rand -hex 6)"
    echo "$name" > .state/name
    echo "$image" > .state/image
    python3 checks.py kind > .state/kind.json
    kind create cluster --name "$name" --config .state/kind.json --kubeconfig "$KUBECONFIG" --wait 180s \
      --image kindest/node:v1.35.8@sha256:07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0
    [[ $(docker image inspect "$image" --format '{{.Id}}') == "$image_id" ]]
    kind load docker-image "$image" --name "$name"
    kubectl --context "kind-$name" -n kube-system rollout status deploy/coredns --timeout=160s
    openssl req -newkey rsa:2048 -nodes -x509 -days 1 -subj /CN=vault.vault-lab.svc \
      -addext 'subjectAltName=DNS:vault.vault-lab.svc,DNS:vault.vault-lab.svc.cluster.local,IP:127.0.0.1' \
      -keyout .state/tls.key -out .state/tls.crt 2>/dev/null
    python3 -u checks.py install
    ;;
  verify)
    read_name
    python3 -u checks.py verify
    ;;
  k)
    read_name
    shift
    exec kubectl --context "kind-$name" "$@"
    ;;
  down)
    if [[ ! -f .state/name ]];then echo 'No recorded lab cluster';exit 0;fi
    read_name
    kind delete cluster --name "$name" --kubeconfig "$KUBECONFIG"
    rm -f .state/{name,config,kind.json,image,tls.key,tls.crt,events.jsonl}
    rmdir .state
    ;;
  *) echo 'Usage: bash lab.sh check|up|verify|k|down'; exit 2 ;;
esac
