#!/usr/bin/env bash
# Download verified Linux x86-64 tools without changing the host installation.
set -euo pipefail
cd "$(dirname "$0")"
[[ $(uname -sm) == "Linux x86_64" ]] || { echo "Expected Linux x86_64"; exit 1; }
umask 077
mkdir -p .tools/bench
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
download() {
  curl -fsSL --retry 3 --max-time 180 "$1" -o "$tmp/archive"
  echo "$2  $tmp/archive" | sha256sum -c -
}
download https://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-amd64 \
  aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d
install -m 0755 "$tmp/archive" .tools/kind
download https://dl.k8s.io/release/v1.35.8/bin/linux/amd64/kubectl \
  874d5e72dbb819f43cff16bcd1e4f8bac5b7f2361fe1e55049b0a6c676fb0cbf
install -m 0755 "$tmp/archive" .tools/kubectl
download https://github.com/kyverno/kyverno/releases/download/v1.20.0/kyverno-cli_v1.20.0_linux_x86_64.tar.gz \
  06b8f3ca7b5626473be8fb4d343ad54ab84e317142766f72420e7d44b80942e2
tar xzf "$tmp/archive" -C .tools kyverno
download https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz \
  c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
tar xzf "$tmp/archive" -C .tools trivy
download https://github.com/aquasecurity/kube-bench/releases/download/v0.17.0/kube-bench_0.17.0_linux_amd64.tar.gz \
  6cdba6e4a191beca209270b4ff8d4f49405a865532b648f29c3b97ab110567ff
tar xzf "$tmp/archive" -C .tools/bench kube-bench cfg
download https://download.falco.org/packages/bin/x86_64/falco-0.45.2-x86_64.tar.gz \
  b2e9961e51601095765c6c644329673e6af2f06c02357d0e77da0f680e4910da
tar xzf "$tmp/archive" --strip-components=3 -C .tools falco-0.45.2-x86_64/usr/bin/falco
# Anonymous pull of the linux/amd64 layer from the Falco k8saudit 0.18.0 OCI release.
repo=falcosecurity/plugins/plugin/k8saudit
digest=180046ef8a1cf49fb042d86a51dc2a01e1fd19cc9b31a469bcca2272c2e0abcb
bearer=$(curl -fsSL --retry 3 --max-time 40 "https://ghcr.io/token?service=ghcr.io&scope=repository:$repo:pull" | jq -er .token)
printf 'Authorization: Bearer %s\n' "$bearer" | curl -fsSL --retry 3 --max-time 120 --header @- \
  "https://ghcr.io/v2/$repo/blobs/sha256:$digest" -o "$tmp/plugin"
unset bearer
echo "$digest  $tmp/plugin" | sha256sum -c -
tar xzf "$tmp/plugin" -C .tools libk8saudit.so
echo "Tool verification complete."
