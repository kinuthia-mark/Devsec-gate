#!/usr/bin/env bash
# Download fixed versions of OPA and Trivy, and stop if a file isn't the expected one.
# Usage: install-tools.sh FOLDER opa|trivy...
set -euo pipefail

OPA_VERSION=1.23.3
TRIVY_VERSION=0.77.0

case "$(uname -m)" in
  x86_64)
    opa_file=opa_linux_amd64_static
    opa_sum=eb9f15fa31dcef64b0becae753dbd3e27ec6fe7641748614d4ea7903af50bd1c
    trivy_file=trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz
    trivy_sum=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
    ;;
  aarch64)
    opa_file=opa_linux_arm64_static
    opa_sum=74ebcc877967025eefbf609436ae620470ddb6a504547d577b717c5610fc85c5
    trivy_file=trivy_${TRIVY_VERSION}_Linux-ARM64.tar.gz
    trivy_sum=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595
    ;;
  *)
    echo "Devsec-gate has no tools for $(uname -m)" >&2
    exit 1
    ;;
esac

folder=$1
shift
mkdir -p "$folder"
cd "$folder"

fetch() { # url, file, sum
  curl --fail --silent --show-error --location --retry 3 --output "$2" "$1/$2"
  echo "$3  $2" | sha256sum -c -
}

for tool in "$@"; do
  case "$tool" in
    opa)
      fetch "https://github.com/open-policy-agent/opa/releases/download/v$OPA_VERSION" "$opa_file" "$opa_sum"
      mv "$opa_file" opa
      chmod +x opa
      ;;
    trivy)
      fetch "https://github.com/aquasecurity/trivy/releases/download/v$TRIVY_VERSION" "$trivy_file" "$trivy_sum"
      tar -xzf "$trivy_file" trivy
      rm "$trivy_file"
      ;;
    *)
      echo "unknown tool: $tool" >&2
      exit 1
      ;;
  esac
done
