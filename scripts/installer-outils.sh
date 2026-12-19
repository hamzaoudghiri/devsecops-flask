#!/usr/bin/env bash
# Installe les outils de la phase 4 dans Ubuntu (WSL) : kubectl, k3d, helm, terraform.
# Usage : bash scripts/installer-outils.sh
set -euo pipefail

echo "==> Paquets de base"
sudo apt-get update -qq
sudo apt-get install -y -qq curl gnupg lsb-release ca-certificates apt-transport-https unzip

echo "==> kubectl (depot officiel Kubernetes)"
if ! command -v kubectl >/dev/null; then
  KVER="v1.34"
  curl -fsSL "https://pkgs.k8s.io/core:/stable:/${KVER}/deb/Release.key" \
    | sudo gpg --dearmor --yes -o /etc/apt/keyrings/kubernetes-apt-keyring.gpg
  echo "deb [signed-by=/etc/apt/keyrings/kubernetes-apt-keyring.gpg] https://pkgs.k8s.io/core:/stable:/${KVER}/deb/ /" \
    | sudo tee /etc/apt/sources.list.d/kubernetes.list >/dev/null
  sudo apt-get update -qq && sudo apt-get install -y -qq kubectl
fi

echo "==> Terraform (depot officiel HashiCorp)"
if ! command -v terraform >/dev/null; then
  curl -fsSL https://apt.releases.hashicorp.com/gpg \
    | sudo gpg --dearmor --yes -o /usr/share/keyrings/hashicorp-archive-keyring.gpg
  echo "deb [signed-by=/usr/share/keyrings/hashicorp-archive-keyring.gpg] https://apt.releases.hashicorp.com $(lsb_release -cs) main" \
    | sudo tee /etc/apt/sources.list.d/hashicorp.list >/dev/null
  sudo apt-get update -qq && sudo apt-get install -y -qq terraform
fi

echo "==> Helm (depot officiel)"
if ! command -v helm >/dev/null; then
  curl -fsSL https://packages.buildkite.com/helm-linux/helm-debian/gpgkey \
    | sudo gpg --dearmor --yes -o /usr/share/keyrings/helm.gpg
  echo "deb [signed-by=/usr/share/keyrings/helm.gpg] https://packages.buildkite.com/helm-linux/helm-debian/any/ any main" \
    | sudo tee /etc/apt/sources.list.d/helm-stable-debian.list >/dev/null
  sudo apt-get update -qq && sudo apt-get install -y -qq helm
fi

echo "==> k3d (binaire officiel publie sur GitHub, version figee)"
if ! command -v k3d >/dev/null; then
  K3D_VERSION="v5.9.0"
  curl -fsSL -o /tmp/k3d "https://github.com/k3d-io/k3d/releases/download/${K3D_VERSION}/k3d-linux-amd64"
  sudo install -m 0755 /tmp/k3d /usr/local/bin/k3d
fi

echo
echo "Versions installees :"
kubectl version --client | head -1
terraform version | head -1
helm version --short
k3d version | head -1
