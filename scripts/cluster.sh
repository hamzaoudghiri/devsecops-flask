#!/usr/bin/env bash
# Cree (ou supprime) le cluster Kubernetes local k3d puis deploie la plateforme avec Terraform.
# Usage : bash scripts/cluster.sh creer   |   bash scripts/cluster.sh supprimer
set -euo pipefail
cd "$(dirname "$0")/.."

case "${1:-creer}" in
  creer)
    if ! k3d cluster list | grep -q '^secunotes '; then
      echo "==> Creation du cluster k3d 'secunotes' (1 noeud, sans Traefik)"
      k3d cluster create secunotes --agents 0 --k3s-arg "--disable=traefik@server:0" --wait
    fi
    kubectl config use-context k3d-secunotes
    kubectl get nodes

    echo "==> Deploiement de la plateforme (Terraform)"
    terraform -chdir=deploy/terraform init -upgrade
    terraform -chdir=deploy/terraform apply -auto-approve
    terraform -chdir=deploy/terraform output
    ;;
  supprimer)
    k3d cluster delete secunotes
    rm -f deploy/terraform/terraform.tfstate deploy/terraform/terraform.tfstate.backup
    ;;
  *)
    echo "Usage : $0 creer|supprimer" >&2
    exit 1
    ;;
esac
