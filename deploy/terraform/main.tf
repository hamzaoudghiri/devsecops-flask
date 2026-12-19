# Infrastructure de la plateforme, decrite en code et deployee sur le cluster k3d local :
#   - namespace applicatif avec Pod Security Standards "restricted"
#   - secrets generes aleatoirement (jamais dans Git)
#   - Kyverno + politiques d'admission (signature d'image obligatoire)
#   - Argo CD + application GitOps qui suit la branche main

locals {
  db_user = "secunotes"
  db_name = "secunotes"
}

# --- Namespace applicatif ----------------------------------------------------

resource "kubernetes_namespace_v1" "app" {
  metadata {
    name = var.app_namespace
    labels = {
      # Pod Security Admission : le niveau "restricted" est impose (refus sinon)
      "pod-security.kubernetes.io/enforce"         = "restricted"
      "pod-security.kubernetes.io/enforce-version" = "latest"
      "pod-security.kubernetes.io/audit"           = "restricted"
      "pod-security.kubernetes.io/warn"            = "restricted"
    }
  }
}

# --- Secrets -----------------------------------------------------------------

resource "random_password" "db" {
  length  = 32
  special = false
}

resource "random_password" "secret_key" {
  length  = 64
  special = false
}

resource "kubernetes_secret_v1" "app" {
  metadata {
    name      = "secunotes-secrets"
    namespace = kubernetes_namespace_v1.app.metadata[0].name
  }

  data = {
    POSTGRES_PASSWORD = random_password.db.result
    SECRET_KEY        = random_password.secret_key.result
    DATABASE_URL      = "postgresql://${local.db_user}:${random_password.db.result}@secunotes-db:5432/${local.db_name}"
  }

  type = "Opaque"
}

# --- Kyverno : controleur d'admission (policy as code) -------------------------

resource "helm_release" "kyverno" {
  name             = "kyverno"
  repository       = "https://kyverno.github.io/kyverno/"
  chart            = "kyverno"
  version          = var.kyverno_chart_version
  namespace        = "kyverno"
  create_namespace = true
  wait             = true
  timeout          = 600
}

resource "helm_release" "politiques" {
  name      = "secunotes-policies"
  chart     = "${path.module}/../policies"
  namespace = "kyverno"
  wait      = true

  set {
    name  = "namespace"
    value = var.app_namespace
  }

  depends_on = [helm_release.kyverno]
}

# --- Argo CD : deploiement continu GitOps -------------------------------------

resource "helm_release" "argocd" {
  name             = "argocd"
  repository       = "https://argoproj.github.io/argo-helm"
  chart            = "argo-cd"
  version          = var.argocd_chart_version
  namespace        = "argocd"
  create_namespace = true
  wait             = true
  timeout          = 600

  # Pas d'exposition externe : l'interface est accessible via kubectl port-forward
  set {
    name  = "server.service.type"
    value = "ClusterIP"
  }
}

resource "helm_release" "application" {
  name       = "secunotes-app"
  repository = "https://argoproj.github.io/argo-helm"
  chart      = "argocd-apps"
  version    = var.argocd_apps_chart_version
  namespace  = "argocd"

  values = [yamlencode({
    applications = {
      secunotes = {
        namespace = "argocd"
        project   = "default"
        source = {
          repoURL        = var.repo_url
          targetRevision = var.target_revision
          path           = "deploy/helm/secunotes"
          helm = {
            # L'image deployee est celle construite et signee pour ce commit precis
            parameters = [{
              name  = "image.tag"
              value = "$ARGOCD_APP_REVISION"
            }]
          }
        }
        destination = {
          server    = "https://kubernetes.default.svc"
          namespace = var.app_namespace
        }
        syncPolicy = {
          automated = {
            prune    = true
            selfHeal = true
          }
          retry = {
            limit = 10
            backoff = {
              duration    = "30s"
              factor      = 2
              maxDuration = "5m"
            }
          }
        }
      }
    }
  })]

  depends_on = [
    helm_release.argocd,
    helm_release.politiques,
    kubernetes_secret_v1.app,
  ]
}
