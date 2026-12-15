variable "kubeconfig" {
  description = "Chemin du fichier kubeconfig"
  type        = string
  default     = "~/.kube/config"
}

variable "kube_context" {
  description = "Contexte Kubernetes cible (cluster k3d local)"
  type        = string
  default     = "k3d-secunotes"
}

variable "repo_url" {
  description = "Depot Git surveille par Argo CD (GitOps)"
  type        = string
  default     = "https://github.com/hamzaoudghiri/devsecops-flask"
}

variable "target_revision" {
  description = "Branche deployee en continu"
  type        = string
  default     = "main"
}

variable "app_namespace" {
  description = "Namespace de l'application"
  type        = string
  default     = "secunotes"
}

variable "kyverno_chart_version" {
  type    = string
  default = "3.5.2"
}

variable "argocd_chart_version" {
  type    = string
  default = "10.20.12"
}

variable "argocd_apps_chart_version" {
  type    = string
  default = "2.0.10"
}
