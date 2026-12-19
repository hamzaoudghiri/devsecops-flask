output "acces_application" {
  description = "Commande pour ouvrir l'application"
  value       = "kubectl -n ${var.app_namespace} port-forward svc/secunotes-app 8080:8000  puis http://localhost:8080"
}

output "acces_argocd" {
  description = "Commande pour ouvrir l'interface Argo CD"
  value       = "kubectl -n argocd port-forward svc/argocd-server 8443:443  puis https://localhost:8443 (utilisateur admin)"
}

output "mot_de_passe_argocd" {
  description = "Commande pour afficher le mot de passe admin initial d'Argo CD"
  value       = "kubectl -n argocd get secret argocd-initial-admin-secret -o jsonpath='{.data.password}' | base64 -d"
}
