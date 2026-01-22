Write-Host "Cleaning up auth service in namespace microservice-network..." -ForegroundColor Yellow

kubectl delete deployment auth-service -n microservice-network --ignore-not-found
kubectl delete deployment auth-postgres-db -n microservice-network --ignore-not-found

kubectl delete service auth-service -n microservice-network --ignore-not-found
kubectl delete service auth-postgres-db -n microservice-network --ignore-not-found

kubectl delete pvc auth-postgres-pvc -n microservice-network --ignore-not-found

kubectl delete configmap auth-service-config -n microservice-network --ignore-not-found

kubectl delete secret auth-postgres-secret -n microservice-network --ignore-not-found
kubectl delete secret auth-jwt-secret -n microservice-network --ignore-not-found

Write-Host "Cleanup complete!" -ForegroundColor Green