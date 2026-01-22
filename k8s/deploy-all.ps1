Write-Host "1. Creating namespace..." -ForegroundColor Green
kubectl apply -f namespace.yaml

Write-Host "2. Creating secrets..." -ForegroundColor Green
kubectl apply -f auth-secrets.yaml

Write-Host "3. Creating storage..." -ForegroundColor Green
kubectl apply -f auth-postgres-pvc.yaml

Write-Host "4. Deploying database..." -ForegroundColor Green
kubectl apply -f auth-postgres-deployment.yaml

Write-Host "5. Waiting for database to be ready..." -ForegroundColor Yellow
kubectl wait --namespace=microservice-network --for=condition=ready pod -l app=auth-postgres-db --timeout=180s

Write-Host "6. Creating configmap..." -ForegroundColor Green
kubectl apply -f auth-configmap.yaml

Write-Host "7. Waiting 30 seconds for database initialization..." -ForegroundColor Yellow
Start-Sleep -Seconds 30

Write-Host "8. Deploying auth service..." -ForegroundColor Green
kubectl apply -f auth-service-deployment.yaml

Write-Host "9. Waiting for auth service to be ready..." -ForegroundColor Yellow
Start-Sleep -Seconds 10
kubectl wait --namespace=microservice-network --for=condition=ready pod -l app=auth-service --timeout=300s

Write-Host "DEPLOYMENT COMPLETE!" -ForegroundColor Green
Write-Host "To access the service:" -ForegroundColor Yellow
Write-Host "  Use port-forward: kubectl port-forward svc/auth-service 8081:8081 -n microservice-network" -ForegroundColor Cyan
Write-Host "  Then access via: http://localhost:8081" -ForegroundColor Cyan