$ErrorActionPreference = "Stop"
Set-Location "C:\Users\Aliss\ARTEX"

New-Item -ItemType Directory -Force -Path ".\data\tasks", ".\data\egress-audit" | Out-Null

Write-Host "Verificando Docker..." -ForegroundColor Cyan
docker info | Out-Null

Write-Host "Construindo e subindo Apollo ARTEX..." -ForegroundColor Green
docker compose -f docker-compose.ghcr.yml -f docker-compose.desktop.yml -f docker-compose.apollo.yml up -d --build

Write-Host "`nStatus dos containers:" -ForegroundColor Green
docker compose -f docker-compose.ghcr.yml -f docker-compose.desktop.yml -f docker-compose.apollo.yml ps

Write-Host "`nAcesse o painel Apollo ARTEX em: http://127.0.0.1:8787" -ForegroundColor Green
