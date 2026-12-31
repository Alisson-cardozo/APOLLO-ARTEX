param([switch]$WithSecLab, [switch]$WithLab)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)
$files = @("-f","docker-compose.ghcr.yml","-f","docker-compose.desktop.yml","-f","docker-compose.apollo.yml")
if ($WithSecLab) { $files += @("-f","docker-compose.seclab.yml","--profile","seclab") }
if ($WithLab) {
  docker compose -f docker-compose.lab.yml --profile lab up -d
}
docker compose @files up -d
docker compose @files ps
Write-Host "Olho de Zeus disponivel em http://127.0.0.1:8787"
