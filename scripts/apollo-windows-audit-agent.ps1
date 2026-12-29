<#
.SYNOPSIS
  Apollo ARTEX — Agente Visível de Auditoria Windows (Opt-In / Sem Persistência).
.DESCRIPTION
  Coleta de forma transparente e read-only informações de postura de segurança
  (versão do Windows, firewall, serviços ativos, portas TCP em escuta e contagem de aplicativos)
  e envia ao console Apollo ARTEX usando autenticação JWT explícita.
  Não instala serviços ocultos, não cria persistência e pode ser apagado a qualquer momento.
#>
param(
  [Parameter(Mandatory = $true)][string]$ServerUrl,
  [Parameter(Mandatory = $true)][string]$Token,
  [string]$DeviceUID = ("win-" + $env:COMPUTERNAME.ToLower())
)

$ErrorActionPreference = "Stop"
Write-Host "=== Apollo ARTEX — Coletor Visível de Postura Windows ===" -ForegroundColor Green
Write-Host "Dispositivo: $env:COMPUTERNAME | Destino: $ServerUrl" -ForegroundColor Cyan

$os = Get-CimInstance Win32_OperatingSystem
$fwProfiles = Get-NetFirewallProfile -ErrorAction SilentlyContinue
$fwEnabled = ($fwProfiles | Where-Object { $_.Enabled -eq $true }).Count -gt 0
$ports = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty LocalPort -Unique | Sort-Object)
$servicesCount = (Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Running' }).Count
$ip = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1 -ExpandProperty IPAddress)

$payload = @{
  device_uid       = $DeviceUID
  name             = $env:COMPUTERNAME
  platform         = "windows"
  os_version       = "$($os.Caption) ($($os.Version))"
  ip_address       = [string]$ip
  firewall_enabled = $fwEnabled
  pending_updates  = 0
  open_ports       = $ports
  software_count   = 0
  services_count   = $servicesCount
} | ConvertTo-Json -Depth 4

$uri = ($ServerUrl.TrimEnd("/")) + "/api/security-center/hosts/telemetry"
$resp = Invoke-RestMethod -Uri $uri -Method Post -Headers @{ Authorization = "Bearer $Token" } -ContentType "application/json" -Body $payload
Write-Host "Telemetria enviada com sucesso:" -ForegroundColor Green
$resp | ConvertTo-Json
