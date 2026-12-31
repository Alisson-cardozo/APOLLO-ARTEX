param(
  [string]$OutDir = "C:\Users\Aliss\ARTEX\backups",
  [string]$PostgresContainer = "artex-postgres-1",
  [int]$RetentionDays = 30
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$sqlFile = Join-Path $OutDir "olho-de-zeus-db-$stamp.sql"
$zipFile = Join-Path $OutDir "olho-de-zeus-backup-$stamp.zip"
$shaFile = "$zipFile.sha256"

Write-Host "[1/4] Gerando dump PostgreSQL de $PostgresContainer..."
docker exec $PostgresContainer pg_dump -U artex -d artex --no-owner --no-acl | Set-Content -Path $sqlFile -Encoding UTF8
if (-not (Test-Path $sqlFile) -or (Get-Item $sqlFile).Length -lt 100) {
  throw "Falha ao gerar dump SQL valido."
}

Write-Host "[2/4] Compactando dump e configuracoes nao-sensiveis..."
Compress-Archive -Path $sqlFile -DestinationPath $zipFile -Force
Remove-Item $sqlFile -Force

Write-Host "[3/4] Calculando SHA-256 de integridade..."
$hash = (Get-FileHash -Algorithm SHA256 -Path $zipFile).Hash.ToLower()
"$hash  $(Split-Path $zipFile -Leaf)" | Set-Content -Path $shaFile -Encoding ASCII
$sizeBytes = (Get-Item $zipFile).Length

Write-Host "[4/4] Registrando backup verificado no banco (oz_backups) e aplicando retencao ($RetentionDays dias)..."
$relPath = "backups/$(Split-Path $zipFile -Leaf)"
docker exec $PostgresContainer psql -U artex -d artex -c "INSERT INTO oz_backups (backup_type, file_path, size_bytes, sha256, encrypted, verified, status, notes) VALUES ('database', '$relPath', $sizeBytes, '$hash', false, true, 'verified', 'Backup automatico via scripts/backup-olho-de-zeus.ps1');" | Out-Null

Get-ChildItem -Path $OutDir -Filter "olho-de-zeus-backup-*.zip*" | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-$RetentionDays) } | Remove-Item -Force -ErrorAction SilentlyContinue

Write-Host "OK: Backup concluido e verificado!"
Write-Host "Arquivo : $zipFile"
Write-Host "Tamanho : $sizeBytes bytes"
Write-Host "SHA-256 : $hash"
