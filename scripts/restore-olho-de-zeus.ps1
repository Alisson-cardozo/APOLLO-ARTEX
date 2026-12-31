param(
  [Parameter(Mandatory=$true)][string]$BackupFile,
  [string]$PostgresContainer = "artex-postgres-1",
  [switch]$DryRun
)

$ErrorActionPreference = "Stop"
if (-not (Test-Path $BackupFile)) { throw "Arquivo de backup nao encontrado: $BackupFile" }

$shaFile = "$BackupFile.sha256"
if (Test-Path $shaFile) {
  $expected = (Get-Content $shaFile -Raw).Trim().Split(" ")[0].ToLower()
  $actual = (Get-FileHash -Algorithm SHA256 -Path $BackupFile).Hash.ToLower()
  if ($expected -ne $actual) {
    throw "FALHA DE INTEGRIDADE SHA-256! Esperado=$expected Atual=$actual"
  }
  Write-Host "[OK] Integridade SHA-256 verificada: $actual"
} else {
  Write-Warning "Arquivo .sha256 nao encontrado ao lado do backup."
}

$tmpDir = Join-Path $env:TEMP ("oz-restore-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
try {
  Expand-Archive -Path $BackupFile -DestinationPath $tmpDir -Force
  $sql = Get-ChildItem -Path $tmpDir -Filter "*.sql" | Select-Object -First 1
  if (-not $sql) { throw "Nenhum arquivo .sql encontrado dentro do backup." }
  Write-Host "[OK] Dump SQL extraido: $($sql.Name) ($($sql.Length) bytes)"
  if ($DryRun) {
    Write-Host "[DRY-RUN] Validacao concluida sem alterar o banco de producao."
    return
  }
  Write-Host "[RESTORE] Aplicando dump em $PostgresContainer..."
  Get-Content -Raw -Path $sql.FullName | docker exec -i $PostgresContainer psql -U artex -d artex
  Write-Host "[OK] Restauracao concluida."
} finally {
  Remove-Item -Recurse -Force -Path $tmpDir -ErrorAction SilentlyContinue
}
