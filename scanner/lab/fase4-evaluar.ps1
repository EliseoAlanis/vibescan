# Corre la Fase 4 (vibescan report) sobre el ejemplo y las 2 apps de la evaluación.
#
# La API key sale de donde la busque vibescan (`py -m vibescan key estado`). Lo recomendado es
# guardarla una vez, cifrada, con `py -m vibescan key guardar`. Si no hay ninguna, el script la pide
# sin mostrarla y la deja solo en una variable de este proceso, que se borra al terminar.
# No escanea nada: solo lee findings.json que ya existen y se los manda al LLM.
#
# Uso (desde la raíz del repo):
#   powershell -ExecutionPolicy Bypass -File scanner\lab\fase4-evaluar.ps1

$ErrorActionPreference = "Stop"
$scanner = Split-Path -Parent $PSScriptRoot
Set-Location $scanner

$setHere = $false
& py -m vibescan key estado
if ($LASTEXITCODE -ne 0) {
    $secure = Read-Host "Pegá tu API key de Anthropic (no se muestra)" -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try { $env:VIBESCAN_ANTHROPIC_API_KEY = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    $setHere = $true
}

# carpeta, y si los headers son de la propia app (Juice Shop usa Express; el fixture los planta él)
$runs = @(
    @{ Dir = "examples";               Propio = $true  },
    @{ Dir = "scan-output\juice-shop"; Propio = $true  },
    @{ Dir = "scan-output\app-a";      Propio = $false }
)

$log = Join-Path $scanner "scan-output\fase4-corrida.txt"
"Corrida Fase 4: $(Get-Date -Format s)" | Out-File -FilePath $log -Encoding utf8
function Write-Log([string]$line) {
    Write-Host $line
    Add-Content -Path $log -Value $line -Encoding utf8
}
# Salida de py en UTF-8 y sin buffer, para que el log quede en orden y con acentos.
$env:PYTHONIOENCODING = "utf-8"
$env:PYTHONUNBUFFERED = "1"
[Console]::OutputEncoding = [Text.Encoding]::UTF8

$failed = 0
# En PowerShell 5.1, con "Stop", el stderr de py redirigido con 2>&1 corta el script.
$ErrorActionPreference = "Continue"
try {
    foreach ($r in $runs) {
        $cmdArgs = @("-m", "vibescan", "report", $r.Dir)
        if ($r.Propio) { $cmdArgs += "--servidor-propio" }
        Write-Log "`n== py $($cmdArgs -join ' ')"
        & py @cmdArgs 2>&1 | ForEach-Object { Write-Log "$_" }
        if ($LASTEXITCODE -ne 0) { $failed++ }
    }
}
finally {
    if ($setHere) { Remove-Item Env:VIBESCAN_ANTHROPIC_API_KEY -ErrorAction SilentlyContinue }
}

if ($failed) { Write-Host "`n$failed corrida(s) fallaron. Detalle en $log" -ForegroundColor Yellow }
else { Write-Host "`nListo. Resumen en $log" -ForegroundColor Green }
