param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ExtraArgs
)

$ErrorActionPreference = "Stop"
$RootDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

$CertBasePath = if ($env:CERT_BASE_PATH) { $env:CERT_BASE_PATH } else { Join-Path $RootDir "certs" }
$CertPrefix = if ($env:CERT_PREFIX) { $env:CERT_PREFIX } else { "server" }
$ServerPort = if ($env:SERVER_PORT) { $env:SERVER_PORT } else { "8443" }

$CertFile = Join-Path $CertBasePath "$CertPrefix/$CertPrefix.crt"
$KeyFile = Join-Path $CertBasePath "$CertPrefix/$CertPrefix.key"

Push-Location $RootDir
try {
    & go run ./server/main -port $ServerPort -tls -cert $CertFile -key $KeyFile @ExtraArgs
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
