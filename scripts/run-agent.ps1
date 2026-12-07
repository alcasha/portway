param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ExtraArgs
)

$ErrorActionPreference = "Stop"
$RootDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

$AgentID = if ($env:AGENT_ID) { $env:AGENT_ID } else { "office-1" }
$CertBasePath = if ($env:CERT_BASE_PATH) { $env:CERT_BASE_PATH } else { Join-Path $RootDir "certs" }
$AgentServer = if ($env:AGENT_SERVER) { $env:AGENT_SERVER } else { "localhost:8443" }
$AgentCert = if ($env:AGENT_CERT) { $env:AGENT_CERT } else { Join-Path $CertBasePath "agents/$AgentID/agent.crt" }
$AgentKey = if ($env:AGENT_KEY) { $env:AGENT_KEY } else { Join-Path $CertBasePath "agents/$AgentID/agent.key" }
$AgentCA = if ($env:AGENT_CA) { $env:AGENT_CA } else { Join-Path $CertBasePath "ca/ca.crt" }

Push-Location $RootDir
try {
    & go run ./agent/main -server $AgentServer -cert $AgentCert -key $AgentKey -ca $AgentCA @ExtraArgs
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
