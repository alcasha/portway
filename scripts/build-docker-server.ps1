param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Version,
    [string]$ImageName = $(if ($env:IMAGE_NAME) { $env:IMAGE_NAME } else { "portway-server" }),
    [string]$Registry = $env:REGISTRY
)

$ErrorActionPreference = "Stop"
$RootDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

$Tag = "${ImageName}:${Version}"
if ($Registry) {
    $Tag = "$($Registry.TrimEnd('/'))/${Tag}"
}

docker build --progress=plain -f (Join-Path $RootDir "docker/Dockerfile.server") -t $Tag $RootDir
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if ($Registry) {
    docker push $Tag
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
