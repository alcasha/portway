param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Version,
    [string]$ImageName = $(if ($env:IMAGE_NAME) { $env:IMAGE_NAME } else { "portway-server" }),
    [string]$Registry = $env:REGISTRY,
    [string]$Platforms = $(if ($env:PLATFORMS) { $env:PLATFORMS } else { "linux/amd64,linux/arm64" })
)

$ErrorActionPreference = "Stop"
$RootDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

$Tag = "${ImageName}:${Version}"
$Dockerfile = Join-Path $RootDir "docker/Dockerfile.server"

if ($Registry) {
    $Tag = "$($Registry.TrimEnd('/'))/${Tag}"
    docker buildx build --progress=plain --platform $Platforms -f $Dockerfile -t $Tag --push $RootDir
} else {
    docker build --progress=plain -f $Dockerfile -t $Tag $RootDir
}
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
