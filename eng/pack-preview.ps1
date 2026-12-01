param(
    [string]$PackageDirectory = ''
)
$ErrorActionPreference = 'Stop'
Get-Command dotnet, git | Out-Null
$repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
Set-Location -LiteralPath $repoRoot
$version = '0.1.0-preview.1'

function Invoke-CheckedDotnet {
    param([string[]]$Arguments)
    & dotnet @Arguments
    if ($LASTEXITCODE -ne 0) { throw "dotnet failed with exit code $LASTEXITCODE" }
}

$commit = (& git rev-parse --verify HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $commit -notmatch '^[0-9a-f]{40}$') { throw 'A Git source commit is required for SourceLink.' }
$dirty = & git status --porcelain
if ($LASTEXITCODE -ne 0 -or $dirty) { throw 'Commit the reviewed changes before packing. The source tree must be clean.' }

if (-not $PackageDirectory) { $PackageDirectory = Join-Path $repoRoot "artifacts/packages/$version" }
$PackageDirectory = [System.IO.Path]::GetFullPath($PackageDirectory)
if (-not $PackageDirectory.StartsWith($repoRoot + [System.IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Package output must remain inside this workspace.'
}
New-Item -ItemType Directory -Force -Path $PackageDirectory | Out-Null
$verificationRoot = Join-Path $repoRoot "artifacts/validation/$version"
New-Item -ItemType Directory -Force -Path $verificationRoot | Out-Null
$env:VSTEST_ARTIFACTS_DIRECTORY = Join-Path $repoRoot 'artifacts/vstest'
New-Item -ItemType Directory -Force -Path $env:VSTEST_ARTIFACTS_DIRECTORY | Out-Null

Invoke-CheckedDotnet -Arguments @('restore', 'PasskeySharp.slnx', '--locked-mode')
Invoke-CheckedDotnet -Arguments @('build', 'PasskeySharp.slnx', '-c', 'Release', '--no-restore', '-p:ContinuousIntegrationBuild=true')
Invoke-CheckedDotnet -Arguments @('test', 'PasskeySharp.slnx', '-c', 'Release', '--no-build', '--no-restore')
Invoke-CheckedDotnet -Arguments @('pack', 'src/PasskeySharp/PasskeySharp.csproj', '-c', 'Release', '--no-build', '--no-restore', '-p:ContinuousIntegrationBuild=true', '--output', $PackageDirectory)

$package = Join-Path $PackageDirectory "PasskeySharp.$version.nupkg"
$symbols = Join-Path $PackageDirectory "PasskeySharp.$version.snupkg"
if (-not (Test-Path -LiteralPath $package) -or -not (Test-Path -LiteralPath $symbols)) { throw 'Package output missing.' }

# Copy only the checked-in independent consumer. Its own props disable repository-wide CPM/build inheritance.
$consumer = Join-Path $verificationRoot ('consumer-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $consumer | Out-Null
Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'package-consumer') -File | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $consumer $_.Name)
}
$escapedSource = [System.Security.SecurityElement]::Escape($PackageDirectory)
$config = @"
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="generated-package" value="$escapedSource" />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
  </packageSources>
  <packageSourceMapping>
    <packageSource key="generated-package"><package pattern="PasskeySharp" /></packageSource>
    <packageSource key="nuget.org"><package pattern="*" /></packageSource>
  </packageSourceMapping>
</configuration>
"@
[System.IO.File]::WriteAllText((Join-Path $consumer 'NuGet.Config'), $config, [System.Text.UTF8Encoding]::new($false))
$consumerProject = Join-Path $consumer 'PackageConsumer.csproj'
Invoke-CheckedDotnet -Arguments @('restore', $consumerProject, '--configfile', (Join-Path $consumer 'NuGet.Config'), '--packages', (Join-Path $consumer '.packages'), '--no-cache')

$consumerResults = @()
foreach ($framework in @('net10.0', 'net11.0')) {
    Invoke-CheckedDotnet -Arguments @('build', $consumerProject, '-c', 'Release', '-f', $framework, '--no-restore')
    $result = & dotnet run --project $consumerProject -c Release -f $framework --no-build --no-restore -- $package $symbols $commit $repoRoot $consumer
    if ($LASTEXITCODE -ne 0) { throw "Package consumer failed on $framework" }
    $result | Write-Output
    $json = $result -join [Environment]::NewLine
    [System.IO.File]::WriteAllText((Join-Path $verificationRoot "consumer-$framework.json"), $json, [System.Text.UTF8Encoding]::new($false))
    $consumerResults += ($json | ConvertFrom-Json)
}
$manifest = [pscustomobject]@{
    packageId = 'PasskeySharp'
    version = $version
    sourceCommit = $commit
    nupkg = $package
    nupkgSha256 = (Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash
    snupkg = $symbols
    snupkgSha256 = (Get-FileHash -LiteralPath $symbols -Algorithm SHA256).Hash
    consumers = $consumerResults
    remoteSourceFetchVerified = $false
}
$manifestPath = Join-Path $PackageDirectory 'verification.json'
[System.IO.File]::WriteAllText($manifestPath, ($manifest | ConvertTo-Json -Depth 8), [System.Text.UTF8Encoding]::new($false))
Write-Output "Verified packages: $PackageDirectory"
Write-Output "Source commit: $commit"
Write-Output 'No package upload or Git push was performed.'
