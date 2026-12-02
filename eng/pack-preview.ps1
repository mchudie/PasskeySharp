param(
    [string]$PackageDirectory = '',
    [string]$Version = ''
)
$ErrorActionPreference = 'Stop'
Get-Command dotnet, git, uv | Out-Null
$repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
Set-Location -LiteralPath $repoRoot
if (-not $Version) {
    [xml]$buildProperties = Get-Content -LiteralPath (Join-Path $repoRoot 'Directory.Build.props') -Raw
    $Version = $buildProperties.SelectSingleNode('/Project/PropertyGroup/Version').InnerText
}
# Require a canonical, path-safe SemVer without build metadata. NuGet normalizes other forms.
if ($Version -cnotmatch '\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9a-z-]+(\.[0-9a-z-]+)*)?\z') {
    throw 'Version must be major.minor.patch with an optional lowercase prerelease suffix, for example 0.1.0-preview.2.'
}
if ($Version.Contains('-')) {
    foreach ($label in $Version.Substring($Version.IndexOf('-') + 1).Split('.')) {
        if ($label -match '^0[0-9]+$') { throw 'Numeric prerelease identifiers must not have leading zeroes.' }
    }
}
$versionProperty = "-p:Version=$Version"
$consumerVersionProperty = "-p:PasskeySharpVersion=$Version"

function Invoke-CheckedDotnet {
    param([string[]]$Arguments)
    # Cold isolated restores have stalled with parallel dependency resolution on the validated host.
    if ($Arguments[0] -eq 'restore' -and $Arguments -notcontains '--disable-parallel') { $Arguments += '--disable-parallel' }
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
if (Get-ChildItem -LiteralPath $PackageDirectory -File | Where-Object { $_.Extension -in @('.nupkg', '.snupkg') -or $_.Name -eq 'verification.json' }) {
    throw 'Package output already exists. Use a new candidate directory; verified artifacts must not be overwritten.'
}
$verificationRoot = Join-Path $repoRoot "artifacts/validation/$version"
New-Item -ItemType Directory -Force -Path $verificationRoot | Out-Null
$env:VSTEST_ARTIFACTS_DIRECTORY = Join-Path $repoRoot 'artifacts/vstest'
$env:MSBUILDDISABLENODEREUSE = '1'
New-Item -ItemType Directory -Force -Path $env:VSTEST_ARTIFACTS_DIRECTORY | Out-Null

& uv sync --locked --project (Join-Path $repoRoot 'eng/python-verifier') --link-mode copy
if ($LASTEXITCODE -ne 0) { throw 'Independent Python verifier environment setup failed.' }
& uv run --locked --project (Join-Path $repoRoot 'eng/python-verifier') python (Join-Path $repoRoot 'eng/python-verifier/verify_passkey_data.py')
if ($LASTEXITCODE -ne 0) { throw 'Independent PasskeyData vector verification failed.' }
Invoke-CheckedDotnet -Arguments @('restore', 'PasskeySharp.slnx', '--locked-mode', $versionProperty)
Invoke-CheckedDotnet -Arguments @('build', 'PasskeySharp.slnx', '-c', 'Release', '--no-restore', '-p:ContinuousIntegrationBuild=true', $versionProperty)
Invoke-CheckedDotnet -Arguments @('test', 'PasskeySharp.slnx', '-c', 'Release', '--no-build', '--no-restore', '-p:TestTfmsInParallel=false', $versionProperty)
Invoke-CheckedDotnet -Arguments @('pack', 'src/PasskeySharp/PasskeySharp.csproj', '-c', 'Release', '--no-build', '--no-restore', '-p:ContinuousIntegrationBuild=true', $versionProperty, '--output', $PackageDirectory)
Invoke-CheckedDotnet -Arguments @('pack', 'src/PasskeySharp.Storage.Sqlite/PasskeySharp.Storage.Sqlite.csproj', '-c', 'Release', '--no-build', '--no-restore', '-p:ContinuousIntegrationBuild=true', $versionProperty, '--output', $PackageDirectory)

$package = Join-Path $PackageDirectory "PasskeySharp.$version.nupkg"
$symbols = Join-Path $PackageDirectory "PasskeySharp.$version.snupkg"
if (-not (Test-Path -LiteralPath $package) -or -not (Test-Path -LiteralPath $symbols)) { throw 'Package output missing.' }

# Copy only checked-in consumer files. Every mode gets its own project.assets.json and empty package cache.
function New-PackageConsumer {
param([string]$Name)
$consumer = Join-Path $verificationRoot ($Name + '-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $consumer | Out-Null
Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'package-consumer') -File | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $consumer $_.Name)
}
Copy-Item -LiteralPath (Join-Path $repoRoot 'samples/PasskeySharp.PortabilityExample/AccountFieldCredentialStore.cs') -Destination $consumer
if ($Name -eq 'example') {
    $sampleDirectory = New-Item -ItemType Directory -Path (Join-Path $consumer 'sample')
    Get-ChildItem -LiteralPath (Join-Path $repoRoot 'samples/PasskeySharp.PortabilityExample') -Filter '*.cs' -File | ForEach-Object {
        Copy-Item -LiteralPath $_.FullName -Destination $sampleDirectory.FullName
    }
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
    <packageSource key="generated-package"><package pattern="PasskeySharp" /><package pattern="PasskeySharp.Storage.Sqlite" /></packageSource>
    <packageSource key="nuget.org"><package pattern="*" /></packageSource>
  </packageSourceMapping>
</configuration>
"@
[System.IO.File]::WriteAllText((Join-Path $consumer 'NuGet.Config'), $config, [System.Text.UTF8Encoding]::new($false))
return $consumer
}

$consumerResults = @()
$packageResults = @()
foreach ($mode in @('main-only', 'main', 'sqlite', 'example')) {
    $consumer = New-PackageConsumer -Name $mode
    $consumerProject = Join-Path $consumer $(if ($mode -eq 'main-only') { 'MainOnlyConsumer.csproj' } elseif ($mode -eq 'example') { 'ExampleConsumer.csproj' } else { 'PackageConsumer.csproj' })
    $extra = @($consumerVersionProperty)
    if ($mode -eq 'sqlite') { $extra += '-p:IncludeSqlite=true' }
    Invoke-CheckedDotnet -Arguments (@('restore', $consumerProject, '--configfile', (Join-Path $consumer 'NuGet.Config'), '--packages', (Join-Path $consumer '.packages'), '--no-cache') + $extra)
    $id = if ($mode -eq 'sqlite') { 'PasskeySharp.Storage.Sqlite' } else { 'PasskeySharp' }
    $modePackage = Join-Path $PackageDirectory "$id.$version.nupkg"
    $modeSymbols = Join-Path $PackageDirectory "$id.$version.snupkg"
foreach ($framework in @('net10.0', 'net11.0')) {
    Invoke-CheckedDotnet -Arguments (@('build', $consumerProject, '-c', 'Release', '-f', $framework, '--no-restore') + $extra)
    $programArguments = if ($mode -eq 'main-only') { @($consumer) } elseif ($mode -eq 'example') { @('demo', (Join-Path $consumer "demo-$framework")) } else { @($modePackage, $modeSymbols, $commit, $repoRoot, $consumer, $Version) }
    $runArguments = @('run', '--project', $consumerProject, '-c', 'Release', '-f', $framework, '--no-build', '--no-restore') + $extra + @('--') + $programArguments
    $result = & dotnet @runArguments
    if ($LASTEXITCODE -ne 0) { throw "Package consumer failed on $framework" }
    $result | Write-Output
    $json = $result -join [Environment]::NewLine
    if ($mode -eq 'example') {
        $demo = $json | ConvertFrom-Json
        $assets = Get-Content -LiteralPath (Join-Path $consumer 'obj/project.assets.json') -Raw | ConvertFrom-Json
        if ($assets.libraries."PasskeySharp/$Version".type -ne 'package') { throw 'Example did not consume the package.' }
        $cachedDll = Join-Path $consumer ".packages/passkeysharp/$Version/lib/net10.0/PasskeySharp.dll"
        if ($demo.sdkSha256 -ne (Get-FileHash -LiteralPath $cachedDll).Hash) { throw 'Example loaded a different SDK assembly.' }
        $json = [pscustomobject]@{ package = 'PasskeySharp'; mode = 'example'; version = $Version; sourceCommit = $commit; demo = $demo; actualPackageReference = $true; passed = $true } | ConvertTo-Json -Depth 6
    }
    [System.IO.File]::WriteAllText((Join-Path $verificationRoot "$mode-$framework.json"), $json, [System.Text.UTF8Encoding]::new($false))
    $consumerResults += ($json | ConvertFrom-Json)
}
    if ($mode -in @('main', 'sqlite')) {
        $packageResults += [pscustomobject]@{ packageId = $id; nupkgSha256 = (Get-FileHash -LiteralPath $modePackage).Hash; snupkgSha256 = (Get-FileHash -LiteralPath $modeSymbols).Hash }
    }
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
    packages = $packageResults
    remoteSourceFetchVerified = $false
}
$manifestPath = Join-Path $PackageDirectory 'verification.json'
[System.IO.File]::WriteAllText($manifestPath, ($manifest | ConvertTo-Json -Depth 8), [System.Text.UTF8Encoding]::new($false))
Write-Output "Verified packages: $PackageDirectory"
Write-Output "Source commit: $commit"
Write-Output 'No package upload or Git push was performed.'
