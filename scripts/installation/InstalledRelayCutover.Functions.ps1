#Requires -Version 7.4

function Receive-GrantReconnectSignal {
    param(
        [Diagnostics.Process]$Process,
        [string]$Expected
    )

    $line = $Process.StandardOutput.ReadLineAsync().WaitAsync(
        [TimeSpan]::FromMinutes(4)
    ).GetAwaiter().GetResult()
    if ($line -cne $Expected) {
        throw "Grant reconnect probe failed while waiting for $Expected."
    }
}

function Stop-InstallationProbeProcess {
    param([Diagnostics.Process]$Process)

    if ($null -eq $Process) {
        return
    }
    if (-not $Process.HasExited) {
        Stop-Process -Id $Process.Id -ErrorAction Stop
        $Process.WaitForExit()
    }
    $Process.Dispose()
}

function Start-GrantReconnectProbe {
    param([string]$InstallRoot, [string]$DataRoot)

    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = Get-Command node -CommandType Application |
        Select-Object -First 1 -ExpandProperty Source
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    [void]$start.ArgumentList.Add((Join-Path $PSScriptRoot 'grant-reconnect.mjs'))
    [void]$start.ArgumentList.Add($InstallRoot)
    [void]$start.ArgumentList.Add($DataRoot)
    $process = [Diagnostics.Process]::Start($start)
    try {
        Receive-GrantReconnectSignal -Process $process -Expected 'ready'
        return $process
    }
    catch {
        Stop-InstallationProbeProcess -Process $process
        throw
    }
}

function Get-ReleasedServiceFailure {
    param([string]$InstallRoot, [string]$ConfigPath)

    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = Join-Path $InstallRoot 'bin' 'KonclaveLocalService.exe'
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    [void]$start.ArgumentList.Add('--config')
    [void]$start.ArgumentList.Add($ConfigPath)
    $process = [Diagnostics.Process]::Start($start)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(30000)) {
            throw 'Released service probe did not exit.'
        }
        if ($process.ExitCode -eq 0) {
            throw 'Released service probe unexpectedly succeeded.'
        }
        return $stdout.GetAwaiter().GetResult() + $stderr.GetAwaiter().GetResult()
    }
    finally {
        Stop-InstallationProbeProcess -Process $process
    }
}

function Test-ReleasedInstallationVersionGuard {
    param([string]$InstallRoot, [string]$DataRoot, [string]$FixtureRoot)

    $directory = Join-Path $FixtureRoot 'installation-version-probe'
    [void](Set-OwnerOnlyDirectory -Path $directory)
    $path = Join-Path $directory 'konclave-local-service.json'
    $source = Join-Path $DataRoot 'service' 'konclave-local-service.json'
    $record = Get-Content -LiteralPath $source -Raw | ConvertFrom-Json
    if ($record.schemaVersion -ne 2) {
        throw 'Released installation does not use the expected schema.'
    }

    foreach ($schema in @(2, 3)) {
        $record.schemaVersion = $schema
        $json = $record | ConvertTo-Json -Depth 20
        [IO.File]::WriteAllText($path, $json, [Text.UTF8Encoding]::new($false))
        Set-OwnerOnlyFile -Path $path
        $output = Get-ReleasedServiceFailure -InstallRoot $InstallRoot -ConfigPath $path
        $expected = if ($schema -eq 2) {
            'local authorization storage is unavailable'
        }
        else {
            'reading local-service installation'
        }
        if (-not $output.Contains($expected)) {
            throw 'Released installation version probe reached an unexpected boundary.'
        }
    }

    foreach ($schema in @(2, 3)) {
        $copyDirectory = Join-Path $FixtureRoot ([Guid]::NewGuid().ToString('N'))
        [void](Set-OwnerOnlyDirectory -Path $copyDirectory)
        $configPath = Join-Path $copyDirectory 'konclave-local-service.json'
        Copy-Item -LiteralPath $source -Destination $configPath
        Set-OwnerOnlyFile -Path $configPath
        $database = Join-Path $copyDirectory 'konclave-local-authorization.sqlite3'
        [void](Invoke-InstalledRelayProbe `
            -Phase 'prepare-authorization-guard' `
            -InstallRoot $InstallRoot `
            -DataRoot $DataRoot `
            -SourceState ([string]$schema) `
            -DestinationState $database `
            -Count 17)
        Set-OwnerOnlyFile -Path $database
        $output = Get-ReleasedServiceFailure -InstallRoot $InstallRoot -ConfigPath $configPath
        $expected = if ($schema -eq 2) {
            'local authorization storage installation does not match'
        }
        else {
            'local authorization storage schema is unsupported'
        }
        if (-not $output.Contains($expected)) {
            $knownFailures = @(
                'reading local-service installation',
                'opening durable local authorization state',
                'local authorization store input is invalid',
                'local authorization storage is unavailable',
                'local authorization storage is invalid',
                'local authorization storage is corrupt',
                'local authorization storage is unsafe',
                'local authorization storage schema is unsupported',
                'local authorization storage installation does not match'
            ) | Where-Object { $output.Contains($_) }
            throw "Released authorization version probe for schema $schema reached an unexpected boundary: $($knownFailures -join '; ')."
        }
    }
}

function Invoke-InstalledRelayProbe {
    param(
        [string]$Phase,
        [string]$InstallRoot,
        [string]$DataRoot,
        [string]$SourceState,
        [string]$DestinationState,
        [int]$Count,
        [int]$ExpectedProfileSchema = 0
    )

    $result = & node --disable-warning=ExperimentalWarning `
        (Join-Path $PSScriptRoot 'relay-cutover.mjs') `
        $Phase $InstallRoot $DataRoot $SourceState $DestinationState $Count `
        $ExpectedProfileSchema 2>&1
    if ($LASTEXITCODE -ne 0 -or $result -isnot [string] -or $result -cnotmatch '^[0-9a-f]{64}$') {
        if ("$result" -cmatch '^cutover-failed:(setup|profiles|authorization|conversation|send|history|pending-delivery|principals|routes)$') {
            throw "Installed relay probe failed during $Phase ($($Matches[1]))."
        }
        throw "Installed relay probe failed during $Phase."
    }
    return $result
}

function Test-InstalledRelayCutover {
    param(
        [string]$Installer,
        [string]$DataRoot,
        [string]$InstallRoot,
        [string]$Version,
        [string]$SourceEndpoint,
        [string]$SourceState,
        [Diagnostics.Process]$SourceRelay
    )

    $paths = Get-InstallationPaths -DataRoot $DataRoot
    $journal = Join-Path $paths.profileRoot 'relay-endpoint-migration.sqlite3'
    $destinationState = Join-Path (Split-Path $SourceState) 'destination'
    [void](New-Item -ItemType Directory -Path $destinationState)
    $destinationPort = Get-FreePort
    $destination = "http://127.0.0.1:$destinationPort"
    $migration = @{
        InstallRoot = $InstallRoot
        ConfigPath = $paths.serviceConfigPath
        RelayEndpoint = $destination
    }
    $service = @{
        InstallRoot = $InstallRoot
        ConfigPath = $paths.serviceConfigPath
    }
    $cutover = @{
        Action = 'MigrateRelay'
        DataRoot = $DataRoot
        RelayEndpoint = $destination
    }
    $count = 17
    $probe = @{
        InstallRoot = $InstallRoot
        DataRoot = $DataRoot
        SourceState = $SourceState
        DestinationState = $destinationState
        Count = $count
    }
    function Assert-ActiveEndpoint([string]$Expected) {
        $config = Get-Content -LiteralPath (Join-Path $paths.profileRoot 'relay-installation.conf')
        $expectedLine = "relay_endpoint=$(([uri]$Expected).AbsoluteUri)"
        if ($expectedLine -cnotin $config -or (Test-Path -LiteralPath $journal)) {
            throw 'Relay installation or journal did not reach the expected terminal state.'
        }
        $status = Invoke-Installer $Installer @{ Action = 'Status'; DataRoot = $DataRoot }
        Assert-InstallerAction $status Healthy $Version
    }

    $before = Invoke-InstalledRelayProbe -Phase 'prepare' @probe
    $target = Start-FixtureRelay $destinationPort $destinationState
    try {
        [void](Invoke-ServiceManager @service -Action Stop)
        Protect-RelayMigrationState -ProfileRoot $paths.profileRoot
        $pending = Invoke-InstalledRelayMigration @migration
        if ($pending.action -cne 'RelayMigrationPendingHealth' -or
            $pending.migratedProfiles -ne $count -or !(Test-Path -LiteralPath $journal)) {
            throw 'Expected all profiles committed with a pending health journal.'
        }
        $abort = Invoke-InstalledRelayMigration @migration -Abort
        if ($abort.action -cne 'RelayMigrationAborted' -or $abort.migratedProfiles -ne $count) {
            throw 'Pending cutover did not restore every source profile.'
        }
        [void](Invoke-ServiceManager @service -Action Start)
        [void](Wait-InstalledRuntimeHealth -InstallRoot $InstallRoot -Paths $paths)
        Assert-ActiveEndpoint $SourceEndpoint
        if ((Invoke-InstalledRelayProbe -Phase 'restored' @probe) -cne $before) {
            throw 'Restored identities or conversation changed.'
        }
        Write-Output 'Installed pre-finalization rollback preserved source profiles and history.'

        # The installer migrates clients, not relay data. Preserve the opaque route
        # history separately while the fixture has no writers.
        [void](Invoke-ServiceManager @service -Action Stop)
        Stop-FixtureRelay $target
        [void](Invoke-InstalledRelayProbe -Phase 'provision-routes' @probe)
        $target = Start-FixtureRelay $destinationPort $destinationState
        [void](Invoke-ServiceManager @service -Action Start)
        [void](Wait-InstalledRuntimeHealth -InstallRoot $InstallRoot -Paths $paths)
        $result = Invoke-Installer $Installer $cutover
        Assert-InstallerAction $result RelayMigrated $Version
        if ($result.totalProfiles -ne $count -or $result.migratedProfiles -ne $count) {
            throw 'Cutover did not migrate every enrolled profile.'
        }
        Assert-ActiveEndpoint $destination
        Stop-FixtureRelay $SourceRelay
        $repeat = Invoke-Installer $Installer $cutover
        Assert-InstallerAction $repeat RelayMigrationUnchanged $Version
        if ($repeat.migratedProfiles -ne 0 -or $repeat.unchangedProfiles -ne $count) {
            throw 'Repeated cutover changed a migrated profile.'
        }
        Assert-ActiveEndpoint $destination
        if ((Invoke-InstalledRelayProbe -Phase 'destination' @probe) -cne $before) {
            throw 'Destination identities or conversation changed.'
        }
        Write-Output 'Destination restart preserved 17 identities, principals and the live conversation.'
    }
    finally {
        Stop-FixtureRelay $target
    }
}
