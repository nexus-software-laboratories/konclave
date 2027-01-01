#Requires -Version 7.4

[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'InstallationRuntime.Functions.ps1')

$migrationArguments = @(
    Get-RelayMigrationArguments `
        -ConfigPath 'C:\Konclave\service.json' `
        -RelayEndpoint 'https://relay.example.com'
)
if (
    ($migrationArguments -join '|') -cne (
        '--config|C:\Konclave\service.json|--relay-endpoint|' +
        'https://relay.example.com'
    )
) {
    throw 'Relay migration apply arguments are invalid.'
}
$abortArguments = @(
    Get-RelayMigrationArguments `
        -ConfigPath 'C:\Konclave\service.json' `
        -RelayEndpoint 'https://relay.example.com' `
        -Abort
)
if ($abortArguments[-1] -cne '--abort') {
    throw 'Relay migration abort arguments are invalid.'
}
$finalizeArguments = @(
    Get-RelayMigrationArguments `
        -ConfigPath 'C:\Konclave\service.json' `
        -RelayEndpoint 'https://relay.example.com' `
        -Finalize
)
if ($finalizeArguments[-1] -cne '--finalize') {
    throw 'Relay migration finalize arguments are invalid.'
}
$conflictingMigrationModeRejected = $false
try {
    [void](Get-RelayMigrationArguments `
        -ConfigPath 'C:\Konclave\service.json' `
        -RelayEndpoint 'https://relay.example.com' `
        -Abort `
        -Finalize)
}
catch {
    $conflictingMigrationModeRejected = $true
}
if (-not $conflictingMigrationModeRejected) {
    throw 'Relay migration accepted conflicting terminal modes.'
}

function Write-TestZip {
    param(
        [string]$Path,
        [string]$EntryName,
        [string]$Content
    )

    Add-Type -AssemblyName System.IO.Compression
    $archive = [IO.Compression.ZipFile]::Open(
        $Path,
        [IO.Compression.ZipArchiveMode]::Create
    )
    try {
        $entry = $archive.CreateEntry($EntryName)
        $stream = [IO.StreamWriter]::new($entry.Open())
        try {
            $stream.Write($Content)
        }
        finally {
            $stream.Dispose()
        }
    }
    finally {
        $archive.Dispose()
    }
}

function Write-TestTarGzip {
    param(
        [string]$Path,
        [string]$EntryName,
        [string]$Content
    )

    $output = [IO.File]::Create($Path)
    $gzip = [IO.Compression.GZipStream]::new(
        $output,
        [IO.Compression.CompressionLevel]::Optimal,
        $true
    )
    $writer = [System.Formats.Tar.TarWriter]::new($gzip, $true)
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($Content)
        $stream = [IO.MemoryStream]::new($bytes, $false)
        $entry = [System.Formats.Tar.PaxTarEntry]::new(
            [System.Formats.Tar.TarEntryType]::RegularFile,
            $EntryName
        )
        $entry.DataStream = $stream
        $entry.Mode = [IO.UnixFileMode]493
        try {
            $writer.WriteEntry($entry)
        }
        finally {
            $stream.Dispose()
        }
    }
    finally {
        $writer.Dispose()
        $gzip.Dispose()
        $output.Dispose()
    }
}

function Assert-RuntimeCheckFails {
    param(
        [scriptblock]$Action,
        [string]$Scenario,
        [string]$Expected
    )

    try {
        & $Action
    }
    catch {
        if ($Expected -and $_.Exception.Message -cne $Expected) {
            throw "Installer runtime returned an unexpected failure for $Scenario."
        }
        return
    }
    throw "Installer runtime accepted $Scenario."
}

$root = Join-Path (
    [IO.Path]::GetTempPath()
) "konclave-installer-runtime-$([Guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $root | Out-Null
try {
    $paths = Get-InstallationPaths -DataRoot (Join-Path $root 'data')
    Initialize-InstallationPaths -Paths $paths
    $previousCopilotHome = $env:COPILOT_HOME
    try {
        [Environment]::SetEnvironmentVariable(
            'COPILOT_HOME',
            $null,
            [EnvironmentVariableTarget]::Process
        )
        $defaultLegacyRoot = Resolve-LegacyCopilotExtensionRoot
        $expectedLegacyRoot = Join-Path (
            [Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)
        ) '.copilot' 'extensions' 'konclave'
        if ($defaultLegacyRoot -cne $expectedLegacyRoot) {
            throw 'Default Copilot extension root resolution failed.'
        }
    }
    finally {
        [Environment]::SetEnvironmentVariable(
            'COPILOT_HOME',
            $previousCopilotHome,
            [EnvironmentVariableTarget]::Process
        )
    }
    if ($IsWindows) {
        $windowsIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $identity = $windowsIdentity.User
        $tokenOwnerIdentity = $windowsIdentity.Owner
        if ($null -eq $tokenOwnerIdentity) {
            $tokenOwnerIdentity = $identity
        }
        $system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
        $world = [Security.Principal.SecurityIdentifier]::new('S-1-1-0')
        $ownerCases = @(
            @{
                name = 'user owner'
                owner = $identity
                user = $identity
                tokenOwner = $system
                expected = 'Preserve'
            },
            @{
                name = 'token owner'
                owner = $system
                user = $identity
                tokenOwner = $system
                expected = 'Initialize'
            },
            @{
                name = 'foreign owner'
                owner = $world
                user = $identity
                tokenOwner = $system
                expected = 'Reject'
            }
        )
        foreach ($case in $ownerCases) {
            if (
                (Resolve-WindowsOwnerAction `
                    -Owner $case.owner `
                    -UserIdentity $case.user `
                    -TokenOwnerIdentity $case.tokenOwner) -cne [string]$case.expected
            ) {
                throw "Windows owner decision failed: $($case.name)"
            }
        }
        if (-not (Test-WindowsOwnerOnlyAcl `
            -Acl (Get-Acl -LiteralPath $paths.dataRoot -ErrorAction Stop) `
            -Identity $identity `
            -Kind Directory)) {
            throw 'Installer data root is not owner-protected.'
        }
    }
    $record = New-InstalledVersionRecord `
        -Version '0.1.0' `
        -ArtifactSha256 ('1' * 64) `
        -SourceCommit ('2' * 40) `
        -Target 'x86_64-unknown-linux-gnu' `
        -RootDirectory 'konclave-client-0.1.0-x86_64-unknown-linux-gnu'
    $state = New-InstallationState -ActiveVersion '0.1.0' -Versions @($record)
    Write-InstallationState -Path $paths.statePath -State $state
    if (
        $IsWindows -and
        -not (Test-WindowsOwnerOnlyAcl `
            -Acl (Get-Acl -LiteralPath $paths.statePath -ErrorAction Stop) `
            -Identity $identity `
            -Kind File)
    ) {
        throw 'Installer state is not owner-protected.'
    }
    $roundTrip = Read-InstallationState -Path $paths.statePath
    if (
        [string]$roundTrip.activeVersion -cne '0.1.0' -or
        $roundTrip.versions.Count -ne 1
    ) {
        throw 'Installer state did not round-trip.'
    }
    if (-not $IsWindows) {
        $mode = [IO.File]::GetUnixFileMode($paths.statePath)
        $forbidden = [IO.UnixFileMode]::GroupRead -bor
            [IO.UnixFileMode]::GroupWrite -bor
            [IO.UnixFileMode]::GroupExecute -bor
            [IO.UnixFileMode]::OtherRead -bor
            [IO.UnixFileMode]::OtherWrite -bor
            [IO.UnixFileMode]::OtherExecute
        if (($mode -band $forbidden) -ne 0) {
            throw 'Installer state is not owner-only.'
        }
    }

    $zipPath = Join-Path $root 'client.zip'
    Write-TestZip `
        -Path $zipPath `
        -EntryName "$($record.rootDirectory)/bin/konclave.exe" `
        -Content 'zip-client'
    $zipCandidate = [pscustomobject]@{
        record = $record
        archivePath = $zipPath
        artifact = [pscustomobject]@{ archiveFormat = 'zip' }
    }
    $zipInstall = Install-ReleaseCandidateFiles -Paths $paths -Candidate $zipCandidate
    if (
        -not $zipInstall.created -or
        (Get-Content -LiteralPath (
            Join-Path $zipInstall.root 'bin' 'konclave.exe'
        ) -Raw) -cne 'zip-client'
    ) {
        throw 'Protected ZIP installation failed.'
    }
    Assert-RecordedRuntimeRestartSafe -Paths $paths -State $state

    $tarRecord = New-InstalledVersionRecord `
        -Version '0.2.0' `
        -ArtifactSha256 ('3' * 64) `
        -SourceCommit ('4' * 40) `
        -Target 'x86_64-unknown-linux-gnu' `
        -RootDirectory 'konclave-client-0.2.0-x86_64-unknown-linux-gnu'
    $tarPath = Join-Path $root 'client.tar.gz'
    Write-TestTarGzip `
        -Path $tarPath `
        -EntryName "$($tarRecord.rootDirectory)/bin/konclave" `
        -Content 'tar-client'
    $tarCandidate = [pscustomobject]@{
        record = $tarRecord
        archivePath = $tarPath
        artifact = [pscustomobject]@{ archiveFormat = 'tar.gz' }
    }
    $tarInstall = Install-ReleaseCandidateFiles -Paths $paths -Candidate $tarCandidate
    if (
        -not $tarInstall.created -or
        (Get-Content -LiteralPath (
            Join-Path $tarInstall.root 'bin' 'konclave'
        ) -Raw) -cne 'tar-client'
    ) {
        throw 'Protected tar.gz installation failed.'
    }
    Assert-RuntimeCheckFails {
        Assert-RecordedRuntimeRestartSafe -Paths $paths -State $state
    } 'an untracked candidate while restarting the recorded runtime' 'installer.recovery_required'
    $laterCandidate = New-InstalledVersionRecord `
        -Version '0.3.0' `
        -ArtifactSha256 ('7' * 64) `
        -SourceCommit ('8' * 40) `
        -Target 'x86_64-unknown-linux-gnu' `
        -RootDirectory 'konclave-client-0.3.0-x86_64-unknown-linux-gnu'
    $installerSource = Get-Content -LiteralPath (
        Join-Path $PSScriptRoot 'Install-Konclave.ps1'
    ) -Raw
    $runtimeImport = ". (Join-Path `$PSScriptRoot 'InstallationRuntime.Functions.ps1')"
    if (-not $installerSource.Contains($runtimeImport)) {
        throw 'Installer runtime import is unavailable.'
    }
    $testOverrides = @'
function Get-InstallationPaths { param($DataRoot) return $paths }
function Initialize-InstallationPaths { param($Paths) }
function Read-InstallationState { param($Path) return $state }
function Get-ReleaseInstallationCandidate { param($ReleaseDirectory) return @{ record = $laterCandidate } }
function Install-ReleaseCandidateFiles { param($Paths, $Candidate) throw 'candidate_install_reached' }
'@
    $testInstaller = [scriptblock]::Create($installerSource.Replace($runtimeImport, $testOverrides))
    Assert-RuntimeCheckFails {
        & $testInstaller -Action Update -DataRoot $root -ReleaseDirectory 'fixture'
    } 'an update while a different candidate remains untracked' 'installer.recovery_required'
    $bothVersions = New-InstallationState `
        -ActiveVersion '0.1.0' `
        -Versions @($record, $tarRecord)
    Assert-RuntimeCheckFails {
        Assert-RecordedRuntimeRestartSafe -Paths $paths -State $bothVersions
    } 'a newer recorded candidate while restarting the recorded runtime' 'installer.recovery_required'
    $savedState = $state
    try {
        $state = $bothVersions
        Assert-RuntimeCheckFails {
            & $testInstaller -Action Update -DataRoot $root -ReleaseDirectory 'fixture'
        } 'an update while a newer recorded candidate exists' 'installer.recovery_required'
        $state = New-InstallationState
        Assert-RuntimeCheckFails {
            & $testInstaller -Action Install -DataRoot $root -ReleaseDirectory 'fixture'
        } 'the fresh-install candidate boundary' 'candidate_install_reached'
    }
    finally {
        $state = $savedState
    }
    $afterUpdate = New-InstallationState `
        -ActiveVersion '0.2.0' `
        -PreviousVersion '0.1.0' `
        -Versions @($record, $tarRecord)
    Assert-RecordedRuntimeRestartSafe -Paths $paths -State $afterUpdate
    $unorderableRecord = New-InstalledVersionRecord `
        -Version '0.2.2147483648' `
        -ArtifactSha256 ('5' * 64) `
        -SourceCommit ('6' * 40) `
        -Target 'x86_64-unknown-linux-gnu' `
        -RootDirectory 'konclave-client-0.2.2147483648-x86_64-unknown-linux-gnu'
    $unorderableState = New-InstallationState `
        -ActiveVersion '0.1.0' `
        -Versions @($record, $unorderableRecord)
    Assert-RuntimeCheckFails {
        Assert-RecordedRuntimeRestartSafe -Paths $paths -State $unorderableState
    } 'an unorderable recorded version while restarting the runtime' 'installer.recovery_required'

    $events = [Collections.Generic.List[string]]::new()
    $updateDecision = Resolve-InstallationLifecycle `
        -Action Update `
        -State $state `
        -Candidate $tarRecord
    $switchCases = @(
        @{
            name = 'candidate health'
            failedManagerEvent = ''
            candidateHealthFails = $true
            errors = @('synthetic candidate health failure')
            events = @(
                "Uninstall|$($zipInstall.root)", "Install|$($tarInstall.root)",
                "Health|$($tarInstall.root)", "Uninstall|$($tarInstall.root)"
            )
        },
        @{
            name = 'partial candidate installation'
            failedManagerEvent = "Install|$($tarInstall.root)"
            candidateHealthFails = $false
            errors = @('synthetic manager failure')
            events = @(
                "Uninstall|$($zipInstall.root)", "Install|$($tarInstall.root)",
                "Uninstall|$($tarInstall.root)"
            )
        },
        @{
            name = 'state publication'
            failedManagerEvent = ''
            candidateHealthFails = $false
            errors = @('synthetic state publication failure')
            events = @(
                "Uninstall|$($zipInstall.root)", "Install|$($tarInstall.root)",
                "Health|$($tarInstall.root)", "Uninstall|$($tarInstall.root)"
            )
        },
        @{
            name = 'previous runtime stop'
            failedManagerEvent = "Uninstall|$($zipInstall.root)"
            candidateHealthFails = $false
            errors = @('synthetic manager failure', 'source supervision may still be running')
            events = @(
                "Uninstall|$($zipInstall.root)", 'Remove|0.2.0'
            )
        },
        @{
            name = 'previous stop and candidate cleanup'
            failedManagerEvent = "Uninstall|$($zipInstall.root)"
            candidateHealthFails = $false
            errors = @(
                'synthetic manager failure', 'synthetic candidate cleanup failure',
                'source supervision may still be running'
            )
            events = @(
                "Uninstall|$($zipInstall.root)", 'Remove|0.2.0'
            )
        },
        @{
            name = 'candidate stop'
            failedManagerEvent = "Uninstall|$($tarInstall.root)"
            candidateHealthFails = $true
            errors = @(
                'synthetic candidate health failure', 'synthetic manager failure',
                'candidate may still be running'
            )
            events = @(
                "Uninstall|$($zipInstall.root)", "Install|$($tarInstall.root)",
                "Health|$($tarInstall.root)", "Uninstall|$($tarInstall.root)"
            )
        }
    )
    foreach ($case in $switchCases) {
        $events.Clear()
        $managerInvoker = {
            param($Action, $InstallRoot, $ConfigPath)
            $event = "$Action|$InstallRoot"
            $events.Add($event)
            if ($event -ceq [string]$case.failedManagerEvent) {
                throw 'synthetic manager failure'
            }
        }.GetNewClosure()
        $healthInvoker = {
            param($InstallRoot, $InstallationPaths)
            $events.Add("Health|$InstallRoot")
            if ($case.candidateHealthFails -and $InstallRoot -ceq [string]$tarInstall.root) {
                throw 'synthetic candidate health failure'
            }
        }.GetNewClosure()
        $stateWriter = {
            param($StatePath, $NextState)
            throw 'synthetic state publication failure'
        }
        $candidateRemover = {
            param($InstallationPaths, $Version)
            $events.Add("Remove|$Version")
            if ($case.name -ceq 'previous stop and candidate cleanup') {
                throw 'synthetic candidate cleanup failure'
            }
        }.GetNewClosure()
        $reportedFailure = ''
        try {
            Invoke-TransactionalRuntimeSwitch `
                -Paths $paths `
                -State $state `
                -Decision $updateDecision `
                -CandidateRecord $tarRecord `
                -CandidateRoot $tarInstall.root `
                -CandidateCreated $true `
                -ManagerInvoker $managerInvoker `
                -HealthInvoker $healthInvoker `
                -StateWriter $stateWriter `
                -CandidateRemover $candidateRemover
        }
        catch {
            $reportedFailure = $_.Exception.Message
        }
        foreach ($expectedError in $case.errors) {
            if (-not $reportedFailure.Contains($expectedError)) {
                throw "Switch case '$($case.name)' did not report '$expectedError'."
            }
        }
        if (@(Compare-Object ([string[]]$events) ([string[]]$case.events) -CaseSensitive -SyncWindow 0).Count -gt 0) {
            throw "Switch case '$($case.name)' produced unexpected manager actions."
        }
    }

    $legacyRoot = Join-Path $root 'initialization-legacy'
    New-Item -ItemType Directory -Path $legacyRoot | Out-Null
    $initializationCases = @(
        @{
            name = 'success'
            failure = ''
            created = $true
            removed = $false
            cleanupFailure = $false
        },
        @{
            name = 'resolver failure'
            failure = 'resolver'
            created = $true
            removed = $true
            cleanupFailure = $false
        },
        @{
            name = 'initializer failure'
            failure = 'initializer'
            created = $true
            removed = $true
            cleanupFailure = $false
        },
        @{
            name = 'cleanup failure'
            failure = 'initializer'
            created = $true
            removed = $true
            cleanupFailure = $true
        },
        @{
            name = 'existing candidate failure'
            failure = 'initializer'
            created = $false
            removed = $false
            cleanupFailure = $false
        }
    )
    foreach ($case in $initializationCases) {
        $initializationEvents = [Collections.Generic.List[string]]::new()
        $failure = [string]$case.failure
        $cleanupFailure = [bool]$case.cleanupFailure
        $legacyResolver = {
            if ($failure -ceq 'resolver') {
                throw 'synthetic legacy resolver failure'
            }
            return $legacyRoot
        }.GetNewClosure()
        $runtimeInitializer = {
            param(
                $InstallRoot,
                $InstallationPaths,
                $Endpoint,
                $Policy,
                $EnrollmentSource,
                $IdentityFile,
                $KeyDirectory,
                $ResolvedLegacyRoot,
                $PermitNoRecovery
            )
            $initializationEvents.Add(
                "Initialize|$InstallRoot|$Endpoint|$Policy|$ResolvedLegacyRoot|$PermitNoRecovery"
            )
            if ($failure -ceq 'initializer') {
                throw 'synthetic runtime initialization failure'
            }
        }.GetNewClosure()
        $candidateRemover = {
            param($InstallationPaths, $Version)
            $initializationEvents.Add("Remove|$Version")
            if ($cleanupFailure) {
                throw 'synthetic candidate cleanup failure'
            }
        }.GetNewClosure()
        $failed = $false
        try {
            Invoke-InstallationInitialization `
                -InstallRoot 'candidate-root' `
                -Paths $paths `
                -RelayEndpoint 'https://relay.example.com' `
                -AuthorizationPolicy 'account-trusted' `
                -ExternalSource $null `
                -ServiceIdentityFile $null `
                -ProfileKeyDirectory $null `
                -AllowNoRecovery $false `
                -CandidateCreated ([bool]$case.created) `
                -CandidateVersion '0.2.0' `
                -LegacyRootResolver $legacyResolver `
                -RuntimeInitializer $runtimeInitializer `
                -CandidateRemover $candidateRemover
        }
        catch {
            $failed = $true
            if ([string]::IsNullOrEmpty($failure)) {
                throw
            }
            if (
                $cleanupFailure -and
                -not $_.Exception.Message.Contains(
                    'Runtime initialization failed and candidate cleanup failed',
                    [StringComparison]::Ordinal
                )
            ) {
                throw 'Initialization cleanup failure lost its combined diagnostic.'
            }
        }
        if ($failed -eq [string]::IsNullOrEmpty($failure)) {
            throw "Initialization failure decision failed: $($case.name)"
        }
        $removed = @($initializationEvents | Where-Object { $_ -ceq 'Remove|0.2.0' }).Count -eq 1
        if ($removed -ne [bool]$case.removed) {
            throw "Initialization cleanup decision failed: $($case.name)"
        }
    }

    $unsafeZip = Join-Path $root 'unsafe.zip'
    Write-TestZip -Path $unsafeZip -EntryName '../escape.txt' -Content 'escape'
    Assert-RuntimeCheckFails {
        Expand-ProtectedZipRelease `
            -ArchivePath $unsafeZip `
            -DestinationRoot (Join-Path $root 'unsafe-destination')
    } 'a parent-directory archive entry'

    if (
        (Get-HostReleaseTarget -Platform windows -Architecture x64) -cne
            'x86_64-pc-windows-msvc' -or
        (Get-HostReleaseTarget -Platform linux -Architecture x64) -cne
            'x86_64-unknown-linux-gnu' -or
        (Get-HostReleaseTarget -Platform macos -Architecture arm64) -cne
            'aarch64-apple-darwin'
    ) {
        throw 'Host release target resolution failed.'
    }

    $manager = Join-Path (
        $PSScriptRoot
    ) '..' '..' 'apps' 'Konclave.LocalDaemon' 'packaging' 'windows' `
        'manage-user-service.ps1'
    $rendered = & $manager `
        -Action Render `
        -InstallRoot (Join-Path $root 'render-install') `
        -ConfigPath (Join-Path $root 'render-config.json') |
            ConvertFrom-Json
    if (
        [string]$rendered.taskName -cne 'KonclaveLocalService' -or
        [string]$rendered.logonType -cne 'Interactive' -or
        [string]$rendered.runLevel -cne 'Limited' -or
        [int]$rendered.priority -ne 4 -or
        -not [bool]$rendered.startWhenAvailable -or
        [bool]$rendered.stopOnIdleEnd -or
        [int]$rendered.restartCount -ne 999 -or
        [string]$rendered.restartInterval -cne '00:01:00'
    ) {
        throw 'Windows user-service descriptor is invalid.'
    }
    if ($IsWindows) {
        $windowsInstall = Join-Path $root 'windows-install'
        $windowsBin = Join-Path $windowsInstall 'bin'
        New-Item -ItemType Directory -Path $windowsBin | Out-Null
        Copy-Item -LiteralPath (
            Join-Path $env:SystemRoot 'System32' 'where.exe'
        ) -Destination (
            Join-Path $windowsBin 'KonclaveLocalService.exe'
        )
        $windowsConfig = Join-Path $root 'windows-service.json'
        [IO.File]::WriteAllText($windowsConfig, '{}')
        try {
            & $manager `
                -Action Install `
                -InstallRoot $windowsInstall `
                -ConfigPath $windowsConfig
            $installedTask = Get-ScheduledTask -TaskName $rendered.taskName
            if ([int]$installedTask.Settings.Priority -ne 4) {
                throw 'Windows user-service task did not use Normal priority.'
            }
            $installedTask.Settings.Priority = 7
            Set-ScheduledTask `
                -TaskName $rendered.taskName `
                -Settings $installedTask.Settings | Out-Null
            Assert-RuntimeCheckFails {
                & $manager `
                    -Action Status `
                    -InstallRoot $windowsInstall `
                    -ConfigPath $windowsConfig
            } 'a background-priority Windows service task'
            & $manager `
                -Action Install `
                -InstallRoot $windowsInstall `
                -ConfigPath $windowsConfig
            $repairedTask = Get-ScheduledTask -TaskName $rendered.taskName
            if ([int]$repairedTask.Settings.Priority -ne 4) {
                throw 'Windows user-service task did not repair background priority.'
            }
            $taskStatus = & $manager `
                -Action Status `
                -InstallRoot $windowsInstall `
                -ConfigPath $windowsConfig
            if ([string]::IsNullOrWhiteSpace(($taskStatus | Out-String))) {
                throw 'Windows user-service manager returned no status.'
            }
        }
        finally {
            & $manager `
                -Action Uninstall `
                -InstallRoot $windowsInstall `
                -ConfigPath $windowsConfig
        }
    }

    [IO.File]::WriteAllText(
        $paths.directPluginPath,
        '{"schemaVersion":1,"mode":"direct","name":"konclave","version":"0.1.1"}'
    )
    Set-OwnerOnlyFile -Path $paths.directPluginPath
    $directMarker = Read-DirectPluginMarker -Path $paths.directPluginPath
    if ([string]$directMarker.version -cne '0.1.1') {
        throw 'Direct Agent Plugin marker did not validate.'
    }
    [IO.File]::WriteAllText(
        $paths.directPluginPath,
        '{"schemaVersion":1,"mode":"direct","name":"konclave","version":"0.1.1","extra":true}'
    )
    Assert-RuntimeCheckFails {
        Read-DirectPluginMarker -Path $paths.directPluginPath
    } 'an extended direct-plugin marker'
    Remove-Item -LiteralPath $paths.directPluginPath -Force

    $legacy = Join-Path $root 'legacy-extension'
    [void](Set-OwnerOnlyDirectory -Path $legacy)
    [IO.File]::WriteAllText((Join-Path $legacy 'extension.mjs'), 'legacy')
    $backup = Move-LegacyCopilotExtension `
        -Source $legacy `
        -LegacyRoot $paths.legacyRoot
    if (
        (Test-Path -LiteralPath $legacy) -or
        (Get-Content -LiteralPath (Join-Path $backup 'extension.mjs') -Raw) -cne 'legacy'
    ) {
        throw 'Legacy Copilot extension was not preserved before removal.'
    }

    $marketplaceCases = @(
        @{
            name = 'ready'
            direct = $false
            legacy = $false
            status = 'ReadyMarketplace'
        },
        @{
            name = 'direct'
            direct = $true
            legacy = $false
            status = 'RemovedDirect'
        },
        @{
            name = 'legacy'
            direct = $false
            legacy = $true
            status = 'PreservedLegacy'
        },
        @{
            name = 'direct and legacy'
            direct = $true
            legacy = $true
            status = 'RemovedDirectAndPreservedLegacy'
        }
    )
    foreach ($case in $marketplaceCases) {
        $caseRoot = Join-Path $root "marketplace-$($case.name.Replace(' ', '-'))"
        if ($case.legacy) {
            [void](Set-OwnerOnlyDirectory -Path $caseRoot)
        }
        $tracker = [pscustomobject]@{
            disabled = $false
            moved = $false
        }
        $directResult = [bool]$case.direct
        $directDisabler = {
            param($InstallationPaths)
            $tracker.disabled = $directResult
            return $directResult
        }.GetNewClosure()
        $legacyResolver = {
            return $caseRoot
        }.GetNewClosure()
        $legacyMover = {
            param($Source, $LegacyRoot)
            $tracker.moved = $true
            Remove-Item -LiteralPath $Source -Recurse -Force
        }.GetNewClosure()
        $result = Prepare-InstallerMarketplace `
            -Paths $paths `
            -DirectPluginDisabler $directDisabler `
            -LegacyRootResolver $legacyResolver `
            -LegacyMover $legacyMover
        if (
            [string]$result.status -cne [string]$case.status -or
            [bool]$result.restartRequired -ne ([bool]$case.direct -or [bool]$case.legacy) -or
            $tracker.disabled -ne [bool]$case.direct -or
            $tracker.moved -ne [bool]$case.legacy
        ) {
            throw "Marketplace preparation decision failed: $($case.name)"
        }
    }
}
finally {
    if (Test-Path -LiteralPath $root) {
        Remove-Item -LiteralPath $root -Recurse -Force
    }
}

Write-Output 'Installer runtime filesystem and archive tests passed.'
