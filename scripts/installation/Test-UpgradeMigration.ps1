#Requires -Version 7.4

[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'UpgradeMigration.Functions.ps1')

$transitions = @(
    @{ Phase = 'Planned'; Event = 'ServiceStopped'; Next = 'Quiesced' }
    @{ Phase = 'Quiesced'; Event = 'SnapshotVerified'; Next = 'BackedUp' }
    @{ Phase = 'BackedUp'; Event = 'StartMigration'; Next = 'Migrating' }
    @{ Phase = 'Migrating'; Event = 'MigrationVerified'; Next = 'Migrated' }
    @{ Phase = 'Migrated'; Event = 'StartActivation'; Next = 'Activating' }
    @{ Phase = 'Activating'; Event = 'ActivationVerified'; Next = 'Committed' }
    @{ Phase = 'Migrating'; Event = 'StartRestore'; Next = 'Restoring' }
    @{ Phase = 'Migrated'; Event = 'StartRestore'; Next = 'Restoring' }
    @{ Phase = 'Restoring'; Event = 'RestoreVerified'; Next = 'Restored' }
    @{ Phase = 'Planned'; Event = 'Cancel'; Next = 'Cancelled' }
    @{ Phase = 'Quiesced'; Event = 'Cancel'; Next = 'Cancelled' }
    @{ Phase = 'BackedUp'; Event = 'Cancel'; Next = 'Cancelled' }
)
$recoveries = @{
    Planned = 'ResumeSource'
    Quiesced = 'ResumeSource'
    BackedUp = 'ResumeSource'
    Migrating = 'RestoreSnapshot'
    Migrated = 'RestoreSnapshot'
    Restoring = 'RestoreSnapshot'
    Restored = 'ResumeSource'
    Cancelled = 'ResumeSource'
    Activating = 'ResumeTarget'
    Committed = 'ResumeTarget'
}
$events = @(
    'ServiceStopped', 'SnapshotVerified', 'StartMigration', 'MigrationVerified',
    'StartActivation', 'ActivationVerified', 'StartRestore', 'RestoreVerified', 'Cancel'
)

foreach ($phase in $recoveries.Keys) {
    if ((Get-UpgradeMigrationRecovery -Phase $phase) -cne $recoveries[$phase]) {
        throw "Unexpected recovery decision for $phase."
    }
    foreach ($event in $events) {
        $allowed = @($transitions | Where-Object {
            $_.Phase -ceq $phase -and $_.Event -ceq $event
        })
        if ($allowed.Count -eq 1) {
            if ((Get-UpgradeMigrationTransition -Phase $phase -Event $event) -cne $allowed[0].Next) {
                throw "Unexpected transition for $phase and $event."
            }
        }
        else {
            $unknownPhaseRejected = $false
            try {
                [void](Get-UpgradeMigrationTransition -Phase $phase -Event $event)
            }
            catch {
                if ($_.Exception.Message -cne 'upgrade.invalid_transition') { throw }
                continue
            }
            throw "Unexpectedly accepted $phase and $event."
        }
    }
}

foreach ($phase in @('unknown', 'planned')) {
    try {
        [void](Get-UpgradeMigrationRecovery -Phase $phase)
    }
    catch {
        if ($_.Exception.Message -cne 'upgrade.invalid_phase') { throw }
        continue
    }
    throw "Unexpectedly accepted phase $phase."
}
try {
    [void](Get-UpgradeMigrationTransition -Phase 'unknown' -Event 'ServiceStopped')
}
catch {
    if ($_.Exception.Message -cne 'upgrade.invalid_transition') { throw }
    $unknownPhaseRejected = $true
}
if (-not $unknownPhaseRejected) {
    throw 'Unexpectedly accepted an unknown transition phase.'
}
foreach ($event in @('unknown', 'servicestopped')) {
    try {
        [void](Get-UpgradeMigrationTransition -Phase 'Planned' -Event $event)
    }
    catch {
        if ($_.Exception.Message -cne 'upgrade.invalid_transition') { throw }
        continue
    }
    throw "Unexpectedly accepted event $event."
}

Write-Output 'Upgrade migration transition and recovery decisions passed.'
