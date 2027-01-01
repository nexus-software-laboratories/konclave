#Requires -Version 7.4

Set-StrictMode -Version Latest

function Get-UpgradeMigrationTransition {
    param(
        [Parameter(Mandatory)]
        [string]$Phase,

        [Parameter(Mandatory)]
        [string]$Event
    )

    switch -CaseSensitive ("$Phase/$Event") {
        'Planned/ServiceStopped' { return 'Quiesced' }
        'Quiesced/SnapshotVerified' { return 'BackedUp' }
        'BackedUp/StartMigration' { return 'Migrating' }
        'Migrating/MigrationVerified' { return 'Migrated' }
        'Migrated/StartActivation' { return 'Activating' }
        'Activating/ActivationVerified' { return 'Committed' }
        'Migrating/StartRestore' { return 'Restoring' }
        'Migrated/StartRestore' { return 'Restoring' }
        'Restoring/RestoreVerified' { return 'Restored' }
        'Planned/Cancel' { return 'Cancelled' }
        'Quiesced/Cancel' { return 'Cancelled' }
        'BackedUp/Cancel' { return 'Cancelled' }
        default { throw [InvalidOperationException]::new('upgrade.invalid_transition') }
    }
}

function Get-UpgradeMigrationRecovery {
    param(
        [Parameter(Mandatory)]
        [string]$Phase
    )

    switch -CaseSensitive ($Phase) {
        { $_ -cin @('Planned', 'Quiesced', 'BackedUp', 'Cancelled', 'Restored') } {
            return 'ResumeSource'
        }
        { $_ -cin @('Migrating', 'Migrated', 'Restoring') } {
            return 'RestoreSnapshot'
        }
        { $_ -cin @('Activating', 'Committed') } {
            return 'ResumeTarget'
        }
        default { throw [InvalidOperationException]::new('upgrade.invalid_phase') }
    }
}
