#Requires -Version 7.0
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'ComponentValidationScope.Functions.ps1')

$repositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot '..' '..')).Path
$contracts = Get-ComponentValidationContracts
$expectedContracts = @(
    'a2a-discovery'
    'a2a-task-store'
    'client-runtime-config'
    'external-recipes'
    'generic-client'
    'installer-lifecycle'
    'local-delivery-diagnostics'
    'local-discovery'
    'native-client'
    'native-storage'
    'profile-lifecycle'
    'pairing-rendezvous'
    'request-service'
    'response-continuation'
    'short-code-pairing'
    'trusted-device-alias'
    'user-presence'
)
if (($contracts.Keys -join ',') -cne ($expectedContracts -join ',')) {
    throw 'Component validation contract inventory is incomplete or unordered.'
}

$workflowByContract = [ordered]@{
    'a2a-discovery' = 'a2a-discovery-conformance.yml'
    'a2a-task-store' = 'a2a-task-store-conformance.yml'
    'client-runtime-config' = 'client-runtime-config-conformance.yml'
    'external-recipes' = 'recipe-conformance.yml'
    'generic-client' = 'generic-client-conformance.yml'
    'installer-lifecycle' = 'installer-lifecycle-conformance.yml'
    'local-delivery-diagnostics' = 'local-delivery-diagnostics-conformance.yml'
    'local-discovery' = 'local-discovery-conformance.yml'
    'native-client' = 'native-client-conformance.yml'
    'native-storage' = 'native-storage-conformance.yml'
    'profile-lifecycle' = 'profile-lifecycle-conformance.yml'
    'pairing-rendezvous' = 'pairing-rendezvous-conformance.yml'
    'request-service' = 'request-service-conformance.yml'
    'short-code-pairing' = 'short-code-pairing-conformance.yml'
    'trusted-device-alias' = 'trusted-device-alias-conformance.yml'
    'user-presence' = 'user-presence-conformance.yml'
    'response-continuation' = 'response-continuation-conformance.yml'
}
foreach ($entry in $workflowByContract.GetEnumerator()) {
    $workflow = Get-Content -LiteralPath (
        Join-Path $repositoryRoot '.github' 'workflows' $entry.Value
    ) -Raw
    foreach ($required in @(
        'Resolve-ComponentValidationScope.ps1',
        "-Contract '$($entry.Key)'"
    )) {
        if (-not $workflow.Contains($required)) {
            throw "$($entry.Value) is missing '$required'."
        }
    }
    if ($workflow.Contains('/pulls/$env:PULL_REQUEST_NUMBER/files')) {
        throw "$($entry.Value) retains an inline changed-file resolver."
    }
}

$authorizationHistoryFiles = @(
    'docs/development/collaboration-policies.md'
    'docs/development/copilot-delivery-safety.md'
    'docs/security/threat-model.md'
    'extensions/Konclave.HostExtension/src/runtime.ts'
    'extensions/Konclave.HostExtension/src/service/policy-enforcement.ts'
    'extensions/Konclave.HostExtension/src/service/tools.ts'
    'extensions/Konclave.HostExtension/tests/policy-enforcement.test.ts'
    'extensions/Konclave.HostExtension/tests/thin-client.test.ts'
)
foreach ($contract in $expectedContracts) {
    $selected = Get-ComponentValidationDecision `
        -Contract $contract `
        -EventName pull_request `
        -ChangedFiles $authorizationHistoryFiles
    $expected = $contract -cin @('local-delivery-diagnostics', 'request-service', 'response-continuation')
    if ($selected -ne $expected) {
        throw "Authorization history changes over-select '$contract'."
    }
    Write-Output "authorization history: contract=$contract, run=$expected"
}

foreach ($path in @(
    'apps/Konclave.LocalDaemon/src/local_failure_diagnostics.rs'
    'apps/Konclave.LocalDaemon/src/local_failure_log.rs'
    'apps/Konclave.LocalDaemon/src/observability.rs'
    'apps/Konclave.LocalDaemon/src/shared_runtime.rs'
    'crates/Konclave.LocalServiceTransport/src/authorization_handshake.rs'
    'crates/Konclave.LocalServiceTransport/tests/authorization_handshake.rs'
    'extensions/Konclave.HostExtension/src/service/failure-diagnostics.ts'
    'extensions/Konclave.HostExtension/src/service/client.ts'
    'extensions/Konclave.HostExtension/src/service/tools.ts'
    'extensions/Konclave.HostExtension/src/adapter/runtime.ts'
    'extensions/Konclave.HostExtension/src/runtime.ts'
)) {
    if (-not (Get-ComponentValidationDecision `
        -Contract 'local-delivery-diagnostics' `
        -EventName pull_request `
        -ChangedFiles @($path))) {
        throw "Failure diagnostic boundary is not selected: $path"
    }
}

foreach ($path in @(
    'crates/Konclave.DomainCore/src/message_history.rs'
    'apps/Konclave.LocalDaemon/src/persistence/message_history.rs'
    'fixtures/local-service/v1/copilot-tools.json'
)) {
    if (-not (Get-ComponentValidationDecision `
        -Contract 'local-delivery-diagnostics' `
        -EventName pull_request `
        -ChangedFiles @($path))) {
        throw "Bounded history boundary is not selected: $path"
    }
}

if (-not (Get-ComponentValidationDecision `
    -Contract 'response-continuation' `
    -EventName pull_request `
    -ChangedFiles @('crates/Konclave.DomainCore/src/request_delivery.rs'))) {
    throw 'Request delivery foundation is not selected.'
}

$ownedCases = [ordered]@{
    'a2a-discovery' =
        'crates/Konclave.A2ADiscovery/src/catalog.rs'
    'a2a-task-store' = @(
        'crates/Konclave.A2ATaskStore/src/policy.rs'
        'crates/Konclave.BoundedDocuments/src/lib.rs'
    )
    'client-runtime-config' =
        'extensions/Konclave.HostExtension/src/service/config.ts'
    'external-recipes' =
        'extensions/Konclave.HostExtension/src/recipes/definition.ts'
    'generic-client' =
        'extensions/Konclave.HostExtension/src/generic-command.ts'
    'installer-lifecycle' =
        'scripts/installation/Install-Konclave.ps1'
    'local-delivery-diagnostics' =
        'crates/Konclave.DomainCore/src/delivery_diagnostics.rs'
    'local-discovery' =
        'crates/Konclave.LocalDiscovery/src/roster.rs'
    'native-client' = @(
        'crates/Konclave.ClientLibrary/src/native/processor.rs'
        'crates/Konclave.ClientLibrary/examples/native_service/storage.rs'
        'crates/Konclave.ClientLibrary/examples/native_service/mls.rs'
        'crates/Konclave.ClientLibrary/examples/native_service/authority.rs'
        'crates/Konclave.ClientLibrary/examples/native_service/journal.rs'
        'crates/Konclave.ClientLibrary/examples/native_service/journal_codec.rs'
        'crates/Konclave.ClientLibrary/examples/native_service/host.rs'
        'crates/Konclave.ClientLibrary/tests/native_service_storage.rs'
        'crates/Konclave.ClientLibrary/tests/native_service_mls.rs'
        'crates/Konclave.ClientLibrary/tests/native_service_authority.rs'
        'crates/Konclave.ClientLibrary/tests/native_service_journal.rs'
        'crates/Konclave.ClientLibrary/tests/native_service_session.rs'
        'crates/Konclave.CryptographicCore/src/mls.rs'
        'crates/Konclave.SecretStorage/src/shared_mls_storage.rs'
        'crates/Konclave.ProtocolContracts/src/lib.rs'
        'crates/Konclave.RelayAuthentication/src/lib.rs'
        'crates/Konclave.ProtectedHttp/src/lib.rs'
        'crates/Konclave.WindowsSecurity/src/lib.rs'
        'crates/Konclave.RelayCore/src/lib.rs'
        'crates/Konclave.BoundedDocuments/src/lib.rs'
        'crates/Konclave.CollaborationPolicies/src/lib.rs'
        'crates/Konclave.AdapterSdk/src/lib.rs'
        'crates/Konclave.AdapterTransport/src/lib.rs'
        'crates/Konclave.LocalAuthorizationStore/src/lib.rs'
        'crates/Konclave.LocalFraming/src/lib.rs'
        'crates/Konclave.LocalServiceClient/src/lib.rs'
        'crates/Konclave.LocalServiceTransport/src/lib.rs'
        'crates/Konclave.UserPresence/src/lib.rs'
        'apps/Konclave.CommunityRelay/src/lib.rs'
        'proto/konclave/protocol/v1/application.proto'
        'apps/Konclave.LocalDaemon/src/conversation.rs'
        'apps/Konclave.LocalDaemon/src/native_journal.rs'
        'apps/Konclave.LocalDaemon/src/native_session.rs'
        'apps/Konclave.LocalDaemon/src/native_workers.rs'
        'apps/Konclave.LocalDaemon/src/activity.rs'
        'apps/Konclave.LocalDaemon/src/clock.rs'
        'apps/Konclave.LocalDaemon/src/pairing.rs'
        'apps/Konclave.LocalDaemon/src/test_support.rs'
        'apps/Konclave.LocalDaemon/tests/profile_reopen.rs'
        'apps/Konclave.LocalDaemon/Cargo.toml'
        'apps/Konclave.LocalDaemon/src/persistence.rs'
        'apps/Konclave.LocalDaemon/src/application.rs'
    )
    'native-storage' = @(
        'crates/Konclave.SecretStorage/src/shared_mls_storage.rs'
        'crates/Konclave.SecretStorage/src/windows_key.rs'
        'crates/Konclave.WindowsSecurity/src/data_protection.rs'
        'apps/Konclave.LocalDaemon/src/runtime.rs'
        'apps/Konclave.LocalDaemon/src/persistence.rs'
        'apps/Konclave.LocalDaemon/src/relay_migration.rs'
        'apps/Konclave.CommandLine/src/doctor.rs'
        'docs/adr/adr-0034-windows-profile-key-custody.md'
        'crates/Konclave.CryptographicCore/src/mls.rs'
        'crates/Konclave.DomainCore/src/lib.rs'
        'crates/Konclave.ProtocolContracts/src/lib.rs'
        'crates/Konclave.RelayAuthentication/src/lib.rs'
        'crates/Konclave.WindowsSecurity/src/lib.rs'
        'proto/konclave/protocol/v1/application.proto'
        'fixtures/protocol/v1/conversation-state.bin'
    )
    'profile-lifecycle' =
        'apps/Konclave.LocalDaemon/src/profile_lifecycle.rs'
    'pairing-rendezvous' =
        'extensions/Konclave.HostExtension/src/service/pairing-handoff.ts'
    'request-service' = @(
        'crates/Konclave.ClientLibrary/src/native/processor.rs'
        'crates/Konclave.ClientLibrary/src/native/journal.rs'
        'crates/Konclave.DomainCore/src/request_service.rs'
        'crates/Konclave.CryptographicCore/src/identity.rs'
        'crates/Konclave.ProtocolContracts/src/lib.rs'
        'proto/konclave/protocol/v1/membership.proto'
        'apps/Konclave.LocalDaemon/src/conversation.rs'
        'apps/Konclave.LocalDaemon/src/native_journal.rs'
        'apps/Konclave.LocalDaemon/src/persistence/request_service.rs'
        'apps/Konclave.LocalDaemon/src/service.rs'
        'extensions/Konclave.HostExtension/src/service/commands.ts'
        'fixtures/local-service/v1/copilot-tools.json'
        'docs/adr/adr-0032-request-service-channels.md'
        'docs/development/request-services.md'
    )
    'short-code-pairing' =
        'proto/konclave/protocol/v1/short_code_pairing.proto'
    'trusted-device-alias' =
        'docs/adr/adr-0025-trusted-device-alias-bootstrap.md'
    'user-presence' =
        'extensions/Konclave.HostExtension/src/service/user-presence.ts'
    'response-continuation' =
        'crates/Konclave.DomainCore/src/response_continuation.rs'
}
foreach ($entry in $ownedCases.GetEnumerator()) {
    foreach ($ownedPath in @($entry.Value)) {
        $selected = Get-ComponentValidationDecision `
            -Contract $entry.Key `
            -EventName pull_request `
            -ChangedFiles @($ownedPath)
        if (-not $selected) {
            throw "Owned component change did not select '$($entry.Key)': $ownedPath"
        }
        Write-Output "owned change: contract=$($entry.Key), path=$ownedPath, run=True"
    }
}

foreach ($path in @(
    'crates/Konclave.A2ATaskStore/src/policy.rs'
    'crates/Konclave.A2ATaskStoreSqlite/tests/store.rs'
)) {
    foreach ($contract in $expectedContracts) {
        $selected = Get-ComponentValidationDecision `
            -Contract $contract `
            -EventName pull_request `
            -ChangedFiles @($path)
        if ($selected -ne ($contract -ceq 'a2a-task-store')) {
            throw "Task-store changes over-select '$contract': $path"
        }
    }
}

foreach ($path in @(
    'apps/Konclave.LocalDaemon/src/activity.rs'
    'apps/Konclave.LocalDaemon/src/profile_runtime.rs'
    'apps/Konclave.LocalDaemon/src/profile_supervisor.rs'
    'apps/Konclave.LocalDaemon/src/local_service.rs'
    'apps/Konclave.LocalDaemon/src/local_failure_diagnostics.rs'
    'apps/Konclave.LocalDaemon/src/session_request_read.rs'
    'apps/Konclave.LocalDaemon/src/persistence.rs'
    'apps/Konclave.LocalDaemon/src/test_support.rs'
)) {
    if (-not (Get-ComponentValidationDecision `
        -Contract 'profile-lifecycle' `
        -EventName pull_request `
        -ChangedFiles @($path))) {
        throw "Profile lifecycle boundary is not selected: $path"
    }
}

foreach ($contract in $expectedContracts) {
    foreach ($toolchainPath in @(
        '.github/actions/setup-rust/action.yml'
        'distribution/release-artifacts.json'
    )) {
        $selected = Get-ComponentValidationDecision `
            -Contract $contract `
            -EventName pull_request `
            -ChangedFiles @($toolchainPath)
        $expected = $contract -cne 'external-recipes' -and
            $contract -cne 'installer-lifecycle'
        if ($toolchainPath -ceq 'distribution/release-artifacts.json') {
            $expected = $true
        }
        if ($selected -ne $expected) {
            throw "Release toolchain ownership is incorrect for '$contract': $toolchainPath"
        }
    }
    $workflowSelected = Get-ComponentValidationDecision `
        -Contract $contract `
        -EventName pull_request `
        -ChangedFiles @(".github/workflows/$($workflowByContract[$contract])")
    $cargoSelected = Get-ComponentValidationDecision `
        -Contract $contract `
        -EventName pull_request `
        -ChangedFiles @('Cargo.lock')
    $dispatchSelected = Get-ComponentValidationDecision `
        -Contract $contract `
        -EventName workflow_dispatch
    $conservativeSelected = Get-ComponentValidationDecision `
        -Contract $contract `
        -EventName pull_request `
        -ChangedFiles @('docs/development/ci.md') `
        -Conservative
    if (
        -not $workflowSelected -or
        -not $dispatchSelected -or
        -not $conservativeSelected
    ) {
        throw "Fail-closed selection is incomplete for '$contract'."
    }
    if (
        ($contract -cin @('installer-lifecycle', 'external-recipes') -and $cargoSelected) -or
        ($contract -cnotin @('installer-lifecycle', 'external-recipes') -and -not $cargoSelected)
    ) {
        throw "Cargo ownership is incorrect for '$contract'."
    }
}

$boundedSelected = Get-ComponentValidationDecision `
    -Contract 'generic-client' `
    -EventName pull_request `
    -ChangedFiles @(
        1..3000 | ForEach-Object { "docs/file-$_.md" }
    )
if (-not $boundedSelected) {
    throw 'The 3,000-file boundary did not select component validation.'
}

Write-Output 'Component validation scope contract passed.'
