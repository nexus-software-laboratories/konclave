import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

import { zipSync } from 'fflate';

import {
  MarketplaceContractError,
  claudeMarketplaceOutputPaths,
  marketplaceOutputPaths,
} from './marketplace-contract.mjs';
import { materializeMarketplace as materializeMarketplaceWithSource } from './materialize-marketplace.mjs';
import {
  agentPluginExtensionEntryPath,
  agentPluginExtensionPackagePath,
} from './package-contract.mjs';

const version = '0.1.2';
const sourceCommit = 'a'.repeat(40);
const root = mkdtempSync(join(tmpdir(), 'konclave-marketplace-'));

function jsonBytes(value) {
  return Buffer.from(`${JSON.stringify(value, null, 2)}\n`);
}

function claudeEntries() {
  return {
    '.claude-plugin/plugin.json': jsonBytes({ name: 'konclave', version }),
    'server/claude-code.mjs': Buffer.from('export {};\n'),
    'skills/konclave/SKILL.md': Buffer.from('---\nname: konclave\n---\n'),
  };
}

function writeRelease(
  releaseRoot,
  mutateArchive = null,
  mutateManifest = null,
  flavor = 'copilot',
) {
  mkdirSync(releaseRoot, { recursive: true });
  const artifactId = flavor === 'claude' ? 'konclave-claude-plugin' : 'konclave-agent-plugin';
  const copilotEntries = {
    'plugin.json': jsonBytes({
      $schema: 'https://agent-plugins.org/schemas/1.0.0/plugin.schema.json',
      name: 'konclave',
      version,
    }),
    [agentPluginExtensionPackagePath]: jsonBytes({
      name: 'konclave',
      version,
      type: 'module',
      main: 'extension.mjs',
    }),
    [agentPluginExtensionEntryPath]: Buffer.from('export default {};\n'),
  };
  const entries = flavor === 'claude' ? claudeEntries() : copilotEntries;
  mutateArchive?.(entries);
  const archive = Buffer.from(zipSync(entries, { level: 9 }));
  const fileName =
    flavor === 'claude' ? `konclave-claude-${version}.zip` : `konclave-${version}.zip`;
  writeFileSync(join(releaseRoot, fileName), archive);
  const digest = createHash('sha256').update(archive).digest('hex');
  writeFileSync(join(releaseRoot, 'SHA256SUMS'), `${digest}  ${fileName}\n`);
  writeFileSync(
    join(releaseRoot, `${fileName}.intoto.jsonl`),
    `${JSON.stringify({
      _type: 'https://in-toto.io/Statement/v1',
      subject: [
        {
          name: fileName,
          digest: {
            sha256: digest,
          },
        },
      ],
      predicateType: 'https://slsa.dev/provenance/v1',
      predicate: {
        buildDefinition: {
          buildType:
            `https://github.com/nexus-software-laboratories/konclave/blob/${sourceCommit}` +
            '/.github/workflows/package-validation.yml',
          externalParameters: {
            artifactId,
            buildKind: 'plugin',
            target: 'portable',
            version,
          },
          resolvedDependencies: [
            {
              uri: 'git+https://github.com/nexus-software-laboratories/konclave@' + sourceCommit,
              digest: {
                gitCommit: sourceCommit,
              },
            },
          ],
        },
        runDetails: {
          builder: {
            id: 'https://github.com/nexus-software-laboratories/konclave/actions/workflows/package-validation.yml',
          },
        },
      },
    })}\n`,
  );
  const manifest = {
    release: {
      version,
    },
    artifacts: [
      {
        id: artifactId,
        kind: 'plugin',
        fileName,
      },
    ],
  };
  mutateManifest?.(manifest);
  writeFileSync(join(releaseRoot, 'RELEASE.json'), jsonBytes(manifest));
}

function expectFailure(name, action, expectedCode) {
  assert.throws(
    action,
    (error) =>
      error instanceof MarketplaceContractError &&
      error.code === expectedCode &&
      error.message.length > 0,
    name,
  );
}

function materializeMarketplace(options) {
  return materializeMarketplaceWithSource({
    expectedSourceCommit: sourceCommit,
    ...options,
  });
}

try {
  const releaseRoot = join(root, 'release');
  const outputRoot = join(root, 'output');
  writeRelease(releaseRoot);
  const plan = materializeMarketplace({
    releaseDirectory: releaseRoot,
    outputRoot,
  });
  assert.equal(plan.sourceCommit, sourceCommit);
  assert.deepEqual(
    plan.files.map((file) => file.path),
    marketplaceOutputPaths,
  );
  materializeMarketplace({
    releaseDirectory: releaseRoot,
    outputRoot,
    checkOnly: true,
  });
  for (const file of plan.files) {
    assert.ok(readFileSync(join(outputRoot, ...file.path.split('/'))).equals(file.bytes));
  }

  const pluginPath = join(outputRoot, 'plugins', 'konclave', 'plugin.json');
  writeFileSync(pluginPath, '{}\n');
  expectFailure(
    'changed tracked bytes',
    () =>
      materializeMarketplace({
        releaseDirectory: releaseRoot,
        outputRoot,
        checkOnly: true,
      }),
    'marketplace_bytes_mismatch',
  );
  materializeMarketplace({
    releaseDirectory: releaseRoot,
    outputRoot,
  });

  const unexpectedPath = join(outputRoot, 'plugins', 'konclave', 'src.ts');
  writeFileSync(unexpectedPath, 'export {};\n');
  expectFailure(
    'unexpected output file',
    () =>
      materializeMarketplace({
        releaseDirectory: releaseRoot,
        outputRoot,
      }),
    'marketplace_tree_invalid',
  );
  rmSync(unexpectedPath);

  if (process.platform !== 'win32') {
    const linkPath = join(outputRoot, 'plugins', 'konclave', 'linked');
    symlinkSync(pluginPath, linkPath);
    expectFailure(
      'symbolic link output',
      () =>
        materializeMarketplace({
          releaseDirectory: releaseRoot,
          outputRoot,
          checkOnly: true,
        }),
      'marketplace_tree_invalid',
    );
    rmSync(linkPath);
  }

  const badChecksumRoot = join(root, 'bad-checksum');
  writeRelease(badChecksumRoot);
  writeFileSync(
    join(badChecksumRoot, 'SHA256SUMS'),
    `${'0'.repeat(64)}  konclave-${version}.zip\n`,
  );
  expectFailure(
    'checksum mismatch',
    () =>
      materializeMarketplace({
        releaseDirectory: badChecksumRoot,
        outputRoot: join(root, 'bad-checksum-output'),
      }),
    'release_checksum_mismatch',
  );

  const badManifestRoot = join(root, 'bad-manifest');
  writeRelease(badManifestRoot, null, (manifest) => {
    manifest.artifacts[0].fileName = 'other.zip';
  });
  expectFailure(
    'release artifact mismatch',
    () =>
      materializeMarketplace({
        releaseDirectory: badManifestRoot,
        outputRoot: join(root, 'bad-manifest-output'),
      }),
    'release_contract_invalid',
  );

  const missingChecksumRoot = join(root, 'missing-checksum');
  writeRelease(missingChecksumRoot);
  rmSync(join(missingChecksumRoot, 'SHA256SUMS'));
  expectFailure(
    'missing checksum manifest',
    () =>
      materializeMarketplace({
        releaseDirectory: missingChecksumRoot,
        outputRoot: join(root, 'missing-checksum-output'),
      }),
    'release_contract_invalid',
  );

  const invalidArchiveRoot = join(root, 'invalid-archive');
  writeRelease(invalidArchiveRoot);
  const invalidArchive = Buffer.from('not a zip');
  const invalidArchiveName = `konclave-${version}.zip`;
  const invalidArchiveDigest = createHash('sha256').update(invalidArchive).digest('hex');
  writeFileSync(join(invalidArchiveRoot, invalidArchiveName), invalidArchive);
  writeFileSync(
    join(invalidArchiveRoot, 'SHA256SUMS'),
    `${invalidArchiveDigest}  ${invalidArchiveName}\n`,
  );
  const invalidArchiveProvenancePath = join(
    invalidArchiveRoot,
    `${invalidArchiveName}.intoto.jsonl`,
  );
  const invalidArchiveProvenance = JSON.parse(readFileSync(invalidArchiveProvenancePath, 'utf8'));
  invalidArchiveProvenance.subject[0].digest.sha256 = invalidArchiveDigest;
  writeFileSync(invalidArchiveProvenancePath, `${JSON.stringify(invalidArchiveProvenance)}\n`);
  expectFailure(
    'invalid release archive',
    () =>
      materializeMarketplace({
        releaseDirectory: invalidArchiveRoot,
        outputRoot: join(root, 'invalid-archive-output'),
      }),
    'release_archive_invalid',
  );

  const invalidProvenanceRoot = join(root, 'invalid-provenance');
  writeRelease(invalidProvenanceRoot);
  writeFileSync(join(invalidProvenanceRoot, `konclave-${version}.zip.intoto.jsonl`), '{}\n');
  expectFailure(
    'invalid release provenance',
    () =>
      materializeMarketplace({
        releaseDirectory: invalidProvenanceRoot,
        outputRoot: join(root, 'invalid-provenance-output'),
      }),
    'release_provenance_invalid',
  );

  const oversizedArchiveRoot = join(root, 'oversized-archive');
  writeRelease(oversizedArchiveRoot, (entries) => {
    entries[agentPluginExtensionEntryPath] = Buffer.alloc(1024 * 1024 + 1, 1);
  });
  expectFailure(
    'oversized archive entry',
    () =>
      materializeMarketplace({
        releaseDirectory: oversizedArchiveRoot,
        outputRoot: join(root, 'oversized-output'),
      }),
    'archive_layout_mismatch',
  );

  const unsafeArchiveRoot = join(root, 'unsafe-archive');
  writeRelease(unsafeArchiveRoot, (entries) => {
    entries['../plugin.json'] = entries['plugin.json'];
  });
  expectFailure(
    'unsafe archive entry',
    () =>
      materializeMarketplace({
        releaseDirectory: unsafeArchiveRoot,
        outputRoot: join(root, 'unsafe-output'),
      }),
    'archive_layout_mismatch',
  );

  expectFailure(
    'source commit mismatch',
    () =>
      materializeMarketplaceWithSource({
        releaseDirectory: releaseRoot,
        outputRoot: join(root, 'source-mismatch-output'),
        expectedSourceCommit: 'b'.repeat(40),
      }),
    'release_source_mismatch',
  );

  const claudeReleaseRoot = join(root, 'claude-release');
  writeRelease(claudeReleaseRoot, null, null, 'claude');
  const claudePlan = materializeMarketplace({
    releaseDirectory: claudeReleaseRoot,
    outputRoot,
    marketplace: 'claude',
  });
  assert.deepEqual(
    claudePlan.files.map((file) => file.path),
    claudeMarketplaceOutputPaths,
  );
  const claudeCatalog = JSON.parse(
    readFileSync(join(outputRoot, '.claude-plugin', 'marketplace.json'), 'utf8'),
  );
  assert.equal(claudeCatalog.plugins[0].source, './plugins/konclave-claude');
  assert.equal(claudeCatalog.plugins[0].version, version);
  materializeMarketplace({
    releaseDirectory: claudeReleaseRoot,
    outputRoot,
    marketplace: 'claude',
    checkOnly: true,
  });
  materializeMarketplace({ releaseDirectory: releaseRoot, outputRoot, checkOnly: true });

  expectFailure(
    'Claude Code materializer reading a Copilot-only release',
    () =>
      materializeMarketplace({
        releaseDirectory: releaseRoot,
        outputRoot: join(root, 'claude-wrong-release'),
        marketplace: 'claude',
      }),
    'release_contract_invalid',
  );
  writeFileSync(join(outputRoot, 'plugins', 'konclave-claude', 'extra.txt'), 'x');
  expectFailure(
    'extra file in the Claude Code tree',
    () =>
      materializeMarketplace({
        releaseDirectory: claudeReleaseRoot,
        outputRoot,
        marketplace: 'claude',
        checkOnly: true,
      }),
    'marketplace_tree_invalid',
  );
  const claudeStaleRoot = join(root, 'claude-stale');
  writeRelease(
    claudeStaleRoot,
    (entries) => {
      entries['.claude-plugin/plugin.json'] = jsonBytes({ name: 'konclave', version: '9.9.9' });
    },
    null,
    'claude',
  );
  expectFailure(
    'stale Claude Code plugin manifest',
    () =>
      materializeMarketplace({
        releaseDirectory: claudeStaleRoot,
        outputRoot: join(root, 'claude-stale-output'),
        marketplace: 'claude',
      }),
    'plugin_manifest_mismatch',
  );
  expectFailure(
    'unknown marketplace',
    () =>
      materializeMarketplace({
        releaseDirectory: releaseRoot,
        outputRoot: join(root, 'unknown-output'),
        marketplace: 'other',
      }),
    'argument_invalid',
  );
} finally {
  rmSync(root, { recursive: true, force: true });
}

console.log('Marketplace materializer boundary tests passed.');
