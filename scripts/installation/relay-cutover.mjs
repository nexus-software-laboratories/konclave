import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { backup, DatabaseSync } from 'node:sqlite';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';

const [phase, installation, data, source, destination, count, schema] = process.argv.slice(2);
const profileCount = Number(count);
let stage = 'setup';

function check(condition) {
  if (!condition) throw new Error('cutover assertion failed');
}

function principals(directory) {
  const db = new DatabaseSync(join(directory, 'relay.sqlite'), { readOnly: true });
  try {
    const rows = db
      .prepare(
        'SELECT hex(principal_id) AS id FROM relay_dynamic_principal WHERE status = 1 ORDER BY id',
      )
      .all();
    check(rows.length === profileCount);
    return rows.map((row) => row.id);
  } finally {
    db.close();
  }
}

function retainedGrant(directory, profile) {
  const db = new DatabaseSync(join(directory, 'service', 'konclave-local-authorization.sqlite3'), {
    readOnly: true,
  });
  try {
    const rows = db
      .prepare(`
        SELECT hex(grant_id) AS grant_id, hex(issuer_key_id) AS issuer_key_id,
          issuer_key_version, hex(session_public_key) AS session_public_key,
          hex(issuer_client_instance) AS issuer_client_instance,
          hex(issuance_request_id) AS issuance_request_id,
          harness, evidence_bits, policy_version, issued_at_unix_milliseconds,
          expires_at_unix_milliseconds, capabilities
        FROM authorization_grant
        WHERE profile_id = ? AND state = 1 AND expires_at_unix_milliseconds > ?
      `)
      .all(profile, Date.now());
    check(rows.length === 1);
    return rows[0];
  } finally {
    db.close();
  }
}

function provisionRoutes() {
  // Only the test relay's opaque data is transferred. Its independent enrollment
  // records must survive abort and exact registration retry unchanged.
  const db = new DatabaseSync(join(destination, 'relay.sqlite'));
  try {
    db.prepare('ATTACH DATABASE ? AS origin').run(join(source, 'relay.sqlite'));
    db.exec('BEGIN');
    check(db.prepare('SELECT count(*) AS n FROM main.relay_route').get().n === 0);
    db.exec(`
      INSERT INTO main.relay_route SELECT * FROM origin.relay_route;
      INSERT INTO main.relay_envelope SELECT * FROM origin.relay_envelope;
      INSERT INTO main.relay_acknowledgment SELECT * FROM origin.relay_acknowledgment;
      COMMIT;
    `);
  } finally {
    db.close();
  }
}

async function pair(alice, bob, expectedDevice) {
  const { conversation_id } = await alice.request('create_conversation', {});
  const { invitation, routing_id, issuer_public_key, peer_bindings } = await alice.request(
    'create_invitation',
    {
      conversation_id,
      expected_device_id: expectedDevice,
      role: 'member',
    },
  );
  const { join_proof } = await bob.request('create_join_proof', {
    invitation,
    routing_id,
    issuer_public_key,
    peer_bindings,
  });
  const { welcome, cursor } = await alice.request('add_member', { conversation_id, join_proof });
  await bob.request('accept_welcome', { conversation_id, welcome, cursor });
  await alice.request('sync_messages', { conversation_id });
}

async function exercise() {
  check(process.env.RUNNER_ENVIRONMENT === 'github-hosted' && process.platform === 'win32');
  check(Number.isInteger(profileCount) && profileCount > 16 && profileCount <= 64);
  if (phase === 'provision-routes') {
    stage = 'principals';
    check(JSON.stringify(principals(source)) === JSON.stringify(principals(destination)));
    stage = 'routes';
    provisionRoutes();
    return 'provisioned';
  }
  if (phase === 'prepare-authorization-guard') {
    stage = 'authorization';
    const schema = Number(source);
    check(schema === 2 || schema === 3);
    const original = new DatabaseSync(
      join(data, 'service', 'konclave-local-authorization.sqlite3'),
      { readOnly: true },
    );
    try {
      await backup(original, destination);
    } finally {
      original.close();
    }
    const copy = new DatabaseSync(destination);
    try {
      const meta = copy
        .prepare(
          'SELECT schema_version, installation_fingerprint FROM authorization_store_meta WHERE singleton_id = 1',
        )
        .get();
      check(meta.schema_version === 2 && meta.installation_fingerprint.length === 32);
      const fingerprint = Buffer.from(meta.installation_fingerprint);
      fingerprint[0] ^= 0xff;
      check(
        copy
          .prepare(
            'UPDATE authorization_store_meta SET schema_version = ?, installation_fingerprint = ? WHERE singleton_id = 1',
          )
          .run(schema, fingerprint).changes === 1,
      );
    } finally {
      copy.close();
    }
    return 'prepared';
  }
  check(['prepare', 'restored', 'destination', 'prepare-upgrade', 'finish-upgrade'].includes(phase));
  const preparing = phase === 'prepare' || phase === 'prepare-upgrade';
  const finishing = phase === 'destination' || phase === 'finish-upgrade';
  const moduleDir = join(installation, 'share', 'konclave', 'client');
  const { connectInstalledService } = await import(pathToFileURL(join(moduleDir, 'client.mjs')));
  const environment = {
    KONCLAVE_SERVICE_CONFIG_FILE: join(data, 'service', 'konclave.service.json'),
  };
  const clients = [];
  const devices = [];
  try {
    stage = 'profiles';
    for (let i = 0; i < profileCount; i++) {
      // Initial enrollment is not a migration and has its own 16-per-second limit.
      if (preparing && i > 0 && i % 16 === 0) await delay(1000);
      const profile = `session-${i.toString(16).padStart(24, '0')}`;
      const client = await connectInstalledService(environment, moduleDir, profile);
      clients.push(client);
      const { device_id } = await client.request('get_identity', {});
      check(/^[a-f0-9]{64}$/.test(device_id));
      devices.push(device_id);
      if (phase === 'prepare-upgrade' || phase === 'finish-upgrade') {
        const expected = Number(schema);
        check(Number.isSafeInteger(expected) && expected > 0);
        const db = new DatabaseSync(join(data, 'profiles', profile, 'profile.sqlite'), {
          readOnly: true,
        });
        try {
          check(db.prepare('PRAGMA user_version').get().user_version === expected);
        } finally {
          db.close();
        }
      }
    }
    check(new Set(devices).size === profileCount);
    let grant = null;
    if (phase === 'prepare-upgrade' || phase === 'finish-upgrade') {
      stage = 'authorization';
      const retainedProfile = 'session-000000000000000000000002';
      await clients[2].retire();
      clients[2] = null;
      grant = retainedGrant(data, retainedProfile);
      let denied = false;
      try {
        const suspended = await connectInstalledService(
          environment,
          moduleDir,
          'session-ffffffffffffffffffffffff',
        );
        await suspended.retire();
      } catch (error) {
        denied = error?.code === 'profile_suspended';
      }
      check(denied);
    }
    const [alice, bob] = clients;
    stage = 'conversation';
    if (preparing) await pair(alice, bob, devices[1]);
    const { conversation_ids } = await alice.request('list_conversations', {});
    check(conversation_ids.length === 1);
    const [conversation_id] = conversation_ids;
    const messages = ['before relay cutover', 'after relay cutover'];
    const verifyPendingDelivery = async () => {
      stage = 'pending-delivery';
      const delivery = await bob.request('get_message_delivery_status', {
        conversation_id,
        message_id: '01'.repeat(16),
      });
      check(delivery.message_status === 'awaiting_harness_delivery');
    };
    if (phase === 'finish-upgrade') await verifyPendingDelivery();
    if (phase !== 'restored') {
      stage = 'send';
      if (phase === 'finish-upgrade') {
        await alice.request('send_message', {
          conversation_id,
          message_id: '01'.repeat(16),
          text: messages[0],
        });
      }
      const index = preparing ? 0 : 1;
      await alice.request('send_message', {
        conversation_id,
        message_id: `0${index + 1}`.repeat(16),
        text: messages[index],
      });
    }
    stage = 'history';
    for (const client of [alice, bob]) {
      await client.request('sync_messages', { conversation_id });
      const history = await client.request('read_messages', { conversation_id, limit: 10 });
      check(history.messages.length === (finishing ? 2 : 1));
      for (const [index, text] of messages.slice(0, history.messages.length).entries()) {
        check(
          history.messages.filter(
            (message) =>
              message.text === text &&
              message.sender_device_id === devices[0] &&
              message.message_id === `0${index + 1}`.repeat(16),
          ).length === 1,
        );
      }
    }
    if (phase === 'prepare-upgrade') await verifyPendingDelivery();
    stage = 'principals';
    return JSON.stringify([
      devices,
      conversation_id,
      principals(phase === 'destination' ? destination : source),
      grant,
    ]);
  } finally {
    await Promise.all(clients.filter(Boolean).map((client) => client.retire()));
  }
}

try {
  const evidence = await exercise();
  process.stdout.write(createHash('sha256').update(evidence).digest('hex'));
} catch {
  process.stderr.write(`cutover-failed:${stage}\n`);
  process.exitCode = 1;
}
