/**
 * The finite operation surface this client may invoke.
 *
 * The table is closed and shared with the service: an operation the service does not
 * implement is refused by name rather than routed somewhere. Agent tools, slash
 * commands, and automatic delivery all address these same operations, so there is one
 * behaviour per operation rather than one per surface.
 */

/** Operations that back the agent tool surface, named exactly as the tools are. */
export const toolOperations = [
  'set_active_conversation',
  'set_auto_delivery',
  'delivery_status',
  'get_identity',
  'create_pairing_capability',
  'create_pairing_rendezvous',
  'create_short_code_pairing',
  'claim_short_code_pairing',
  'get_short_code_pairing_status',
  'sync_short_code_pairing',
  'cancel_short_code_pairing',
  'redeem_pairing_capability',
  'redeem_pairing_rendezvous',
  'get_pairing_status',
  'authorize_pairing_joiner',
  'authorize_pairing_inviter',
  'sync_pairing',
  'cancel_pairing',
  'create_conversation',
  'create_request_service_channel',
  'list_conversations',
  'list_request_service_channels',
  'read_request_service_inbox',
  'create_invitation',
  'create_join_proof',
  'send_message',
  'send_directed_request',
  'propose_collaboration_policy',
  'propose_collaboration_policy_source',
  'resume_collaboration_policy_proposal',
  'get_collaboration_policy_status',
  'inspect_collaboration_policy_proposal',
  'accept_collaboration_policy',
  'reject_collaboration_policy',
  'revoke_collaboration_policy',
  'add_member',
  'accept_welcome',
  'remove_member',
  'change_member_role',
  'read_messages',
  'sync_messages',
  'watch_messages',
] as const;

export type ToolOperation = (typeof toolOperations)[number];

/** Operations that carry automatic delivery, which no agent tool exposes. */
export const deliveryOperations = {
  claim: 'delivery.claim',
  acknowledge: 'delivery.acknowledge',
  release: 'delivery.release',
  heartbeat: 'delivery.heartbeat',
} as const;

/** Paved Copilot policy decisions that remain outside the agent tool surface. */
export const collaborationOperations = {
  authorizeTurn: 'collaboration.turn.authorize',
  completeTurn: 'collaboration.turn.complete',
  evaluateAction: 'collaboration.action.evaluate',
} as const;

/** Operations that report bounded service state for deterministic commands. */
export const serviceOperations = {
  status: 'service.status',
  messageDeliveryStatus: 'get_message_delivery_status',
} as const;

/** Human-entered deterministic commands intentionally absent from the agent tool surface. */
export const verificationOperations = {
  confirmShortCodePairing: 'confirm_short_code_pairing',
} as const;

/** Local address-book and repeat-pairing commands intentionally absent from agent tools. */
export const trustedDeviceOperations = {
  list: 'list_trusted_devices',
  setAlias: 'set_trusted_device_alias',
  startRepeatPairing: 'start_repeat_pairing',
  getRepeatPairingStatus: 'get_repeat_pairing_status',
  syncRepeatPairing: 'sync_repeat_pairing',
  cancelRepeatPairing: 'cancel_repeat_pairing',
} as const;

/** Operator wake-mode commands, absent from agent tools so peer content cannot widen wakes. */
export const wakeOperations = {
  get: 'get_conversation_wake',
  set: 'set_conversation_wake',
} as const;

/**
 * Same-installation session discovery. Every operation runs under this session's own
 * grant; none is an agent tool, so peer content cannot connect or accept on its own.
 */
export const discoveryOperations = {
  register: 'discovery.register',
  unregister: 'discovery.unregister',
  state: 'discovery.state',
  list: 'discovery.list',
  connect: 'discovery.connect',
  offers: 'discovery.offers',
  accept: 'discovery.accept',
  decline: 'discovery.decline',
} as const;

export const allOperations: readonly string[] = [
  ...toolOperations,
  ...Object.values(deliveryOperations),
  ...Object.values(collaborationOperations),
  ...Object.values(serviceOperations),
  ...Object.values(verificationOperations),
  ...Object.values(trustedDeviceOperations),
  ...Object.values(wakeOperations),
  ...Object.values(discoveryOperations),
];

export function isKnownOperation(name: string): boolean {
  return allOperations.includes(name);
}

/** One claimed delivery record, as the service reports it. */
export interface DeliveryEventRecord {
  readonly notificationId: string;
  readonly leaseGeneration: number;
  readonly sequence: number;
  readonly conversation: string;
  readonly sender: string;
  readonly relayCursor: number;
  readonly payload:
    | { readonly kind: 'application_text'; readonly messageId: string; readonly text: string }
    | {
        readonly kind: 'directed_request';
        readonly messageId: string;
        readonly targetDeviceId: string;
        readonly text: string;
      }
    | { readonly kind: 'member_added'; readonly device: string; readonly role: string }
    | { readonly kind: 'member_removed'; readonly device: string }
    | { readonly kind: 'member_role_changed'; readonly device: string; readonly role: string }
    | { readonly kind: 'local_access_removed'; readonly device: string };
}

export interface DeliveryWaitResult {
  readonly events: readonly DeliveryEventRecord[];
}

export interface ServiceStatusResult {
  readonly profile: string;
  readonly deviceId: string;
  readonly relayConfigured: boolean;
  readonly watchedConversations: number;
  readonly pendingEvents: number;
  readonly claimedEvents: number;
  readonly deliveryDegraded: boolean;
  readonly authorizationPolicy: string;
  readonly authorizationProvider: string;
  readonly authorizationEvidence: readonly string[];
  readonly authorizationGeneration: number;
  readonly authorizationPolicyVersion: number;
  readonly grantExpiresAtUnixMilliseconds: number;
  readonly grantCapabilities: number;
  readonly activeGrants: number;
  readonly activeGrantsForIssuer: number;
  readonly activeGrantsForProfile: number;
  readonly grantLimit: number;
  readonly grantLimitPerIssuer: number;
  readonly grantLimitPerProfile: number;
}
