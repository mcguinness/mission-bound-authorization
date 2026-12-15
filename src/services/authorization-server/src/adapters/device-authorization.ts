/**
 * @spec device-authorization (#1202): the reference AS side of Mission Device
 * Authorization, built on oidc-provider 9.10.0's RFC 8628 device flow
 * (`features.deviceFlow`): its device authorization endpoint, client
 * authentication, `user_code` entry and confirmation, interaction hand-off and
 * `device_code` grant. Opt-in behind the `device-authorization` capability
 * (D412). This module holds the pieces that do not need the provider's
 * closures: the request intake, the session helpers and the inert pages.
 *
 * Library facts this relies on (oidc-provider 9.10.0):
 *
 * - The device authorization endpoint refuses any `authorization_details`
 *   (lib/actions/authorization/unsupported_rar.js), before the `extraParams`
 *   validators run (lib/actions/authorization/index.js, `unsupportedRar`
 *   before `checkExtraParams`). The intake below lifts the proposal off the
 *   form before the provider parses it, and the `mission_intent` validator
 *   restores it, so the device code stores the whole submission.
 * - The provider's body parser accepts an already-read form body from
 *   `ctx.request.body` (lib/shared/selective_body.js, its fallback for a
 *   request stream that is no longer readable).
 * - Its `device_code` grant checks the client (lib/actions/grants/
 *   device_code.js L56), then expiry (L67), then whether the code is still
 *   pending, which it is until its `accountId` or `error` is set (L71), then
 *   consumption (L75), and mints from the code's `grantId`.
 */

import { AsyncLocalStorage } from "node:async_hooks";
import type { IncomingMessage } from "node:http";
import { parse as parseForm } from "node:querystring";
import { type Adapter, type AdapterPayload, errors, type KoaContextWithOIDC, type Provider } from "oidc-provider";

/** The RFC 8628 grant type. */
export const DEVICE_CODE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code";

/**
 * The `gty` oidc-provider records on the access token its `device_code` grant
 * mints (lib/actions/grants/device_code.js 9.10.0, `export const gty`). A
 * refresh of that lineage carries `device_code refresh_token`.
 */
export const DEVICE_CODE_GTY = "device_code";

/** oidc-provider 9.10.0's default device authorization route. */
export const DEVICE_AUTHORIZATION_PATH = "/device/auth";

/** The `user_code` template (RFC 8628 Section 6.1: 8 base-20 characters). */
export const DEVICE_USER_CODE_MASK = "****-****";

/** The form body bound the provider itself applies (lib/shared/selective_body.js). */
const MAX_FORM_BYTES = 56 * 1024;

/**
 * The provider's router is neither case-sensitive nor strict about a trailing
 * slash, so the intake recognizes the route the way the router does.
 */
function isDeviceAuthorizationPath(path: string): boolean {
  return path.replace(/\/+$/, "").toLowerCase() === DEVICE_AUTHORIZATION_PATH;
}

/** What the intake lifted off one device authorization request. */
export interface DeviceIntake {
  /** The submitted `authorization_details` proposal, when one was sent. */
  proposal?: string;
}

const intakes = new WeakMap<IncomingMessage, DeviceIntake>();

/**
 * @spec device-authorization#request: the intake for a device authorization
 * request carrying `mission_intent`, run before oidc-provider parses it:
 *
 * - a request that also carries `request` or `request_uri` is refused
 *   `invalid_request` and no code is issued (the provider would otherwise
 *   answer `request_not_supported` or `request_uri_not_supported`);
 * - a repeated `authorization_details` is refused `invalid_request`;
 * - the proposal is lifted off the form for the `mission_intent` validator to
 *   restore after client authentication ({@link takeDeviceIntake}).
 *
 * A request without `mission_intent` passes through unchanged; the validator
 * refuses it, so this endpoint never yields an ordinary device grant.
 */
export async function deviceAuthorizationIntake(ctx: KoaContextWithOIDC, next: () => Promise<void>): Promise<void> {
  if (ctx.method !== "POST" || !isDeviceAuthorizationPath(ctx.path) || !ctx.is("application/x-www-form-urlencoded")) {
    return next();
  }
  const raw = await readForm(ctx.req);
  if (raw === undefined) {
    refuse(ctx, "the request body is too large");
    return;
  }
  const form = parseForm(raw);
  if (form.mission_intent !== undefined) {
    if (form.request !== undefined || form.request_uri !== undefined) {
      refuse(ctx, "mission_intent travels only as a form parameter, never with request or request_uri");
      return;
    }
    const proposal = form.authorization_details;
    if (Array.isArray(proposal)) {
      refuse(ctx, "authorization_details must not be repeated");
      return;
    }
    delete form.authorization_details;
    intakes.set(ctx.req, proposal ? { proposal } : {});
  }
  (ctx.request as unknown as { body?: unknown }).body = form;
  await next();
}

/**
 * The intake of this device authorization request, removed once read.
 * Undefined when the intake never saw the request: the caller refuses then,
 * so a route variant the intake did not recognize fails closed.
 */
export function takeDeviceIntake(req: IncomingMessage): DeviceIntake | undefined {
  const intake = intakes.get(req);
  intakes.delete(req);
  return intake;
}

function refuse(ctx: KoaContextWithOIDC, description: string): void {
  ctx.status = 400;
  ctx.set("cache-control", "no-store");
  ctx.body = { error: "invalid_request", error_description: description };
}

const FORM_UTF8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** Requests whose form body is not UTF-8, so {@link readForm} replaced bytes with U+FFFD. */
const formsNotUtf8 = new WeakSet<IncomingMessage>();

/**
 * @spec intent#intent-hash: whether {@link readForm} found this request's
 * form body not UTF-8 and read it with U+FFFD in place of those bytes.
 */
export function formBodyNotUtf8(req: IncomingMessage): boolean {
  return formsNotUtf8.has(req);
}

/** The request's form body, or undefined when it exceeds the provider's own bound. */
export async function readForm(req: IncomingMessage): Promise<string | undefined> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const buf = typeof chunk === "string" ? Buffer.from(chunk) : (chunk as Buffer);
    size += buf.length;
    if (size > MAX_FORM_BYTES) return undefined;
    chunks.push(buf);
  }
  const bytes = Buffer.concat(chunks);
  try {
    return FORM_UTF8.decode(bytes);
  } catch {
    formsNotUtf8.add(req);
    return bytes.toString("utf8");
  }
}

/** The device code state a decision and a redemption read. */
export type DeviceSession = InstanceType<Provider["DeviceCode"]>;

/** The device code an interaction names, whatever its state. */
export async function loadDeviceSession(provider: Provider, jti: string): Promise<DeviceSession | undefined> {
  return provider.DeviceCode.find(jti, { ignoreExpiration: true });
}

/**
 * @spec device-authorization#approval: whether the session is still
 * pending. It exists, its `device_code` lifetime has not elapsed, and no
 * decision, abort or redemption has ended it.
 */
export function devicePending(code: DeviceSession | undefined): code is DeviceSession {
  return code !== undefined && !code.isExpired && !code.error && !code.accountId && !code.consumed;
}

/**
 * Sessions whose decision is committing. A decision claims its session in
 * the same synchronous step as the record commit, so two decisions over one
 * session (two tabs on one interaction) never both commit. In-process, like
 * the provider's memory adapter.
 */
const committing = new Set<string>();

/** Claim `jti` for a committing decision; false when one already holds it. */
export function claimDeviceDecision(jti: string): boolean {
  if (committing.has(jti)) return false;
  committing.add(jti);
  return true;
}

export function releaseDeviceDecision(jti: string): void {
  committing.delete(jti);
}

/** A `user_code` in the form the provider stores it: upper case, word characters only (oidc-provider's normalization). */
export function normalizeUserCode(input: string): string {
  return input.replace(/[a-z]/g, (c) => c.toUpperCase()).replace(/\W/g, "");
}

/** The `error_description` the next poll of a session the AS ended carries. */
export const DEVICE_SESSION_ENDED = "the authorization server ended this device authorization session";

/**
 * What a cancellation decision did: `ended` the session, or why it did not.
 * `deciding` means the cancellation did not occur: a decision's commit holds
 * the session, and the caller retries; the operation does not wait.
 */
export type DeviceCancellation = "ended" | "not_pending" | "unknown" | "deciding";

/**
 * Sessions the AS's cancellation ended, by device code id (#1202, D1181).
 * Their denial is terminal across every writer of the device code:
 * oidc-provider's own code confirmation saves the code without the decision
 * claim, and a confirmation that loaded the code before the cancellation
 * would otherwise write a pending copy back over the denial. In-process, like
 * the decision claim; an entry lasts as long as its device code.
 */
const endedSessions = new Map<string, { description: string; expiresAtMs: number }>();

function keepDenial(id: string, payload: AdapterPayload): AdapterPayload {
  const ended = endedSessions.get(id);
  if (!ended) return payload;
  if (ended.expiresAtMs <= Date.now()) {
    endedSessions.delete(id);
    return payload;
  }
  return { ...payload, error: "access_denied", errorDescription: ended.description };
}

/** Codes a token request holds unconsumed until its response is decided. In-process, like the memory adapter. */
const redeeming = new Set<string>();

const redemptions = new AsyncLocalStorage<DeviceRedemption>();

/**
 * @spec device-authorization#issuance, mission-base#gating (#2095): one
 * device access token request's hold on the `device_code` it presents.
 * oidc-provider 9.10.0 consumes the code (lib/actions/grants/device_code.js
 * L80) after its client, expiry, pending and consumption checks (L56-78) and
 * before the save-time gate (L108). Inside {@link run}, that consumption is
 * provisional: the code is reserved against concurrent presentations, and
 * {@link settle} consumes it only when the response does not leave it
 * usable. A refusal at the gate that leaves the Mission continuing therefore
 * spends nothing, and the code keeps its original expiry; a suspension that
 * lands after the gate leaves its decision standing. A concurrent
 * presentation is refused `invalid_grant`, as a later one is.
 *
 * @spec mission-base#gating (#2095): an authorization code is held the same
 * way (lib/actions/grants/authorization_code.js 9.10.0 L89 consumes it before
 * the resource, authority and save-time checks), so a refusal that keeps it
 * usable spends nothing.
 */
export class DeviceRedemption {
  private held?: { id: string; consume: () => Promise<void> };

  /** Run the token request with this hold in scope. */
  run<T>(next: () => Promise<T>): Promise<T> {
    return redemptions.run(this, next);
  }

  /** The consumption oidc-provider requested, made provisional. */
  async hold(inner: Adapter, id: string, label = "device code"): Promise<void> {
    if (this.held || redeeming.has(id)) throw new errors.InvalidGrant(`${label} already in use`);
    redeeming.add(id);
    this.held = { id, consume: async () => inner.consume(id) };
    // A request that found the code before another consumed it.
    const current = await inner.find(id);
    if (!current || current.consumed) throw new errors.InvalidGrant(`${label} already consumed`);
  }

  /** Consume the held code, unless the response leaves it usable. */
  async settle(leavesUsable: boolean): Promise<void> {
    if (this.held && !leavesUsable) await this.held.consume();
  }

  /** Release the reservation, whatever the request's outcome. */
  release(): void {
    if (this.held) redeeming.delete(this.held.id);
  }
}

/**
 * @spec device-authorization#issuance (#2095, D1378 ruling 3): a code a token
 * request holds reads unconsumed to every other reader until that request
 * releases its hold, after its response is decided. A presentation that
 * arrives while a redemption is in flight is therefore concurrent: the hold
 * refuses it `invalid_grant`, and it is never taken for a replay of a
 * delivered success, which would revoke the lineage.
 */
function whileHeld(id: string, payload: AdapterPayload): AdapterPayload {
  if (!redeeming.has(id) || payload.consumed === undefined) return payload;
  const copy = { ...payload };
  delete copy.consumed;
  return copy;
}

/**
 * A single-use code's consumption: held by the token request in scope, where
 * there is one, and otherwise immediate.
 */
export function consumeOrHold(inner: Adapter, id: string, label: string): Promise<void> {
  const redemption = redemptions.getStore();
  return redemption ? redemption.hold(inner, id, label) : inner.consume(id);
}

/**
 * @spec device-authorization#outcomes (#1202, D1181): the device-code store,
 * every write and read of a session the AS ended keeping its denial, so no
 * later save, whatever copy it writes, makes the session pending again.
 * Inside a {@link DeviceRedemption}, consumption is held until the response,
 * and a held code reads unconsumed to every other request until then.
 */
export function terminalDeviceCodes(inner: Adapter): Adapter {
  return {
    upsert: (id, payload, expiresIn) => inner.upsert(id, keepDenial(id, payload), expiresIn),
    find: async (id) => {
      const stored = await inner.find(id);
      return stored ? whileHeld(id, keepDenial(id, stored)) : stored;
    },
    findByUserCode: async (userCode) => {
      const stored = await inner.findByUserCode(userCode);
      return stored && typeof stored.jti === "string" ? keepDenial(stored.jti, stored) : stored;
    },
    findByUid: (uid) => inner.findByUid(uid),
    consume: (id) => consumeOrHold(inner, id, "device code"),
    destroy: async (id) => {
      endedSessions.delete(id);
      await inner.destroy(id);
    },
    revokeByGrantId: (grantId) => inner.revokeByGrantId(grantId),
  };
}

/**
 * @spec device-authorization#outcomes (#1202, D1121): a trusted,
 * session-specific AS decision to end a pending device session for the
 * deployment's own reason, such as a fraud or operator signal or suspected
 * `user_code` guessing. It is an in-process operation for a trusted
 * integration, never an agent-callable API. The session ends `denied`, so the
 * next poll receives `access_denied`, and a decision reached afterwards
 * creates no Mission. A session no longer pending (approved, denied, expired
 * or redeemed) is left as it is; ending a Mission already created is the
 * Lifecycle endpoint's. A decision already committing holds the session: the
 * outcome is `deciding`, the cancellation did not occur, and the caller
 * retries. The denial is terminal across every writer of the device code
 * (`terminalDeviceCodes`).
 */
export async function cancelDeviceSession(
  provider: Provider,
  userCode: string,
  description: string = DEVICE_SESSION_ENDED,
): Promise<DeviceCancellation> {
  const found = await provider.DeviceCode.findByUserCode(normalizeUserCode(userCode), { ignoreExpiration: true });
  if (!found) return "unknown";
  const jti = found.jti;
  if (!claimDeviceDecision(jti)) return "deciding";
  try {
    const current = await loadDeviceSession(provider, jti);
    if (!devicePending(current)) return "not_pending";
    // Recorded first, so every later write of this device code keeps the denial.
    endedSessions.set(jti, { description, expiresAtMs: (current.exp ?? 0) * 1000 });
    current.error = "access_denied";
    current.errorDescription = description;
    await current.save();
    return "ended";
  } finally {
    releaseDeviceDecision(jti);
  }
}

/** The normalized `user_code` in the form the device authorization response returned. */
export function formatUserCode(normalized: string): string {
  let i = 0;
  let out = "";
  for (const c of DEVICE_USER_CODE_MASK) {
    if (c === "*") out += normalized[i++] ?? "";
    else out += c;
  }
  return out + normalized.slice(i);
}

/** Inert text: every client-supplied or Intent-derived value passes through this. */
export function inert(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function page(title: string, body: string): string {
  return `<!doctype html><meta charset="utf-8"><title>${inert(title)}</title>\n<h1>${inert(title)}</h1>\n${body}`;
}

/** What the verification pages say about the requesting client. */
export interface DeviceClientView {
  clientId: string;
  /** A client-supplied display value (such as a registered `client_name`). */
  clientName?: string | undefined;
  /** The client authenticates at this AS; false for a public client. */
  authenticated: boolean;
}

/** The client view from AS-held registration data. */
export function deviceClientView(client: { clientId: string; clientName?: string | undefined; clientAuthMethod?: string | undefined }): DeviceClientView {
  return {
    clientId: client.clientId,
    ...(client.clientName ? { clientName: client.clientName } : {}),
    authenticated: client.clientAuthMethod !== undefined && client.clientAuthMethod !== "none",
  };
}

/**
 * @spec device-authorization#approval: the requesting client as the AS
 * holds it: its `client_id`, whether the AS authenticated it, and any
 * client-supplied display value as inert text.
 */
export function renderDeviceClient(view: DeviceClientView): string {
  const auth = view.authenticated
    ? "The authorization server authenticated this client."
    : "The authorization server did not authenticate this client: its client_id identifies it, but anyone can send it.";
  const name = view.clientName
    ? `<p>Display name (supplied by the client, unverified): <span class="client-name">${inert(view.clientName)}</span></p>`
    : "";
  return `<h2>Requesting client</h2><p>Client: <code>${inert(view.clientId)}</code></p>${name}<p class="client-authentication">${auth}</p>`;
}

/**
 * The oidc-provider device flow pages, all inert. The confirmation page shows
 * the code and the client before the interaction starts; the Mission
 * decision itself, with the code confirmation it requires, is the approval
 * interaction's.
 */
export function deviceFlowFeature(enabled: boolean) {
  return {
    enabled,
    charset: "base-20" as const,
    mask: DEVICE_USER_CODE_MASK,
    userCodeInputSource: (ctx: KoaContextWithOIDC, form: string, _out?: unknown, err?: unknown) => {
      // A code that matches no session is the attempt the verification
      // throttle counts; an expired, used or empty entry is not.
      if ((err as { name?: string } | undefined)?.name === "NotFoundError") (ctx.state as DeviceVerificationState).deviceCodeUnknown = true;
      const note = err ? "<p>The code was not accepted.</p>" : "<p>Enter the code your device displays.</p>";
      ctx.body = page("Device sign-in", `${note}${form}<button type="submit" form="op.deviceInputForm">Continue</button>`);
    },
    userCodeConfirmSource: (
      ctx: KoaContextWithOIDC,
      form: string,
      client: { clientId: string; clientName?: string | undefined; clientAuthMethod?: string | undefined },
      _deviceInfo: unknown,
      userCode: string,
    ) => {
      ctx.body = page(
        "Confirm the device code",
        `${renderDeviceClient(deviceClientView(client))}<p>Code: <code>${inert(userCode)}</code></p>` +
          "<p>Continue only if this code matches the one your device displays and you started this request. Entering a code does not sign you in.</p>" +
          `${form}<button type="submit" form="op.deviceConfirmForm">Continue</button>` +
          '<button type="submit" form="op.deviceConfirmForm" name="abort" value="yes">Abort</button>',
      );
    },
    successSource: (ctx: KoaContextWithOIDC) => {
      ctx.body = page("Done", "<p>You can close this page.</p>");
    },
  };
}

/** What the verification page records on a request for the throttle. */
export interface DeviceVerificationState {
  deviceCodeUnknown?: boolean;
}

/**
 * The verification throttle's configuration: codes that match no session
 * allowed per address and window, the window, how many addresses are tracked
 * apart, and the clock.
 */
export interface DeviceVerificationThrottleOptions {
  maxFailures?: number;
  windowMs?: number;
  maxAddresses?: number;
  now?: () => number;
}

/** A place an admitted entry holds until it settles. */
export interface DeviceVerificationTicket {
  readonly key: string;
}

/** The key every address shares once `maxAddresses` are tracked apart. */
export const DEVICE_THROTTLE_OVERFLOW_KEY = "*";

/**
 * RFC 8628 Section 5.1 (#1202, D1121, D1181): verification attempts throttled
 * independently of any session. Each `user_code` that matches no session
 * counts against the verification user agent's address. An entry reserves a
 * place before any code lookup and settles after it, counted or released, so
 * overlapping entries never pass the limit together: past `maxFailures` within
 * `windowMs`, counted and in flight, the address's entries are refused until
 * the window moves on. A refusal looks nothing up and ends no session; ending
 * a session is `cancelDeviceSession`'s alone.
 *
 * Tracking is bounded. Addresses with nothing counted in the window and
 * nothing in flight are swept at most once a window. Past `maxAddresses`, a
 * new address counts under one shared overflow key, so no tracked address's
 * limit is reset to make room. The counts are in-process, the same
 * single-process boundary as the device decision claim (#250).
 */
export class DeviceVerificationThrottle {
  private readonly entries = new Map<string, { failures: number[]; inFlight: number }>();
  private readonly maxFailures: number;
  private readonly windowMs: number;
  private readonly maxAddresses: number;
  private readonly now: () => number;
  private lastSweep: number;

  constructor(opts: DeviceVerificationThrottleOptions = {}) {
    this.maxFailures = opts.maxFailures ?? 10;
    this.windowMs = opts.windowMs ?? 600_000;
    this.maxAddresses = opts.maxAddresses ?? 10_000;
    this.now = opts.now ?? Date.now;
    this.lastSweep = this.now();
  }

  private recent(entry: { failures: number[] }): number[] {
    const since = this.now() - this.windowMs;
    entry.failures = entry.failures.filter((t) => t > since);
    return entry.failures;
  }

  /** Drop every address with nothing counted in the window and nothing in flight. */
  private sweep(): void {
    this.lastSweep = this.now();
    for (const [key, entry] of this.entries) {
      if (entry.inFlight === 0 && this.recent(entry).length === 0) this.entries.delete(key);
    }
  }

  private keyFor(address: string): string {
    if (this.entries.has(address)) return address;
    if (this.entries.size >= this.maxAddresses) this.sweep();
    return this.entries.size < this.maxAddresses ? address : DEVICE_THROTTLE_OVERFLOW_KEY;
  }

  /** Admit one entry from `address`, reserving its place; undefined when the address is over the limit. */
  admit(address: string): DeviceVerificationTicket | undefined {
    if (this.now() - this.lastSweep >= this.windowMs) this.sweep();
    const key = this.keyFor(address);
    const entry = this.entries.get(key) ?? { failures: [], inFlight: 0 };
    this.entries.set(key, entry);
    if (this.recent(entry).length + entry.inFlight >= this.maxFailures) {
      if (entry.inFlight === 0 && entry.failures.length === 0) this.entries.delete(key);
      return undefined;
    }
    entry.inFlight += 1;
    return { key };
  }

  /** Settle an admitted entry: count it when its code matched no session, release its place otherwise. */
  settle(ticket: DeviceVerificationTicket, counted: boolean): void {
    const entry = this.entries.get(ticket.key);
    if (!entry) return;
    entry.inFlight = Math.max(0, entry.inFlight - 1);
    if (counted) entry.failures.push(this.now());
    if (entry.inFlight === 0 && this.recent(entry).length === 0) this.entries.delete(ticket.key);
  }

  /** How many keys are tracked now, the overflow key included. */
  tracked(): number {
    return this.entries.size;
  }
}

/** The verification page while the throttle refuses the user agent's entries. */
export function deviceThrottledPage(): string {
  return page("Device sign-in", "<p>Too many codes were not accepted. Wait a few minutes, then enter the code your device displays.</p>");
}

/** The verification user agent's page after a device decision. */
export function deviceDecisionPage(outcome: "approved" | "denied"): string {
  return outcome === "approved"
    ? page("Mission approved", "<p>The requesting device can now complete its request. You can close this page.</p>")
    : page("Mission not approved", "<p>No Mission was created. You can close this page.</p>");
}
