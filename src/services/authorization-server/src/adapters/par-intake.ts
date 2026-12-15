/**
 * @spec mission#submission-processing (#1411): the intake for a pushed
 * authorization request carrying `mission_intent`, run before oidc-provider
 * parses it.
 *
 * oidc-provider 9.10.0 runs its RAR check (lib/shared/check_rar.js) before
 * the `extraParams` validators (lib/actions/authorization/index.js,
 * `checkRar` before `checkExtraParams`), so a malformed `authorization_details`
 * proposal would be refused before the Submission envelope and the Intent are
 * validated, against the Submission Processing Order (steps 1 and 2 before
 * step 3). The intake lifts the proposal off the form; the `mission_intent`
 * validator restores it after steps 1 and 2 and runs checkRar's own checks
 * there, so client authentication still precedes every Mission refusal.
 *
 * The intake reads each parameter as the provider does: present only when
 * non-empty (lib/helpers/params.js reads `params[prop] || undefined`). Only a
 * request with one present `mission_intent`, one present
 * `authorization_details` and no present `request` is changed. Any other
 * request, including one that repeats a parameter, passes through for the
 * provider's own handling, so a proposal beside an empty `mission_intent`
 * stays with the provider's own RAR check.
 *
 * The same trades the device intake makes (device-authorization.ts): the
 * provider reads the already-read form from `ctx.request.body`
 * (lib/shared/selective_body.js) and warns once that it did, and a body over
 * the provider's own bound is refused here as the provider would refuse it.
 *
 * @spec mission#submission-via-par (#1503): the Request Object carriage. The
 * provider drops every parameter outside a pushed Request Object
 * (lib/actions/authorization/strip_outside_jar_params.js) before any hook
 * runs, so the intake records a present `mission_intent` beside a present
 * `request`, and the Request Object hook ({@link requestObjectIntake}) refuses
 * it after client authentication. The provider also reads a Request Object's
 * claims with JSON.parse and turns an object claim into `String(value)`
 * (lib/actions/authorization/process_request_object.js), so the hook
 * re-parses the signed payload strictly, refusing duplicate member names,
 * reads the claim's own JSON value from it, and keeps that value's
 * serialization for the `mission_intent` validator.
 *
 * @spec mission#submission-processing (#1512): the provider's RAR check runs
 * on a proposal inside a Request Object before the `extraParams` validators,
 * and the intake cannot lift it, since the object is signed. The hook runs
 * before that check, so it validates the Submission envelope and the Intent
 * (steps 1 and 2) there; the validator repeats them and runs the later steps.
 */

import type { IncomingMessage } from "node:http";
import { parse as parseForm, unescape as unescapeForm } from "node:querystring";
import { DuplicateMemberError, type JsonValue, parseStrictJson } from "@mission/core";
import { errors, type KoaContextWithOIDC } from "oidc-provider";
import { SubmissionAdmission } from "../kernel/intent.js";
import { formBodyNotUtf8, readForm } from "./device-authorization.js";

/** oidc-provider 9.10.0's default pushed authorization request route. */
export const PAR_PATH = "/request";

/**
 * The provider's router is neither case-sensitive nor strict about a trailing
 * slash, so the intake recognizes the route the way the router does.
 */
function isParPath(path: string): boolean {
  return path.replace(/\/+$/, "").toLowerCase() === PAR_PATH;
}

/** What the intake lifted off one pushed authorization request. */
export interface ParIntake {
  /** The submitted `authorization_details` proposal. */
  proposal: string;
}

const intakes = new WeakMap<IncomingMessage, ParIntake>();

/** Requests that split a Mission parameter across a form and a Request Object. */
const outsideRequestObject = new WeakSet<IncomingMessage>();

/**
 * Requests whose form `mission_intent` value does not decode as UTF-8, or
 * whose form body holds a byte sequence that is not UTF-8 written as itself.
 */
const notUtf8 = new WeakSet<IncomingMessage>();

const UTF8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/**
 * @spec intent#intent-hash, intent#processing (step 1): whether each value of
 * the form parameter `name` in the raw body percent-decodes to UTF-8. The
 * form parser replaces a byte sequence that is not UTF-8 with U+FFFD, which
 * would adapt the Submission envelope instead of refusing it.
 */
function formValuesAreUtf8(raw: string, name: string): boolean {
  for (const pair of raw.split("&")) {
    const eq = pair.indexOf("=");
    const key = eq < 0 ? pair : pair.slice(0, eq);
    if (unescapeForm(key.replace(/\+/g, " ")) !== name) continue;
    const parts = (eq < 0 ? "" : pair.slice(eq + 1)).replace(/\+/g, " ").split(/(%[0-9A-Fa-f]{2})/);
    const bytes = Buffer.concat(
      parts.map((p) => (/^%[0-9A-Fa-f]{2}$/.test(p) ? Buffer.from([Number.parseInt(p.slice(1), 16)]) : Buffer.from(p, "utf8"))),
    );
    try {
      UTF8.decode(bytes);
    } catch {
      return false;
    }
  }
  return true;
}

/** What the hook read from this request's client-signed Request Object. */
interface RequestObjectIntake {
  /** Numeric lifetime from the authenticated Request Object. */
  lifetime?: number;
  /** Serialization of the mission_intent claim, when present. */
  submission: string | undefined;
}

const requestObjects = new WeakMap<IncomingMessage, RequestObjectIntake>();

/** One value of the parameter, present as the provider reads it; undefined otherwise. */
function single(v: string | string[] | undefined): string | undefined {
  return typeof v === "string" && v !== "" ? v : undefined;
}

/** Whether the provider reads the parameter as present (a repeated one counts). */
function present(v: string | string[] | undefined): boolean {
  return Array.isArray(v) || (v !== undefined && v !== "");
}

export async function pushedRequestIntake(ctx: KoaContextWithOIDC, next: () => Promise<void>): Promise<void> {
  if (ctx.method !== "POST" || !isParPath(ctx.path) || !ctx.is("application/x-www-form-urlencoded")) {
    return next();
  }
  const raw = await readForm(ctx.req);
  if (raw === undefined) {
    ctx.status = 400;
    ctx.set("cache-control", "no-store");
    ctx.body = { error: "invalid_request", error_description: "failed to parse the request body" };
    return;
  }
  const form = parseForm(raw);
  if (
    single(form.mission_intent) !== undefined &&
    !present(form.request) &&
    (formBodyNotUtf8(ctx.req) || !formValuesAreUtf8(raw, "mission_intent"))
  ) {
    notUtf8.add(ctx.req);
  }
  const proposal = single(form.authorization_details);
  if (single(form.mission_intent) !== undefined && proposal !== undefined && !present(form.request)) {
    delete form.authorization_details;
    intakes.set(ctx.req, { proposal });
  }
  if (present(form.request) && (present(form.mission_intent) || Object.hasOwn(form, "mission_expires_in"))) {
    outsideRequestObject.add(ctx.req);
  }
  (ctx.request as unknown as { body?: unknown }).body = form;
  await next();
}

/** oidc-provider 9.10.0's `request_uri` prefix for a pushed authorization request (lib/consts). */
const PUSHED_REQUEST_URN = "urn:ietf:params:oauth:request_uri:";

const admissions = new WeakMap<IncomingMessage, SubmissionAdmission>();

/**
 * @spec request-provenance#replay (#939 slice 2a-2, D1119 Q1): the admission
 * scope of one pushed authorization request. Evidence verification at PAR
 * reserves under it ({@link pushedRequestAdmissionFor}); the request is
 * accepted when the provider answers `201` with the `request_uri` of the
 * pushed request it saved, and then the scope commits under `par:<jti>`, the
 * reference later steps of the submission name. Every other outcome, an
 * error response or an exception, releases it, in a `finally`; a committed
 * scope releases nothing.
 */
export async function pushedRequestAdmission(ctx: KoaContextWithOIDC, next: () => Promise<void>): Promise<void> {
  if (ctx.method !== "POST" || !isParPath(ctx.path)) return next();
  const admission = new SubmissionAdmission();
  admissions.set(ctx.req, admission);
  try {
    await next();
    const jti = (ctx.oidc?.entities as { PushedAuthorizationRequest?: { jti?: unknown } } | undefined)
      ?.PushedAuthorizationRequest?.jti;
    const requestUri = (ctx.body as { request_uri?: unknown } | undefined)?.request_uri;
    if (ctx.status === 201 && typeof jti === "string" && requestUri === `${PUSHED_REQUEST_URN}${jti}`) {
      admission.commit(`par:${jti}`);
    }
  } finally {
    admission.release();
    admissions.delete(ctx.req);
  }
}

/** The admission scope of this pushed authorization request; undefined on any other request. */
export function pushedRequestAdmissionFor(req: IncomingMessage): SubmissionAdmission | undefined {
  return admissions.get(req);
}

/**
 * The proposal the intake lifted off this request, removed once read. The
 * `mission_intent` validator reads it after client authentication, before it
 * parses the Submission envelope, so a form `mission_intent` the intake found
 * not UTF-8 is refused `invalid_request` here, as step 1 of the processing
 * order (@spec intent#processing), rather than parsed with its bytes replaced.
 */
export function takeParIntake(req: IncomingMessage): ParIntake | undefined {
  const intake = intakes.get(req);
  intakes.delete(req);
  if (notUtf8.has(req)) {
    notUtf8.delete(req);
    throw new errors.InvalidRequest("mission_intent is not I-JSON: its value is not UTF-8");
  }
  return intake;
}

/**
 * @spec mission#submission-via-par (#1503): the provider's
 * `features.requestObjects.assertJwtClaimsAndHeader` hook (9.10.0), run
 * inside its Request Object processing after client authentication, after the
 * algorithm and `iss`, `aud`, `exp` and `client_id` checks, and before the
 * signature is verified and the RAR check runs. It replaces the provider's
 * default hook, whose required-claim checks serve FAPI profiles and CIBA,
 * neither enabled here.
 *
 * - A Request Object is accepted only at PAR, and read again from the pushed
 *   request at the authorization endpoint; any other route, such as the
 *   device authorization endpoint, refuses it `request_not_supported`, as it
 *   did before Request Objects were enabled.
 * - A `mission_intent` the push carried outside the Request Object is refused
 *   `invalid_request` (the Request Object is authoritative).
 * - A client-signed payload is re-parsed strictly: a payload that is not
 *   UTF-8, or a duplicate member name anywhere in it, is refused
 *   `invalid_request`, as a duplicate in a form value of `mission_intent` is. The provider's own pushed request object
 *   for a form push (`alg` none, built after the form passed this intake)
 *   carries the form's values and is not read.
 * - A `mission_intent` claim must be a JSON object, the Submission envelope
 *   itself ({@link requestObjectSubmission}), and `validateSubmission` checks
 *   the envelope and the Intent before the RAR check (#1512). These checks
 *   only refuse; the validator acts on the value once the signature is
 *   verified.
 */
export function requestObjectIntake(validateSubmission: (submission: string) => void) {
  return (ctx: KoaContextWithOIDC, _claims: unknown, header: Record<string, unknown>): void => {
    const route = ctx.oidc.route;
    if (route !== "pushed_authorization_request" && route !== "authorization") {
      throw new errors.RequestNotSupported();
    }
    if (route === "pushed_authorization_request" && outsideRequestObject.has(ctx.req)) {
      outsideRequestObject.delete(ctx.req);
      throw new errors.InvalidRequest("mission_intent and mission_expires_in must not be submitted outside the Request Object");
    }
    if (header.alg === "none") return;
    const jws = (ctx.oidc.params as { request?: unknown } | undefined)?.request;
    const segment = typeof jws === "string" ? jws.split(".")[1] : undefined;
    // @spec intent#intent-hash: the payload is read as UTF-8 and refused
    // invalid_request when it is not, as a duplicate member name is, rather
    // than read with its bytes replaced by U+FFFD.
    let text: string;
    try {
      text = UTF8.decode(Buffer.from(segment ?? "", "base64url"));
    } catch {
      throw new errors.InvalidRequest("Request Object payload is not UTF-8");
    }
    let payload: JsonValue;
    try {
      payload = parseStrictJson(text);
    } catch (e) {
      if (e instanceof DuplicateMemberError) {
        throw new errors.InvalidRequest(`Request Object payload: ${e.message}`);
      }
      throw new errors.InvalidRequestObject("could not parse Request Object");
    }
    if (payload === null || typeof payload !== "object" || Array.isArray(payload)) {
      throw new errors.InvalidRequestObject("could not parse Request Object");
    }
    const submission = requestObjectSubmission(payload);
    if (submission !== undefined) validateSubmission(submission);
    const lifetime = (payload as Record<string, unknown>).mission_expires_in;
    if (lifetime !== undefined && (typeof lifetime !== "number" || !Number.isSafeInteger(lifetime) || lifetime <= 0)) {
      throw new errors.InvalidRequest("mission_expires_in must be a positive integer");
    }
    requestObjects.set(ctx.req, { submission, ...(typeof lifetime === "number" ? { lifetime } : {}) });
  };
}

/**
 * @spec mission#submission-via-par (#1503): the Submission envelope a Request
 * Object carries, as the serialization a form value carries; undefined when
 * the object has no `mission_intent` claim. A claim whose value is not a JSON
 * object is refused `invalid_request`.
 */
function requestObjectSubmission(payload: Record<string, JsonValue>): string | undefined {
  if (!Object.hasOwn(payload, "mission_intent")) return undefined;
  const claim = payload.mission_intent;
  if (claim === null || typeof claim !== "object" || Array.isArray(claim)) {
    throw new errors.InvalidRequest(
      "mission_intent in a Request Object must be a JSON object, the Submission envelope itself, not its serialization",
    );
  }
  return JSON.stringify(claim);
}

/**
 * What the hook read from this request's client-signed Request Object,
 * removed once read; undefined for a request that carried none, including a
 * form push redeemed at the authorization endpoint.
 */
export function takeRequestObjectIntake(req: IncomingMessage): RequestObjectIntake | undefined {
  const intake = requestObjects.get(req);
  requestObjects.delete(req);
  return intake;
}
