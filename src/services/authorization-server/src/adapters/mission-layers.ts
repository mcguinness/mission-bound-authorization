/**
 * @spec mission-base#requesting, mission-base#metadata, intent#metadata,
 * binding-profile#conformance (#2095, D1415): which Mission documents a
 * Mission Record assembly implements on its authorization-code path, and
 * whether it accepts a base-only Mission request.
 *
 * - `intent-required` (the default): every Mission request carries a Mission
 *   Intent, and the server implements Mission Intent, the Approval Ceremony,
 *   Commitments and Derivation. A request with `mission_expires_in` and no
 *   `mission_intent` is refused `invalid_request`. Where it can apply the
 *   Binding Profile to every Mission it advertises the profile, and it never
 *   advertises `mission_supported`.
 * - `intent-optional`: the same layers, and a base-only Mission request
 *   (ordinary OAuth parameters, `mission_expires_in` and
 *   `authorization_details`) also creates a Mission, which records no Intent.
 *   A request that carries `mission_intent` is processed exactly as under
 *   `intent-required`.
 * - `base-only`: the base alone. `mission_intent` is a parameter this
 *   configuration does not implement, so it is ignored ({{Section 3.1 of
 *   RFC6749}}); no Mission records an Intent, and no response carries a
 *   layer's member (`mission_intent_hash`, `mission_subject`), an approval
 *   event identifier or an anchor. A Mission request without
 *   `authorization_details` is refused `invalid_request`, since no
 *   derivation specification is implemented.
 */
export type MissionLayers = "intent-required" | "intent-optional" | "base-only";

/** The configuration's layers, the default where none is given. */
export function layersOf(opts: { missionLayers?: MissionLayers | undefined }): MissionLayers {
  return opts.missionLayers ?? "intent-required";
}

/** Whether a base-only Mission request is accepted: `mission_supported`'s condition. */
export function acceptsBaseOnly(layers: MissionLayers): boolean {
  return layers !== "intent-required";
}

/** Whether Mission Intent, the Approval Ceremony, Commitments and Derivation are implemented. */
export function implementsLayers(layers: MissionLayers): boolean {
  return layers !== "base-only";
}

/**
 * Whether an authorization request's parameters ask for a Mission: a
 * Submission envelope (`mission_intent`), or, where the configuration accepts
 * a base-only Mission request, `mission_expires_in`. Every check that tells
 * a Mission request from an ordinary OAuth request reads this one predicate:
 * the consent prompt, grant reuse and the approval surface. The governed
 * client rule does not: a governed client must carry `mission_intent` under
 * every configuration. Under `intent-required`, a request with
 * `mission_expires_in` alone is refused at intake and never reaches them.
 */
export function missionRequested(layers: MissionLayers, params: Record<string, unknown> | undefined): boolean {
  if (params === undefined) return false;
  return params.mission_intent !== undefined || (acceptsBaseOnly(layers) && params.mission_expires_in !== undefined);
}
