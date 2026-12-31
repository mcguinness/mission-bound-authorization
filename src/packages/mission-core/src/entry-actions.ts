/**
 * @spec resource-access#entry-validation, mission#other-types (D1494, D1497):
 * the one rule every reader of an entry's `actions` applies. An entry names
 * the operations it grants when `actions` is a non-empty array whose every
 * element is a string, the rule proposal intake applies to the
 * operation-based type. Absent, empty, not an array, or holding a non-string
 * element, it names no action: another type's entry may omit `actions`
 * (RFC 9396 Section 2.2), and a reader that needs actions reads such an entry
 * by that type's own semantics or refuses it, never by the elements it
 * happens to hold.
 */

/** Whether `entry` names actions: `actions` is a non-empty array of strings. Never throws. */
export function namesActions(entry: unknown): boolean {
  if (entry === null || typeof entry !== "object" || Array.isArray(entry)) return false;
  const actions = (entry as { actions?: unknown }).actions;
  return (
    Array.isArray(actions) && actions.length > 0 && actions.every((a) => typeof a === "string")
  );
}

/** The actions `entry` names ({@link namesActions}), or undefined where it names none. */
export function actionsOf(entry: unknown): string[] | undefined {
  return namesActions(entry) ? (entry as { actions: string[] }).actions : undefined;
}
