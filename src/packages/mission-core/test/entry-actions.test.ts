/**
 * @spec resource-access#entry-validation, mission#other-types (D1497 item 6):
 * the one rule every reader of an entry's `actions` applies. An entry names
 * the operations it grants when `actions` is a non-empty array whose every
 * element is a string; absent, empty, not an array, or holding a non-string
 * element, it names no action.
 */
import { describe, expect, it } from "vitest";
import { actionsOf, namesActions } from "../src/index.js";

const cases: Array<[string, unknown]> = [
  ["absent", {}],
  ["a string", { actions: "payments:invoice.read" }],
  ["empty", { actions: [] }],
  ["a number element", { actions: [42] }],
  ["a string and a number", { actions: ["payments:invoice.read", 1] }],
  ["a null element", { actions: [null] }],
  ["strings", { actions: ["payments:invoice.read", "payments:invoice.list"] }],
];

describe("namesActions: one rule for whether an entry names actions (@spec resource-access#entry-validation, D1497)", () => {
  it("is true only for a non-empty array of strings, and never throws on a non-object", () => {
    const answers = Object.fromEntries(cases.map(([label, entry]) => [label, namesActions(entry)]));
    expect(answers).toEqual({
      absent: false,
      "a string": false,
      empty: false,
      "a number element": false,
      "a string and a number": false,
      "a null element": false,
      strings: true,
    });
    expect([
      namesActions(null),
      namesActions(undefined),
      namesActions(42),
      namesActions(["a"]),
    ]).toEqual([false, false, false, false]);
  });

  it("actionsOf returns the actions where the entry names them, else undefined", () => {
    expect(cases.map(([, entry]) => actionsOf(entry))).toEqual([
      undefined,
      undefined,
      undefined,
      undefined,
      undefined,
      undefined,
      ["payments:invoice.read", "payments:invoice.list"],
    ]);
  });
});
