/**
 * @spec mission#canonicalization
 * Strict JSON parsing for committed inputs: rejects duplicate member names,
 * which core § canonicalization requires the AS to refuse before
 * canonicalization ("The AS MUST reject an input object containing
 * duplicate JSON member names"). JSON.parse silently keeps the last
 * duplicate, so this is a minimal recursive-descent parser.
 */

import type { JsonValue } from "./canonicalize.js";

export class DuplicateMemberError extends Error {
  constructor(readonly member: string) {
    super(`duplicate JSON member name: ${JSON.stringify(member)}`);
  }
}

/**
 * Parses `text` strictly. Given `roundedIntegers`, records there each number
 * that binary64 reads as an integer though its text is not one
 * ({@link RoundedInteger}).
 */
export function parseStrictJson(text: string, roundedIntegers?: RoundedInteger[]): JsonValue {
  return parse(text, { ...(roundedIntegers ? { roundedIntegers } : {}) });
}

/** A member name, or an array index, on the way from the root of a JSON text to a value. */
export type JsonPathSegment = string | number;

/**
 * @spec commitments#algorithm (#2096): a number whose text is not an integer
 * though binary64 reads it as one, such as 1.0000000000000001 or 1e-400,
 * both read as an integer: where it is, and its text. Elsewhere the parsed
 * value stands; a member that is an exact authorization limit refuses it, so
 * a limit is never one the client did not write.
 */
export interface RoundedInteger {
  at: JsonPathSegment[];
  text: string;
}

/** The JSON Pointer (RFC 6901) of a path. */
export function jsonPointer(at: readonly JsonPathSegment[]): string {
  return at.map((s) => `/${String(s).replace(/~/g, "~0").replace(/\//g, "~1")}`).join("");
}

/**
 * Whether a JSON number's text denotes an integer: once the exponent is
 * applied, no nonzero digit follows the decimal point. `1.0`, `1e2` and
 * `1.5e1` do; `1.0000000000000001` and `1e-400` do not.
 */
export function isIntegerText(text: string): boolean {
  const m = /^-?(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(text);
  if (!m) return false;
  const digits = (m[1] ?? "") + (m[2] ?? "");
  const significant = digits.replace(/0+$/, "");
  if (/^0*$/.test(significant)) return true;
  const exponent = Number(m[3] ?? "0") - (m[2]?.length ?? 0) + (digits.length - significant.length);
  return exponent >= 0;
}

/**
 * @spec commitments#algorithm (#2095): parses `text` as
 * {@link parseStrictJson} does, but records where each repeated member name
 * is instead of refusing at the first, so a caller can refuse by location
 * rather than by document order. A location is the path to the repeated
 * member: the member names and array indexes from the root, then the name.
 * Every repeat is recorded, in document order, and the parser reads on inside
 * its value. The value keeps the last of each repeated member, as JSON.parse
 * does; a caller that finds a location refuses the input.
 */
export function parseJsonLocatingDuplicates(text: string): {
  value: JsonValue;
  duplicates: JsonPathSegment[][];
  /** Each number binary64 reads as an integer though its text is not one ({@link RoundedInteger}). */
  roundedIntegers: RoundedInteger[];
} {
  const duplicates: JsonPathSegment[][] = [];
  const roundedIntegers: RoundedInteger[] = [];
  return { value: parse(text, { duplicates, roundedIntegers }), duplicates, roundedIntegers };
}

/** What a parse records: repeated member names (absent, the first one throws), and rounded integers. */
interface ParseNotes {
  duplicates?: JsonPathSegment[][];
  roundedIntegers?: RoundedInteger[];
}

function parse(text: string, notes: ParseNotes = {}): JsonValue {
  const p = new Parser(text, notes);
  const value = p.parseValue();
  p.skipWs();
  if (!p.atEnd()) throw new SyntaxError(`unexpected trailing input at ${p.pos}`);
  return value;
}

class Parser {
  pos = 0;
  /** The member names and array indexes from the root to the value being read. */
  private readonly path: JsonPathSegment[] = [];
  private readonly duplicates: JsonPathSegment[][] | undefined;
  private readonly roundedIntegers: RoundedInteger[] | undefined;
  constructor(
    private readonly s: string,
    notes: ParseNotes,
  ) {
    this.duplicates = notes.duplicates;
    this.roundedIntegers = notes.roundedIntegers;
  }

  atEnd(): boolean {
    return this.pos >= this.s.length;
  }

  skipWs(): void {
    while (!this.atEnd()) {
      const c = this.s[this.pos];
      if (c === " " || c === "\t" || c === "\n" || c === "\r") this.pos += 1;
      else break;
    }
  }

  parseValue(): JsonValue {
    this.skipWs();
    const c = this.s[this.pos];
    if (c === "{") return this.parseObject();
    if (c === "[") return this.parseArray();
    if (c === '"') return this.parseString();
    if (
      c === "t" ||
      c === "f" ||
      c === "n" ||
      c === "-" ||
      (c !== undefined && c >= "0" && c <= "9")
    ) {
      return this.parseLiteralOrNumber();
    }
    throw new SyntaxError(`unexpected character at ${this.pos}`);
  }

  private parseObject(): JsonValue {
    this.expect("{");
    const out: { [k: string]: JsonValue } = {};
    const seen = new Set<string>();
    this.skipWs();
    if (this.s[this.pos] === "}") {
      this.pos += 1;
      return out;
    }
    for (;;) {
      this.skipWs();
      const key = this.parseString();
      if (seen.has(key)) {
        if (this.duplicates === undefined) throw new DuplicateMemberError(key);
        this.duplicates.push([...this.path, key]);
      }
      seen.add(key);
      this.skipWs();
      this.expect(":");
      this.path.push(key);
      const value = this.parseValue();
      this.path.pop();
      // Every member is an own data property, `__proto__` included: an
      // assignment would invoke the prototype setter, dropping the member
      // and making its value's members inherited ones.
      Object.defineProperty(out, key, {
        value,
        writable: true,
        enumerable: true,
        configurable: true,
      });
      this.skipWs();
      const c = this.s[this.pos];
      if (c === ",") {
        this.pos += 1;
        continue;
      }
      if (c === "}") {
        this.pos += 1;
        return out;
      }
      throw new SyntaxError(`expected ',' or '}' at ${this.pos}`);
    }
  }

  private parseArray(): JsonValue {
    this.expect("[");
    const out: JsonValue[] = [];
    this.skipWs();
    if (this.s[this.pos] === "]") {
      this.pos += 1;
      return out;
    }
    for (;;) {
      this.path.push(out.length);
      out.push(this.parseValue());
      this.path.pop();
      this.skipWs();
      const c = this.s[this.pos];
      if (c === ",") {
        this.pos += 1;
        continue;
      }
      if (c === "]") {
        this.pos += 1;
        return out;
      }
      throw new SyntaxError(`expected ',' or ']' at ${this.pos}`);
    }
  }

  private parseString(): string {
    // Delegate escape handling to JSON.parse over the raw string slice.
    if (this.s[this.pos] !== '"') throw new SyntaxError(`expected string at ${this.pos}`);
    let i = this.pos + 1;
    for (;;) {
      const c = this.s[i];
      if (c === undefined) throw new SyntaxError("unterminated string");
      if (c === "\\") {
        i += 2;
        continue;
      }
      if (c === '"') break;
      i += 1;
    }
    const raw = this.s.slice(this.pos, i + 1);
    this.pos = i + 1;
    return JSON.parse(raw) as string;
  }

  private parseLiteralOrNumber(): JsonValue {
    const rest = this.s.slice(this.pos);
    if (rest.startsWith("true")) {
      this.pos += 4;
      return true;
    }
    if (rest.startsWith("false")) {
      this.pos += 5;
      return false;
    }
    if (rest.startsWith("null")) {
      this.pos += 4;
      return null;
    }
    const m = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(rest);
    if (!m) throw new SyntaxError(`invalid number at ${this.pos}`);
    this.pos += m[0].length;
    const value = Number(m[0]);
    if (this.roundedIntegers && Number.isInteger(value) && !isIntegerText(m[0])) {
      this.roundedIntegers.push({ at: [...this.path], text: m[0] });
    }
    return value;
  }

  private expect(c: string): void {
    if (this.s[this.pos] !== c) throw new SyntaxError(`expected '${c}' at ${this.pos}`);
    this.pos += 1;
  }
}
