/**
 * The terminal exhibit (`pnpm exhibit`) as an automated check: the shipped
 * launcher runs the whole walk against a live OpenFGA and must exit 0, with
 * every outcome as expected and each step printing its pinned number of
 * outcomes. A deviation, a check a step stops making, or a step that throws
 * exits non-zero and fails this test.
 *
 * The exhibit runs as shipped, in a child process on the host clock. It mints
 * and redeems its own tokens relative to that clock and holds no fixed instant
 * that can lapse (its templates expire in 2099), so the controlled clock the
 * stack tests install does not apply. Its AS runs on this file's own port
 * (`AS_PORT`), and the demo client treats that issuer as legacy
 * (`MISSION_LEGACY_ISSUERS`), as the shipped topology does port 4400, so the
 * run sits beside the parallel suite. Skipped when OpenFGA is unreachable; CI
 * runs it.
 */

import { spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const SRC = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const AS_PORT = 15421;
const API_URL = process.env.OPENFGA_HTTP_URL ?? "https://localhost:8080";
const KEY = process.env.OPENFGA_PRESHARED_KEY ?? "dev-preshared-key-change-me";

async function reachable(): Promise<boolean> {
  try {
    if (process.env.OPENFGA_CA_CERT) process.env.NODE_EXTRA_CA_CERTS = process.env.OPENFGA_CA_CERT;
    return (await fetch(`${API_URL}/healthz`, { headers: { authorization: `Bearer ${KEY}` } })).ok;
  } catch {
    return false;
  }
}
const up = await reachable();
const live = up ? describe : describe.skip;
if (!up) console.warn("OpenFGA unreachable; skipping the exhibit run (docker compose up)");

/** `pnpm exhibit`'s launcher, run from the workspace root; its output with colors removed. */
function runExhibit(): Promise<{ code: number | null; out: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ["scripts/exhibit.mjs"], {
      cwd: SRC,
      env: { ...process.env, AS_PORT: String(AS_PORT), MISSION_LEGACY_ISSUERS: `http://localhost:${AS_PORT}` },
      stdio: ["ignore", "pipe", "pipe"],
      detached: true,
    });
    let out = "";
    child.stdout.on("data", (d) => {
      out += d;
    });
    child.stderr.on("data", (d) => {
      out += d;
    });
    // A hung walk is killed with its whole process group, so it never keeps the port.
    const timer = setTimeout(() => {
      if (child.pid !== undefined) process.kill(-child.pid, "SIGKILL");
    }, 150_000);
    child.on("error", reject);
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ code, out: out.replace(/\x1b\[[0-9;]*m/g, "") });
    });
  });
}

live("pnpm exhibit as an automated check", () => {
  it("runs the whole walk and exits 0, every outcome as expected and none missing", async () => {
    const { code, out } = await runExhibit();
    const tail = out.slice(-6000);
    expect(out.match(/.*✗ deviation.*/g) ?? [], tail).toEqual([]);
    expect(out, tail).toContain("Exhibit verdict: 31 of 31 outcomes as expected.");
    expect(code, tail).toBe(0);
  }, 180_000);
});
