/**
 * @spec authority-server#lifecycle-and-state (#818 slice 4b; D1482, D1484 item 7)
 *
 * The tests' MAS process launcher (`mas-process.ts`) stops the process it
 * started when that process reports ready but prints no operator console
 * address where one was asked for. `spawn` is replaced, for this file only,
 * by a stand-in that prints the ready line and nothing else and then keeps
 * running, so the launcher reaches that branch with a live process to stop.
 */

import type { ChildProcess } from "node:child_process";
import { describe, expect, it, vi } from "vitest";
import { newStatusClientKey } from "../src/mas-pilot/mas-as.js";
import { startMasProcess } from "../src/mas-pilot/mas-process.js";

const spawned = vi.hoisted(() => [] as ChildProcess[]);

vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return {
    ...actual,
    spawn: () => {
      // Ready, with no operator console address, and still running.
      const child = actual.spawn(
        process.execPath,
        ["-e", "console.log('mas-pilot: ready'); setInterval(() => {}, 1000);"],
        { stdio: ["pipe", "pipe", "pipe", "ipc"] },
      );
      spawned.push(child);
      return child;
    },
  };
});

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === "EPERM";
  }
}

describe("the tests' MAS process launcher (D1482, D1484 item 7)", () => {
  it("stops the MAS process it started when the process is ready but prints no operator console address", async () => {
    const pdp = await newStatusClientKey("mas-pilot-pdp", { disclose: ["provenance"] });
    try {
      await expect(
        startMasProcess({ configPath: "unused.json", statusClients: [pdp.registration], operatorConsole: true }),
      ).rejects.toThrow(/^the MAS process printed no operator console address/);
      expect(spawned).toHaveLength(1);
      const pid = spawned[0]?.pid as number;
      expect(pid).toEqual(expect.any(Number));
      expect(alive(pid)).toBe(false);
    } finally {
      for (const child of spawned) if (child.pid && alive(child.pid)) child.kill("SIGKILL");
    }
  }, 30_000);
});
