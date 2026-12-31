/**
 * @spec authority-server#lifecycle-and-state (#818 slice 4b)
 *
 * Start the separated MAS (`mas-serve.ts`) as its own OS process, through
 * the same `tsx` loader the as-native launcher's tests use, and drive its
 * operator channel. The handle holds a process, never a kernel.
 */

import { type ChildProcess, spawn } from "node:child_process";
import { stopChild } from "./launcher.js";
import type { StatusClientRegistration } from "./mas-as.js";
import { createRequire } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";

const SERVE_ENTRY = fileURLToPath(new URL("./mas-serve.ts", import.meta.url));
const TSX_LOADER = pathToFileURL(createRequire(import.meta.url).resolve("tsx")).href;

export interface MasProcessOptions {
  /** The pilot configuration file the process reads. */
  configPath: string;
  /** The Mission Status endpoint's clients the MAS registers (public keys), the PDP's among them (#1407). */
  statusClients: StatusClientRegistration[];
  /** The record operator's HTTP Basic secret (`MAS_PILOT_RECORD_OPERATOR_SECRET`, D1447); absent, the MAS generates one. */
  recordOperatorSecret?: string;
  /** The signing keys: a key ring path (with `kernelStore`, Missions survive a restart), or ephemeral keys. */
  keyRing?: string;
  /** The key ring's key binding record (#1815), required with `keyRing`. */
  keyBindings?: string;
  kernelStore?: string;
  /** The kernel store's recovery witness (#250 step 3), required with `kernelStore`. */
  kernelWitness?: string;
  /** The provider's cookie-key file (`MISSION_COOKIE_KEYS`, #2095), required with `kernelStore`. */
  cookieKeys?: string;
  /** The MAS's introspection client secret at the estate, where the configuration declares `join_assertion` (#1454). */
  joinIntrospectionSecret?: string;
  /**
   * The scope binding ledger's file, which the MAS's Join Assertion path reads
   * where the configuration declares `join_assertion` (#1847, #1866 review).
   */
  scopeBindings?: string;
  /** Serve the MAS's operator console on an ephemeral loopback port behind a bearer generated here (#1561). */
  operatorConsole?: boolean;
  /** How long the process has to print its ready line (default 60 s). */
  readyTimeoutMs?: number;
}

export interface MasProcess {
  child: ChildProcess;
  /** Approve a Mission through the MAS's kernel (operator channel). Resolves its identifier. */
  approve: (input: Record<string, unknown> & { intent: string }) => Promise<string>;
  /** Offset the MAS's kernel clock from real time (operator channel). */
  setClockOffset: (offsetMs: number) => Promise<void>;
  /** The MAS's operator console and its bearer, where `operatorConsole` asked for one (#1561). */
  console?: { url: string; token: string };
  /** SIGTERM, then SIGKILL after 5 s, and resolve once the process has exited. */
  stop: () => Promise<void>;
  output: () => string;
}

export async function startMasProcess(opts: MasProcessOptions): Promise<MasProcess> {
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const name of [
    "NODE_OPTIONS",
    "MISSION_KEY_RING",
    "MISSION_KEY_BINDINGS",
    "MISSION_EPHEMERAL_KEYS",
    "MISSION_KERNEL_STORE",
    "MISSION_KERNEL_WITNESS",
    "MISSION_COOKIE_KEYS",
    "MAS_PILOT_JOIN_INTROSPECTION_SECRET",
    "MAS_PILOT_OPERATOR_TOKEN",
    "MAS_PILOT_OPERATOR_CONSOLE_PORT",
    "MAS_PILOT_SCOPE_BINDINGS",
    "MAS_PILOT_DEVELOPMENT_STORE",
    "MAS_PILOT_RECORD_OPERATOR_SECRET",
  ]) {
    delete env[name];
  }
  const consoleToken = opts.operatorConsole ? crypto.randomUUID() : undefined;
  Object.assign(env, {
    MAS_PILOT_CONFIG: opts.configPath,
    MAS_PILOT_STATUS_CLIENTS: JSON.stringify(opts.statusClients),
    ...(opts.keyRing ? { MISSION_KEY_RING: opts.keyRing } : { MISSION_EPHEMERAL_KEYS: "1" }),
    ...(opts.keyBindings ? { MISSION_KEY_BINDINGS: opts.keyBindings } : {}),
    ...(opts.kernelStore ? { MISSION_KERNEL_STORE: opts.kernelStore } : {}),
    ...(opts.kernelWitness ? { MISSION_KERNEL_WITNESS: opts.kernelWitness } : {}),
    ...(opts.cookieKeys ? { MISSION_COOKIE_KEYS: opts.cookieKeys } : {}),
    ...(opts.joinIntrospectionSecret ? { MAS_PILOT_JOIN_INTROSPECTION_SECRET: opts.joinIntrospectionSecret } : {}),
    ...(opts.scopeBindings ? { MAS_PILOT_SCOPE_BINDINGS: opts.scopeBindings } : {}),
    ...(opts.recordOperatorSecret ? { MAS_PILOT_RECORD_OPERATOR_SECRET: opts.recordOperatorSecret } : {}),
    ...(consoleToken ? { MAS_PILOT_OPERATOR_TOKEN: consoleToken, MAS_PILOT_OPERATOR_CONSOLE_PORT: "0" } : {}),
    // D1482: its stdin is a pipe this process never writes, so the MAS shuts
    // down when this process exits, however it exits, and no test leaves one
    // running.
    MAS_PILOT_EXIT_WITH_PARENT: "1",
  });
  const child = spawn(process.execPath, ["--import", TSX_LOADER, SERVE_ENTRY], { env, stdio: ["pipe", "pipe", "pipe", "ipc"] });
  let out = "";
  child.stdout?.on("data", (d: Buffer) => {
    out += d.toString();
  });
  child.stderr?.on("data", (d: Buffer) => {
    out += d.toString();
  });
  const exited = new Promise<void>((resolve) => child.once("exit", () => resolve()));
  const readyTimeoutMs = opts.readyTimeoutMs ?? 60_000;
  // D1482: a startup that fails stops the process it started.
  try {
    await new Promise<void>((resolve, reject) => {
      const check = () => {
        if (!out.includes("mas-pilot: ready")) return;
        settle();
        resolve();
      };
      const timer = setTimeout(() => {
        settle();
        reject(
          Object.assign(new Error(`the MAS process did not start within ${readyTimeoutMs} ms\n${out}`), { pid: child.pid }),
        );
      }, readyTimeoutMs);
      const settle = () => {
        clearTimeout(timer);
        child.stdout?.off("data", check);
      };
      child.stdout?.on("data", check);
      void exited.then(() => {
        settle();
        reject(new Error(`the MAS process exited before it was ready\n${out}`));
      });
    });
  } catch (e) {
    await stopChild(child);
    throw e;
  }

  let next = 0;
  const pending = new Map<number, (reply: { ok: boolean; missionId?: string; error?: string }) => void>();
  child.on("message", (raw: unknown) => {
    const reply = raw as { id: number; ok: boolean; missionId?: string; error?: string };
    pending.get(reply.id)?.(reply);
    pending.delete(reply.id);
  });
  const ask = (msg: Record<string, unknown>) =>
    new Promise<{ ok: boolean; missionId?: string; error?: string }>((resolve) => {
      const id = ++next;
      pending.set(id, resolve);
      child.send({ ...msg, id });
    });

  const consoleUrl = /mas-pilot: operator console (\S+)/.exec(out)?.[1];
  if (consoleToken && !consoleUrl) {
    await stopChild(child);
    throw new Error(`the MAS process printed no operator console address\n${out}`);
  }
  return {
    child,
    ...(consoleToken && consoleUrl ? { console: { url: consoleUrl, token: consoleToken } } : {}),
    approve: async (input) => {
      const reply = await ask({ op: "approve", input });
      if (!reply.ok || !reply.missionId) throw new Error(`MAS approve: ${reply.error ?? "no Mission"}`);
      return reply.missionId;
    },
    setClockOffset: async (offsetMs) => {
      await ask({ op: "clock", offsetMs });
    },
    stop: () => stopChild(child),
    output: () => out,
  };
}
