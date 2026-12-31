/**
 * @spec status#lifecycle-processing (#1684, D826): every file-backed kernel
 * writer connection runs WAL with synchronous=FULL (2), on its first open and
 * after reopening, with locking unchanged: normal for the ordinary store, so a
 * second connection can still read it, and exclusive for a witnessed one.
 * These are configuration assertions; FULL supports power-loss durability
 * where the storage stack honors synchronization, which no test here proves.
 */

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DERIVATION_POLICY } from "@mission/demo-data";
import { openStore, openStoreReadOnly } from "@mission/store";
import { generateKeyPair } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { MissionKernel, reconcileKernelRecovery } from "../src/index.js";
import { testAuthoritySourceCatalog } from "./authority-source.helper.js";

const ISSUER = "https://issuer-durability.test";

/**
 * Every handle `openStore` returns, so a test sees whether a failed open closed
 * its own (D1482); with `failClose.next` set, the next close of a handle fails
 * once, leaving it open.
 */
const opened = vi.hoisted(() => [] as Array<{ readonly open: boolean; close(): unknown }>);
const failClose = vi.hoisted(() => ({ next: false }));

vi.mock("@mission/store", async (importOriginal) => {
  const store = await importOriginal<typeof import("@mission/store")>();
  return {
    ...store,
    openStore: (...args: Parameters<typeof store.openStore>) => {
      const db = store.openStore(...args);
      const close = db.close.bind(db);
      db.close = () => {
        if (failClose.next) {
          failClose.next = false;
          throw new Error("injected close failure");
        }
        return close();
      };
      opened.push(db);
      return db;
    },
  };
});

let statusKey: CryptoKey;
beforeAll(async () => {
  statusKey = (await generateKeyPair("ES256")).privateKey;
});

const dirs: string[] = [];
afterAll(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});
const dir = (): string => {
  const d = mkdtempSync(join(tmpdir(), "kernel-durability-"));
  dirs.push(d);
  return d;
};

function open(store: string, witness?: string): MissionKernel {
  return new MissionKernel({
    issuer: ISSUER,
    policy: DERIVATION_POLICY as never,
    authoritySourceCatalog: testAuthoritySourceCatalog(DERIVATION_POLICY.ceiling, ["agent"], ["bob"]),
    statusKey,
    statusKid: "status",
    store: { file: store },
    ...(witness ? { recoveryWitness: { file: witness } } : {}),
  });
}

const pragma = (kernel: MissionKernel, name: string): unknown => kernel.db.pragma(name, { simple: true });

describe("the kernel store's durability, independent of its locking (@spec status#lifecycle-processing, #1684, D826)", () => {
  it("runs an ordinary file-backed kernel at WAL with synchronous=FULL and normal locking, on its first open and after reopening", () => {
    const store = join(dir(), "kernel.db");
    for (let opened = 0; opened < 2; opened++) {
      const kernel = open(store);
      expect(String(pragma(kernel, "journal_mode")).toLowerCase()).toBe("wal");
      expect(pragma(kernel, "synchronous"), `open ${opened}`).toBe(2);
      expect(String(pragma(kernel, "locking_mode")).toLowerCase()).toBe("normal");
      // Normal locking: a second connection reads the file while the kernel holds it.
      const reader = openStoreReadOnly(store);
      reader.close();
      kernel.close();
    }
  });

  it("runs a witnessed kernel at synchronous=FULL with the exclusive locking it requires, on its first open and after reopening", () => {
    const store = join(dir(), "kernel.db");
    const witness = join(dir(), "kernel.witness");
    reconcileKernelRecovery({ storeFile: store, witnessFile: witness, action: "init" });
    for (let opened = 0; opened < 2; opened++) {
      const kernel = open(store, witness);
      expect(pragma(kernel, "synchronous"), `open ${opened}`).toBe(2);
      expect(String(pragma(kernel, "locking_mode")).toLowerCase()).toBe("exclusive");
      kernel.close();
    }
  });
});

/**
 * D1482: the attribution table as a store before D1480 KF1 held it, with no
 * cause CHECK, and a row whose cause the current table refuses. The rebuild at
 * the next open cannot copy that row, so the open fails inside its migration,
 * after the store is open and, when witnessed, admitted.
 */
const UNMIGRATABLE = `
  CREATE TABLE attributions_unmigratable (
    mission_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    operation TEXT NOT NULL,
    cause TEXT NOT NULL,
    acting_party TEXT,
    acting_party_kind TEXT,
    authorized_by TEXT,
    committed_at TEXT NOT NULL,
    PRIMARY KEY (mission_id, version)
  ) STRICT;
  DROP TABLE mission_transition_attributions;
  ALTER TABLE attributions_unmigratable RENAME TO mission_transition_attributions;
  INSERT INTO mission_transition_attributions VALUES
    ('msn_unmigratable', 1, 'revoke', 'unrecognized', NULL, NULL, NULL, '2026-01-01T00:00:00.000Z');
`;

/** The offline repair: the row the rebuild cannot copy, removed. */
function repair(store: string): void {
  const db = openStore("", { file: store });
  db.exec("DELETE FROM mission_transition_attributions WHERE cause = 'unrecognized'");
  db.close();
}

const attributionRows = (kernel: MissionKernel): unknown =>
  kernel.db.prepare("SELECT COUNT(*) AS n FROM mission_transition_attributions").get();

describe("a kernel whose store cannot be migrated closes it (D1482)", () => {
  it("an ordinary store: the failed open closes its handle, and the store, repaired, opens", () => {
    const store = join(dir(), "kernel.db");
    const first = open(store);
    first.db.exec(UNMIGRATABLE);
    first.close();
    const from = opened.length;
    expect(() => open(store)).toThrow(/CHECK constraint failed/);
    expect(opened.slice(from).map((db) => db.open)).toEqual([false]);
    repair(store);
    const reopened = open(store);
    expect(attributionRows(reopened)).toEqual({ n: 0 });
    reopened.close();
  });

  it("a witnessed store: the failed open closes its handle and releases the store's lock and the witness's, so the next open reaches the same failure, and the store, repaired, opens", () => {
    const store = join(dir(), "kernel.db");
    const witness = join(dir(), "kernel.witness");
    reconcileKernelRecovery({ storeFile: store, witnessFile: witness, action: "init" });
    const first = open(store, witness);
    first.db.exec(UNMIGRATABLE);
    first.close();
    const from = opened.length;
    for (let attempt = 0; attempt < 2; attempt++) {
      expect(() => open(store, witness), `attempt ${attempt}`).toThrow(/CHECK constraint failed/);
    }
    expect(opened.slice(from).map((db) => db.open)).toEqual([false, false]);
    repair(store);
    const reopened = open(store, witness);
    expect(String(pragma(reopened, "locking_mode")).toLowerCase()).toBe("exclusive");
    expect(attributionRows(reopened)).toEqual({ n: 0 });
    reopened.close();
  });

  it("a witnessed store whose handle fails to close: the failed open still reports the migration's failure and releases the witness's lock", () => {
    const store = join(dir(), "kernel.db");
    const witness = join(dir(), "kernel.witness");
    reconcileKernelRecovery({ storeFile: store, witnessFile: witness, action: "init" });
    const first = open(store, witness);
    first.db.exec(UNMIGRATABLE);
    first.close();
    failClose.next = true;
    expect(() => open(store, witness)).toThrow(/CHECK constraint failed/);
    const leaked = opened[opened.length - 1];
    expect(leaked?.open).toBe(true);
    // The handle that could not be closed is closed as a restart would; the
    // witness's lock was released, so the next open reaches the same failure.
    leaked?.close();
    expect(() => open(store, witness)).toThrow(/CHECK constraint failed/);
  });
});
