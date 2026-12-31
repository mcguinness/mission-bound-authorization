/**
 * @spec mission-base#management, status#lifecycle-authorization (W2 route
 * retirement slice 4, D1441 B, D1447): a dedicated Lifecycle or Status
 * client obtains an endpoint token at /token only where its own registration
 * lists the `client_credentials` grant type (`lifecycleClients[].grant_types`).
 * The record policy, and the server enabling the grant for it, never add the
 * grant to a registration: a record grant naming a client whose registration
 * does not list it is refused at construction, and a client without it is
 * refused at /token though the server serves the grant.
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { type BuiltAs, buildAuthorizationServer, type LifecycleClientRegistration, MISSION_STATUS_SCOPE } from "../src/index.js";
import { CLIENT_ASSERTION_TYPE, type LifecycleTestClient, lifecycleClientAssertion, newLifecycleClient } from "./lifecycle-endpoint.helper.js";

const RESOURCE = "https://payments.example/api";

/** A Status client registration for `client`, listing `grantTypes` where given. */
function registration(client: LifecycleTestClient, grantTypes?: readonly "client_credentials"[]): LifecycleClientRegistration {
  return {
    client_id: client.clientId,
    client_name: `${client.clientId} (Status client)`,
    jwks: client.metadata.jwks as { keys: Record<string, unknown>[] },
    grants: [MISSION_STATUS_SCOPE],
    ...(grantTypes ? { grant_types: grantTypes } : {}),
  };
}

let reader: LifecycleTestClient;
let unlisted: LifecycleTestClient;
let as: BuiltAs;
let server: Server;
let issuer: string;

beforeAll(async () => {
  reader = await newLifecycleClient("record-reader");
  unlisted = await newLifecycleClient("status-only");
  server = createServer();
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  as = await buildAuthorizationServer({
    issuer,
    lifecycleClients: [registration(reader, ["client_credentials"]), registration(unlisted)],
    missionRecords: {
      clients: [{ id: reader.clientId, scopes: ["mission:read"], audiences: [RESOURCE] }],
      operators: [{ id: "record-operator", secret: "a-record-operator-secret-of-32-chars", owners: ["ap-agent"] }],
    },
  });
  server.on("request", as.provider.callback());
});

afterAll(() => {
  server.closeAllConnections();
  server.close();
  as?.kernel.close();
  controlledClock.restore();
});

async function token(client: LifecycleTestClient, resource: string, scope = "mission:read") {
  const res = await fetch(`${issuer}/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "client_credentials",
      resource,
      scope,
      client_assertion_type: CLIENT_ASSERTION_TYPE,
      client_assertion: await lifecycleClientAssertion(issuer, client),
    }).toString(),
  });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

describe("a Lifecycle or Status client's registration lists client_credentials explicitly (D1441 B, D1447)", () => {
  it("issues a client whose registration lists client_credentials an endpoint token for the record endpoint, mission:read only, and nothing for another resource", async () => {
    const granted = await token(reader, `${issuer}/missions`, "mission:read mission:end");
    expect(granted.status).toBe(200);
    expect(granted.body).toMatchObject({ token_type: "Bearer", scope: "mission:read" });
    expect(granted.body.refresh_token).toBeUndefined();
    const elsewhere = await token(reader, RESOURCE);
    expect(elsewhere).toMatchObject({ status: 400, body: { error: "invalid_target" } });
  });

  it("refuses the grant at /token to a client whose registration does not list it, though the server serves it for the record policy", async () => {
    const refused = await token(unlisted, `${issuer}/missions`);
    expect(refused.status).toBe(400);
    expect(refused.body.access_token).toBeUndefined();
    expect(String(refused.body.error_description)).toMatch(/requested grant type is not allowed for this client/);
  });

  it("refuses at construction a record grant for a client whose registration does not list client_credentials, and a registration listing any other grant type", async () => {
    await expect(
      buildAuthorizationServer({
        issuer: "http://127.0.0.1:9",
        lifecycleClients: [registration(unlisted)],
        missionRecords: {
          clients: [{ id: unlisted.clientId, scopes: ["mission:read"], audiences: [RESOURCE] }],
          operators: [{ id: "record-operator", secret: "a-record-operator-secret-of-32-chars", owners: ["ap-agent"] }],
        },
      }),
    ).rejects.toThrow(/requires its registration to list the client_credentials grant type/);
    await expect(
      buildAuthorizationServer({
        issuer: "http://127.0.0.1:9",
        lifecycleClients: [{ ...registration(unlisted), grant_types: ["authorization_code"] as never }],
      }),
    ).rejects.toThrow(/may list only the client_credentials grant type/);
  });
});
