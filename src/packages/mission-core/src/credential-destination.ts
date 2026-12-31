/**
 * @spec mission-base#management, status#mission-status-authentication,
 * status#signing-keys (D1468 safeguard 1, D1470, D1475): where a consumer
 * sends a credential (the operator's Basic credential, an endpoint token, a
 * client assertion) or retrieves an issuer's keys (its `jwks_uri` and its
 * `mission_historical_jwks_uri`).
 */

/** Where a consumer may send a credential or retrieve keys. */
export interface CredentialDestinationOptions {
  /**
   * Development only: also accept `http` at a literal loopback host
   * (`localhost`, an address in `127.0.0.0/8`, or `[::1]`). Absent, only
   * `https` is accepted.
   */
  allowLoopbackHttp?: boolean;
}

const isLoopbackHost = (host: string): boolean =>
  host === "localhost" || host === "[::1]" || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host);

/**
 * A URL a consumer sends a credential to or retrieves keys from: `https`, or
 * `http` at a literal loopback host where the caller allows that for local
 * development, and carrying no embedded credentials. Returns the URL, or
 * throws naming why. A request to it follows no redirect; that is the
 * caller's request option (`redirect: "error"`).
 */
export function credentialDestination(
  url: unknown,
  what: string,
  opts: CredentialDestinationOptions = {},
): string {
  if (typeof url !== "string" || !URL.canParse(url)) throw new Error(`${what} is not a URL`);
  const parsed = new URL(url);
  if (parsed.username !== "" || parsed.password !== "")
    throw new Error(`${what} carries embedded credentials`);
  if (parsed.protocol === "https:") return url;
  if (
    parsed.protocol === "http:" &&
    opts.allowLoopbackHttp === true &&
    isLoopbackHost(parsed.hostname)
  )
    return url;
  throw new Error(
    `${what} is not an https URL${opts.allowLoopbackHttp === true ? " or an http URL at a loopback host" : ""}`,
  );
}
