/**
 * @spec resource-access#entry-validation (#2096, D1404): `text`, a JSON array
 * whose first member is an object, with a `capability_sources` member added to
 * that object whose one source nests a value deeper than the strict reader's
 * stack allows, though JSON.parse reads it. The entry schema accepts any
 * object as a source, so the value reaches a route's limit check rather than
 * its unsupported-member check. The depth the reader overflows at depends on
 * the runtime and on whether its code is optimized (near 4000 levels cold and
 * 9000 hot on one machine), so the default is well past both; sent through
 * {@link withRawBrackets}, it fits oidc-provider's 56 KB form body limit.
 */
export function nestedPastStrictReader(text: string, depth = 24000): string {
  if (!text.startsWith("[{")) throw new Error("expected a JSON array whose first member is an object");
  return `[{"capability_sources":[{"nested":${"[".repeat(depth)}${"]".repeat(depth)}}],${text.slice(2)}`;
}

/**
 * Run `fn` with every string body fetch sends carrying `[` and `]` unescaped.
 * A form decoder reads them as the same characters, and each takes one byte
 * rather than three, so a deeply nested value fits the body limit.
 */
export async function withRawBrackets<R>(fn: () => Promise<R>): Promise<R> {
  const send = globalThis.fetch;
  globalThis.fetch = ((input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) =>
    send(
      input,
      init && typeof init.body === "string"
        ? { ...init, body: init.body.replaceAll("%5B", "[").replaceAll("%5D", "]") }
        : init,
    )) as typeof fetch;
  try {
    return await fn();
  } finally {
    globalThis.fetch = send;
  }
}
