/** JSON response with no caching. */
export function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } });
}

/** Reads a JSON body of at most max bytes (streams; never buffers more). */
export async function readJson(req: Request, max: number): Promise<unknown> {
  const len = Number(req.headers.get("content-length") ?? "0");
  if (len > max) throw new BodyError(413, "request too large");
  if (!req.body) throw new BodyError(400, "empty body");
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let n = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    n += value.length;
    if (n > max) {
      await reader.cancel();
      throw new BodyError(413, "request too large");
    }
    chunks.push(value);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new BodyError(400, "invalid JSON");
  }
}

export class BodyError extends Error {
  constructor(public status: number, message: string) { super(message); }
}
