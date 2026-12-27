export async function readBoundedBody(req: Request, maxBytes: number): Promise<string | null> {
  const cl = req.headers.get("content-length");
  if (cl && Number(cl) > maxBytes) return null;
  if (!req.body) {
    const text = await req.text();
    return Buffer.byteLength(text, "utf8") > maxBytes ? null : text;
  }
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => undefined);
          return null;
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString("utf8");
}
