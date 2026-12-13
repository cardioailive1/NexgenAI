// Strict validation + sanitising of the browser's request. The client only ever
// supplies conversation content; model, system prompt and limits are server-owned.

const MAX_MESSAGES = 20;
const MAX_BLOCKS = 12;
const MAX_IMAGES = 5;
const MAX_TEXT = 200_000;
const MAX_IMAGE_B64 = 7_000_000; // ~5 MB binary
const IMAGE_TYPES = new Set(['image/jpeg', 'image/png', 'image/gif', 'image/webp']);

export function validateRunBody(body) {
  if (!body || !Array.isArray(body.messages) || body.messages.length < 1 || body.messages.length > MAX_MESSAGES) {
    return { ok: false, error: 'Invalid request.' };
  }
  const out = [];
  let images = 0;

  for (const m of body.messages) {
    if (!m || (m.role !== 'user' && m.role !== 'assistant')) return { ok: false, error: 'Invalid request.' };

    if (typeof m.content === 'string') {
      if (!m.content.trim() || m.content.length > MAX_TEXT) return { ok: false, error: 'Invalid request.' };
      out.push({ role: m.role, content: m.content });
      continue;
    }

    if (!Array.isArray(m.content) || m.content.length < 1 || m.content.length > MAX_BLOCKS) {
      return { ok: false, error: 'Invalid request.' };
    }
    const blocks = [];
    for (const b of m.content) {
      if (b && b.type === 'text' && typeof b.text === 'string' && b.text.trim() && b.text.length <= MAX_TEXT) {
        blocks.push({ type: 'text', text: b.text });
      } else if (
        b && b.type === 'image' && m.role === 'user' && b.source && b.source.type === 'base64' &&
        IMAGE_TYPES.has(b.source.media_type) && typeof b.source.data === 'string' &&
        b.source.data.length > 0 && b.source.data.length <= MAX_IMAGE_B64
      ) {
        if (++images > MAX_IMAGES) return { ok: false, error: `You can attach up to ${MAX_IMAGES} images.` };
        blocks.push({ type: 'image', source: { type: 'base64', media_type: b.source.media_type, data: b.source.data } });
      } else {
        return { ok: false, error: 'Invalid request.' };
      }
    }
    out.push({ role: m.role, content: blocks });
  }

  if (out[0].role !== 'user') return { ok: false, error: 'Invalid request.' };
  return { ok: true, messages: out };
}
