// Adapter: NexGen Lab /v1/chat/stream (SSE: delta / done / error) → Anthropic-style SSE,
// so the rest of /api/run and the frontend stay unchanged.
const enc = new TextEncoder();
const ev = (type, data) => `event: ${type}\ndata: ${JSON.stringify({ type, ...data })}\n\n`;

export function nexgenToAnthropic(body) {
  const reader = body.getReader();
  const dec = new TextDecoder();
  let buf = '';
  let started = false;
  let finished = false;

  const start = (c) => {
    if (started) return;
    started = true;
    c.enqueue(enc.encode(ev('message_start', { message: { usage: { input_tokens: 0, output_tokens: 0 } } })));
    c.enqueue(enc.encode(ev('content_block_start', { index: 0, content_block: { type: 'text', text: '' } })));
  };
  const finish = (c, tokens) => {
    if (finished) return;
    start(c);
    finished = true;
    c.enqueue(enc.encode(ev('content_block_stop', { index: 0 })));
    c.enqueue(enc.encode(ev('message_delta', { delta: { stop_reason: 'end_turn' }, usage: { output_tokens: tokens || 0 } })));
    c.enqueue(enc.encode(ev('message_stop', {})));
  };
  const handle = (block, c) => {
    let name = 'message';
    let data = '';
    for (const line of block.split('\n')) {
      if (line.startsWith('event:')) name = line.slice(6).trim();
      else if (line.startsWith('data:')) data += line.slice(5).trim();
    }
    let j = {};
    try { j = data ? JSON.parse(data) : {}; } catch { /* ignore */ }
    if (name === 'delta' && typeof j.content === 'string') {
      start(c);
      c.enqueue(enc.encode(ev('content_block_delta', { index: 0, delta: { type: 'text_delta', text: j.content } })));
    } else if (name === 'done') {
      finish(c, j.tokens);
    } else if (name === 'error') {
      c.enqueue(enc.encode(ev('error', { error: { type: 'api_error', message: String(j.error || 'upstream error') } })));
      finished = true;
    }
  };

  return new ReadableStream({
    async pull(c) {
      // keep reading until we have output to emit (a chunk may end mid-event)
      for (;;) {
        const { done, value } = await reader.read();
        if (done) {
          if (buf.trim()) handle(buf.replace(/\r/g, ''), c);
          if (!finished) c.enqueue(enc.encode(ev('error', { error: { type: 'api_error', message: 'stream ended early' } })));
          return c.close();
        }
        buf += dec.decode(value, { stream: true });
        const before = c.desiredSize;
        let i;
        while ((i = buf.indexOf('\n\n')) !== -1) {
          const block = buf.slice(0, i).replace(/\r/g, '');
          buf = buf.slice(i + 2);
          if (block.trim()) handle(block, c);
        }
        if (c.desiredSize !== before) return;
      }
    },
    cancel() { return reader.cancel(); },
  });
}

/** nxr_sk_ keys work on the console endpoint, which returns one complete JSON reply (no streaming). */
export const isConsoleKey = (k) => typeof k === 'string' && k.startsWith('nxr_sk_');

export function jsonToAnthropicStream(data) {
  const text = String((data && data.content && data.content[0] && data.content[0].text)
    ?? (data && data.choices && data.choices[0] && data.choices[0].message && data.choices[0].message.content) ?? '');
  const u = (data && data.usage) || {};
  const inTok = u.input_tokens ?? u.prompt_tokens ?? 0;
  const outTok = u.output_tokens ?? u.completion_tokens ?? 0;
  const out = [
    ev('message_start', { message: { usage: { input_tokens: inTok, output_tokens: 0 } } }),
    ev('content_block_start', { index: 0, content_block: { type: 'text', text: '' } }),
  ];
  // emit in slices so the UI still renders progressively
  for (let i = 0; i < text.length; i += 400) {
    out.push(ev('content_block_delta', { index: 0, delta: { type: 'text_delta', text: text.slice(i, i + 400) } }));
  }
  out.push(ev('content_block_stop', { index: 0 }), ev('message_delta', { delta: { stop_reason: 'end_turn' }, usage: { output_tokens: outTok } }), ev('message_stop', {}));
  return new ReadableStream({ start(c) { out.forEach((x) => c.enqueue(enc.encode(x))); c.close(); } });
}
