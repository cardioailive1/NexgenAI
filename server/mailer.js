// Transactional email via Resend (https://resend.com/docs/api-reference/emails/send-email).

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function layout(title, bodyHtml, buttonLabel, url) {
  return `<!doctype html><html><body style="margin:0;background:#0F2645;padding:32px 16px;font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif">
  <div style="max-width:480px;margin:0 auto;background:#162E52;border:1px solid #1f4a7a;border-radius:12px;padding:32px;color:#E8F2FB">
    <div style="font-size:18px;font-weight:700;margin-bottom:4px">NexGen <span style="color:#00C8FF">AI</span></div>
    <div style="font-size:11px;letter-spacing:1px;color:#5A84A8;margin-bottom:24px">CORVERXIS TECHNOLOGIES</div>
    <h1 style="font-size:20px;margin:0 0 12px">${esc(title)}</h1>
    <div style="font-size:14px;line-height:1.6;color:#B9D0E3">${bodyHtml}</div>
    <p style="margin:28px 0"><a href="${esc(url)}" style="background:#00C8FF;color:#0F2645;text-decoration:none;font-weight:700;padding:12px 22px;border-radius:8px;display:inline-block">${esc(buttonLabel)}</a></p>
    <div style="font-size:12px;color:#7FA3BF;line-height:1.6">If the button doesn't work, paste this link into your browser:<br><span style="word-break:break-all">${esc(url)}</span></div>
  </div></body></html>`;
}

export function createMailer(cfg, { fetchImpl = fetch, log = console } = {}) {
  async function send({ to, subject, html, text }) {
    const res = await fetchImpl('https://api.resend.com/emails', {
      method: 'POST',
      headers: { Authorization: `Bearer ${cfg.resendApiKey}`, 'content-type': 'application/json' },
      body: JSON.stringify({ from: cfg.emailFrom, to: [to], subject, html, text }),
    });
    if (!res.ok) {
      const body = await res.text().catch(() => '');
      throw new Error(`Resend ${res.status}: ${body.slice(0, 200)}`);
    }
  }

  return {
    enabled: cfg.emailEnabled,

    async sendVerification(to, name, token) {
      const url = `${cfg.appUrl}/?verify=${encodeURIComponent(token)}`;
      await send({
        to, subject: 'Verify your NexGen AI email',
        html: layout('Confirm your email', `Hi ${esc(name)}, welcome to NexGen AI. Confirm your email address to activate your account. This link expires in 24 hours.`, 'Verify email', url),
        text: `Hi ${name}, confirm your email for NexGen AI (link valid 24 hours): ${url}`,
      });
    },

    async sendPasswordReset(to, name, token) {
      const url = `${cfg.appUrl}/?reset=${encodeURIComponent(token)}`;
      await send({
        to, subject: 'Reset your NexGen AI password',
        html: layout('Reset your password', `Hi ${esc(name)}, we received a request to reset your password. This link expires in 1 hour. If you didn't ask for this, you can ignore this email — your password won't change.`, 'Choose a new password', url),
        text: `Hi ${name}, reset your NexGen AI password (link valid 1 hour): ${url}\nIf you didn't request this, ignore this email.`,
      });
    },
  };
}

/** Used when email isn't configured. */
export const nullMailer = {
  enabled: false,
  async sendVerification() { throw new Error('email not configured'); },
  async sendPasswordReset() { throw new Error('email not configured'); },
};
