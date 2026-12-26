# NexGen AI — API

Create a key in the app (**API** button). Keys look like `nxk_…`, are shown once, and are stored hashed.

## POST /api/v1/run
```bash
curl -X POST https://YOUR-APP/api/v1/run \
  -H "Authorization: Bearer nxk_YOUR_KEY" -H "Content-Type: application/json" \
  -d '{"prompt":"Summarise the risks in this contract: ..."}'
```
Body: `{"prompt": "..."}` or `{"messages":[{"role":"user","content":"..."}]}` (up to 2 MB).

Response `200`:
```json
{ "id": "123", "output": "## RESEARCH_AGENT ...", "usage": {"input_tokens": 120, "output_tokens": 900}, "remaining_runs": 41 }
```
| Status | Meaning |
|---|---|
| 401 | missing, invalid or revoked key |
| 402 | the key owner has no active plan |
| 429 | monthly allowance used, per-minute limit, or too many concurrent runs |
| 503 | service busy or unavailable — try again later or contact support@corverxis.com |

Each call counts as one run on the owner's plan. Failed calls (5xx) are not counted. Revoke a key any time in the app.

## Using connections from the API
Connections are created in the app (**Connections**). Then pass their ids:
```json
{ "prompt": "Which deals look at risk?",
  "context": [{ "connectionId": "12", "op": "deals" }],
  "deliver": { "connectionId": "13" } }
```
`context` (max 3) reads data first; `deliver` posts the result to a Slack/webhook connection afterwards. The response adds
`"delivery": {"ok": true, "name": "..."}`. A connection problem returns `400` with a plain-language message and does not use a run.
