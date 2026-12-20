# AI providers and budget controls

SENTINEL uses the Go `internal/ai.Client` interface. The API handler selects a configured provider profile; provider calls are server-side only.

## Supported profiles

| Request provider | Protocol | Environment |
|---|---|---|
| `openai` | OpenAI Chat Completions | `SENTINEL_OPENAI_API_KEY`, `SENTINEL_OPENAI_BASE_URL`, `SENTINEL_OPENAI_MODEL` |
| `anthropic` | Anthropic Messages | `SENTINEL_ANTHROPIC_API_KEY`, `SENTINEL_ANTHROPIC_ENDPOINT`, `SENTINEL_ANTHROPIC_MODEL` |
| `google` | Google OpenAI-compatible endpoint | `SENTINEL_GOOGLE_API_KEY`, `SENTINEL_GOOGLE_BASE_URL`, `SENTINEL_GOOGLE_MODEL` |
| `groq` | OpenAI-compatible | `SENTINEL_GROQ_API_KEY`, `SENTINEL_GROQ_BASE_URL`, `SENTINEL_GROQ_MODEL` |
| `openrouter` | OpenAI-compatible | `SENTINEL_OPENROUTER_API_KEY`, `SENTINEL_OPENROUTER_BASE_URL`, `SENTINEL_OPENROUTER_MODEL` |
| `openai-compatible` | Custom OpenAI-compatible endpoint | `SENTINEL_AI_ENDPOINT`, `SENTINEL_AI_API_KEY`, `SENTINEL_AI_MODEL` |

Set `SENTINEL_AI_DEFAULT_PROVIDER` to choose the default. The API request may choose a configured profile by name. A profile is unavailable unless its endpoint, model, and key are configured. Verify provider model names and pricing with the provider before use.

## Example

Configure these values in the private `.env` file (never commit it):

```dotenv
SENTINEL_AI_DEFAULT_PROVIDER=openai
SENTINEL_OPENAI_API_KEY=replace-with-your-own-key
SENTINEL_OPENAI_MODEL=your-current-model-id

# Optional second provider profile:
SENTINEL_ANTHROPIC_API_KEY=replace-with-your-own-key
SENTINEL_ANTHROPIC_MODEL=your-current-claude-model-id
```

Restart the API after changing environment values. API keys are not sent to the browser, stored in PostgreSQL, or returned by the API. In this prototype, keys are deployment-level configuration; per-user encrypted BYOK vaults and organization-level provider credentials are not implemented.

## Limits

- Input is capped by `SENTINEL_AI_MAX_INPUT_CHARS` (default 12,000).
- Evidence field is capped at 8,000 characters.
- Output is capped by `SENTINEL_AI_MAX_OUTPUT_TOKENS` (default 1,200).
- Per-subject daily token budget is `SENTINEL_AI_DAILY_TOKEN_BUDGET` (default 20,000).
- Optional daily estimated USD budget is `SENTINEL_AI_DAILY_USD_BUDGET`.
- When USD budget is enabled, configure `SENTINEL_AI_INPUT_USD_PER_1K` and `SENTINEL_AI_OUTPUT_USD_PER_1K` using the actual configured model's current price per 1,000 tokens. The cost ledger is an estimate, not provider billing data.
- Concurrent requests reserve token and estimated cost budgets in PostgreSQL before provider calls.

## Structured output and safety

The model must return a JSON object with `summary`, `observations`, and `limitations`. Each observation requires a title, explanation, evidence references, and confidence. Unknown fields and invalid confidence values are rejected.

Evidence is untrusted data. Model output is advisory and cannot authorize work, change scope, call tools, approve jobs, or submit disclosures. No tool calling is enabled in this gateway.
