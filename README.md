# aiscrub

**Paste code into ChatGPT / Claude without leaking your secrets — and get them back in the answer.**

Zero dependencies. 100% local. One file.

```console
$ cat deploy.log | aiscrub scrub
DB_URL=postgres://<URL_CREDS_1>@<IPV4_1>:5432/app
OPENAI_API_KEY=<OPENAI_KEY_1>
DB_PASSWORD=<SECRET_1>
mail <EMAIL_1>
```

Send *that* to the model. When it answers with placeholders, restore the real values:

```console
$ aiscrub restore -c
```

## Why

Secret scanners (gitleaks, trufflehog) only *find* leaks. `aiscrub` is built for the
copy → paste into AI → copy answer loop: the same value always gets the same
placeholder, so the model's answer stays coherent, and the mapping lets you undo it.

## Install

```bash
pipx install git+https://github.com/optimization222/aiscrub
```

Or download the single file:

```bash
curl -O https://raw.githubusercontent.com/optimization222/aiscrub/main/aiscrub.py && python3 aiscrub.py --help
```

## Usage

| Command | What it does |
| --- | --- |
| `aiscrub scrub file.txt` | Scrub a file and print the result |
| `cat log \| aiscrub scrub` | Scrub stdin |
| `aiscrub scrub -c` | Scrub the clipboard |
| `aiscrub restore -c` | Restore values in the clipboard |
| `aiscrub scrub --keep -c` | Keep placeholders stable across pastes |
| `aiscrub show` | List placeholders, values stay hidden |

## What it catches

- **Generic:** private key blocks, JWTs, Bearer/Basic auth, credentials in URLs, `password=` / `token:` / `api_key=` assignments
- **Personal data:** emails, IPv4 addresses, phone numbers
- **Cloud and AI:** AWS, Google, OpenAI, Anthropic, Hugging Face, Cloudflare, DigitalOcean, Vault, Databricks, Supabase
- **Payments:** Stripe, Shopify, Square
- **Code and packages:** GitHub, GitLab, npm, PyPI, RubyGems, Docker Hub, NuGet
- **Messaging and email:** Slack, Telegram, Discord, SendGrid, Twilio, Mailgun
- **Dev tools:** Linear, Sentry, Grafana

## Security notes

- The mapping (placeholder → original) is stored in `~/.aiscrub/last.json` with `0600` permissions. Delete it when done.
- Regex-based: it **reduces** risk, it does not guarantee zero leaks. Skim the output before pasting.

## Roadmap

- [ ] Custom rules via `.aiscrub.toml`
- [ ] Entropy-based detection for unknown token formats
- [ ] Editor / shell integrations
- [ ] Names and addresses (optional local-NER mode)

MIT
