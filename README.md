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
$ aiscrub restore -c      # reads the answer from the clipboard, writes it back restored
```

## Why

Secret scanners (gitleaks, trufflehog) only *find* leaks. `aiscrub` is built for the
copy → paste into AI → copy answer loop: the same value always gets the same
placeholder, so the model's answer stays coherent, and the mapping lets you undo it.

## Install

```bash
pipx install git+https://github.com/optimization222/aiscrub
# or just: curl -O https://raw.githubusercontent.com/optimization222/aiscrub/main/aiscrub.py && python3 aiscrub.py --help
```

## Usage

```bash
aiscrub scrub file.txt          # file -> stdout
cat log | aiscrub scrub         # stdin -> stdout
aiscrub scrub -c                # clipboard -> clipboard (macOS, Wayland, X11, Windows)
aiscrub restore -c              # undo, using the last mapping
aiscrub scrub --keep -c         # keep placeholders stable across several pastes
aiscrub show                    # list placeholders from the last run (values stay hidden)
```

## What it catches

Private key blocks · AWS keys · GitHub tokens · OpenAI/Anthropic keys · Slack tokens ·
JWTs · Bearer/Basic auth · credentials in URLs · emails · IPv4 · phone numbers ·
`password=` / `token:` / `api_key=` style assignments.

## Security notes

- The mapping (placeholder → original) is stored in `~/.aiscrub/last.json` with `0600` permissions. Delete it when done.
- Regex-based: it **reduces** risk, it does not guarantee zero leaks. Skim the output before pasting.

## Roadmap

- [ ] Custom rules via `.aiscrub.toml`
- [ ] Entropy-based detection for unknown token formats
- [ ] Editor / shell integrations
- [ ] Names and addresses (optional local-NER mode)

MIT
