# dispatch-payload-preflight

A mechanical preflight gate for dispatch/publish drafts: five required
sections, category scanning of any real payload, a split rule when too many
real-world categories mix in one carrier, and a content hash binding a pass
to the exact draft text. Shell only — pure functions and design notes, no
production implementation and no real data.

## What it does

Before a draft is sent anywhere, `evaluate(draft_text, payload_text)` checks:

1. **Five sections** — the draft must carry markdown headings for Goal,
   Read-only steps, Execution steps, Boundaries, and Evidence. Missing
   sections fail the gate (`fail_sections`).
2. **Payload categories** — the payload text is scanned into four
   categories: `real_hostname` (hostname-shaped tokens, excluding
   example.com/.org/.net and `.test`/`.local`/`.example`),
   `prod_path` (absolute paths under home/etc/var/root shapes),
   `credential_var` (names ending in TOKEN/SECRET/PASSWORD/API_KEY/
   PRIVATE_KEY), and `live_channel` (ssh/scp/rsync words, curl with a URL).
3. **Split rule** — a real hostname together with at least three categories
   hit in one payload means the carrier mixes too much real destination
   detail: verdict `fail_split`, split it before sending.
4. **Hash evidence** — a passing draft gets `hash`, the first 12 hex chars
   of its SHA-256, so the approval is bound to the exact text that passed;
   any later edit produces a different hash and needs a fresh pass.

## Where the idea comes from

Dispatch and publish drafts kept getting blocked — or worse, carrying real
destinations — because goal, read-only steps, execution steps, boundaries
and evidence were mixed in one free-form carrier together with real
hostnames, production paths and credential variable names. Review by eye
missed it; relying on memory did not scale. The fix that worked was a
mechanical gate run before anything is sent: the carrier holds only goal,
boundary and evidence standard, operational detail lives in a separate
ledger, the payload is scanned by category (a real hostname plus two more
categories is the danger shape), and a pass leaves a hash in the delivery
record so skipping the gate is visible after the fact.

## Design notes

- Categories, not keyword blocklists: the question is how many kinds of
  real-world detail one carrier mixes, not whether one word appears.
- The hostname is a necessary condition for `fail_split`; paths or variable
  names alone do not force a split.
- Pure functions in `src/preflight.py` (`check_sections`, `scan_payload`,
  `decide`, `pass_hash`, `evaluate`); `src/cli.py` only reads files,
  prints JSON, and maps the verdict to an exit code.
- Example values only (`example.com`, `/home/example/...`); never commit a
  real draft or payload — `config.yaml` and local draft/payload files are
  in `.gitignore`, `config.example.yaml` shows the shape.

## Usage

```bash
python3 -m src.cli --draft draft.md --payload payload.txt
```

Prints JSON: `verdict` (`pass` / `fail_sections` / `fail_split`),
`missing_sections`, `categories_hit`, per-category `hits`, and `hash`
(only on pass). Exit code 0 on pass, 1 otherwise. `--payload` is optional.

## Tests

```bash
python3 -m unittest discover -s test
```

## License

MIT — see `LICENSE`.
