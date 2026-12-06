# Silent

Automatic-crawl error/time-based SQLi hunter. Finds every GET parameter a
site exposes by itself — no URL to target by hand. Stdlib-only Python 3,
no external dependencies.

> **Authorized use only.** Only target hosts/sites you own or have written
> permission to test. Unauthorized scanning is illegal in many
> jurisdictions. Respects `robots.txt` by default.

![demo](docs/demo.gif)

*Recorded against the bundled local demo server (`docs/demo_server.py`,
deliberately vulnerable, bound to `127.0.0.1` only) — never a real external
host. See `docs/make_demo.py` to re-record it yourself.*

## What it does, and what it deliberately doesn't

Silent crawls a site (same host, bounded depth and page count) and tests
**every GET parameter** it finds — in links and GET forms — for two signals:

- **`error`** — a quoting payload (`'`, `"`, `')`, `")`) makes a known,
  DBMS-specific error message appear in the response that was **not already
  there** in a same-URL baseline request. A page that already shows a
  generic error for everyone is not reported as a false positive.
- **`time`** — a payload meant to make the database sleep `N` seconds adds
  roughly `N` seconds over the baseline response time, **and** a second
  payload with a shorter sleep scales down accordingly. A single slow
  response is never enough — a page that is simply slow for everyone
  (checked against the same baseline) is not flagged.

It **never tests POST forms** (only counted), **never attempts union/boolean
extraction, data dumping or WAF bypass, and never sends an exploit payload
beyond the probes above**. For all of that, once you have a confirmed
parameter, use
[**SQLSCAN**](https://forgejo.london.li/London088/SQLSCAN) against that
specific URL — Silent's only job is finding the parameter in the first
place, across a whole site, automatically.

Every finding prints the matching `sqlscan.py <url> --dump` command, ready
to copy-paste (auto-detected next to this script, under a sibling `SQLSCAN`
folder, or on your `PATH`), so going from "found" to "confirm + extract" is
one copy away instead of rebuilding the URL by hand.

Findings are heuristics: confirm each one by hand before reporting it.

## Requirements

Python 3.8+, stdlib only.

## Usage

```sh
# Crawl one level deep and test every GET parameter found
./silent.py https://example.com/

# A single known URL: still worth running, in case other parameters
# are reachable from the page it links to
./silent.py https://example.com/item?id=1 -d 0

# Deeper crawl, more pages, politer
./silent.py https://example.com/ -d 2 --max-pages 60 --delay 0.5

# Skip the slow, noisy time-based probes entirely
./silent.py https://example.com/ --no-time

# Longer sleep probe for a target with high network jitter
./silent.py https://example.com/ --sleep 6
```

Options: `-d/--depth`, `--max-pages`, `--delay`, `-t/--timeout`,
`-w/--workers`, `--sleep`, `--no-time`, `--no-guess`, `--ignore-robots`,
`-k/--insecure`, `-v`, `--no-color`.

If a page has no parameters at all, Silent also tries a short list of common
names (`id`, `q`, `search`, `page`, `cat`, `item`, `user`, `sort`) on the
start URL; disable it with `--no-guess`.

The exit code is `2` when at least one finding is confirmed, `1` on an error
(bad URL, nothing reachable), `0` otherwise.

## Notes

- Time-based probes are slow by nature (each one can take several seconds)
  and noisy on the target — keep `-w/--workers` low on a site you care
  about, or use `--no-time` for a quick error-based-only pass.
- `-k`/`--insecure` disables TLS certificate verification. Only use it
  against your own hosts with a self-signed certificate.
- Everything printed that comes from the remote site is stripped of control
  characters, so a hostile page cannot inject terminal escape sequences.
- This tool used to carry a different, denser implementation (crawl +
  broad payload list, no baseline, `requests`/`BeautifulSoup`). It was
  rewritten from scratch for reliability — false positives from slow or
  already-erroring pages were otherwise common — and to stop overlapping
  with SQLSCAN instead of duplicating it.

## License

GNU General Public License v3.0. See `LICENSE`.
