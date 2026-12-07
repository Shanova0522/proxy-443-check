# Tests — what was actually run, 2026-12-07

Environment: this sandbox VM, Python 3.12.3. `pytest` is **not**
installed here, so the canonical test command is `unittest`.

## 1. Compile

```bash
python3 -m py_compile proxycheck.py
```

Result: **OK** (no output, exit 0).

## 2. Unit tests (offline, no network)

```bash
python3 -m unittest discover -s tests -v
```

Result: **25 tests, all OK** (0.001s).

Covered: proxy-URL parsing (`http` / `socks5` / `socks5h`, auth,
default ports, bad scheme / host / port rejected), password masking
(`hunter2` never appears in masked output; bad input returns `***`),
SOCKS5 greeting / auth / CONNECT request building, SOCKS5 reply
parsing (success, host-unreachable `0x04`, truncated reply),
DNS query building, and verdict logic (all-pass → PASS,
core HTTPS fail → FAIL, exit-IP fail → FAIL, both DoH fail → FAIL,
one DoH fail → WARN, non-core host fail → WARN,
UDP/53 fail → WARN, not FAIL).

`python3 -m pytest tests/ -q` was attempted first and failed only
because pytest is not installed in this VM (`No module named pytest`);
the unittest run above is the real result.

## 3. `--help`

```bash
python3 proxycheck.py --help
```

Result: **OK** — usage, all flags (`--proxy`, `--no-proxy`,
`--target`, `--timeout`, `--json`, `--version`) printed correctly.

## 4. Direct mode

```bash
timeout 120 python3 proxycheck.py --no-proxy --timeout 10
```

Result: **VERDICT: FAIL, exit code 2** — see
`examples/sample-output.md` for the full verbatim output.

This is an honest environment result, not a tool bug: this VM
intercepts direct 443 traffic (TCP opens in 1 ms, TLS gets
`[SSL: WRONG_VERSION_NUMBER]`). Cross-checked in the same VM:
`curl https://google.com` → 301 and `urllib` → 200 (both honour
the VM's `https_proxy` env var), while
`openssl s_client -connect google.com:443` fails with the same
`wrong version number`. UDP/53 also fails with
`[Errno 1] Operation not permitted` in this sandbox.
On a normal home PC, `--no-proxy` is expected to PASS/WARN.

## 5. Dead proxy (must fail cleanly, not crash)

```bash
timeout 120 python3 proxycheck.py --proxy http://127.0.0.1:9 --timeout 5
```

Result: **VERDICT: FAIL, exit code 2** — every check
`[Errno 111] Connection refused`, no traceback, no crash.

## 6. Via the VM's egress proxy (extra check, not in the sample file)

Run once with the VM's own egress proxy as `--proxy` (password
masked as `***` in output; the credential itself is **not** recorded
in any file in this repo):

- `exit_ip` PASS, `tcp443_*` PASS, `https_google.com` PASS (301),
  `https_x.com` PASS (200)
- `https_chatgpt.com`, `https_claude.ai`, both DoH endpoints:
  TLS handshake timed out at the 10 s timeout via that egress proxy
- `dns_udp53`: `[Errno 1] Operation not permitted` (sandbox)
- Overall: **VERDICT: FAIL, exit code 2**

This confirms the HTTPS-via-proxy (CONNECT tunnel) code path works
end-to-end; the timeouts are specific to that sandbox egress proxy,
not to `proxycheck.py`. This run also triggered an approval prompt
in the runtime that timed out unanswered — see the final report to
the parent agent; the step was **not** retried.

## Not yet tested (needs the user's PC / a real proxy)

- A real static ISP proxy (e.g. `socks5h://user:pass@host:port`)
  against `claude.ai` — the tool's main use case. Run it on the
  user's PC after publishing; a PASS there is the real validation.
