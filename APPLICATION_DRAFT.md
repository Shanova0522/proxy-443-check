# Grok for Builders — application draft (DO NOT SUBMIT yet)

> Status: **draft only, not submitted.** Fill in the placeholders,
> publish the repo to GitHub first, then submit at
> https://grok.com/builders after signing in to Grok.
> Approval is **not guaranteed**; Grok has not published how long
> Ultra lasts, how many builders are accepted, or the exact
> selection criteria. Do not invent a name, email, X handle,
> GitHub username, or project history.

## Identity

- **Which best describes you?** Builder or Creator
- **Full name:** Shanova
- **Email:** shanovabeauty@gmail.com
- **X handle:** [YOUR X HANDLE, e.g. @yourhandle — fill in; X login email is shanovabeauty@gmail.com, but the handle is the @name on the X profile, not the email]
- **GitHub profile:** https://github.com/Shanova0522
- **Link to your work:** https://github.com/Shanova0522/proxy-443-check

## Project description (paste into the application)

> **proxy-443-check** is a tiny, dependency-free Python CLI that checks
> whether a static ISP proxy actually works for Claude, ChatGPT, and
> Google on HTTPS port 443 — including DNS-over-HTTPS on 443 — before
> you pay $3–5 for it or switch a router node to it. I built it after
> buying proxies that connected fine but dropped ordinary 443 traffic
> to claude.ai, and after seeing DoH over 443 fail even though it never
> touches port 53. It runs `python3 proxycheck.py --proxy
> socks5h://user:pass@host:port`, prints a PASS / WARN / FAIL verdict
> with per-check latency, and exits 0 / 1 / 2 for scripting. Stdlib
> only, no pip install, SOCKS5/SOCKS5h implemented by hand, and the
> proxy password is never printed.

## Why I want Grok Ultra

> I want to keep building this tool with Grok Build and the Grok API —
> adding more targets, a small web report, and better SOCKS5 error
> reporting — and to use Grok itself while I learn to build in public
> as a beginner. Ultra would give me one shared usage pool across
> Grok Build, the API, and Grok chat instead of juggling free tiers.

## Checklist before submitting

- [x] Repo published at https://github.com/Shanova0522/proxy-443-check (2026-12-07, commit c5e72760, 8 files, verified by reading back from GitHub)
- [ ] README renders, `python3 -m unittest discover -s tests` passes on your PC
- [ ] Run it once against a real proxy (or `--no-proxy`) and confirm the verdict makes sense
- [ ] Name / email / X handle filled in above — all real, nothing invented (GitHub username Shanova0522 already filled in)
- [ ] You are signed in to the Grok account you want Ultra on before you hit submit
