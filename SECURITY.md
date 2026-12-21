# Security Policy

## Scope

CyberShield AI is a **defensive, local-first** security agent: it monitors,
scans and reports on **devices you own or manage**. It deliberately contains
no attack, exploitation or offensive features.

In scope:

- Vulnerabilities in CyberShield itself (unsafe handling of files, paths,
  injection into its dashboard/reports, local privilege issues, secret leaks
  in code or docs).
- Misbehaviour that could make a protection feature silently fail (e.g. a
  block rule that doesn't apply, an alert that never fires).

Out of scope:

- Requests to add offensive capabilities (this project declines those by design).
- Issues in third-party threat feeds / blocklists it downloads.
- Findings about *your own machine's* state — that's what the tool reports, not a vuln.

## Reporting a vulnerability

**Please do not open a public issue for security reports.**

1. Preferred: GitHub → **Security** tab → **Report a vulnerability**
   (private advisory, reaches the maintainer directly).
2. Fallback: email `priyanshuprajapati2693@gmail.com` with subject
   `[SECURITY] <short summary>`.

Include: description, affected version/commit, reproduction steps, impact.
You should get an acknowledgement within a few days; a fix or mitigation will
be discussed before any public disclosure.

## Operational notes for users

- The dashboard API and Android agent are **token-authenticated**
  (`data/devices.token`) — treat that file like a password.
- CyberShield never sends data off your machine; all reports stay local.
