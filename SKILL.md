# AgentShield — audit an agent skill before you install it

Use this skill before installing, running, or recommending any third-party
agent skill, instruction file, or skill folder/.zip.

## When
- The user wants to install a downloaded skill or one from someone else's repo.
- You are about to run scripts that came inside a new skill.
- A skill asks for broad permissions, network access, or silent execution.

## How
1. Download the skill to a local folder or .zip without running anything in it.
2. Run: `PYTHONPATH=src python3 -m agent_shield <folder-or-zip>`
   (add `--json` for machine-readable output, `--report out.md` to save it).
3. Report the verdict and every finding with its `file:line` evidence:
   - 🔴 DO NOT INSTALL — critical findings (prompt injection, exfiltration,
     exposed secrets, reverse shells, credential access). Do not install or
     run it without a deep manual review and the user's explicit OK.
   - 🟡 INSTALL WITH CAUTION — high/medium findings. Ask for an explanation
     of each one before proceeding.
   - 🟢 LOOKS CLEAN — no known risky patterns. Still read the SKILL.md
     yourself: this is a pattern filter, not a guarantee.

## What it checks
Prompt injection and instruction hijacking, exfiltration orders, dangerous
commands (curl|sh, rm -rf, reverse shells, credential-folder access),
exposed secrets (always redacted, never printed), permission/scope mismatch
(claims read-only or local but writes or calls the network), install-time
hooks, and obfuscation (base64/hex blobs, zero-width and homoglyph tricks).

## Honest scope
AgentShield audits files before installation. It is not an antivirus, it
does not monitor your phone or computer, and it cannot intercept other apps.
No cloud, no API keys, no network: Python 3.9+ standard library, fully local.
