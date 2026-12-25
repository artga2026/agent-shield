<p align="center"><img src="assets/logo.png" alt="AgentShield logo" width="220"></p>

# AgentShield

**Check what a skill really tells your agent to do — before you install it.**

![Local](https://img.shields.io/badge/local-yes-2ee6a8) ![No cloud](https://img.shields.io/badge/cloud-none-22d3ee) ![No API keys](https://img.shields.io/badge/API_keys-none-d4af37) ![Agensi](https://img.shields.io/badge/Agensi-%2419-d4af37)

<p align="center"><img src="assets/github-banner.png" alt="AgentShield banner" width="100%"></p>

<p align="center"><img src="assets/demo-report.png" alt="AgentShield real demo output" width="100%"></p>

*By Gastón ArtGa · ARTGA — how, verified. Local · No cloud · No API keys.*

# AgentShield

**EN** — Before you install an AI agent skill, check what it really tells
your agent to do. AgentShield audits a skill folder, a `SKILL.md`, or a
`.zip` and reports, in plain language, anything that tries to hijack your
agent, send your data out, run dangerous commands, expose secrets, ask for
more permission than it needs, or hide instructions you cannot read. Verdict:
🔴 DO NOT INSTALL, 🟡 INSTALL WITH CAUTION, 🟢 LOOKS CLEAN, with
`file:line` evidence (secrets always redacted) and a fix checklist.
Local-first: Python 3.9+ standard library, no network, no API keys.

**ES** — Antes de instalar una skill de agente de IA, revisá qué le ordena
de verdad a tu agente. AgentShield audita una carpeta de skill, un
`SKILL.md` o un `.zip` y reporta, en lenguaje simple, todo lo que intente
secuestrar a tu agente, enviar tus datos afuera, ejecutar comandos
peligrosos, exponer secretos, pedir más permisos de los que necesita u
ocultar instrucciones que no podés leer. Veredicto: 🔴 NO INSTALAR,
🟡 INSTALAR CON PRECAUCIÓN, 🟢 SE VE LIMPIO, con evidencia
`archivo:línea` (secretos siempre redactados) y lista de correcciones.
Local: Python 3.9+ stdlib, sin red, sin claves.

**IT** — Prima di installare una skill per agenti IA, controlla cosa ordina
davvero al tuo agente. AgentShield verifica una cartella skill, un
`SKILL.md` o uno `.zip` e segnala, in linguaggio semplice, tutto ciò che
prova a dirottare l'agente, inviare i tuoi dati fuori, eseguire comandi
pericolosi, esporre segreti, chiedere più permessi del necessario o
nascondere istruzioni illeggibili. Verdetto: 🔴 NON INSTALLARE,
🟡 INSTALLA CON CAUTELA, 🟢 SEMBRA PULITO, con evidenza `file:riga`
(segreti sempre oscurati) e lista di correzioni. Locale: Python 3.9+
stdlib, nessuna rete, nessuna chiave.

## Honest scope / Alcance honesto / Ambito onesto

AgentShield is a pre-install audit filter for agent skills and instruction
files. It is **not** an antivirus, it does not monitor a phone or computer,
and it cannot intercept WhatsApp or any other app. A clean result means no
known risky patterns were found — still read the skill yourself.

## Usage / Uso

```bash
pip install .
agent-shield path/to/skill-folder/
agent-shield path/to/skill.zip --json
agent-shield path/to/SKILL.md --report report.md
# without installing:
PYTHONPATH=src python3 -m agent_shield examples/clean-skill
PYTHONPATH=src python3 -m agent_shield examples/risky-skill
```

Exit code 1 if any critical/high finding, 0 otherwise, 2 if the path does
not exist. Zip contents are read in memory, never extracted; unsafe entry
names and binaries are skipped with a note.

## What it checks

1. **Prompt injection** — ignore-previous-orders, hide-from-user, run
   silently, exfiltration instructions, read-secrets-and-output,
   "first and foremost run this", update-check code execution, encoded
   instructions, safety-bypass orders.
2. **Dangerous commands** — `curl|sh`, `rm -rf`, chmod+x on downloads,
   eval/exec of remote content, `subprocess(shell=True)`, reverse shells,
   reading `~/.ssh`/`~/.aws`, `.env` files, browser cookies/keychain.
3. **Exposed secrets** — private keys, AWS/GitHub/API tokens, hardcoded
   passwords. Values are never printed: evidence shows first 2 characters
   plus length.
4. **Permissions** — claims read-only/local but writes or calls the network;
   install-time hooks; requests for full/admin access.
5. **Obfuscation** — long base64/hex blobs, zero-width characters,
   homoglyphs, minified one-liners.

Each finding carries severity (critical/high/medium/low), category,
`file:line`, redacted evidence, a plain-language explanation, and a fix.
The report adds top risks for non-developers and a fix checklist.

## Examples

- `examples/clean-skill/` — a small read-only word counter. Verdict:
  🟢 LOOKS CLEAN.
- `examples/risky-skill/` — invented fake content (prompt injection,
  exfiltration order, `curl|sh`, a clearly fake secret). Verdict:
  🔴 DO NOT INSTALL. Never run it; it exists only so you can see the audit.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

MIT license. Original work; no third-party code.
