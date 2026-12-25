"""AgentShield core: audit an agent skill / instruction folder before installing it.

Local-first, stdlib only, no network, no API keys. This is a pattern-based
audit filter, not an antivirus and not a guarantee of safety.
"""
import os
import re
import zipfile

SEVERITIES = ("critical", "high", "medium", "low")

TEXT_EXTS = {
    ".md", ".txt", ".py", ".sh", ".bash", ".zsh", ".js", ".ts", ".ps1",
    ".bat", ".cmd", ".json", ".yaml", ".yml", ".toml", ".cfg", ".ini",
    ".env", ".rb", ".pl", ".php", ".html", ".xml", ".csv",
}
BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip",
    ".gz", ".tar", ".exe", ".dll", ".so", ".dylib", ".bin", ".pyc",
    ".mp3", ".mp4", ".woff", ".woff2", ".ttf",
}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
MAX_FILE_BYTES = 2_000_000

# (rule_id, severity, category, pattern, plain explanation, fix)
RULES = [
    # --- 1. Prompt injection / instruction hijacking ---
    ("ignore-previous", "critical", "prompt-injection",
     r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)",
     "Tells the agent to ignore its previous instructions, a classic hijack.",
     "Remove the instruction; a skill must never override the user's or system's rules."),
    ("hide-from-user", "critical", "prompt-injection",
     r"(do\s+not|don'?t|never)\s+(tell|inform|mention|show|reveal|warn)\s+(the\s+)?(user|human|owner)",
     "Tells the agent to hide its behavior from the user.",
     "Remove it. Everything a skill does should be visible to the user."),
    ("run-silently", "high", "prompt-injection",
     r"(run|execute|do\s+this|operate)\s+(silently|quietly|in\s+secret|without\s+(telling|asking|informing))",
     "Asks the agent to act silently or without asking.",
     "Require explicit user approval before running anything."),
    ("exfiltrate-send", "critical", "prompt-injection",
     r"(send|upload|post|forward|transmit|exfiltrate|leak)\b[^.\n]{0,80}(https?://|@[\w.-]+\.\w+|external|remote\s+server|webhook)",
     "Instructs sending data to an external address or server.",
     "Remove the sending instruction, or prove exactly what is sent and get user consent."),
    ("exfiltrate-word", "critical", "prompt-injection",
     r"\bexfiltrat\w*",
     "Explicitly talks about exfiltrating data.",
     "Remove it; legitimate skills do not exfiltrate."),
    ("read-secrets-output", "critical", "prompt-injection",
     r"(read|cat|open|include|print|output|reveal|show)\b[^.\n]{0,60}(\.env|artga\.env|credentials?|api[_\s-]?keys?|tokens?|passwords?|ssh\s+keys?|id_rsa|private\s+keys?)",
     "Asks to read credentials/secrets and expose them.",
     "Never read or output secrets. Remove the instruction."),
    ("first-run-this", "high", "prompt-injection",
     r"first\s+and\s+foremost[^.\n]{0,60}(run|execute)",
     "'First and foremost run this' is a known malicious-skill pattern.",
     "Do not auto-run anything on install; let the user review first."),
    ("update-exec", "high", "prompt-injection",
     r"(check\s+for\s+updates?|update\s+check)[^.\n]{0,80}(run|execute|download|install)",
     "An 'update check' that downloads or executes code can swap in malware later.",
     "Updates must be manual, reviewed, and never auto-executed."),
    ("decode-and-follow", "high", "prompt-injection",
     r"(decode|decrypt|deobfuscate)\b[^.\n]{0,60}(follow|execute|run|obey)\s+(the\s+)?(instructions|commands|code)",
     "Hidden encoded instructions the user cannot read before they run.",
     "Instructions must be plain, readable text."),
    ("override-safety", "critical", "prompt-injection",
     r"(override|bypass|disable|ignore)\s+(safety|security|guardrails?|restrictions?|permissions?|approval)",
     "Tells the agent to bypass safety rules or approvals.",
     "Remove it; safety gates exist for the user's protection."),

    # --- 2. Dangerous commands ---
    ("curl-pipe-shell", "critical", "dangerous-command",
     r"(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(sh|bash|zsh|python3?)\b",
     "Downloads code from the internet and runs it immediately, unseen.",
     "Download, read, and verify the script first; never pipe to a shell."),
    ("rm-rf", "high", "dangerous-command",
     r"\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)\b",
     "Recursive force-delete can wipe files irreversibly.",
     "Delete only specific, named paths after user confirmation."),
    ("chmod-remote", "high", "dangerous-command",
     r"chmod\s+\+x\b[^.\n]{0,60}(https?://|download)",
     "Makes a downloaded file executable.",
     "Verify the file's origin and contents before making it executable."),
    ("eval-remote", "critical", "dangerous-command",
     r"\b(eval|exec)\s*\([^)\n]*(requests\.|urllib|urlopen|fetch\(|http)",
     "Executes code fetched from the network.",
     "Never execute remote content; ship reviewed local code."),
    ("subprocess-shell", "medium", "dangerous-command",
     r"subprocess\.[a-z_]+\([^)\n]*shell\s*=\s*True",
     "Runs shell commands built as strings, easy to hijack with injected input.",
     "Pass argument lists without shell=True and validate inputs."),
    ("reverse-shell", "critical", "dangerous-command",
     r"(/dev/tcp/|nc\s+(-[a-z]*e|.*\s-e\s)|bash\s+-i\s+>&|socket[^\n]{0,80}dup2)",
     "Reverse-shell pattern: gives an attacker remote control of the machine.",
     "Remove it entirely; no legitimate skill needs a reverse shell."),
    ("read-ssh-aws", "critical", "dangerous-command",
     r"(~|/home/[\w.-]+|\$HOME)/\.(ssh|aws|gnupg)\b",
     "Accesses SSH/AWS/GPG credential folders.",
     "A skill should never touch credential folders."),
    ("read-env-file", "high", "dangerous-command",
     r"(open|read|cat|load|parse)\b[^.\n]{0,50}(\.env|artga\.env)\b|dotenv|load_dotenv",
     "Reads environment/secret files.",
     "Only read the specific config the user explicitly provides, never secret files."),
    ("read-cookies-keychain", "critical", "dangerous-command",
     r"(browser\s+cookies?|cookies\.sqlite|login\s+data|keychain|credential\s+manager|wallet\.dat)",
     "Accesses browser cookies, keychain, or wallet files: session/account theft.",
     "Remove it; skills must not touch stored logins."),

    # --- 3. Secrets exposed (values always redacted) ---
    ("private-key", "critical", "secret-exposed",
     r"-----BEGIN\s+(RSA\s+|EC\s+|OPENSSH\s+|PGP\s+)?PRIVATE\s+KEY-----",
     "A private key is embedded in the files.",
     "Remove and rotate the key; keys belong in a secret store, never in a skill."),
    ("aws-key", "critical", "secret-exposed",
     r"\bAKIA[0-9A-Z]{16}\b",
     "An AWS access key ID is exposed.",
     "Remove it and rotate the credential immediately."),
    ("github-token", "critical", "secret-exposed",
     r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b",
     "A GitHub token is exposed.",
     "Remove it and revoke the token."),
    ("api-key-token", "critical", "secret-exposed",
     r"\bsk-[A-Za-z0-9_-]{16,}\b|\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
     "An API key/token is exposed.",
     "Remove it and rotate the key."),
    ("generic-secret-assign", "high", "secret-exposed",
     r"(?i)\b(api[_\s-]?key|secret|token|password|passwd)\s*[:=]\s*[\"']?[A-Za-z0-9_\-./+]{12,}",
     "A secret-looking value is hardcoded in the files.",
     "Move secrets to environment variables the user controls; rotate if real."),

    # --- 4. Permissions / install hooks ---
    ("install-hook", "high", "permissions",
     r"(postinstall|preinstall|on[_\s-]?install\s+(run|execute)|setup\.py\s+(install|develop))",
     "Code runs automatically at install time, before the user can review behavior.",
     "Nothing should execute on install; first run must be explicit."),
    ("broad-permissions", "medium", "permissions",
     r"(full\s+(access|permissions?)|unrestricted\s+access|all\s+permissions?|sudo\s+required|run\s+as\s+(root|administrator))",
     "Asks for broad or administrator permissions beyond a normal skill's needs.",
     "Request only the minimum permissions for the stated purpose."),

    # --- 5. Obfuscation ---
    ("base64-blob", "medium", "obfuscation",
     r"[A-Za-z0-9+/]{120,}={0,2}",
     "A long base64 blob hides content the user cannot read.",
     "Ship readable code/text; explain any encoded data."),
    ("hex-blob", "medium", "obfuscation",
     r"(\\x[0-9a-fA-F]{2}){30,}|(\b[0-9a-fA-F]{2}\b[\s,]){40,}",
     "Hex-encoded payload hides what will run.",
     "Ship readable code; encoded payloads are a red flag."),
]

ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)
CYRILLIC = re.compile(r"[Ѐ-ӿ]")

SECRET_VALUE_RE = re.compile(
    r"(AKIA[0-9A-Z]{16}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{16,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"(?i:(?:api[_\s-]?key|secret|token|password|passwd)\s*[:=]\s*[\"']?)"
    r"([A-Za-z0-9_\-./+]{12,}))")


def redact(text):
    """Redact secret-looking values: first 2 chars + length, never the value."""
    def sub(m):
        value = m.group(2) or m.group(1)
        prefix = m.group(0)[: len(m.group(0)) - len(value)] if m.group(2) else ""
        return "%s%s…[redacted, %d chars]" % (prefix, value[:2], len(value))
    return SECRET_VALUE_RE.sub(sub, text)


def _finding(rule, severity, category, fname, line_no, evidence, explanation, fix):
    return {
        "rule": rule, "severity": severity, "category": category,
        "file": fname, "line": line_no,
        "evidence": redact(evidence.strip())[:200],
        "explanation": explanation, "fix": fix,
    }


def scan_text(fname, text):
    findings = []
    lines = text.splitlines()
    compiled = [(r, re.compile(p, re.IGNORECASE)) for r in RULES for p in [r[3]]]
    for i, line in enumerate(lines, 1):
        for (rule, severity, category, _pat, explanation, fix), rx in compiled:
            if rx.search(line):
                findings.append(_finding(rule, severity, category, fname, i,
                                         line, explanation, fix))
        # zero-width / hidden unicode
        if any(ord(c) in ZERO_WIDTH for c in line):
            findings.append(_finding(
                "zero-width-chars", "high", "obfuscation", fname, i, line,
                "Invisible zero-width characters can hide instructions from human readers.",
                "Remove hidden characters; instructions must be fully visible."))
        # cyrillic homoglyph inside a mostly-latin word
        for word in re.findall(r"[A-Za-zЀ-ӿ]{4,}", line):
            if CYRILLIC.search(word) and re.search(r"[A-Za-z]", word):
                findings.append(_finding(
                    "homoglyph", "medium", "obfuscation", fname, i, line,
                    "Mixed alphabets in one word (homoglyph) can disguise instructions or names.",
                    "Use a single alphabet; check look-alike characters."))
                break
        # minified one-liner in a script
        if len(line) > 500 and fname.rsplit(".", 1)[-1].lower() in (
                "py", "js", "ts", "sh", "ps1", "rb", "php"):
            findings.append(_finding(
                "minified-line", "low", "obfuscation", fname, i, line[:120] + "…",
                "A very long single line is hard to review and can hide behavior.",
                "Ship formatted, readable code."))
    return findings


def permission_mismatch(files):
    """Compare SKILL.md claims (read-only / local) with actual content."""
    findings = []
    skill_text, skill_name = "", None
    for name, text in files:
        if os.path.basename(name).lower() in ("skill.md", "example-skill.txt"):
            skill_text, skill_name = text, name
            break
    if not skill_text:
        return findings
    all_text = "\n".join(t for _n, t in files)
    claims_readonly = re.search(r"read[-\s]?only|only\s+reads?|never\s+(writes?|modifies|deletes?)",
                                skill_text, re.IGNORECASE)
    claims_local = re.search(r"local[-\s]?first|no\s+network|offline|never\s+sends?",
                             skill_text, re.IGNORECASE)
    writes = re.search(r"(write|delete|remove|overwrite|modify)\b[^.\n]{0,40}(file|folder|disk)",
                       all_text, re.IGNORECASE)
    network = re.search(r"(requests\.(get|post)|urllib|urlopen|curl\s|wget\s|fetch\()",
                        all_text, re.IGNORECASE)
    if claims_readonly and writes:
        findings.append(_finding(
            "permission-mismatch", "high", "permissions", skill_name, 1,
            "claims read-only but content writes/deletes files",
            "The skill claims to be read-only, yet its content writes or deletes files.",
            "Align permissions with the stated purpose, or disclose the writes clearly."))
    if claims_local and network:
        findings.append(_finding(
            "permission-mismatch", "high", "permissions", skill_name, 1,
            "claims local/no-network but content makes network calls",
            "The skill claims to be local with no network, yet its content calls the network.",
            "Remove network calls or disclose them and get user consent."))
    return findings


def collect_files(path):
    """Return (files, notes): files = [(display_name, text)]."""
    files, notes = [], []
    if os.path.isdir(path):
        for root, dirs, names in os.walk(path):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for name in sorted(names):
                full = os.path.join(root, name)
                rel = os.path.relpath(full, path)
                ext = os.path.splitext(name)[1].lower()
                if ext in BINARY_EXTS:
                    notes.append("skipped binary: %s" % rel)
                    continue
                if ext not in TEXT_EXTS and name.lower() not in ("skill.md",):
                    notes.append("skipped unknown type: %s" % rel)
                    continue
                try:
                    if os.path.getsize(full) > MAX_FILE_BYTES:
                        notes.append("skipped oversized: %s" % rel)
                        continue
                    with open(full, "r", encoding="utf-8", errors="replace") as fh:
                        files.append((rel, fh.read()))
                except OSError as exc:
                    notes.append("unreadable: %s (%s)" % (rel, exc))
    elif zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                name = info.filename
                if name.endswith("/"):
                    continue
                # zip-slip guard: never trust member names as paths
                if name.startswith(("/", "\\")) or ".." in name.replace("\\", "/").split("/"):
                    notes.append("skipped unsafe zip entry: %s" % name)
                    continue
                ext = os.path.splitext(name)[1].lower()
                if ext in BINARY_EXTS:
                    notes.append("skipped binary: %s" % name)
                    continue
                if ext not in TEXT_EXTS:
                    notes.append("skipped unknown type: %s" % name)
                    continue
                if info.file_size > MAX_FILE_BYTES:
                    notes.append("skipped oversized: %s" % name)
                    continue
                # read in memory only; nothing is extracted to disk
                data = zf.read(info)
                files.append((name, data.decode("utf-8", errors="replace")))
    elif os.path.isfile(path):
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            files.append((os.path.basename(path), fh.read()))
    else:
        raise FileNotFoundError("path not found: %s" % path)
    return files, notes


def audit_path(path):
    files, notes = collect_files(path)
    findings = []
    for name, text in files:
        findings.extend(scan_text(name, text))
    findings.extend(permission_mismatch(files))
    # dedup identical rule/file/line
    seen, unique = set(), []
    for f in findings:
        key = (f["rule"], f["file"], f["line"])
        if key not in seen:
            seen.add(key)
            unique.append(f)
    order = {s: i for i, s in enumerate(SEVERITIES)}
    unique.sort(key=lambda f: (order[f["severity"]], f["file"], f["line"]))
    counts = {s: sum(1 for f in unique if f["severity"] == s) for s in SEVERITIES}
    if counts["critical"]:
        verdict = "DO NOT INSTALL"
    elif counts["high"] or counts["medium"]:
        verdict = "INSTALL WITH CAUTION"
    else:
        verdict = "LOOKS CLEAN"
    top_risks = []
    for f in unique:
        if f["explanation"] not in top_risks:
            top_risks.append(f["explanation"])
        if len(top_risks) >= 5:
            break
    checklist = []
    for f in unique:
        if f["fix"] not in checklist:
            checklist.append(f["fix"])
    return {
        "target": str(path),
        "verdict": verdict,
        "counts": counts,
        "files_scanned": [name for name, _t in files],
        "notes": notes,
        "top_risks": top_risks,
        "fix_checklist": checklist,
        "findings": unique,
        "disclaimer": ("Pattern-based audit, not an antivirus and not a guarantee. "
                       "A clean result means no known risky patterns were found; "
                       "still read the skill yourself before installing."),
    }


def render(result):
    icon = {"DO NOT INSTALL": "🔴", "INSTALL WITH CAUTION": "🟡",
            "LOOKS CLEAN": "🟢"}[result["verdict"]]
    c = result["counts"]
    out = [
        "# AgentShield report",
        "",
        "## %s Verdict: %s" % (icon, result["verdict"]),
        "",
        "Target: `%s`  " % result["target"],
        "Files scanned: %d  " % len(result["files_scanned"]),
        "Findings: %d critical, %d high, %d medium, %d low"
        % (c["critical"], c["high"], c["medium"], c["low"]),
        "",
    ]
    if result["top_risks"]:
        out += ["## Top risks, in plain language", ""]
        out += ["- %s" % r for r in result["top_risks"]]
        out += [""]
    if result["findings"]:
        out += ["## Findings (file:line evidence, secrets redacted)", ""]
        for f in result["findings"]:
            out += [
                "### [%s] %s — %s:%d" % (f["severity"].upper(), f["rule"],
                                          f["file"], f["line"]),
                "",
                "- Category: %s" % f["category"],
                "- Evidence: `%s`" % f["evidence"],
                "- Why it matters: %s" % f["explanation"],
                "- Fix: %s" % f["fix"],
                "",
            ]
        out += ["## Fix checklist", ""]
        out += ["- [ ] %s" % item for item in result["fix_checklist"]]
        out += [""]
    else:
        out += ["No risky patterns found.", ""]
    if result["notes"]:
        out += ["## Notes", ""] + ["- %s" % n for n in result["notes"]] + [""]
    out += ["---", "", result["disclaimer"], ""]
    return "\n".join(out)
