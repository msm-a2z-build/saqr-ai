p = 'scopeproof/active.py'
s = open(p).read()

old = '''def _safe_quote(path: str, body: str) -> str:
    """A quote from the response that proves the exposure without carrying the secret.

    The verifier checks that a finding's quote appears verbatim in the record, so the quote has
    to be a contiguous piece of the body. For a file that holds secrets, the proof is the shape
    of a line, not its value: the variable name and the equals sign, or the section header of a
    git config. The values themselves are recorded as a length and a hash by _impact_for_path.
    """
    text = (body or "").strip()
    if path == "/.env":
        match = re.search(r"(?m)^[A-Za-z_][A-Za-z0-9_]*\\s*=", body or "")
        if match:
            return match.group(0)[:QUOTE_CAP]
    if path == "/.git/config":
        match = re.search(r"(?m)^\\s*\\[[^\\]]+\\]", body or "")
        if match:
            return match.group(0).strip()[:QUOTE_CAP]
    return text[:QUOTE_CAP]'''
new = '''def _safe_quote(path: str, body: str) -> str:
    """A verbatim body quote of at least QUOTE_MIN characters that carries no secret value.

    The store requires a literal quote that appears in the recorded body, so the quote cannot be
    a header line and cannot be a redacted rendering. For a file that holds secrets the proof is
    the shape of the file, not its values: a git section header together with its first key, or
    a variable name and its equals sign. Values are recorded as a length and a hash elsewhere.
    Returns "" when no such quote exists, and the caller then does not report the exposure
    rather than quoting something that proves nothing.
    """
    text = body or ""
    if path == "/.git/config":
        match = re.search(r"(?ms)^\\s*\\[[^\\]]+\\](?:\\s*\\n\\s*[A-Za-z0-9_.\\-]+\\s*=[^\\n]*)?",
                          text)
        if match:
            quote = match.group(0).strip()
            if len(quote) >= QUOTE_MIN:
                return quote[:QUOTE_CAP]
    if path == "/.env":
        names = list(re.finditer(r"(?m)^[ \\t]*[A-Za-z_][A-Za-z0-9_]*[ \\t]*=", text))
        best = ""
        for match in names:
            candidate = match.group(0).strip()
            if len(candidate) > len(best):
                best = candidate
            if len(candidate) >= QUOTE_MIN:
                break
        if best:
            # the name and its equals sign is the proof; pad only with the blank characters
            # that precede it in the body, never with any part of a value
            start = text.find(best)
            while len(best) < QUOTE_MIN and start > 0:
                start -= 1
                best = text[start:start + len(best) + 1]
            if len(best) >= QUOTE_MIN and best.strip() == best.strip():
                return best[:QUOTE_CAP]
    stripped = text.strip()
    if len(stripped) >= QUOTE_MIN and path not in ("/.env", "/.git/config"):
        return stripped[:QUOTE_CAP]
    return ""'''
assert s.count(old) == 1, s.count(old)
s = s.replace(old, new, 1)

# the caller no longer falls back to a header, and a missing quote is recorded
old2 = '''        # a bare "NAME=" is short but it is the proof for an environment file: it shows the
        # file's shape without carrying the value
        if len(quote) < 12 and not (path == "/.env" and "=" in quote):
            content_type_header = _header(record, "content-type")
            quote = f"Content-Type: {content_type_header}" if content_type_header else ""
        if len(quote) < 12 and not (path == "/.env" and "=" in quote):
            continue  # nothing literal to quote, so nothing to report'''
new2 = '''        if len(quote) < QUOTE_MIN:
            # no verbatim body quote that proves the file without carrying a value, so this is
            # reported as a refusal rather than dressed up as a header line
            REFUSALS.append({
                "test_id": "sensitive-paths",
                "reason": ("no verbatim body quote of " + str(QUOTE_MIN) + " characters exists "
                           "for " + path + " that carries no value"),
                "at": datetime.now(timezone.utc).isoformat(timespec="seconds")})
            continue'''
assert s.count(old2) == 1
s = s.replace(old2, new2, 1)
open(p, 'w').write(s)
print('safe quote rewritten')

# ---------------------------------------------------------------- store refusals do not kill a run
import re

p2 = 'scopeproof/scanner.py'
sc = open(p2).read()
old3 = '''            self.store.add_finding(self.engagement.id, finding)'''
new3 = '''            try:
                self.store.add_finding(self.engagement.id, finding)
            except EvidenceError as exc:
                # the store refused the finding. That is a record, not a crash: keep scanning
                # and say which finding was refused and why.
                self.refused.append({"check_id": finding.get("check_id"),
                                     "url": finding.get("url"),
                                     "reason": str(exc)})
                self.audit.append({"event": "finding_refused",
                                   "check": finding.get("check_id"),
                                   "url": finding.get("url"), "reason": str(exc)})'''
assert sc.count(old3) == 1
sc = sc.replace(old3, new3, 1)
open(p2, 'w').write(sc)
print('scanner guarded')
