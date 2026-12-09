"""Mobile: read an Android package and say what it ships, from the package itself.

MobSF needs a docker daemon, jadx and apktool need a JRE, and none of the three is a library this
platform can call in-process. What every one of them starts with is the same thing: the binary
`AndroidManifest.xml` inside the APK zip, the resource table, and the string data in the dex files.
Those are readable here with the standard library, so this module reads them and reports what it
found. Nothing in it is a wrapper around a tool that may be absent: `audit()` on a package either
produces facts taken from that package's bytes, or says which structure it could not read.

The decoded XML is our rendering of a binary structure, so a finding quotes the rendering and
names the package's sha256 rather than pretending to quote a text file that does not exist.

Sources for the checks, each named on the finding:
  * exported component without a permission   CWE-926
  * debuggable application                    CWE-489
  * application backup allowed                CWE-312
  * cleartext traffic permitted               CWE-319
  * credential-shaped string in the package   CWE-798
  * minimum SDK below a supported release     CWE-1104
"""
from __future__ import annotations

import hashlib
import re
import struct
import zipfile

# --------------------------------------------------------------------- binary XML
RES_XML_TYPE = 0x0003
RES_STRING_POOL_TYPE = 0x0001
RES_XML_RESOURCE_MAP_TYPE = 0x0180
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_CDATA_TYPE = 0x0104

TYPE_REFERENCE = 0x01
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

#: the android: attributes this module reads, by the resource id a compiled manifest stores.
#: A manifest compiled by aapt keeps the attribute name in the string pool as well, but a
#: manifest that has been through an obfuscator may not, and the id is what the platform
#: actually matches on.
ANDROID_ATTRS = {
    0x01010003: "name",
    0x01010006: "permission",
    0x0101000F: "debuggable",
    0x01010010: "exported",
    0x01010018: "authorities",
    0x0101001D: "allowBackup",
    0x0101020C: "minSdkVersion",
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x01010270: "targetSdkVersion",
    0x01010271: "maxSdkVersion",
    0x010104EC: "usesCleartextTraffic",
    0x01010527: "networkSecurityConfig",
    0x01010001: "label",
    0x01010024: "value",
    0x01010025: "resource",
    0x01010026: "mimeType",
    0x01010027: "scheme",
    0x01010028: "host",
    0x01010029: "port",
    0x0101002A: "path",
}


class Ref(int):
    """A resource id, kept as an int and printed the way a manifest prints it."""

    def __str__(self) -> str:
        return "@0x%08x" % int(self)


class ManifestError(Exception):
    """The package does not carry a manifest this module can read."""


class _StringPool:
    def __init__(self, data: bytes, offset: int):
        (chunk_type, header_size, size) = struct.unpack_from("<HHI", data, offset)
        if chunk_type != RES_STRING_POOL_TYPE:
            raise ManifestError("expected a string pool at offset " + str(offset))
        (self.count, self.style_count, self.flags, strings_start, _styles_start) = struct.unpack_from(
            "<IIIII", data, offset + 8)
        self.utf8 = bool(self.flags & 0x100)
        self.strings = []
        offsets = struct.unpack_from("<" + "I" * self.count, data, offset + header_size)
        base = offset + strings_start
        for rel in offsets:
            self.strings.append(self._read(base + rel, data))

    def _read(self, at: int, data: bytes) -> str:
        if self.utf8:
            # a utf-8 pool stores two lengths before the bytes: the length in utf-16 units, then
            # the length in bytes. Each is one byte, or two when its high bit is set. Reading the
            # first as two bytes unconditionally ate the first character of every string in the
            # pool, which showed up as element names starting one letter late.
            first = data[at]
            at += 2 if first & 0x80 else 1
            length = data[at]
            if length & 0x80:
                length = ((length & 0x7F) << 8) | data[at + 1]
                at += 2
            else:
                at += 1
            return data[at:at + length].decode("utf-8", "replace")
        length = struct.unpack_from("<H", data, at)[0]
        at += 2
        if length & 0x8000:
            length = ((length & 0x7FFF) << 16) | struct.unpack_from("<H", data, at)[0]
            at += 2
        return data[at:at + length * 2].decode("utf-16-le", "replace")

    def get(self, index: int) -> str:
        if 0 <= index < len(self.strings):
            return self.strings[index]
        return ""


def parse_axml(data: bytes) -> dict:
    """A binary XML document as a tree of elements with their attributes.

    Returns {"name": ..., "attrs": {name: value}, "children": [...]}. Values are python values:
    a boolean for a boolean type, an int for a decimal, the resolved string for a string.
    """
    chunk_type, header_size, total = struct.unpack_from("<HHI", data, 0)
    if chunk_type != RES_XML_TYPE:
        raise ManifestError("this is not a binary XML document")
    offset = header_size
    pool = None
    resource_ids = []
    root = None
    stack = []
    while offset < min(total, len(data)):
        node_type, node_header, node_size = struct.unpack_from("<HHI", data, offset)
        if node_size <= 0:
            break
        if node_type == RES_STRING_POOL_TYPE:
            pool = _StringPool(data, offset)
        elif node_type == RES_XML_RESOURCE_MAP_TYPE:
            count = (node_size - node_header) // 4
            resource_ids = list(struct.unpack_from("<" + "I" * count, data, offset + node_header))
        elif node_type == RES_XML_START_ELEMENT_TYPE:
            if pool is None:
                raise ManifestError("an element came before the string pool")
            name_idx = struct.unpack_from("<I", data, offset + 20)[0]
            attr_start = struct.unpack_from("<H", data, offset + 24)[0]
            attr_size = struct.unpack_from("<H", data, offset + 26)[0]
            attr_count = struct.unpack_from("<H", data, offset + 28)[0]
            element = {"name": pool.get(name_idx), "attrs": {}, "android": set(),
                       "children": []}
            # attributeStart counts from the start of the element's own body (after the 16-byte
            # node header), not from the start of the chunk
            for i in range(attr_count):
                at = offset + 16 + attr_start + i * attr_size
                ns_idx, attr_name_idx = struct.unpack_from("<II", data, at)
                raw_idx, _size, _res0, data_type, value = struct.unpack_from("<IHBBI", data, at + 8)
                name = ANDROID_ATTRS.get(resource_ids[attr_name_idx]
                                         if attr_name_idx < len(resource_ids) else -1, "")
                if not name:
                    name = pool.get(attr_name_idx)
                if not name:
                    continue
                if data_type == TYPE_STRING:
                    decoded = pool.get(raw_idx if raw_idx != 0xFFFFFFFF else value)
                elif data_type == TYPE_INT_BOOLEAN:
                    decoded = value != 0
                elif data_type == TYPE_REFERENCE:
                    # a reference is a resource id, not a value: printing the bare integer would
                    # read like a number the manifest set
                    decoded = Ref(value)
                elif data_type in (TYPE_INT_DEC, TYPE_INT_HEX):
                    decoded = value
                elif data_type == TYPE_FLOAT:
                    decoded = struct.unpack("<f", struct.pack("<I", value))[0]
                else:
                    decoded = pool.get(raw_idx) if raw_idx != 0xFFFFFFFF else value
                element["attrs"][name] = decoded
                if ns_idx != 0xFFFFFFFF and pool.get(ns_idx).endswith("android"):
                    element["android"].add(name)
            if stack:
                stack[-1]["children"].append(element)
            else:
                root = element
            stack.append(element)
        elif node_type == RES_XML_CDATA_TYPE:
            # the value of a leaf element such as <domain>example.com</domain> is a text node, so
            # a config read without these comes back with every domain name missing
            if stack and pool is not None:
                index = struct.unpack_from("<I", data, offset + 16)[0]
                stack[-1]["text"] = (stack[-1].get("text") or "") + pool.get(index)
        elif node_type == RES_XML_END_ELEMENT_TYPE:
            if stack:
                stack.pop()
        offset += node_size
    if root is None:
        raise ManifestError("the document had no elements")
    return root


# --------------------------------------------------------------------- facts
def _walk(element, wanted, found=None):
    found = [] if found is None else found
    if element.get("name") == wanted:
        found.append(element)
    for child in element.get("children") or []:
        _walk(child, wanted, found)
    return found


def _as_bool(value, default=False):
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1")
    return default


def _as_int(value, default=0):
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip(), 0)
    except (TypeError, ValueError):
        return default


COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")


def manifest_facts(root: dict) -> dict:
    """What the manifest says, with the parts that were inferred marked as inferred."""
    if root.get("name") != "manifest":
        raise ManifestError("the root element is " + repr(root.get("name")) + ", not manifest")
    attrs = root.get("attrs") or {}
    facts = {
        "package": str(attrs.get("package") or ""),
        "version_code": _as_int(attrs.get("versionCode")),
        "version_name": str(attrs.get("versionName") or ""),
        "min_sdk": 0,
        "target_sdk": 0,
        "permissions": [],
        "components": [],
        "application": {},
    }
    for sdk in _walk(root, "uses-sdk"):
        sdk_attrs = sdk.get("attrs") or {}
        facts["min_sdk"] = _as_int(sdk_attrs.get("minSdkVersion"))
        facts["target_sdk"] = _as_int(sdk_attrs.get("targetSdkVersion"))
    for perm in _walk(root, "uses-permission") + _walk(root, "uses-permission-sdk-23"):
        name = str((perm.get("attrs") or {}).get("name") or "")
        if name:
            facts["permissions"].append(name)
    applications = _walk(root, "application")
    if applications:
        app_attrs = applications[0].get("attrs") or {}
        facts["application"] = {
            "name": str(app_attrs.get("name") or ""),
            "debuggable": _as_bool(app_attrs.get("debuggable")),
            "allow_backup": _as_bool(app_attrs.get("allowBackup"), default=True),
            "allow_backup_explicit": "allowBackup" in app_attrs,
            "uses_cleartext": _as_bool(app_attrs.get("usesCleartextTraffic"), default=False),
            "cleartext_explicit": "usesCleartextTraffic" in app_attrs,
            "network_security_config": str(app_attrs.get("networkSecurityConfig") or ""),
            "full_backup_content": str(app_attrs.get("fullBackupContent") or ""),
            "data_extraction_rules": str(app_attrs.get("dataExtractionRules") or ""),
        }
        for component in applications[0].get("children") or []:
            tag = component.get("name")
            if tag not in COMPONENT_TAGS:
                continue
            comp_attrs = component.get("attrs") or {}
            filters = _walk(component, "intent-filter")
            if "exported" in comp_attrs:
                exported = _as_bool(comp_attrs.get("exported"))
                basis = "android:exported in the manifest"
            elif filters:
                # before API 31 a component with an intent filter is reachable from other apps
                # whether or not the manifest says so, which is the rule this records
                exported = True
                basis = "an intent filter and no android:exported, which is exported before API 31"
            else:
                exported = False
                basis = "no intent filter and no android:exported"
            actions, categories = [], []
            for intent_filter in filters:
                for action in _walk(intent_filter, "action"):
                    name_value = str((action.get("attrs") or {}).get("name") or "")
                    if name_value:
                        actions.append(name_value)
                for category in _walk(intent_filter, "category"):
                    name_value = str((category.get("attrs") or {}).get("name") or "")
                    if name_value:
                        categories.append(name_value)
            facts["components"].append({
                "kind": tag,
                "name": str(comp_attrs.get("name") or ""),
                "actions": actions,
                "categories": categories,
                "exported": exported,
                "exported_basis": basis,
                "permission": str(comp_attrs.get("permission") or ""),
                "authorities": str(comp_attrs.get("authorities") or ""),
                "intent_filters": len(filters),
            })
    return facts


def render_manifest(root: dict, indent: int = 0) -> str:
    """The decoded document as text, which is what a finding quotes."""
    lines = []
    pad = "  " * indent
    attrs = root.get("attrs") or {}
    rendered = " ".join((("android:" if key in (root.get("android") or set()) else "") + key +
                         '="' + str(value) + '"')
                        for key, value in attrs.items() if not isinstance(value, list))
    lines.append(pad + "<" + str(root.get("name")) + (" " + rendered if rendered else "") + ">")
    for child in root.get("children") or []:
        lines.append(render_manifest(child, indent + 1))
    return "\n".join(lines)


# --------------------------------------------------------------------- the package
DEX_MAGIC = b"dex\n"


def inventory(path: str) -> dict:
    """What is in the archive: dex files, native libraries, resources, signature files."""
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        sizes = {info.filename: info.file_size for info in archive.infolist()}
    dex = [name for name in names if name.endswith(".dex") and name.startswith("classes")]
    native = [name for name in names if name.startswith("lib/") and name.endswith(".so")]
    signature = [name for name in names if name.upper().startswith("META-INF/")
                 and name.upper().rsplit(".", 1)[-1] in ("RSA", "DSA", "EC", "SF")]
    return {
        "entries": len(names),
        "dex": sorted(dex),
        "native_libraries": sorted(native),
        "signature_files": sorted(signature),
        "assets": len([name for name in names if name.startswith("assets/")]),
        "largest": sorted(((sizes[name], name) for name in names), reverse=True)[:5],
        "unsigned": not signature,
    }


SECRET_PATTERNS = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "high"),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "high"),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "high"),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"), "high"),
    ("stripe_secret", re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b"), "high"),
    ("basic_auth_url", re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s:/@]+:[^\s:/@]+@[^\s/]+"), "medium"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"), "medium"),
)

PRINTABLE = re.compile(rb"[\x20-\x7e]{8,}")


def package_configs(path: str) -> dict:
    """The config documents a package ships that change what its manifest means.

    A manifest attribute is only the default. `android:usesCleartextTraffic="true"` is overridden by
    a network security config that denies cleartext per domain, and `android:allowBackup="true"` is
    narrowed by a backup rule that excludes the files carrying credentials. Both are binary XML
    resources, so both are read here with the manifest's parser.

    The files are not under res/xml with their own names: a release build renames resources
    (res/8G.xml in the F-Droid package is the network security config). So every entry that starts
    with the binary XML magic is decoded and the ones we want are picked by their root element,
    which is the name the platform matches on too.
    """
    found = {"network": {"present": False, "base_cleartext": None, "domain_configs": []},
             "backup_rule": {"present": False, "kind": "", "includes": [], "excludes": []},
             "files_read": 0, "xml_entries": 0}
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            if info.is_dir() or info.file_size > 2_000_000:
                continue
            data = archive.read(info.filename)
            if len(data) < 8 or data[:2] != b"\x03\x00":
                continue
            found["xml_entries"] += 1
            try:
                root = parse_axml(data)
            except (ManifestError, struct.error, IndexError):
                continue
            found["files_read"] += 1
            name = root.get("name")
            if name == "network-security-config" and not found["network"]["present"]:
                network = found["network"]
                network["present"] = True
                for child in root.get("children") or []:
                    attrs = child.get("attrs") or {}
                    if child.get("name") == "base-config":
                        if "cleartextTrafficPermitted" in attrs:
                            network["base_cleartext"] = _as_bool(attrs["cleartextTrafficPermitted"])
                    elif child.get("name") == "domain-config":
                        domains = [(domain.get("text") or "").strip()
                                   for domain in _walk(child, "domain")]
                        network["domain_configs"].append({
                            "domains": [domain for domain in domains if domain],
                            "cleartext": (_as_bool(attrs["cleartextTrafficPermitted"])
                                          if "cleartextTrafficPermitted" in attrs else None),
                        })
            elif name in ("full-backup-content", "data-extraction-rules") and \
                    not found["backup_rule"]["present"]:
                rule = found["backup_rule"]
                rule["present"] = True
                rule["kind"] = name
                for child in root.get("children") or []:
                    for element in _walk(child, "include") + _walk(child, "exclude"):
                        entry = {"tag": element.get("name"),
                                 "domain": str((element.get("attrs") or {}).get("domain") or ""),
                                 "path": str((element.get("attrs") or {}).get("path") or "")}
                        (rule["includes"] if entry["tag"] == "include"
                         else rule["excludes"]).append(entry)
    return found


def network_config(path: str) -> dict:
    """Just the network security config, for callers that want nothing else."""
    return package_configs(path)["network"]


def dex_strings(path: str, limit: int = 200_000) -> list:
    """Printable runs out of the dex files, which is where a compiled-in literal lives."""
    out = []
    with zipfile.ZipFile(path) as archive:
        for name in archive.namelist():
            if not (name.startswith("classes") and name.endswith(".dex")):
                continue
            data = archive.read(name)
            if not data.startswith(DEX_MAGIC):
                continue
            for match in PRINTABLE.finditer(data):
                out.append(match.group(0).decode("ascii", "replace"))
                if len(out) >= limit:
                    return out
    return out


def secret_leads(strings) -> list:
    """Credential-shaped strings, with the match masked so the report never carries the secret."""
    seen, leads = set(), []
    for text in strings:
        for name, pattern, severity in SECRET_PATTERNS:
            match = pattern.search(text)
            if not match:
                continue
            masked = match.group(0)[:4] + "*" * max(0, len(match.group(0)) - 8) + match.group(0)[-4:]
            key = (name, masked)
            if key in seen:
                continue
            seen.add(key)
            leads.append({"kind": name, "severity": severity, "masked": masked,
                          "context": text[:120]})
    return leads


# --------------------------------------------------------------------- the checks
#: API level to the Android release, and the last one that still receives security updates.
SUPPORTED_MIN_SDK = 24


def audit(path: str) -> dict:
    """Read one package and return its facts, its inventory, its leads and its findings."""
    with open(path, "rb") as fh:
        raw = fh.read()
    digest = hashlib.sha256(raw).hexdigest()
    with zipfile.ZipFile(path) as archive:
        try:
            manifest_bytes = archive.read("AndroidManifest.xml")
        except KeyError:
            raise ManifestError("the archive has no AndroidManifest.xml, so it is not an APK")
    root = parse_axml(manifest_bytes)
    facts = manifest_facts(root)
    files = inventory(path)
    configs = package_configs(path)
    strings = dex_strings(path)
    leads = secret_leads(strings)
    findings = check(facts, files, leads, configs)
    return {
        "path": path,
        "sha256": digest,
        "bytes": len(raw),
        "package": facts["package"],
        "facts": facts,
        "inventory": files,
        "network_config": configs["network"],
        "backup_rule": configs["backup_rule"],
        "xml_entries_read": configs["files_read"],
        "strings_read": len(strings),
        "leads": leads,
        "manifest_text": render_manifest(root),
        "findings": findings,
    }


def _finding(check_id, title, severity, cwe, fact, inference, remediation, quote, impact):
    return {"check_id": check_id, "title": title, "severity": severity, "cwe": cwe,
            "fact": fact, "inference": inference, "remediation": remediation,
            "quote": quote, "impact": impact}


def check(facts: dict, files: dict, leads: list, configs: dict | None = None) -> list:
    """The checks this module can stand behind, each one read off the package's own content."""
    out = []
    configs = configs or {}
    network = configs.get("network") or {}
    rule = configs.get("backup_rule") or {}
    app = facts.get("application") or {}
    package = facts.get("package") or "the package"

    if app.get("debuggable"):
        out.append(_finding(
            "android-debuggable", "The application is built debuggable", "high", "CWE-489",
            "android:debuggable=\"true\" on the application element of " + package + ".",
            "A debuggable package lets any process on the device that can attach a debugger read "
            "and change the app's memory, including session tokens the app holds.",
            "Build release packages with debuggable off; the flag is set by the build type, so "
            "the release variant must not inherit it.",
            "<application android:debuggable=\"true\">", "the running app's memory is readable "
            "by anything that can attach a debugger to it"))

    # a backup rule only narrows the check when it covers the domains that carry credentials and
    # session state. An exclude for one domain out of four is a rule, not a restriction.
    sensitive = {"sharedpref", "database", "file"}
    whole_domain = {entry["domain"] for entry in rule.get("excludes") or []
                    if entry.get("path") in ("", ".", "/")}
    restricted = sensitive.issubset(whole_domain) or (
        bool(rule.get("includes"))
        and not any(entry["domain"] in sensitive for entry in rule["includes"]))
    if app.get("allow_backup") and not restricted:
        basis = ("android:allowBackup is not set, which is true by default"
                 if not app.get("allow_backup_explicit") else "android:allowBackup=\"true\"")
        if rule.get("present"):
            covered = ", ".join(sorted({entry["domain"] for entry in rule.get("excludes") or []})) \
                or "nothing"
            basis += (" and the " + rule["kind"] + " rule excludes only: " + covered)
        out.append(_finding(
            "android-allow-backup", "Application data can be backed up off the device", "medium",
            "CWE-312", basis + " for " + package + ".",
            "Without a backup rule that excludes it, the app's private files can be copied off the "
            "device through adb backup or the platform backup transport.",
            "Set android:allowBackup=\"false\" or ship a backup rule that excludes the files that "
            "carry credentials and session state.",
            "<application android:allowBackup=\"true\">" if app.get("allow_backup_explicit")
            else "<application> with no android:allowBackup",
            "the app's private data can leave the device through a backup"))

    base = network.get("base_cleartext")
    if app.get("uses_cleartext") and base is not False:
        out.append(_finding(
            "android-cleartext-traffic", "The application permits cleartext HTTP", "medium",
            "CWE-319",
            "android:usesCleartextTraffic=\"true\" on the application element of " + package +
            ("" if not network.get("present") else
             ", and the network security config does not set base-config "
             "cleartextTrafficPermitted=\"false\"" ) + ".",
            "Any request the app makes over http:// is allowed by the platform, so a network "
            "position can read or change it.",
            "Turn cleartext off and name the exceptions in a network security config, so an "
            "http:// call fails at the platform rather than silently succeeding.",
            "<application android:usesCleartextTraffic=\"true\">",
            "traffic the app sends in the clear can be read or changed on the network"))
    elif facts.get("target_sdk") and facts["target_sdk"] < 28:
        out.append(_finding(
            "android-cleartext-traffic", "Cleartext HTTP is permitted by the target SDK", "medium",
            "CWE-319",
            "targetSdkVersion is " + str(facts["target_sdk"]) +
            ", and the platform permits cleartext by default below API 28.",
            "Until the app targets API 28 the platform does not block http:// for it, so any "
            "request that slips to http is sent in the clear.",
            "Raise targetSdkVersion to 28 or later, or set usesCleartextTraffic=\"false\".",
            "<uses-sdk android:targetSdkVersion=\"" + str(facts["target_sdk"]) + "\">",
            "traffic the app sends in the clear can be read or changed on the network"))

    for component in facts.get("components") or []:
        if not component.get("exported") or component.get("permission"):
            continue
        kind = component["kind"]
        # a launcher entry is exported on purpose: the home screen has to be able to start it, and
        # reporting it would be reporting the app for being an app. An activity that answers MAIN
        # is the entry the launcher starts, whether it declares the launcher category itself or
        # is pointed at by an alias. It is still counted in the inventory, just not called a
        # finding.
        if kind in ("activity", "activity-alias") and \
                "android.intent.action.MAIN" in (component.get("actions") or []):
            continue
        severity = {"provider": "high", "service": "medium", "receiver": "medium",
                    "activity": "low", "activity-alias": "low"}.get(kind, "medium")
        out.append(_finding(
            "android-exported-" + kind,
            "Exported " + kind + " with no permission: " + component["name"], severity, "CWE-926",
            "<" + kind + " android:name=\"" + component["name"] + "\" android:exported=\"true\"> "
            "and no android:permission (" + component["exported_basis"] + ")." +
            (" It answers: " + ", ".join(component.get("actions") or []) + "."
             if component.get("actions") else ""),
            "Any app on the device can send it an intent" +
            (" and, for a provider, query or write the content it publishes" if kind == "provider"
             else "") + ".",
            "Set android:exported=\"false\" where nothing outside the app needs it, or require a "
            "signature-level permission on the component.",
            "<" + kind + " android:name=\"" + component["name"] + "\" android:exported=\"true\">",
            "another app on the device can reach this " + kind + " directly"))

    if facts.get("min_sdk") and facts["min_sdk"] < SUPPORTED_MIN_SDK:
        out.append(_finding(
            "android-min-sdk-unsupported", "The app installs on Android releases without security "
            "updates", "low", "CWE-1104",
            "minSdkVersion is " + str(facts["min_sdk"]) + ", below API " +
            str(SUPPORTED_MIN_SDK) + ".",
            "The package will install on platform versions that no longer receive security fixes, "
            "so a defect in that platform is not fixed for the users who run it.",
            "Raise minSdkVersion to a release that still receives security updates.",
            "<uses-sdk android:minSdkVersion=\"" + str(facts["min_sdk"]) + "\">",
            "the app runs on a platform that no longer receives security updates"))

    for lead in leads:
        out.append(_finding(
            "android-hardcoded-credential", "A credential-shaped string is compiled into the "
            "package: " + lead["kind"], lead["severity"], "CWE-798",
            "A string matching the " + lead["kind"] + " pattern is present in the package's dex "
            "data (" + lead["masked"] + ").",
            "A credential compiled into a package is readable by anyone who has the package, and "
            "the package is on every device that installed it.",
            "Move the credential to the server side, rotate it, and ship a package without it.",
            lead["masked"], "a secret shipped in the app is in the hands of everyone who has it"))

    if files.get("unsigned"):
        out.append(_finding(
            "android-unsigned-package", "The package carries no signature files", "medium",
            "CWE-345",
            "No META-INF signature file is present in the archive.",
            "An unsigned package cannot be verified as coming from its stated publisher.",
            "Sign the package with the publisher key before it is distributed.",
            "META-INF: no signature file", "the package's publisher cannot be verified"))
    return out
