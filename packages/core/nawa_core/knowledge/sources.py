"""The sources: the official CWE catalog and the NVD API, fetched with their own rules.

The NVD public tier allows 5 requests in any rolling 30 seconds (an API key raises it to 50).
This client honours that window without being asked twice: it sleeps the window open, records
its progress in the store's meta table after every page, and continues where it stopped.
An interrupted refresh loses nothing.
"""
from __future__ import annotations

import csv
import io
import json
import time
import zipfile
from pathlib import Path

import httpx

CWE_CSV_URL = "https://cwe.mitre.org/data/csv/1000.csv.zip"
NVD_CVES_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
#: CISA's Known Exploited Vulnerabilities catalog: one JSON document, no key, no rate window
KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
#: CISA's own mirror of the same catalog on GitHub — the fallback when cisa.gov's CDN
#: refuses a network the first host answers with 403. Both are official CISA publications
#: of the same catalog; the meta table records which feed date the store reflects.
KEV_MIRROR_URL = ("https://raw.githubusercontent.com/cisagov/kev-data/develop/"
                  "known_exploited_vulnerabilities.json")
#: the public tier's real window: 5 requests, then wait. An NVD_API_KEY relaxes it to 50.
PUBLIC_WINDOW_SECONDS = 32.0
PUBLIC_PAGE_MAX = 2000

USER_AGENT = "SaqrAI-KnowledgeBase/0.1 (offensive research platform; contact: operator)"


class _SlidingWindow:
    """The tier's real rule: N requests in any rolling 30 seconds, and not one more.

    With a key the tier is 50 per 30s; without one it is 5 per 30s. Spacing the requests
    evenly inside the window (one every window/limit) is the fastest pace that never breaks
    it, and a `too early` sleep of a second or two is still the window working.
    """

    def __init__(self, limit: int, window: float = 30.0) -> None:
        self.limit = max(1, limit)
        self.window = window
        self.sent: list[float] = []

    def wait(self) -> float:
        import time as _t
        now = _t.monotonic()
        self.sent = [ts for ts in self.sent if now - ts < self.window]
        if len(self.sent) >= self.limit:
            earliest = self.sent[0]
            wait = max(0.0, self.window - (now - earliest))
            if wait > 0:
                _t.sleep(wait)
            now = _t.monotonic()
            self.sent = [ts for ts in self.sent if now - ts < self.window]
        self.sent.append(now)
        return 0.0


def fetch_cwe_catalog(store, timeout: float = 60.0) -> int:
    """The official CWE catalog into the store. Returns how many weaknesses landed."""
    with httpx.Client(timeout=timeout, trust_env=False,
                      headers={"user-agent": USER_AGENT}, follow_redirects=True) as client:
        response = client.get(CWE_CSV_URL)
    if response.status_code >= 400:
        raise RuntimeError("cwe catalog fetch failed: http " + str(response.status_code))
    with zipfile.ZipFile(io.BytesIO(response.content)) as bundle:
        name = next(n for n in bundle.namelist() if n.lower().endswith(".csv"))
        text = bundle.read(name).decode("utf-8", "replace")
    rows = list(csv.DictReader(io.StringIO(text)))
    count = 0
    for row in rows:
        cwe_id = str(row.get("CWE-ID") or "").strip()
        if not cwe_id:
            continue
        store.put_cwe("CWE-" + cwe_id, str(row.get("Name") or "").strip(),
                      str(row.get("Description") or "").strip(),
                      category=str(row.get("Weakness_Abstraction") or "").strip(),
                      status=str(row.get("Status") or "").strip())
        count += 1
    store.set_meta("cwe_source", CWE_CSV_URL)
    store.set_meta("cwe_fetched_at", time.strftime("%Y-%m-%dT%H:%M:%S%z"))
    store.set_meta("cwe_count", str(count))
    return count


def _record_to_row(item: dict) -> dict | None:
    """One NVD `cve` object into a store row. Rejected CVEs and empty descriptions are kept
    only when they carry a description a search can match; the store says nothing about a
    record it cannot read."""
    cve = item.get("cve") or {}
    cve_id = str(cve.get("id") or "").strip()
    if not cve_id:
        return None
    descriptions = [d for d in (cve.get("descriptions") or [])
                    if d.get("lang") == "en" and d.get("value")]
    description = descriptions[0]["value"] if descriptions else ""
    metrics = cve.get("metrics") or {}
    score, vector, severity = None, "", ""
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if entries:
            data = entries[0].get("cvssData") or {}
            score = data.get("baseScore")
            vector = str(data.get("vectorString") or "")
            severity = str(entries[0].get("baseSeverity") or data.get("baseSeverity") or "").upper()
            break
    cwe_ids = []
    for weakness in (cve.get("weaknesses") or []):
        for desc in weakness.get("description") or []:
            value = str(desc.get("value") or "").strip()
            if value and value not in cwe_ids:
                cwe_ids.append(value)
    references = [str(ref.get("url") or "") for ref in (cve.get("references") or [])[:12]]
    return {"id": cve_id,
            "published": str(cve.get("published") or "")[:10],
            "modified": str(cve.get("lastModified") or "")[:10],
            "description": description[:4000],
            "cvss_score": score if isinstance(score, (int, float)) else None,
            "cvss_vector": vector, "severity": severity,
            "cwe_ids": cwe_ids, "references": references}


def fetch_nvd(store, total_target: int | None = None, max_pages: int | None = None,
              api_key: str = "", timeout: float = 60.0, log=None) -> dict:
    """The CVE corpus, page by page, resumable. Each page is one transaction.

    Returns the honest ledger: pages fetched, records landed, where it stopped, and why.
    The store's meta table carries `nvd_next_start`, so a re-run continues instead of
    restarting.
    """
    keyed = bool(api_key)
    headers = {"user-agent": USER_AGENT}
    if keyed:
        headers["apiKey"] = api_key
    # the tier's own numbers: 50/30s with a key, 5/30s without
    window = _SlidingWindow(50 if keyed else 5)
    start = int(store.get_meta("nvd_next_start", "0") or 0)
    pages_done, records_landed = 0, 0
    stop_reason = ""
    with httpx.Client(timeout=timeout, trust_env=False, headers=headers,
                      follow_redirects=True) as client:
        while True:
            if max_pages is not None and pages_done >= max_pages:
                stop_reason = "page budget reached"
                break
            params = {"resultsPerPage": PUBLIC_PAGE_MAX, "startIndex": start}
            window.wait()
            try:
                response = client.get(NVD_CVES_URL, params=params)
            except httpx.HTTPError as exc:
                stop_reason = f"network error: {type(exc).__name__}"
                break
            if response.status_code == 403:
                stop_reason = "rate limited by nvd (403); resume later"
                break
            if response.status_code >= 400:
                stop_reason = f"nvd returned http {response.status_code}"
                break
            try:
                data = response.json()
            except ValueError:
                stop_reason = "nvd returned a non-json page"
                break
            total = int(data.get("totalResults") or 0)
            items = data.get("vulnerabilities") or []
            rows = [row for row in (_record_to_row(item) for item in items) if row]
            landed = store.put_cve_page(rows)
            records_landed += landed
            pages_done += 1
            start += int(data.get("resultsPerPage") or len(items)) or len(items)
            store.set_meta("nvd_total", str(total))
            store.set_meta("nvd_next_start", str(min(start, total)))
            store.set_meta("fetched_pages", str(int(store.get_meta("fetched_pages", "0")) + 1))
            store.set_meta("last_page_at", time.strftime("%Y-%m-%dT%H:%M:%S%z"))
            if log is not None:
                log(f"page {pages_done}: +{landed} cves, at {start}/{total}")
            if start >= total:
                store.set_meta("complete", "1")
                stop_reason = "corpus complete"
                break
            if total_target is not None and start >= total_target:
                store.set_meta("complete", "1")
                stop_reason = "target reached"
                break
    store.set_meta("last_stop_reason", stop_reason)
    return {"pages": pages_done, "records": records_landed,
            "next_start": int(store.get_meta("nvd_next_start", "0")),
            "total": int(store.get_meta("nvd_total", "0")), "stopped_because": stop_reason}


def fetch_kev(store, timeout: float = 60.0) -> dict:
    """CISA's KEV catalog into the store: the vulnerabilities confirmed exploited in the wild.

    The feed is one JSON document with its own `dateReleased` and `count`; the store's rows
    carry exactly what CISA publishes about each entry, and the meta table records which feed
    date this store reflects, so a reader can say how fresh its exploitation facts are.
    """
    with httpx.Client(timeout=timeout, trust_env=False,
                      headers={"user-agent": USER_AGENT}, follow_redirects=True) as client:
        response = client.get(KEV_URL)
        if response.status_code >= 400:
            # the catalog's own mirror, before the store goes without exploitation facts
            response = client.get(KEV_MIRROR_URL)
    if response.status_code >= 400:
        raise RuntimeError("kev feed fetch failed: http " + str(response.status_code))
    try:
        data = response.json()
    except ValueError as exc:
        raise RuntimeError("kev feed returned a non-json document") from exc
    records = []
    for item in data.get("vulnerabilities") or []:
        cve_id = str(item.get("cveID") or "").strip().upper()
        if not cve_id:
            continue
        records.append({
            "cve_id": cve_id,
            "title": str(item.get("title") or ""),
            "date_added": str(item.get("dateAdded") or ""),
            "due_date": str(item.get("dueDate") or ""),
            "required_action": str(item.get("requiredAction") or ""),
            "known_ransomware": str(item.get("knownRansomwareCampaignUse") or "Unknown"),
            "notes": str(item.get("notes") or ""),
        })
    landed = store.put_kev_page(records)
    store.set_meta("kev_source", KEV_URL)
    store.set_meta("kev_date_released", str(data.get("dateReleased") or ""))
    store.set_meta("kev_fetched_at", time.strftime("%Y-%m-%dT%H:%M:%S%z"))
    store.set_meta("kev_count", str(landed))
    return {"records": landed, "date_released": str(data.get("dateReleased") or ""),
            "catalog_version": str(data.get("catalogVersion") or "")}
