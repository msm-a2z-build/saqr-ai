"""The knowledge base: real CVE and CWE data, indexed locally, readable by agents.

Sources and their honesty:

- CWE: the official MITRE catalog CSV (`cwe.mitre.org/data/csv/1000.csv.zip`), parsed as it
  ships. A category we do not map is stored as unknown, not guessed.
- CVE: the NVD API v2 (`services.nvd.nist.gov/rest/json/cves/2.0`), fetched page by page and
  committed page by page, so an interrupted refresh leaves a consistent store that the next
  refresh continues. The store records which window it covers and when, so "empty" and
  "never fetched" are different answers.

The store is SQLite with FTS5 for text search. Nothing here invents a record: a CVE exists
in this store because a page from NVD put it there, and the store's meta table says so.
"""
