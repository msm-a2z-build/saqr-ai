"""Fill the local intel index from the public corpora, one bounded chunk per invocation.

A sandbox restart kills anything that runs for twenty minutes, so no invocation here is long:
each one fetches a bounded number of pages, writes its state, prints what it did and exits.
Run it again and it continues from the state file. When the last source is done it prints the
final per-source counts, date ranges and on-disk size.

  python3 pull_intel.py --pages 8        # one NVD chunk, or one of the smaller sources
  python3 pull_intel.py --resume         # same thing; the flag says what it does
  python3 pull_intel.py --report         # print the final numbers, fetch nothing
"""
import argparse
import json
import os
import subprocess
import sys
import time
import urllib.parse
import urllib.request

sys.path.insert(0, '/downloads/scopeproof')
from scopeproof import intel

DB = '/downloads/scopeproof/intel/cve.db'
STATE = '/downloads/intel-pull-state.json'
LOG = '/downloads/intel-pull.log'
NVD = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
UA = 'scopeproof-intel/1.0'
NUCLEI_ROOT = '/downloads/nuclei-templates'
SOURCES = ('nvd', 'kev', 'exploitdb', 'metasploit', 'nuclei')


def log(msg):
    line = time.strftime('%H:%M:%S ') + str(msg)
    print(line, flush=True)
    with open(LOG, 'a', encoding='utf-8') as fh:
        fh.write(line + '\n')


def state():
    if os.path.exists(STATE):
        try:
            loaded = json.load(open(STATE))
        except ValueError:
            loaded = {}
    else:
        loaded = {}
    loaded.setdefault('nvd_start', 0)
    loaded.setdefault('nvd_total', 0)
    loaded.setdefault('done', [])
    loaded.setdefault('nuclei_files', 0)
    return loaded


def save(s):
    json.dump(s, open(STATE, 'w'), indent=2)


def get(url, timeout=180):
    req = urllib.request.Request(url, headers={'User-Agent': UA})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def nvd_rows(vulns):
    rows = []
    for item in vulns:
        cve = item.get('cve', {})
        desc = [d.get('value', '') for d in cve.get('descriptions', []) if d.get('lang') == 'en']
        metrics = cve.get('metrics', {})
        score, severity = None, ''
        for key in ('cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'):
            for metric in metrics.get(key, []):
                block = metric.get('cvssData', {})
                if score is None:
                    score = block.get('baseScore')
                    severity = (metric.get('baseSeverity') or block.get('baseSeverity') or '').lower()
        cwes = []
        for weak in cve.get('weaknesses', []):
            for d in weak.get('description', []):
                if d.get('value'):
                    cwes.append(d['value'])
        rows.append({'source': 'nvd', 'adv_id': cve.get('id', ''),
                     'title': (desc[0] if desc else '')[:200],
                     'summary': (desc[0] if desc else '')[:4000],
                     'severity': severity, 'cvss': score,
                     'published': cve.get('published', ''), 'modified': cve.get('lastModified', ''),
                     'url': 'https://nvd.nist.gov/vuln/detail/' + (cve.get('id') or ''),
                     'ecosystem': ','.join(sorted(set(cwes)))[:200]})
    return rows


def nvd_chunk(index, s, pages):
    """Fetch at most `pages` pages of 2000 records. Returns True when the archive is finished."""
    for _page in range(pages):
        start = s['nvd_start']
        total = s['nvd_total']
        if total and start >= total:
            index.rebuild_fts()
            log('nvd archive finished at %s of %s' % (start, total))
            return True
        query = urllib.parse.urlencode({'startIndex': start, 'resultsPerPage': 2000})
        try:
            data = json.loads(get(NVD + '?' + query).decode('utf-8', 'replace'))
        except Exception as exc:  # noqa: BLE001
            log('nvd page at %s failed: %s; stopping this chunk so the next one retries' %
                (start, exc))
            save(s)
            return False
        vulns = data.get('vulnerabilities', [])
        total = data.get('totalResults', 0) or total
        if not vulns:
            index.rebuild_fts()
            log('nvd returned no rows at %s; treating the archive as finished' % start)
            return True
        index.upsert(nvd_rows(vulns), rebuild_fts=False)
        s['nvd_start'] = start + len(vulns)
        s['nvd_total'] = total
        save(s)
        log('nvd %s / %s' % (s['nvd_start'], total))
        if s['nvd_start'] >= total:
            index.rebuild_fts()
            log('nvd archive finished at %s of %s' % (s['nvd_start'], total))
            return True
        time.sleep(6.5)
    index.rebuild_fts()
    return False


def kev(index):
    rows = intel.fetch_kev()
    index.upsert(rows)
    log('kev rows %s' % len(rows))


def exploitdb(index):
    import csv
    import io
    raw = get('https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv')
    text = raw.decode('utf-8', 'replace')
    rows = []
    for row in csv.DictReader(io.StringIO(text)):
        codes = [c.strip() for c in (row.get('codes') or '').split(';') if c.strip()]
        cves = [c for c in codes if c.upper().startswith('CVE-')]
        rows.append({'source': 'exploitdb', 'adv_id': 'EDB-' + (row.get('id') or ''),
                     'title': (row.get('description') or '')[:200],
                     'summary': (row.get('description') or '')[:4000],
                     'severity': '', 'cvss': None,
                     'published': row.get('date_published') or '',
                     'modified': row.get('date_updated') or '',
                     'url': 'https://www.exploit-db.com/exploits/' + (row.get('id') or ''),
                     'ecosystem': ';'.join(cves)[:200],
                     'package': (row.get('platform') or '').strip().lower(),
                     'exploited': 1})
    index.upsert(rows)
    log('exploitdb rows %s' % len(rows))


def metasploit(index):
    raw = get('https://raw.githubusercontent.com/rapid7/metasploit-framework/master/'
              'db/modules_metadata_base.json', timeout=300)
    data = json.loads(raw.decode('utf-8', 'replace'))
    rows = []
    for name, meta in data.items():
        refs = [r for r in (meta.get('references') or [])]
        cves = [r.split(' ')[-1] for r in refs if 'CVE' in r.upper()]
        rows.append({'source': 'metasploit', 'adv_id': name,
                     'title': (meta.get('name') or '')[:200],
                     'summary': (meta.get('description') or '')[:4000],
                     'severity': '', 'cvss': None,
                     'published': (meta.get('disclosure_date') or ''),
                     'modified': (meta.get('disclosure_date') or ''),
                     'url': 'https://github.com/rapid7/metasploit-framework/blob/master/'
                            'modules/' + name,
                     'ecosystem': ';'.join(sorted(set(cves)))[:200],
                     'package': (meta.get('platform') or '').strip().lower(),
                     'exploited': 1})
    index.upsert(rows)
    log('metasploit rows %s' % len(rows))


def nuclei_paths():
    """Every template file, in a stable order, so a chunk can resume at an offset."""
    if not os.path.isdir(NUCLEI_ROOT):
        log('cloning nuclei-templates into ' + NUCLEI_ROOT)
        subprocess.run(['git', 'clone', '--depth', '1',
                        'https://github.com/projectdiscovery/nuclei-templates.git', NUCLEI_ROOT],
                       check=False, capture_output=True)
    found = []
    for base, _dirs, files in os.walk(NUCLEI_ROOT):
        for name in files:
            if name.endswith(('.yaml', '.yml')):
                found.append(os.path.join(base, name))
    found.sort()
    return found


def nuclei_chunk(index, s, files):
    """Parse at most `files` templates. Returns True when every template has been read."""
    import yaml
    paths = nuclei_paths()
    if not paths:
        log('nuclei templates are not on disk, so nothing to index')
        return True
    offset = int(s.get('nuclei_files') or 0)
    if offset >= len(paths):
        log('nuclei templates already read: %s of %s' % (offset, len(paths)))
        return True
    batch = paths[offset:offset + files]
    rows = []
    for path in batch:
        try:
            with open(path, 'r', encoding='utf-8', errors='replace') as fh:
                doc = yaml.safe_load(fh)
        except Exception:  # noqa: BLE001
            continue
        if not isinstance(doc, dict) or 'id' not in doc:
            continue
        info = doc.get('info') or {}
        classification = info.get('classification') or {}
        cves = classification.get('cve-id') or []
        if isinstance(cves, str):
            cves = [cves]
        tags = info.get('tags') or ''
        if isinstance(tags, list):
            tags = ','.join(str(t) for t in tags)
        rows.append({'source': 'nuclei', 'adv_id': str(doc.get('id'))[:200],
                     'title': str(info.get('name') or '')[:200],
                     'summary': (str(info.get('description') or '') + ' | tags: ' +
                                 str(tags))[:4000],
                     'severity': str(info.get('severity') or '').lower(), 'cvss': None,
                     'published': '', 'modified': '',
                     'url': 'https://github.com/projectdiscovery/nuclei-templates/blob/main/'
                            + os.path.relpath(path, NUCLEI_ROOT),
                     'ecosystem': ';'.join(str(c) for c in cves)[:200],
                     'package': str(tags)[:200],
                     'exploited': 1 if str(doc.get('id', '')).startswith('CVE-') else 0})
    if rows:
        index.upsert(rows)
    s['nuclei_files'] = offset + len(batch)
    save(s)
    log('nuclei %s / %s templates read (%s rows in this chunk)' %
        (s['nuclei_files'], len(paths), len(rows)))
    return s['nuclei_files'] >= len(paths)


def ranges(index):
    """First and last published date per source, as the index actually holds them."""
    out = {}
    try:
        rows = index.db.execute(
            "SELECT source, min(published), max(published), count(*) FROM advisories "
            "WHERE published <> '' GROUP BY source").fetchall()
        for source, first, last, count in rows:
            out[source] = {'first': (first or '')[:10], 'last': (last or '')[:10],
                           'dated': count}
    except Exception as exc:  # noqa: BLE001
        log('date ranges unavailable: %s' % exc)
    return out


def report(index, s):
    stats = index.stats()
    print('final intel index')
    print('  path ' + stats['path'])
    print('  rows ' + str(stats['entries']) + '  on disk ' + str(stats['mb']) + ' MB')
    print('  sources ' + ', '.join('%s %s' % (k, v) for k, v in sorted(stats['by_source'].items())))
    print('  exploited-flagged ' + str(stats['exploited']))
    print('  last update ' + str(stats['last_update']))
    for source, span in sorted(ranges(index).items()):
        print('  %s dates %s to %s (%s dated rows)' %
              (source, span['first'], span['last'], span['dated']))
    print('  state done ' + ', '.join(s['done']) + '  nvd ' +
          str(s['nvd_start']) + '/' + str(s['nvd_total']) +
          '  nuclei files ' + str(s['nuclei_files']))
    print('  all sources done: ' + ('yes' if all(x in s['done'] for x in SOURCES) else 'no'))
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--pages', type=int, default=8,
                        help='NVD pages of 2000 records to fetch in this invocation')
    parser.add_argument('--files', type=int, default=400,
                        help='nuclei templates to parse in this invocation')
    parser.add_argument('--resume', action='store_true',
                        help='continue from the state file (the default behaviour)')
    parser.add_argument('--report', action='store_true',
                        help='print the final numbers and fetch nothing')
    args = parser.parse_args()

    index = intel.Index(DB)
    s = state()
    if args.report:
        return report(index, s)
    log('chunk start; nvd at %s of %s; done=%s' % (s['nvd_start'], s['nvd_total'],
                                                   ','.join(s['done']) or 'none'))
    if 'nvd' not in s['done']:
        if nvd_chunk(index, s, args.pages):
            s['done'].append('nvd')
            save(s)
        return _chunk_end(index, s)
    for name, fn in (('kev', lambda: kev(index)), ('exploitdb', lambda: exploitdb(index)),
                     ('metasploit', lambda: metasploit(index))):
        if name in s['done']:
            continue
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
            log('%s failed: %s: %s' % (name, type(exc).__name__, exc))
            return 1
        s['done'].append(name)
        save(s)
        return _chunk_end(index, s)
    if 'nuclei' not in s['done']:
        if nuclei_chunk(index, s, args.files):
            s['done'].append('nuclei')
            save(s)
        return _chunk_end(index, s)
    return _chunk_end(index, s)


def _chunk_end(index, s):
    stats = index.stats()
    print('chunk done: rows %s  %s MB  nvd %s/%s  nuclei files %s  done %s' %
          (stats['entries'], stats['mb'], s['nvd_start'], s['nvd_total'],
           s['nuclei_files'], ','.join(s['done']) or 'none'))
    if all(x in s['done'] for x in SOURCES):
        report(index, s)
    return 0


if __name__ == '__main__':
    sys.exit(main())
