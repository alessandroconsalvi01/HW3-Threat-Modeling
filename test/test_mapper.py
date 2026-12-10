"""Offline validation of Task 3 outputs against cached source catalogs."""
import csv
import hashlib
import json
import re
import subprocess
import sys
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
from collections import Counter
import pytest

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / 'data'
OUT = ROOT / 'output'

def read_csv(name):
    with (OUT / name).open(newline='', encoding='utf-8') as f:
        return list(csv.DictReader(f))

@pytest.fixture(scope='module')
def cves():
    hosts = json.loads((ROOT / 'network.json').read_text())['network']['hosts']
    return {v['cve'] for h in hosts for v in h['vulnerabilities']}

@pytest.fixture(scope='module')
def rows():
    return read_csv('mapping_table.csv')

@pytest.fixture(scope='module')
def mapped(rows):
    return [r for r in rows if r['status'] == 'mapped']

@pytest.fixture(scope='module')
def sources():
    return json.loads((OUT / 'mapping_sources.json').read_text())

def test_cve_coverage(cves, rows):
    assert len(cves) == 22
    assert {r['cve'] for r in rows} == cves

def test_no_duplicates(rows):
    assert len(rows) == len({tuple(sorted(r.items())) for r in rows})

def test_identifiers(rows):
    for r in rows:
        for field, pattern in [('cve',r'CVE-\d{4}-\d{4,}'),('cwe',r'CWE-\d+'),('capec',r'CAPEC-\d+'),('technique',r'T\d{4}(\.\d{3})?')]:
            assert not r[field] or re.fullmatch(pattern,r[field]), r
        assert r['cve']

def test_status_and_stride(rows):
    for r in rows:
        assert r['status'] in {'mapped','unmapped'}
        if r['status']=='mapped':
            assert all(r[k] for k in ('cwe','capec','technique','tactic','stride')) and not r['reason']
            assert set(r['stride'].split(';')) <= set('STRIDE')
        else:
            assert r['reason'] and not r['tactic']

def test_coverage_summary(cves, mapped):
    summary=read_csv('mapping_coverage.csv')
    assert len(summary)==len(cves)
    assert {r['cve'] for r in summary}==cves
    complete={r['cve'] for r in mapped}
    for r in summary:
        assert r['status']==('mapped' if r['cve'] in complete else 'unmapped')
        assert bool(r['reason']) == (r['status']=='unmapped')

def test_nvd_evidence(cves, rows):
    for cve in cves:
        doc=json.loads((DATA/(cve+'.json')).read_text())
        records=[v['cve'] for v in doc['vulnerabilities'] if v['cve']['id']==cve]
        assert len(records)==1
        expected={d['value'] for w in records[0].get('weaknesses',[]) for d in w.get('description',[]) if re.fullmatch(r'CWE-\d+',d['value'])}
        assert {r['cwe'] for r in rows if r['cve']==cve and r['cwe']}==expected

def test_capec_evidence(mapped):
    root=ET.parse(DATA/'capec.xml').getroot()
    for e in root.iter(): e.tag=e.tag.split('}')[-1]
    patterns={'CAPEC-'+p.get('ID'):p for p in root.findall('.//Attack_Pattern')}
    for r in mapped:
        p=patterns[r['capec']]
        assert p.get('Status') not in ('Deprecated','Obsolete')
        assert r['cwe'] in {'CWE-'+w.get('CWE_ID') for w in p.findall('.//Related_Weakness')}
        refs=set()
        for m in p.findall('.//Taxonomy_Mapping'):
            name=m.get('Taxonomy_Name','').upper()
            if 'ATTACK' in name or 'ATT&CK' in name:
                refs.add('T'+(m.findtext('Entry_ID') or '').strip().lstrip('T'))
        assert r['technique'] in refs

def test_attack_evidence(mapped):
    objects=json.loads((DATA/'enterprise-attack.json').read_text())['objects']
    valid=set()
    for o in objects:
        if o['type']!='attack-pattern' or o.get('revoked') or o.get('x_mitre_deprecated'): continue
        for ref in o.get('external_references',[]):
            if ref.get('source_name')=='mitre-attack':
                valid.update((ref['external_id'],p['phase_name']) for p in o.get('kill_chain_phases',[]) if p.get('kill_chain_name')=='mitre-attack')
    assert {(r['technique'],r['tactic']) for r in mapped} <= valid

def test_tactic_counts(mapped):
    expected=Counter(t for _,t in {(r['technique'],r['tactic']) for r in mapped})
    counts=read_csv('tactic_counts.csv')
    actual={r['tactic']:int(r['unique_techniques']) for r in counts}
    assert len(actual)==len(counts)
    assert expected.keys() <= actual.keys()
    assert all(v==expected[k] for k,v in actual.items())
    assert (OUT/'tactic_heatmap.png').read_bytes().startswith(b'\x89PNG\r\n\x1a\n')

def test_source_integrity(cves,sources):
    for key,name in [('CAPEC','capec.xml'),('CWE','cwe.zip'),('ATTACK','enterprise-attack.json')]:
        assert hashlib.sha256((DATA/name).read_bytes()).hexdigest()==sources[key]['sha256']
    assert set(sources['NVD']['records'])==cves
    for cve,meta in sources['NVD']['records'].items():
        assert hashlib.sha256((DATA/(cve+'.json')).read_bytes()).hexdigest()==meta['sha256']

def test_reproducibility(tmp_path,cves):
    # Require all cached files before running: no downloads should be needed.
    assert all((DATA/n).is_file() for n in ['capec.xml','cwe.zip','enterprise-attack.json']+[c+'.json' for c in cves])
    subprocess.run([sys.executable,str(ROOT/'script'/'MAPPER.py'),'--network',str(ROOT/'network.json'),'--data',str(DATA),'--output',str(tmp_path)],check=True,timeout=120)
    for name in ['mapping_table.csv','mapping_coverage.csv','tactic_counts.csv','mapping_sources.json']:
        assert (tmp_path/name).read_bytes()==(OUT/name).read_bytes(),name
