"""STRIDE sanity checks and explicit DFD coverage audit."""
import sys
from pathlib import Path
from collections import Counter
import csv
import pytest
ROOT = Path(__file__).resolve().parent.parent
if not (ROOT / 'network.json').exists():
    ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'script'))
sys.path.insert(0, str(ROOT))
from LOADER import load_network
from STRIDE import enumerate_threats, HEADER, PROPERTIES

@pytest.fixture
def model():
    return load_network(ROOT / 'network.json')

@pytest.fixture
def rows(model):
    return [dict(zip(HEADER, r)) for r in enumerate_threats(model)]

def test_unique_ids(rows):
    assert len({r['id'] for r in rows}) == len(rows)

def test_required_fields(rows):
    assert all(all(str(r[k]).strip() for k in HEADER) for r in rows)

def test_categories_and_properties(rows):
    assert all(PROPERTIES[r['STRIDE category']] == r['violated property'] for r in rows)

def test_distribution(rows):
    assert Counter(r['STRIDE category'] for r in rows) == dict(S=5,T=37,R=4,I=41,D=63,E=15)

def test_data_store_coverage(model, rows):
    elements = {r['element'] for r in rows}
    assert all(h['id']+' store: '+a in elements for h in model['network']['hosts'] for a in h['data_assets'])

def test_external_entities(model, rows):
    assert {f['src'] for f in model['network']['data_flows'] if f['src'].startswith('ext-')} <= {r['element'] for r in rows}

def test_cve_evidence(model, rows):
    for r in rows:
        if r['evidence'].startswith('CVE-'):
            assert any(r['element']==h['id']+' '+h['name'] and any(v['cve']==r['evidence'] for v in h['vulnerabilities']) for h in model['network']['hosts'])

def test_dfd_coverage_audit(model, rows):
    elements = {r['element'] for r in rows}
    audit = []
    for h in model['network']['hosts']:
        label = h['id']+' '+h['name']
        audit.append(('Process',label,label in elements,'No direct process candidate under current rules' if label not in elements else 'Candidate present'))
    for f in model['network']['data_flows']:
        label = f['id']+' '+f['src']+' -> '+f['dst']
        audit.append(('Flow',label,label in elements,'Logical flow not supported by modeled service reachability' if label not in elements else 'Candidate present'))
    assert {a[1].split()[0] for a in audit if not a[2]} == {'H12','H23','H24','F5','F6','F7'}
    out = ROOT / 'output'; out.mkdir(exist_ok=True)
    with (out / 'stride_coverage.csv').open('w',newline='',encoding='utf-8') as fp:
        w=csv.writer(fp); w.writerow(['type','element','covered','note']); w.writerows(audit)
