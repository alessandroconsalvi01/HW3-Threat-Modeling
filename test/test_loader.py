"""Task 1 sanity checks; run from the project root with python -m pytest."""
import copy
import json
import sys
import subprocess
from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'script'))
from LOADER import load_network, build_graph

@pytest.fixture
def model():
    return load_network(ROOT / 'network.json')

def test_inventory(model):
    n = model['network']
    cves = [v['cve'] for h in n['hosts'] for v in h['vulnerabilities']]
    assert len(n['hosts']) == 27
    assert len(cves) == 24 and len(set(cves)) == 22
    assert len(n['firewall_rules']) == 28
    assert len(n['trust_relations']) == 9
    assert len(n['data_flows']) == 10
    assert len(model['mitigations']) == 18
    assert sum(m['cost'] for m in model['mitigations']) == 246700

def test_reachability_count(model):
    g = build_graph(model)
    assert len(g) == 28
    assert g.number_of_edges() == 128
    assert all(a != b for a,b in g.edges)

def test_public_access(model):
    g = build_graph(model)
    assert g['internet']['H01']['ports'] == [80,443]
    assert g['internet']['H04']['ports'] == [443]
    assert not g.has_edge('internet','H20')

def test_database_access(model):
    g = build_graph(model)
    assert g['H17']['H20']['ports'] == [3306]
    assert g['H17']['H21']['ports'] == [5432]
    assert not g.has_edge('H17','H22')

def test_no_implicit_access(model):
    g = build_graph(model)
    assert not g.has_edge('H07','H08')
    assert not g.has_edge('H18','H20')
    assert not g.has_edge('H18','H21')
    assert not g.has_edge('H18','H22')
    assert all(0 not in v['ports'] for _,_,v in g.edges(data=True))

def test_first_matching_rule(model):
    d = copy.deepcopy(model)
    r = dict(d['network']['firewall_rules'][0])
    r.update(action='deny', ports=[443])
    d['network']['firewall_rules'].insert(0,r)
    assert build_graph(d)['internet']['H01']['ports'] == [80]

@pytest.mark.parametrize('case', ['duplicate_host','unknown_zone','bad_port','bad_cve','bad_firewall','bad_trust','bad_cost'])
def test_invalid_input(model,tmp_path,case):
    d = copy.deepcopy(model); n=d['network']; h=n['hosts'][0]
    if case=='duplicate_host': n['hosts'].append(copy.deepcopy(h))
    elif case=='unknown_zone': h['zone']='unknown'
    elif case=='bad_port': h['services'][0]['port']=70000
    elif case=='bad_cve': h['vulnerabilities'][0]['cve']='invalid'
    elif case=='bad_firewall': n['firewall_rules'][0]['dst_host']='unknown'
    elif case=='bad_trust': n['trust_relations'][0]['to_host']='unknown'
    elif case=='bad_cost': d['total_mitigation_cost']+=1
    p=tmp_path/'invalid.json'; p.write_text(json.dumps(d),encoding='utf-8')
    with pytest.raises(ValueError): load_network(p)

def test_malformed_json_cli(tmp_path):
    p=tmp_path/'broken.json'; p.write_text('{broken',encoding='utf-8')
    result=subprocess.run([sys.executable,str(ROOT/'script'/'LOADER.py'),'--input',str(p)],capture_output=True,text=True)
    assert result.returncode != 0
    assert 'Validation error:' in result.stderr
