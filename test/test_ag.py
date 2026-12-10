"""Sanity checks for the educational attack graph."""
import sys
from pathlib import Path
import math
import pytest
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'script'))
from AG import build_attack_graph, evaluate, precondition
from LOADER import load_network, build_graph

@pytest.fixture(scope='module')
def model():
    d = load_network(ROOT / 'network.json')
    g, audit = build_attack_graph(d)
    rows, summary = evaluate(d, g)
    return d, g, audit, rows, summary

def test_states(model):
    d,g,*_ = model
    assert len(g)==2*len(d['network']['hosts'])+2
    assert ('internet','none') in g

def test_remote_reachability(model):
    d,g,*_ = model
    reach=build_graph(d)
    for a,b,e in g.edges(data=True):
        if e['port']:
            assert reach.has_edge(a[0],b[0])
            assert e['port'] in reach[a[0]][b[0]]['ports']

def test_local_preconditions(model):
    _,g,*_=model
    for a,b,e in g.edges(data=True):
        if e['kind']=='cve' and not e['port']:
            assert a==(b[0],'user') and b[1]=='root'

def test_audit_coverage(model):
    d,g,audit,*_=model
    expected={(h['id'],v['cve']) for h in d['network']['hosts'] for v in h['vulnerabilities']}
    assert expected <= {(a,b) for a,b,_,_ in audit}

def test_parameters(model):
    _,g,*_=model
    for _,_,e in g.edges(data=True):
        assert 0<e['probability']<=1 and e['hours']>=0

def test_path_validity(model):
    d,g,_,rows,_=model
    starts={s['id']:(s.get('entry_host',s.get('entry_zone')),s['initial_privilege']) for s in d['attacker_scenarios']}
    goals={q['id']:(q['host'],q['privilege']) for q in d['goals']}
    for r in rows:
        p=r['edges']; nodes=[p[0][0]]+[b for a,b,k in p]
        assert nodes[0]==starts[r['scenario']] and nodes[-1]==goals[r['goal']]
        assert len(nodes)==len(set(nodes))
        assert all(g.has_edge(a,b,k) and a==nodes[i] for i,(a,b,k) in enumerate(p))

def test_risk_arithmetic(model):
    d,g,_,rows,_=model
    for r in rows:
        es=[g[a][b][k] for a,b,k in r['edges']]
        assert r['likelihood']==pytest.approx(math.prod(e['probability'] for e in es))
        assert r['mtao_hours']==pytest.approx(sum(e['hours'] for e in es))
        assert r['risk']==pytest.approx(r['likelihood']*r['impact'])

def test_summary_and_ranking(model):
    d,g,_,rows,summary=model
    assert len(summary)==len(d['goals'])*len(d['attacker_scenarios'])
    for s in summary:
        rs=[r for r in rows if (r['scenario'],r['goal'])==(s['scenario'],s['goal'])]
        assert s['path_count']==len(rs)
        assert s['target_risk']==max((r['risk'] for r in rs),default=0)
        assert [r['rank'] for r in rs]==list(range(1,len(rs)+1))
        assert [r['risk'] for r in rs]==sorted((r['risk'] for r in rs),reverse=True)

def test_baseline_regression(model):
    _,g,_,rows,summary=model
    assert (len(g),g.number_of_edges(),len(rows))==(56,156,10)


def test_database_access_is_not_os_control(model):
    _,g,*_=model
    assert ('H20','db-access') in g
    assert g.out_degree(('H20','db-access')) == 0
    assert all(b[1]=='db-access' for a,b,e in g.edges(data=True) if e['ref']=='T9')

def test_unique_trust_transitions(model):
    _,g,*_=model
    keys=[(a,b,e['ref']) for a,b,e in g.edges(data=True) if e['kind']=='trust']
    assert len(keys)==len(set(keys))
