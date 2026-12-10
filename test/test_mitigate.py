import sys
from pathlib import Path
import pytest
ROOT=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(ROOT/'script'))
from MITIGATE import effects,apply,solve,objective,coverage_summary
from AG import build_attack_graph,evaluate
from LOADER import load_network
@pytest.fixture(scope='module')
def model():
    d=load_network(ROOT/'network.json'); g,_=build_attack_graph(d); p,s=evaluate(d,g)
    return d,g,p,s,effects(d,g)
def test_inventory(model):
    d,g,p,s,e=model
    assert len(e)==18
    assert objective(s)==pytest.approx(2.25)
def test_empty(model):
    d,g,p,s,e=model
    assert objective(evaluate(d,apply(d,g,[],e))[1])==objective(s)
def test_patch(model):
    d,g,p,s,e=model
    h=apply(d,g,['M07'],e)
    assert len(evaluate(d,h)[0])==0
    assert len(evaluate(d,g)[0])==10
    assert all(v['ref']!='CVE-2020-1472' for _,_,v in h.edges(data=True))
def test_edr(model):
    d,g,p,s,e=model
    h=apply(d,g,['M14'],e)
    assert objective(evaluate(d,h)[1])==pytest.approx(1.125)
    for a,b,k in e['M14'][2]:
        assert h[a][b][k]['hours']==2*g[a][b][k]['hours']
def test_detection_only(model):
    d,g,p,s,e=model
    assert objective(evaluate(d,apply(d,g,['M18'],e))[1])==objective(s)
def test_monotonicity(model):
    d,g,p,s,e=model
    for mid in e:
        h=apply(d,g,[mid],e)
        assert set(h.edges(keys=True))<=set(g.edges(keys=True))
        assert objective(evaluate(d,h)[1])<=objective(s)
@pytest.mark.parametrize('budget,count',[(74010,39000),(148020,182771)])
def test_selection(model,budget,count):
    d,g,p,s,e=model
    greedy,exact,active,checked=solve(d,g,p,budget,e)
    assert greedy==exact==['M07']
    assert checked==count
    assert sum(m['cost'] for m in d['mitigations'] if m['id'] in exact)<=budget
def test_coverage():
    rows=[dict(method='exact',budget=1,category='E',direct_controls='M07'),dict(method='exact',budget=1,category='E',direct_controls='')]
    assert all(r['total']==2 and r['directly_covered']==1 and r['coverage_not_established']==1 for r in coverage_summary(rows))
