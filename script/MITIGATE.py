"""Task 5: offline mitigation selection on the fixed educational AG model."""
import argparse, csv, itertools, math
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from pathlib import Path
from AG import build_attack_graph, evaluate, export_csv
from LOADER import load_network
ROOT=Path(__file__).resolve().parent.parent

def effects(data,g):
    zones={h['id']:h['zone'] for h in data['network']['hosts']}; zones['internet']='internet'
    result={}
    for m in data['mitigations']:
        removed=set(); blocked={}; scaled=set()
        for a,b,k,e in g.edges(keys=True,data=True):
            edge=(a,b,k); typ=m['type']; ref=e['ref']
            if typ=='patch' and e['kind']=='cve' and [b[0],ref] in m['targets']: removed.add(edge)
            if typ=='remove_trust' and e['kind']=='trust' and ref in m['trusts']: removed.add(edge)
            if typ=='fix_misconfig' and e['kind']=='misconfig' and ref in m['targets']: removed.add(edge)
            if typ=='block_flow':
                ports=set(map(int,e['alternative_ports'].split(';'))) if e['alternative_ports'] else set()
                hits={p for s,t,p in m['flows'] if s in (a[0],zones[a[0]]) and t in (b[0],zones[b[0]]) and p in ports}
                if hits: blocked[edge]=hits
            if typ=='scale_time' and e['kind']=='cve': scaled.add(edge)
        result[m['id']]=(removed,blocked,scaled)
    return result

def apply(data,g,selected,eff=None):
    eff=effects(data,g) if eff is None else eff
    catalog={m['id']:m for m in data['mitigations']}; out=g.copy()
    for mid in sorted(set(selected)):
        removed,blocked,scaled=eff[mid]; m=catalog[mid]
        for a,b,k in removed:
            if out.has_edge(a,b,k): out.remove_edge(a,b,k)
        for (a,b,k),hits in blocked.items():
            if not out.has_edge(a,b,k): continue
            e=out[a][b][k]; ports=set(map(int,e['alternative_ports'].split(';')))-hits
            if not ports: out.remove_edge(a,b,k)
            else: e['alternative_ports']=';'.join(map(str,sorted(ports))); e['port']=min(ports)
        for a,b,k in scaled:
            if out.has_edge(a,b,k):
                e=out[a][b][k]; e['hours']*=m['factor']; e['probability']/=m['factor']
    return out

def objective(summary):
    # Equal weight to each scenario/goal; no scenario frequencies provided.
    return sum(r['target_risk'] for r in summary)

def solve(data,g,paths,budget,eff):
    catalog={m['id']:m for m in data['mitigations']}; ids=sorted(catalog)
    # Removing edges cannot create paths. Drop controls with no effect on any baseline path.
    used={tuple(e) for r in paths for e in r['edges']}
    active=[i for i in ids if used.intersection(eff[i][0] | set(eff[i][1]) | eff[i][2])]
    def cost(s): return sum(catalog[i]['cost'] for i in s)
    def score(s):
        h=apply(data,g,s,eff); maxima={}
        for r in paths:
            if all(h.has_edge(*e) for e in r['edges']):
                risk=r['impact']*math.prod(h[a][b][k]['probability'] for a,b,k in r['edges']); key=(r['scenario'],r['goal']); maxima[key]=max(maxima.get(key,0),risk)
        return sum(maxima.values())
    greedy=[]; current=score(greedy)
    while True:
        choices=[]
        for i in active:
            if i not in greedy and cost(greedy+[i])<=budget:
                val=score(greedy+[i]); gain=current-val
                if gain>1e-12: choices.append((-gain/catalog[i]['cost'] if catalog[i]['cost'] else -math.inf,i,val))
        if not choices: break
        _,i,current=min(choices); greedy.append(i)
    best=(score([]),0,()); checked=0
    cache={}
    for n in range(len(ids)+1):
        for s in itertools.combinations(ids,n):
            c=cost(s)
            if c<=budget:
                checked+=1
                key=tuple(i for i in s if i in active)
                if key not in cache: cache[key]=score(key)
                candidate=(cache[key],c,s)
                if candidate<best: best=candidate
    return greedy,list(best[2]),active,checked

TREATMENTS={
    'S':'reduce: verify identity, MFA and credential controls',
    'T':'reduce: restrict write access and verify integrity',
    'R':'reduce: retain protected audit logs and accountability',
    'I':'reduce: enforce least privilege and encryption',
    'D':'reduce: validate rate limits, capacity and recovery',
    'E':'reduce: patch affected services and restrict privileges'}

def coverage_summary(rows):
    groups={}
    for r in rows:
        for category in (r['category'],'ALL'):
            key=(r['method'],r['budget'],category)
            a=groups.setdefault(key,[0,0]); a[0]+=1; a[1]+=bool(r['direct_controls'])
    return [dict(method=k[0],budget=k[1],category=k[2],total=v[0],directly_covered=v[1],coverage_not_established=v[0]-v[1]) for k,v in groups.items()]

def main():
    p=argparse.ArgumentParser(); p.add_argument('--input',type=Path,default=ROOT/'network.json'); p.add_argument('--output',type=Path,default=ROOT/'output'); p.add_argument('--select',nargs='*',default=None); args=p.parse_args()
    d=load_network(args.input); g,_=build_attack_graph(d); paths,base=evaluate(d,g); eff=effects(d,g); out=args.output; out.mkdir(parents=True,exist_ok=True)
    catalog={m['id']:m for m in d['mitigations']}; plans=[]; comparison=[]; residual=[]
    def record(label,budget,selected,checked=0):
        h=apply(d,g,selected,eff); rr,ss=evaluate(d,h); spent=sum(catalog[i]['cost'] for i in selected)
        plans.append(dict(method=label,budget=budget,selected=';'.join(selected),spent=spent,risk=objective(ss),surviving_paths=len(rr),subsets_checked=checked))
        for before,after in zip(base,ss): comparison.append(dict(method=label,budget=budget,spent=spent,scenario=before['scenario'],goal=before['goal'],before_risk=before['target_risk'],after_risk=after['target_risk'],before_paths=before['path_count'],after_paths=after['path_count']))
        print(plans[-1])
        threatfile=out/'threat_table.csv'
        if threatfile.exists():
            with threatfile.open(encoding='utf-8',newline='') as f:
                for t in csv.DictReader(f):
                    # Only explicit patch/misconfiguration evidence is counted as direct coverage.
                    covered=[]
                    for i in selected:
                        m=catalog[i]
                        if m['type']=='patch' and any(t['element'].split()[0]==host and ref in t['evidence'] for host,ref in m['targets']): covered.append(i)
                        if m['type']=='fix_misconfig' and any(ref in t['evidence'] for ref in m['targets']): covered.append(i)
                    residual.append(dict(method=label,budget=budget,threat=t['id'],category=t['STRIDE category'],direct_controls=';'.join(covered),treatment='reduce: verify patch effectiveness' if covered else TREATMENTS[t['STRIDE category']],note='Direct evidence only; indirect coverage not established'))
    if args.select is not None: record('custom','',sorted(set(args.select)))
    else:
        for fraction in (30,60):
            budget=d['total_mitigation_cost']*fraction//100; greedy,exact,active,checked=solve(d,g,paths,budget,eff); print('Active controls:',active)
            record('greedy',budget,greedy); record('exact',budget,exact,checked)
    critical=[]
    for a,b,k,e in g.edges(keys=True,data=True):
        count=sum((a,b,k) in r['edges'] for r in paths)
        if count: critical.append(dict(kind='edge',reference=e['ref'],source=str(a),target=str(b),key=k,paths_broken=count))
    for host,ref in sorted({(b[0],e['ref']) for a,b,k,e in g.edges(keys=True,data=True) if e['kind']=='cve'}):
        count=sum(any(b[0]==host and g[a][b][k]['kind']=='cve' and g[a][b][k]['ref']==ref for a,b,k in r['edges']) for r in paths)
        if count: critical.append(dict(kind='vulnerability',reference=ref,source='',target=host,key='',paths_broken=count))
    critical.sort(key=lambda r:-r['paths_broken'])
    for name,rows,fields in [('mitigation_plan',plans,['method','budget','selected','spent','risk','surviving_paths','subsets_checked']),('mitigation_comparison',comparison,['method','budget','spent','scenario','goal','before_risk','after_risk','before_paths','after_paths']),('mitigation_critical',critical,['kind','reference','source','target','key','paths_broken']),('mitigation_residual',residual,['method','budget','threat','category','direct_controls','treatment','note'])]: export_csv(out/(name+'.csv'),rows,fields)
    audit=[]
    for mid,m in catalog.items():
        removed,blocked,scaled=eff[mid]; rr,ss=evaluate(d,apply(d,g,[mid],eff))
        audit.append(dict(id=mid,name=m['name'],type=m['type'],cost=m['cost'],removed_edges=len(removed),blocked_edges=len(blocked),scaled_edges=len(scaled),remaining_paths=len(rr),risk=objective(ss),risk_reduction=objective(base)-objective(ss)))
    export_csv(out/'mitigation_effects.csv',audit,list(audit[0]))
    cov=coverage_summary(residual)
    if cov: export_csv(out/'mitigation_coverage.csv',cov,list(cov[0]))
    fig, ax = plt.subplots(figsize=(11, 5.8))
    labels = [r['scenario']+'/'+r['goal'] for r in base]
    x = list(range(len(labels)))
    before = [r['target_risk'] for r in base]
    plan = plans[0]
    after = [r['after_risk'] for r in comparison if r['method']==plan['method'] and r['budget']==plan['budget']]
    same = all([r['after_risk'] for r in comparison if r['method']==p['method'] and r['budget']==p['budget']]==after and p['selected']==plan['selected'] and p['spent']==plan['spent'] for p in plans)
    label = 'After (all plans)' if same and len(plans)>1 else 'After ('+plan['method']+' '+str(plan['budget'])+')'
    for offsets, vals, name in [(-.19,before,'Before'),(.19,after,label)]:
        bars = ax.bar([i+offsets for i in x],vals,.36,label=name)
        for bar,val in zip(bars,vals):
            ax.annotate(format(val,'.3g'),(bar.get_x()+bar.get_width()/2,val),xytext=(0,5),textcoords='offset points',ha='center',fontsize=10)
    ax.set_xticks(x,labels); ax.set_ylabel('Modeled target risk')
    ax.set_ylim(0,max(before+after+[1])*1.28); ax.legend(loc='upper left')
    ax.set_axisbelow(True); ax.grid(axis='y',alpha=.2)
    fig.suptitle('Modeled risk before and after mitigation',fontsize=17,fontweight='bold')
    ax.set_title('Selected: '+(plan['selected'] or 'None')+' | Cost: EUR '+format(plan['spent'],',')+(' | All plans agree' if same and len(plans)>1 else ''),fontsize=11)
    fig.text(.5,.025,'Zero modeled risk does not imply zero organizational risk.',ha='center',fontsize=10)
    fig.tight_layout(rect=(0,.06,1,.93)); fig.savefig(out/'mitigation_before_after.png',dpi=180); plt.close(fig)
    if not residual: print('Warning: threat_table.csv missing; residual coverage not evaluated.')
if __name__=='__main__': main()
