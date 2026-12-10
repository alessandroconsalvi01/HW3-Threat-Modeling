"""Enumerate configuration-grounded STRIDE threat candidates, not proven attacks."""
import argparse
from pathlib import Path
from collections import Counter
from LOADER import load_network, build_graph, write_csv, plt

ROOT = Path(__file__).resolve().parent.parent
PROPERTIES = dict(S='Authentication', T='Integrity', R='Accountability', I='Confidentiality', D='Availability', E='Authorization')
# Conservative analyst tags for the supplied CVEs; not an external catalogue mapping.
TAGS = dict(zip('2021-41773 2021-26855 2019-11510 2011-2523 2017-0144 2019-0708 2021-4034 2021-34527 2021-3156 2020-1472 2017-7494 2022-26134 2021-22205 2017-5638 2022-0847 2021-44228 2012-2122 2016-5195 2022-22965 2018-7600 2018-15473 2021-43798'.split(), 'I I I E E E E E E E E E E E T E S E E E I I'.split()))
HEADER = ['id','element','STRIDE category','violated property','description','trust-boundary crossed','evidence','precondition']

def enumerate_threats(d):
    n=d['network']; g=build_graph(d); hosts={h['id']:h for h in n['hosts']}; rows=[]
    def zone(a): return hosts[a]['zone'] if a in hosts else 'internet'
    def boundary(a,b): return zone(a)+' -> '+zone(b) if zone(a)!=zone(b) else 'No'
    def add(element,cat,desc,cross,evidence,condition):
        rows.append(['TH%03d'%(len(rows)+1),element,cat,PROPERTIES[cat],desc,cross,evidence,condition])
    for h in n['hosts']:
        a=h['id']; label=a+' '+h['name']; services={s['name']:s['port'] for s in h['services']}
        incoming=list(g.predecessors(a))
        if incoming:
            add(label,'D','Service disruption through excessive requests','Depends on source',a+' reachable services','Access to listening service; capacity limits unknown')
        for v in h['vulnerabilities']:
            p=services[v['service']]; sources=[s for s in incoming if p in g[s][a]['ports']]; cat=TAGS.get(v['cve'][4:])
            if not cat: continue
            if p and not sources: continue
            cross='; '.join(sorted({boundary(s,a) for s in sources})) if p else 'No'
            add(label,cat,'Potential '+PROPERTIES[cat].lower()+' violation associated with '+v['cve']+' on '+v['service'],cross,v['cve'],'Local foothold required' if not p else 'Service reachable from '+', '.join(sources)+'; exploit prerequisites require validation')
        for m in h.get('misconfigurations',[]):
            sources=[s for s in incoming if services[m['service']] in g[s][a]['ports']]
            if sources: add(label,'S',m['description'],'; '.join(sorted({boundary(s,a) for s in sources})),m['id'],'Access from '+', '.join(sources))
        for asset in h['data_assets']:
            for cat,desc in [('I','Unauthorized reading'),('T','Unauthorized modification'),('D','Loss of access')]:
                add(a+' store: '+asset,cat,desc+' of '+asset,'No',a+' data_assets','Host or data-store access with sufficient privileges')
            if asset=='audit-logs': add(a+' store: '+asset,'R','Deletion or alteration of audit evidence','No',a+' audit-logs','Write access to logs; independent retention unknown')
    for f in n['data_flows']:
        a,b=f['src'],f['dst']; src='internet' if a.startswith('ext-') else a
        proto=f['protocol'].lower(); aliases={'postgresql':'postgres'}; name=aliases.get(proto,proto)
        ports=[s['port'] for s in hosts[b]['services'] if s['name']==name] if b in hosts else []
        reachable=g.has_edge(src,b) and any(p in g[src][b]['ports'] for p in ports)
        if not reachable: continue
        label=f['id']+' '+a+' -> '+b; cross=boundary(a,b)
        add(label,'D','Interruption of '+f['data']+' transfer',cross,f['id'],'Ability to disrupt endpoint or network path')
        if proto in ('http','ftp'):
            for cat,desc in [('I','Interception'),('T','Modification')]: add(label,cat,desc+' of '+f['data']+' over '+f['protocol'],cross,f['id'],'On-path access; no additional encryption declared')
        if a.startswith('ext-'):
            add(a,'S','Impersonation of external entity in '+f['data']+' exchange',cross,f['id'],'Ability to defeat or misuse identity checks; authentication details unknown')
            add(a,'R','Dispute of submitted '+f['data'],cross,f['id'],'Insufficient transaction evidence; logging details unknown')
    return rows

def main():
    p=argparse.ArgumentParser(); p.add_argument('--input',type=Path,default=ROOT/'network.json'); p.add_argument('--output',type=Path,default=ROOT/'output'); a=p.parse_args()
    d=load_network(a.input); rows=enumerate_threats(d); a.output.mkdir(parents=True,exist_ok=True)
    write_csv(a.output/'threat_table.csv',HEADER,rows)
    counts=Counter(r[2] for r in rows); write_csv(a.output/'stride_summary.csv',['category','count'],[(c,counts[c]) for c in PROPERTIES])
    fig,ax=plt.subplots(figsize=(8,4)); ax.bar(list(PROPERTIES),[counts[c] for c in PROPERTIES]); ax.set(ylabel='Threat candidates',title='STRIDE threat distribution'); fig.tight_layout(); fig.savefig(a.output/'stride_distribution.png',dpi=180); plt.close(fig)
    print('Threat candidates:',len(rows)); print(' | '.join('%s: %d'%(c,counts[c]) for c in PROPERTIES)); print('Outputs:',a.output)
if __name__=='__main__': main()
