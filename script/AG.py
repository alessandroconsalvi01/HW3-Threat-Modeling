"""Educational threat-model risk graph; no network interaction."""
import argparse
import csv
import json
import math
import time
from pathlib import Path
import networkx as nx
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from LOADER import load_network, build_graph

ROOT = Path(__file__).resolve().parent.parent
# Abstract scenario assumptions, not measured exploit probabilities.
# CVEs without a justified host-control transition are retained in the audit.
LOCAL = {'CVE-2021-4034','CVE-2021-3156','CVE-2022-0847','CVE-2016-5195'}
UNCERTAIN = {'CVE-2021-26855','CVE-2019-11510','CVE-2018-15473','CVE-2021-43798','CVE-2021-41773','CVE-2012-2122'}
ROOT_GRANTS = {'CVE-2017-0144','CVE-2019-0708','CVE-2020-1472','CVE-2011-2523'}

def precondition(source, target, port, local, reach):
    host, privilege = source
    if local:
        return host == target and privilege == 'user'
    return (privilege in ('user','root') or host == 'internet') and reach.has_edge(host,target) and port in reach[host][target]['ports']

def postcondition(host, privilege):
    return (host, privilege)

def build_attack_graph(data):
    reach = build_graph(data)
    hosts = {h['id']:h for h in data['network']['hosts']}
    g = nx.MultiDiGraph()
    g.add_node(('internet','none'))
    for h in hosts:
        for p in ('user','root'): g.add_node((h,p))
    g.add_node(('H20','db-access'))
    audit = []
    reasons = {'CVE-2021-41773':'File disclosure; CGI execution configuration unknown', 'CVE-2021-26855':'SSRF; no host-control chain established', 'CVE-2019-11510':'File disclosure; credential validity and session access unknown', 'CVE-2012-2122':'Database authentication bypass; affected build conditions unknown', 'CVE-2018-15473':'Username enumeration only', 'CVE-2021-43798':'File disclosure; no host-control chain established'}
    def add(a,b,kind,ref,p,t,port=0):
        g.add_edge(a,b,kind=kind,ref=ref,probability=p,hours=t,port=port,alternative_ports=str(port) if port else '')
    for h, row in hosts.items():
        add((h,'root'),(h,'user'),'privilege','inheritance',1.,0.)
        ports = {s['name']:s['port'] for s in row['services']}
        for v in row['vulnerabilities']:
            c = v['cve']; port = ports[v['service']]
            # Conservative baseline: no inferred control from disclosure/authentication-only flaws.
            if c in UNCERTAIN:
                audit.append((h,c,'excluded',reasons[c])); continue
            local = c in LOCAL or port == 0
            # Print Spooler requires an existing authenticated context in this model.
            if c == 'CVE-2021-34527': local = True
            grant = 'root' if local or c in ROOT_GRANTS else 'user'
            count = 0
            for a in list(g):
                if precondition(a,h,port,local,reach):
                    add(a,postcondition(h,grant),'cve',c,.55 if local else .45,4. if local else 8.,0 if local else port); count += 1
            audit.append((h,c,'modeled',str(count)+' transitions'))
        for m in row.get('misconfigurations',[]):
            port = ports[m['service']]; count = 0
            for a in list(g):
                if precondition(a,h,port,False,reach):
                    add(a,(h,m['grants']),'misconfig',m['id'],.35,12.,port); count += 1
            audit.append((h,m['id'],'modeled',str(count)+' transitions'))
    for t in data['network']['trust_relations']:
        a,b=t['from_host'],t['to_host']; typ=t['type']
        # Only trust relations with an explicit compatible listening service.
        expected={'ssh-key':{22},'backup-agent-credentials':{22},'ci-deploy-key':{22},'runner-token':{443},'cached-domain-admin-credentials':{389,445},'domain-admin':{22,445,389},'db-credentials-in-config':{3306,5432}}[typ]
        allowed=expected.intersection(reach[a][b]['ports']) if reach.has_edge(a,b) else set()
        if not allowed:
            audit.append((b,t['id'],'excluded','No compatible declared reachable service')); continue
        for p in ('user','root'):
            if t.get('requires','').startswith('root') and p!='root': continue
            grant = 'db-access' if typ == 'db-credentials-in-config' else t['grants']
            add((a,p),(b,grant),'trust',t['id'],.7,2.,min(allowed))
            g[(a,p)][(b,grant)][max(g[(a,p)][(b,grant)])]['alternative_ports'] = ';'.join(map(str,sorted(allowed)))
        audit.append((b,t['id'],'modeled','Compatible service; credential access assumed'))
    return g,audit

def evaluate(data,g):
    hosts={h['id']:h for h in data['network']['hosts']}; rows=[]; summary=[]
    for s in data['attacker_scenarios']:
        start=(s.get('entry_host',s.get('entry_zone')),s['initial_privilege'])
        for goal in data['goals']:
            begin=time.perf_counter(); target=(goal['host'],goal['privilege']); paths=[]
            for path in nx.all_simple_edge_paths(g,start,target):
                edges=[g[a][b][k] for a,b,k in path]
                likelihood=math.prod(e['probability'] for e in edges)
                hours=sum(e['hours'] for e in edges); impact=hosts[goal['host']]['criticality']
                paths.append(dict(scenario=s['id'],goal=goal['id'],likelihood=likelihood,mtao_hours=hours,impact=impact,risk=likelihood*impact,edges=path))
            paths.sort(key=lambda r:(-r['risk'],r['mtao_hours'],str(r['edges'])))
            for i,r in enumerate(paths,1): r['rank']=i
            rows.extend(paths); summary.append(dict(scenario=s['id'],goal=goal['id'],path_count=len(paths),target_risk=max((r['risk'] for r in paths),default=0),seconds=time.perf_counter()-begin))
    return rows,summary

def export_csv(path,rows,fields):
    with open(path,'w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows(rows)

def draw_graphs(data,g,rows,out):
    from matplotlib.patches import Rectangle, FancyArrowPatch
    from matplotlib.lines import Line2D
    colors=['#b91c1c','#2563eb','#15803d']
    top=sorted(rows,key=lambda r:-r['risk'])[:3]
    zones=[z['id'] for z in data['network']['zones'] if z['id']!='internet']
    starts={(s.get('entry_host',s.get('entry_zone')),s['initial_privilege']):s['id'] for s in data['attacker_scenarios']}
    goals={(q['host'],q['privilege']):q['id'] for q in data['goals']}
    fig,ax=plt.subplots(figsize=(19,13)); pos={('internet','none'):(-1.5,9)}
    for i,z in enumerate(zones):
        x=(i%3)*6; y=8-(i//3)*8
        ax.add_patch(Rectangle((x-.4,y-6.5),5.5,7.3,facecolor='#f8fafc',edgecolor='#94a3b8',linestyle='--',zorder=0))
        ax.text(x,y+.4,z.upper(),weight='bold',fontsize=12)
        for j,h in enumerate(h for h in data['network']['hosts'] if h['zone']==z):
            yy=y-j*.95-.4
            ax.text(x+.05,yy,h['id'],fontsize=9,va='center',weight='bold')
            pos[(h['id'],'user')]=(x+1.6,yy); pos[(h['id'],'root')]=(x+3.9,yy)
            if (h['id'],'db-access') in g: pos[(h['id'],'db-access')]=(x+2.75,yy-.42)
    def arrow(a,b,color,width,rad,alpha=1):
        ax.add_patch(FancyArrowPatch(pos[a],pos[b],arrowstyle='-|>',mutation_scale=12,shrinkA=19,shrinkB=19,connectionstyle='arc3,rad='+str(rad),color=color,linewidth=width,alpha=alpha,zorder=2 if width>1 else 1))
    for a,b in set((a,b) for a,b in g.edges()): arrow(a,b,'#94a3b8',.6,.08,.28)
    for i,r in enumerate(top):
        for a,b,k in r['edges']: arrow(a,b,colors[i],2.2,(i-1)*.16)
    for n,(x,y) in pos.items():
        label=n[1].upper(); extra=starts.get(n) or goals.get(n)
        if extra: label+=' / '+extra
        ax.text(x,y,label,ha='center',va='center',fontsize=8,weight='bold' if extra else 'normal',bbox=dict(boxstyle='round,pad=.38',fc='#dcfce7' if n in starts else '#fef3c7' if n in goals else '#dbeafe' if n[1]=='user' else '#e2e8f0',ec='#334155'),zorder=4)
    handles=[Line2D([0],[0],color=c,lw=2,label='Path %d: %s / %s (risk %.3f)'%(i+1,r['scenario'],r['goal'],r['risk'])) for i,(r,c) in enumerate(zip(top,colors))]
    if handles: ax.legend(handles=handles,loc='upper center',bbox_to_anchor=(.5,-.02),ncol=3,frameon=False)
    ax.set_xlim(-2.6,18); ax.set_ylim(-7,10); ax.axis('off'); ax.set_title('Attack graph by network zone | Green: entry states | Gold: goals',fontsize=16)
    fig.savefig(out/'attack_graph.png',dpi=180,bbox_inches='tight'); plt.close(fig)
    fig,axes=plt.subplots(3,1,figsize=(17,8),squeeze=False)
    for i,ax in enumerate(axes[:,0]):
        ax.axis('off'); ax.set_xlim(0,1); ax.set_ylim(0,1)
        if i>=len(top): continue
        r=top[i]; path=r['edges']; nodes=[path[0][0]]+[b for a,b,k in path] if path else []
        ax.text(.02,.85,'Path %d | %s / %s | Risk %.3f | Likelihood %.3f | MTAO %.1f h'%(i+1,r['scenario'],r['goal'],r['risk'],r['likelihood'],r['mtao_hours']),weight='bold',color=colors[i],fontsize=12)
        xs=[.07+.86*j/max(1,len(nodes)-1) for j in range(len(nodes))]
        for j,n in enumerate(nodes):
            ax.text(xs[j],.43,':'.join(n),ha='center',va='center',bbox=dict(boxstyle='round,pad=.5',fc='white',ec=colors[i]),zorder=3)
        for j,(a,b,k) in enumerate(path):
            ax.annotate('',xy=(xs[j+1],.43),xytext=(xs[j],.43),arrowprops=dict(arrowstyle='->',color=colors[i],lw=2,shrinkA=35,shrinkB=35))
            ax.text((xs[j]+xs[j+1])/2,.62,g[a][b][k]['ref'],ha='center',fontsize=8)
    fig.suptitle('Top three modeled attack paths',fontsize=16); fig.tight_layout(); fig.savefig(out/'attack_top3_paths.png',dpi=180,bbox_inches='tight'); plt.close(fig)

def main():
    p=argparse.ArgumentParser(); p.add_argument('--input',type=Path,default=ROOT/'network.json'); p.add_argument('--output',type=Path,default=ROOT/'output'); args=p.parse_args()
    d=load_network(args.input); g,audit=build_attack_graph(d); rows,summary=evaluate(d,g); out=args.output; out.mkdir(parents=True,exist_ok=True)
    export_csv(out/'attack_paths.csv',[dict(r,edges=json.dumps(r['edges'])) for r in rows],['scenario','goal','rank','likelihood','mtao_hours','impact','risk','edges'])
    export_csv(out/'attack_risk_summary.csv',summary,['scenario','goal','path_count','target_risk','seconds'])
    export_csv(out/'attack_model_audit.csv',[dict(host=a,reference=b,status=c,reason=e) for a,b,c,e in audit],['host','reference','status','reason'])
    export_csv(out/'attack_edges.csv',[dict(source=str(a),target=str(b),key=k,**v) for a,b,k,v in g.edges(keys=True,data=True)],['source','target','key','kind','ref','probability','hours','port','alternative_ports'])
    sensitivity=[]
    for name,pfactor,tfactor in [('baseline',1,1),('lower_likelihood',.8,1),('higher_likelihood',1.2,1),('faster',1,.8),('slower',1,1.2),('low_risk_slow',.8,1.2),('high_risk_fast',1.2,.8)]:
        variant=g.copy()
        for _,_,e in variant.edges(data=True):
            if e['kind']!='privilege':
                e['probability']=min(1,e['probability']*pfactor); e['hours']*=tfactor
        rr,ss=evaluate(d,variant)
        for q in ss:
            best=next((r for r in rr if r['scenario']==q['scenario'] and r['goal']==q['goal']),None)
            sensitivity.append(dict(case=name,scenario=q['scenario'],goal=q['goal'],path_count=q['path_count'],target_risk=q['target_risk'],top_mtao_hours=best['mtao_hours'] if best else ''))
    export_csv(out/'attack_sensitivity.csv',sensitivity,['case','scenario','goal','path_count','target_risk','top_mtao_hours'])
    draw_graphs(d,g,rows,out)
    print('Nodes:',len(g),'Edges:',g.number_of_edges());
    for r in summary: print(r)
    print('Outputs:',out)
if __name__=='__main__': main()
