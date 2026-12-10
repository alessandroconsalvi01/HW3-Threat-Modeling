"""Task 1: validate the educational network and export its system model."""
import argparse
import csv
import json
import re
from pathlib import Path
import networkx as nx
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import Rectangle

ROOT = Path(__file__).resolve().parent.parent

def require(condition, message):
    if not condition:
        raise ValueError(message)

def indexed(rows, label):
    require(isinstance(rows, list), label + ' must be a list')
    result = {}
    for row in rows:
        key = row['id']
        require(isinstance(key, str) and key and key not in result, 'Invalid or duplicate ' + label + ' ID: ' + str(key))
        result[key] = row
    return result

def load_network(path):
    with open(path, encoding='utf-8') as f:
        d = json.load(f)
    n = d['network']; zones = indexed(n['zones'], 'zone'); hosts = indexed(n['hosts'], 'host')
    require('internet' in zones, 'Missing internet zone')
    require(d['metadata']['hosts'] == len(hosts), 'Host count mismatch')
    for hid,h in hosts.items():
        require(h['zone'] in zones, hid + ': unknown zone')
        require(isinstance(h['criticality'], int) and 1 <= h['criticality'] <= 5, hid + ': invalid criticality')
        names = set()
        for s in h['services']:
            require(s['name'] not in names, hid + ': duplicate service')
            names.add(s['name'])
            require(type(s['port']) is int and 0 <= s['port'] <= 65535, hid + ': invalid port')
        for v in h['vulnerabilities']:
            require(re.fullmatch(r'CVE-\d{4}-\d{4,}', v['cve']) and v['service'] in names, hid + ': invalid vulnerability')
        for m in h.get('misconfigurations', []):
            require(m['service'] in names and m['grants'] in ('user','root'), hid + ': invalid misconfiguration')
        require(isinstance(h['data_assets'], list), hid + ': invalid assets')
    for i,r in enumerate(n['firewall_rules'],1):
        for side in ('src','dst'):
            z,k = r[side+'_zone'],r[side+'_host']
            require(z in zones and (k == '*' or k in hosts and hosts[k]['zone']==z), 'Firewall rule %d: invalid endpoint' % i)
        require(r['action'] in ('allow','deny') and r['ports'] and all(type(p) is int and 1<=p<=65535 for p in r['ports']), 'Invalid firewall rule %d' % i)
    trusts = indexed(n['trust_relations'],'trust')
    for t in trusts.values():
        require(t['from_host'] in hosts and t['to_host'] in hosts and t['grants'] in ('user','root'), 'Invalid trust '+t['id'])
    for f in indexed(n['data_flows'],'flow').values():
        require(all(k in hosts or k.startswith('ext-') for k in (f['src'],f['dst'])), 'Invalid flow '+f['id'])
    for g in indexed(d['goals'],'goal').values():
        require(g['host'] in hosts and g['privilege'] in ('user','root'), 'Invalid goal '+g['id'])
    for s in indexed(d['attacker_scenarios'],'scenario').values():
        require((s.get('entry_host') in hosts or s.get('entry_zone') in zones) and s['initial_privilege'] in ('none','user','root'), 'Invalid scenario '+s['id'])
    vulns={(h['id'],v['cve']) for h in hosts.values() for v in h['vulnerabilities']}
    mc=indexed([m for h in hosts.values() for m in h.get('misconfigurations',[])],'misconfiguration')
    for m in indexed(d['mitigations'],'mitigation').values():
        require(type(m['cost']) is int and m['cost']>=0, 'Invalid cost '+m['id'])
        typ=m['type']; require(typ in ('patch','block_flow','remove_trust','scale_time','fix_misconfig','detect_only'), 'Unknown mitigation type')
        if typ=='patch': require(all(tuple(t) in vulns for t in m['targets']), 'Unknown patch target '+m['id'])
        if typ=='remove_trust': require(all(t in trusts for t in m['trusts']), 'Unknown trust target '+m['id'])
        if typ=='fix_misconfig': require(all(t in mc for t in m['targets']), 'Unknown misconfiguration target '+m['id'])
        if typ=='scale_time': require(m['factor']>=1, 'Invalid time factor')
        if typ=='block_flow':
            require(all(a in hosts or a in zones for f in m['flows'] for a in f[:2]) and all(len(f)==3 and type(f[2]) is int and 1<=f[2]<=65535 for f in m['flows']), 'Invalid block flow '+m['id'])
    require(sum(m['cost'] for m in d['mitigations'])==d['total_mitigation_cost'], 'Mitigation cost mismatch')
    return d

def build_graph(d):
    n=d['network']; g=nx.DiGraph()
    g.add_node('internet',zone='internet',services=[])
    for h in n['hosts']: g.add_node(h['id'],**h)
    # First matching rule wins; default deny, including intra-zone traffic.
    for a,sa in g.nodes(data=True):
        for b,sb in g.nodes(data=True):
            if a==b: continue
            ports={s['port'] for s in sb['services'] if s['port']>0} if b!='internet' else {80,443}
            allowed=[]
            for p in sorted(ports):
                for r in n['firewall_rules']:
                    if r['src_zone']==sa['zone'] and r['dst_zone']==sb['zone'] and r['src_host'] in ('*',a) and r['dst_host'] in ('*',b) and p in r['ports']:
                        if r['action']=='allow': allowed.append(p)
                        break
            if allowed: g.add_edge(a,b,ports=allowed)
    return g

def write_csv(path,header,rows):
    with open(path,'w',newline='',encoding='utf-8') as f:
        w=csv.writer(f); w.writerow(header); w.writerows(rows)

def draw_dfd(d,out):
    n=d['network']; fig,ax=plt.subplots(figsize=(19,15)); ax.set_xlim(0,19); ax.set_ylim(0,15); ax.axis('off')
    zones=['dmz','corp-lan','server-lan','db-zone','dev-lan','mgmt']; pos={}
    for i,z in enumerate(zones):
        x=0.4+(i%3)*6.2; y=8.1-(i//3)*7.2
        ax.add_patch(Rectangle((x,y),5.8,6.1,fill=False,linestyle='--',edgecolor='#64748b',linewidth=1.5))
        ax.text(x+.15,y+5.8,z.upper(),weight='bold',color='#334155')
        hs=[h for h in n['hosts'] if h['zone']==z]
        for j,h in enumerate(hs):
            px=x+1.45+(j%2)*2.85; py=y+4.9-(j//2)*1.38; pos[h['id']]=(px,py)
            ax.text(px,py,h['id']+' '+h['name'],ha='center',va='center',fontsize=8,bbox=dict(boxstyle='round,pad=.35',fc='#e0f2fe',ec='#0369a1'),zorder=4)
            if h['data_assets']:
                ax.text(px,py-.47,' / '.join(h['data_assets']),ha='center',fontsize=6,wrap=True,bbox=dict(boxstyle='square,pad=.15',fc='#fef3c7',ec='#a16207'),zorder=4)
                ax.plot([px,px],[py-.15,py-.35],color='#a16207',lw=.8)
    for j,k in enumerate(sorted({f['src'] for f in n['data_flows'] if f['src'].startswith('ext-')})):
        pos[k]=(2+j*4,14.65); ax.text(*pos[k],k,ha='center',fontsize=9,bbox=dict(fc='white',ec='black'),zorder=4)
    for f in n['data_flows']:
        a,b=pos[f['src']],pos[f['dst']]; ax.annotate('',xy=b,xytext=a,arrowprops=dict(arrowstyle='->',color='#64748b',alpha=.7,shrinkA=24,shrinkB=24,connectionstyle='arc3,rad=.12'),zorder=2)
        ax.text((a[0]+b[0])/2,(a[1]+b[1])/2,f['id'],fontsize=8,color='#1e3a8a',bbox=dict(fc='white',ec='none',alpha=.85),zorder=3)
    ax.text(.4,.25,'Rounded blue = process | Gold = data store | White = external entity | Dashed = trust boundary | F1–F10: see data_flows.csv',fontsize=10)
    fig.savefig(out/'DFD_Level_1.png',dpi=180,bbox_inches='tight'); plt.close(fig)

def main():
    p=argparse.ArgumentParser(); p.add_argument('--input',type=Path,default=ROOT/'network.json'); p.add_argument('--output',type=Path,default=ROOT/'output'); args=p.parse_args()
    try: d=load_network(args.input); g=build_graph(d)
    except (OSError,ValueError,KeyError,TypeError,AttributeError) as e: p.exit(1,'Validation error: '+str(e)+'\n')
    out=args.output; out.mkdir(parents=True,exist_ok=True); nodes=list(g); n=d['network']
    write_csv(out/'reachability_matrix.csv',['source']+nodes,[[a]+[';'.join(map(str,g[a][b]['ports'])) if g.has_edge(a,b) else '0' for b in nodes] for a in nodes])
    write_csv(out/'reachable_services.csv',['source','destination','ports'],[(a,b,';'.join(map(str,v['ports']))) for a,b,v in g.edges(data=True)])
    write_csv(out/'data_flows.csv',['id','source','destination','protocol','data'],[(f['id'],f['src'],f['dst'],f['protocol'],f['data']) for f in n['data_flows']])
    draw_dfd(d,out)
    v=[v['cve'] for h in n['hosts'] for v in h['vulnerabilities']]
    print('Validation successful: %d hosts, %d CVE occurrences, %d unique CVEs, %d firewall rules, %d directed reachable pairs.'%(len(n['hosts']),len(v),len(set(v)),len(n['firewall_rules']),g.number_of_edges()))
    print('Assumptions: default deny; first matching rule; only declared listening ports; internet HTTP/HTTPS; no implicit lateral access.')
    print('Warning: backup SSH flows F5-F7 and some trust relations require services or rules not declared. Preserved as logical flows, not assumed reachable.')
    print('Outputs:',out)

if __name__=='__main__': main()
