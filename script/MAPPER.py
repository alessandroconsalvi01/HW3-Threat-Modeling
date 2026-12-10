"""Task 3: evidence-based CVE/CWE/CAPEC/ATT&CK mapping."""
import argparse, csv, json, hashlib, time, io, zipfile, re
from pathlib import Path
from collections import Counter
import xml.etree.ElementTree as ET
import requests
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
ROOT=Path(__file__).resolve().parent.parent
CAPEC='https://capec.mitre.org/data/xml/capec_latest.xml'
ATTACK='https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json'
CWE='https://cwe.mitre.org/data/xml/cwec_latest.xml.zip'
TACTICS=['reconnaissance','resource-development','initial-access','execution','persistence','privilege-escalation','defense-evasion','credential-access','discovery','lateral-movement','collection','command-and-control','exfiltration','impact']
TAGS=dict(zip(TACTICS,['I','S','S','E','E','E','R','S','I','E','I','E','I','T;D']))
def fetch(url,path,params=None):
    if not path.exists():
        r=requests.get(url,params=params,timeout=120); r.raise_for_status(); path.write_bytes(r.content)
    return path.read_bytes()
def xml(raw):
    root=ET.fromstring(raw)
    for e in root.iter(): e.tag=e.tag.split('}')[-1]
    return root
def write(path,rows,fields):
    with path.open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows(rows)
def main():
    p=argparse.ArgumentParser(); p.add_argument('--network',type=Path,default=ROOT/'network.json'); p.add_argument('--data',type=Path,default=ROOT/'data'); p.add_argument('--output',type=Path,default=ROOT/'output'); a=p.parse_args()
    a.data.mkdir(parents=True,exist_ok=True); a.output.mkdir(parents=True,exist_ok=True)
    hosts=json.loads(a.network.read_text())['network']['hosts']; cves=sorted({v['cve'] for h in hosts for v in h['vulnerabilities']})
    sources={}; raws={}
    for name,url,filename in [('CAPEC',CAPEC,'capec.xml'),('ATTACK',ATTACK,'enterprise-attack.json'),('CWE',CWE,'cwe.zip')]:
        print('Loading',name,flush=True); raw=fetch(url,a.data/filename); raws[name]=raw; sources[name]={'url':url,'sha256':hashlib.sha256(raw).hexdigest()}
    cap=xml(raws['CAPEC']); sources['CAPEC']['version']=cap.get('Version'); sources['CAPEC']['date']=cap.get('Date')
    with zipfile.ZipFile(io.BytesIO(raws['CWE'])) as z: cw=xml(z.read(next(n for n in z.namelist() if n.endswith('.xml'))))
    sources['CWE']['version']=cw.get('Version'); sources['CWE']['date']=cw.get('Date')
    bundle=json.loads(raws['ATTACK']); objects=bundle['objects']; collections=[o for o in objects if o['type']=='x-mitre-collection']; sources['ATTACK']['version']=collections[0].get('x_mitre_version') if collections else None
    matrix=next((o for o in objects if o.get('type')=='x-mitre-matrix' and not o.get('revoked') and not o.get('x_mitre_deprecated') and o.get('name')=='Enterprise ATT&CK'),None)
    tactic_objects={o['id']:o['x_mitre_shortname'] for o in objects if o.get('type')=='x-mitre-tactic' and 'x_mitre_shortname' in o}
    tactics=list(dict.fromkeys(tactic_objects[r] for r in matrix.get('tactic_refs',[]) if r in tactic_objects)) if matrix else []
    tags=dict(TAGS,stealth='R',**{'defense-impairment':'T;D'})
    techniques={}
    for o in objects:
        if o['type']!='attack-pattern' or o.get('revoked') or o.get('x_mitre_deprecated'): continue
        for ref in o.get('external_references',[]):
            if ref.get('source_name')=='mitre-attack': techniques[ref['external_id']]=o
    by_cwe={}
    for pat in cap.findall('.//Attack_Pattern'):
        if pat.get('Status') in ('Deprecated','Obsolete'): continue
        refs=[]
        for m in pat.findall('.//Taxonomy_Mapping'):
            if 'ATTACK' in m.get('Taxonomy_Name','').upper() or 'ATT&CK' in m.get('Taxonomy_Name','').upper():
                tid=(m.findtext('Entry_ID') or '').strip(); refs.append(tid if tid.startswith('T') else 'T'+tid)
        for w in pat.findall('.//Related_Weakness'):
            by_cwe.setdefault('CWE-'+w.get('CWE_ID'),[]).append((pat.get('ID'),refs))
    rows=[]; summary=[]; pairs=set(); nvdmeta={}
    for cve in cves:
        path=a.data/(cve+'.json'); fresh=not path.exists(); print('NVD',cve,flush=True)
        raw=fetch('https://services.nvd.nist.gov/rest/json/cves/2.0',path,{'cveId':cve}); doc=json.loads(raw); nvdmeta[cve]={'sha256':hashlib.sha256(raw).hexdigest(),'timestamp':doc.get('timestamp')}
        if fresh: time.sleep(6.1)
        weaknesses=sorted({d['value'] for v in doc.get('vulnerabilities',[]) for w in v['cve'].get('weaknesses',[]) for d in w.get('description',[]) if d['value'].startswith('CWE-') and d['value'][4:].isdigit()})
        def add(cwe='',capec='',tid='',tactic='',reason=''):
            rows.append(dict(cve=cve,cwe=cwe,capec=capec,technique=tid,tactic=tactic,stride=tags.get(tactic,''),status='mapped' if tactic else 'unmapped',reason=reason))
        start=len(rows)
        if not weaknesses: add(reason='No specific CWE in NVD')
        for w in weaknesses:
            pats=by_cwe.get(w,[])
            if not pats: add(w,reason='No direct CAPEC related weakness')
            for cid,refs in pats:
                if not refs: add(w,'CAPEC-'+cid,reason='No ATT&CK cross-reference')
                for tid in refs:
                    if not re.fullmatch(r'T[0-9]{4}(\.[0-9]{3})?', tid):
                        add(w,'CAPEC-'+cid,reason='Invalid or missing ATT&CK Entry_ID: '+repr(tid))
                        continue
                    o=techniques.get(tid)
                    phases=[k['phase_name'] for k in o.get('kill_chain_phases',[]) if k.get('kill_chain_name')=='mitre-attack'] if o else []
                    if not phases: add(w,'CAPEC-'+cid,tid,reason='Technique absent, retired or without tactic')
                    for tactic in phases: add(w,'CAPEC-'+cid,tid,tactic); pairs.add((tid,tactic))
        subset=rows[start:]; ok=any(r['status']=='mapped' for r in subset); summary.append({'cve':cve,'status':'mapped' if ok else 'unmapped','reason':'' if ok else '; '.join(sorted({r['reason'] for r in subset}))})
    rows=list({tuple(r.values()):r for r in rows}.values())
    tactics=list(dict.fromkeys((tactics or TACTICS)+sorted({t for _,t in pairs})))
    write(a.output/'mapping_table.csv',rows,['cve','cwe','capec','technique','tactic','stride','status','reason']); write(a.output/'mapping_coverage.csv',summary,['cve','status','reason'])
    counts=Counter(t for _,t in pairs); write(a.output/'tactic_counts.csv',[{'tactic':t,'unique_techniques':counts[t]} for t in tactics],['tactic','unique_techniques'])
    fig,ax=plt.subplots(figsize=(13,3)); im=ax.imshow([[counts[t] for t in tactics]],cmap='Blues',aspect='auto',vmin=0); ax.set_xticks(range(len(tactics))); ax.set_xticklabels(tactics,rotation=45,ha='right'); ax.set_yticks([0]); ax.set_yticklabels(['Techniques']);
    for i,t in enumerate(tactics): ax.text(i,0,str(counts[t]),ha='center',va='center',color='white' if counts[t]>max(counts.values(),default=0)/2 else 'black')
    fig.colorbar(im,ax=ax); fig.tight_layout(); fig.savefig(a.output/'tactic_heatmap.png',dpi=180); plt.close(fig)
    sources['NVD']={'api':'2.0','url':'https://services.nvd.nist.gov/rest/json/cves/2.0','records':nvdmeta}; (a.output/'mapping_sources.json').write_text(json.dumps(sources,indent=2)); n=sum(r['status']=='mapped' for r in summary); print('Mapped CVEs: %d/%d (%.1f%%)'%(n,len(cves),100*n/len(cves))); print('Unmapped:',', '.join(r['cve'] for r in summary if r['status']=='unmapped')); print('Versions:',{k:v.get('version') for k,v in sources.items()})
if __name__=='__main__': main()
