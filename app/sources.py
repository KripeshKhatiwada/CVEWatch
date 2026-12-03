"""Version-aware public advisory adapters. No target scanning."""
import asyncio, math, os, re, time, random
from urllib.parse import quote
import httpx

OSV='https://api.osv.dev/v1'
NVD='https://services.nvd.nist.gov/rest/json'
CVE=re.compile(r'^CVE-\d{4}-\d{4,}$',re.I)

def score_vector(v):
    try:
        from cvss import CVSS2, CVSS3, CVSS4
        cls=CVSS4 if v.startswith('CVSS:4.0/') else CVSS3 if v.startswith('CVSS:3.') else CVSS2
        return float(cls(v).scores()[0])
    except ImportError:
        # Offline fallback for CVSS 3.x base metrics only.
        try:
            if not v.startswith(('CVSS:3.0/','CVSS:3.1/')): return None
            d=dict(x.split(':',1) for x in v.split('/')[1:]); changed=d['S']=='C'
            if d['S'] not in ('U','C'): return None
            impact=1-math.prod(1-{'H':.56,'L':.22,'N':0}[d[x]] for x in 'CIA')
            i=7.52*(impact-.029)-3.25*(impact-.02)**15 if changed else 6.42*impact
            if i<=0:return 0.0
            e=8.22*{'N':.85,'A':.62,'L':.55,'P':.2}[d['AV']]*{'L':.77,'H':.44}[d['AC']]*({'N':.85,'L':.68,'H':.5} if changed else {'N':.85,'L':.62,'H':.27})[d['PR']]*{'N':.85,'R':.62}[d['UI']]
            return math.ceil(min(10,(i+e)*(1.08 if changed else 1))*10-1e-9)/10
        except (KeyError,ValueError,TypeError):return None
    except Exception:return None

def severity(score,version):
    if score is None:return 'Unknown'
    if not 0<=score<=10:return 'Unknown'
    if score>=9 and version!='2.0':return 'Critical'
    if score>=7:return 'High'
    return 'Medium' if score>=4 else 'Low' if score>0 else 'None'

def metric(score,vector,version,source):
    try: score=float(score)
    except (ValueError,TypeError):return None
    if not 0<=score<=10:return None
    return dict(score=score,vector=vector,version=version,source=source)

def rank(m):return {'4.0':4,'3.1':3,'3.0':2,'2.0':1}.get(m['version'],0)
def nvd_metrics(c):
    out=[]
    for k,version in [('cvssMetricV40','4.0'),('cvssMetricV31','3.1'),('cvssMetricV30','3.0'),('cvssMetricV2','2.0')]:
        for x in sorted(c.get('metrics',{}).get(k,[]),key=lambda x:x.get('type')!='Primary'):
            d=x.get('cvssData',{}); m=metric(d.get('baseScore'),d.get('vectorString'),version,x.get('source','NVD'))
            if m:out.append(m)
    return out

def cpe_parts(s):
    # Preserve backslash escapes while splitting components.
    if not isinstance(s,str) or len(s)>1024:raise ValueError('Invalid CPE')
    p=[]
    cur=''; escaped=False
    for ch in s:
        if ch==':' and not escaped:p.append(cur);cur='';continue
        cur+=ch
        escaped=not escaped if ch=='\\' else False
    p.append(cur)
    if escaped or len(p)!=13 or p[:2]!=['cpe','2.3'] or p[2] not in ('a','o','h') or any(not x or any(c.isspace() for c in x) for x in p):raise ValueError('Use a valid CPE 2.3 with 11 attributes')
    if any(x in ('*','-') or '*' in x or '?' in x for x in p[3:5]):raise ValueError('Vendor and product must be explicit')
    return p

def applicability(c,cpe):
    """Trust NVD's exact-version filtering for ranges, but only confirm simple,
    standalone OR configurations with a unique compatible vulnerable match.
    Complex conditions stay pending rather than guessing version ordering."""
    target=cpe_parts(cpe)
    def matches(m):
        if not m.get('vulnerable'):return False
        try:p=cpe_parts(m['criteria'])
        except (ValueError,KeyError):return False
        if p[2:5]!=target[2:5]:return False
        if p[5] not in ('*',target[5]):return False
        return all(a=='*' or a==b for a,b in zip(p[6:],target[6:]))
    configs=c.get('configurations',[])
    # If multiple possible range leaves exist, NVD does not identify which matched.
    # Do not use a simple branch to infer applicability if another branch could
    # be the only actual match.
    if len(configs)!=1:return False,'Multiple or absent applicability branches; review NVD configuration.'
    cfg=configs[0]; nodes=cfg.get('nodes',[])
    if cfg.get('negate') or cfg.get('operator','OR')!='OR' or len(nodes)!=1:return False,'Compound applicability conditions require review.'
    n=nodes[0]; leaves=n.get('cpeMatch',[])
    if n.get('negate') or n.get('operator','OR')!='OR' or n.get('children') or n.get('nodes'):return False,'Nested or AND conditions require review.'
    if len(leaves)!=1 or not matches(leaves[0]):return False,'Multiple match strings or unverified platform constraints require review.'
    m=leaves[0]; ranges={k:v for k,v in m.items() if k.startswith('version')}
    return True,f'NVD exact CPE query matched {m["criteria"]}; range bounds: {ranges or "none"}.'

class Sources:
    def __init__(self,client=None,delay=6.1):
        self.client=client or httpx.AsyncClient(timeout=25,follow_redirects=False,trust_env=False)
        self.lock=asyncio.Lock();self.last=0.;self.delay=delay;self.cache={}
    async def close(self):await self.client.aclose()
    async def request(self,method,url,**kw):
        for attempt in range(3):
            try:
                if url.startswith(NVD):
                    async with self.lock:
                        await asyncio.sleep(max(0,self.delay-(time.monotonic()-self.last)))
                        self.last=time.monotonic(); r=await self.client.request(method,url,headers={'apiKey':os.environ['NVD_API_KEY']} if os.getenv('NVD_API_KEY') else {},**kw)
                else:r=await self.client.request(method,url,**kw)
                if r.status_code==429 or r.status_code>=500:
                    if attempt==2:r.raise_for_status()
                    try:wait=float(r.headers.get('Retry-After','0'))
                    except ValueError:wait=0
                    await asyncio.sleep(min(120,max(wait,2**attempt+random.random())));continue
                r.raise_for_status()
                if len(r.content)>25_000_000:raise ValueError('Response too large')
                result=r.json()
                if not isinstance(result,dict):raise ValueError('Unexpected response')
                return result
            except httpx.TransportError:
                if attempt==2:raise
                await asyncio.sleep(2**attempt)
    async def nvd(self,params):
        start=0; all_rows=[]
        for _ in range(100):
            d=await self.request('GET',NVD+'/cves/2.0',params={**params,'startIndex':start,'resultsPerPage':200})
            rows=d['vulnerabilities'];total=d['totalResults']
            if not isinstance(rows,list) or not isinstance(total,int) or d.get('startIndex')!=start:raise ValueError('Invalid NVD page')
            all_rows.extend(x['cve'] for x in rows);start+=len(rows)
            if start>=total:return all_rows
            if not rows:raise ValueError('Incomplete NVD pagination')
        raise ValueError('NVD page limit exceeded')
    async def enrich(self,cve):
        cached=self.cache.get(cve)
        if cached and time.monotonic()-cached[0]<3600:return cached[1]
        try:rows=await self.nvd({'cveId':cve});out=nvd_metrics(rows[0]) if rows else []
        except (httpx.HTTPError,ValueError,KeyError,TypeError):return []
        self.cache[cve]=(time.monotonic(),out);return out
    async def search(self,q):
        d=await self.request('GET',NVD+'/cpes/2.0',params={'keywordSearch':q,'resultsPerPage':30})
        out=[]
        for item in d['products']:
            c=item['cpe'];name=c['cpeName']
            if c.get('deprecated'):continue
            title=next((x['title'] for x in c.get('titles',[]) if x.get('lang')=='en'),name)
            out.append({'cpe':name,'title':title})
        return out
    async def scan(self,t):
        if t['kind']=='product':
            rows=await self.nvd({'cpeName':t['cpe'],'isVulnerable':'','noRejected':''});out=[]
            for c in rows:
                if c.get('vulnStatus','').lower()=='rejected':continue
                ok,evidence=applicability(c,t['cpe']); cid=c['id']; metrics=nvd_metrics(c)
                desc=next((d['value'] for d in c.get('descriptions',[]) if d.get('lang')=='en'),'No description supplied.')
                out.append(record(cid,[],desc,metrics,ok,evidence,[],c.get('published'),c.get('lastModified'),[f'https://nvd.nist.gov/vuln/detail/{cid}']+[x['url'] for x in c.get('references',[]) if 'url' in x],'NVD'))
            return out
        payload={'package':{'ecosystem':t['ecosystem'],'name':t['name']},'version':t['version']};out=[];seen=set()
        for _ in range(100):
            d=await self.request('POST',OSV+'/query',json=payload)
            if not isinstance(d.get('vulns',[]),list) or not set(d).issubset({'vulns','next_page_token'}):raise ValueError('Invalid OSV page')
            for v in d.get('vulns',[]):
                if not any(k in v for k in ('affected','summary','details','withdrawn')):v=await self.request('GET',OSV+'/vulns/'+quote(v['id'],safe=''))
                if v.get('withdrawn'):continue
                vid=v['id']; aliases=v.get('aliases',[]);metrics=[]
                for x in v.get('severity',[]):
                    vector=x.get('score','');version=vector.split('/')[0].replace('CVSS:','') if vector.startswith('CVSS:') else '2.0'
                    m=metric(score_vector(vector),vector,version,'OSV advisory')
                    if m:metrics.append(m)
                metrics.sort(key=rank,reverse=True)
                cid=next((a for a in [vid]+aliases if CVE.fullmatch(a)),None)
                if not metrics and cid:metrics=await self.enrich(cid)
                fixes=set()
                # Only list provider-reported candidates, never promise a safe upgrade.
                for a in v.get('affected',[]):
                    p=a.get('package',{});name=p.get('name',''); expected=t['name']
                    if t['ecosystem']=='PyPI':name=re.sub(r'[-_.]+','-',name).lower();expected=re.sub(r'[-_.]+','-',expected).lower()
                    if p.get('ecosystem')==t['ecosystem'] and name==expected:
                        for r in a.get('ranges',[]):
                            if r.get('type')!='GIT':fixes.update(e['fixed'] for e in r.get('events',[]) if 'fixed' in e)
                out.append(record(vid,aliases,v.get('summary') or v.get('details') or 'No description supplied.',metrics,True,f'OSV returned this advisory for exact {t["ecosystem"]}:{t["name"]}@{t["version"]}.',sorted(fixes),v.get('published'),v.get('modified'),['https://osv.dev/vulnerability/'+quote(vid,safe='')]+[r['url'] for r in v.get('references',[]) if 'url' in r],'OSV'))
            token=d.get('next_page_token')
            if not token:return out
            if token in seen:raise ValueError('Repeated OSV page')
            seen.add(token);payload['page_token']=token
        raise ValueError('OSV page limit exceeded')

def record(vid,aliases,summary,metrics,confirmed,evidence,fixes,published,modified,refs,source):
    identities=sorted(set([vid]+aliases)); canonical=next((a for a in identities if CVE.fullmatch(a)),vid)
    m=metrics[0] if metrics else {}; sev=severity(m.get('score'),m.get('version'))
    return dict(canonical=canonical,aliases=identities,summary=summary[:12000],metrics=metrics,severity=sev,score=m.get('score'),status='affected' if confirmed and sev!='Unknown' else 'pending',evidence=evidence,fixes=fixes,published=published,modified=modified,refs=[r for r in refs if isinstance(r,str) and r.startswith(('https://','http://'))][:30],source=source)
