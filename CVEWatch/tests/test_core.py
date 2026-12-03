import asyncio
import httpx
from app.sources import Sources,record,metric,severity,score_vector,applicability
from app.store import Store
from app.main import app
from fastapi.testclient import TestClient

def tech(s):
    i=s.add(dict(label='Example',kind='package',ecosystem='npm',name='example',version='1.0.0'));return s.techs()[0]
def advisory(score=8.0,vid='CVE-2025-1234',aliases=None,confirmed=True):
    return record(vid,aliases or [],'Fixture advisory',[metric(score,None,'3.1','fixture')] if score is not None else [],confirmed,'Fixture match',[],None,None,['https://example.com'],'OSV')
def test_severity():
    assert [severity(s,'3.1') for s in [6.9,7,8.9,9,10,None]]==['Medium','High','High','Critical','Critical','Unknown']
    assert severity(10,'2.0')=='High'
    assert score_vector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')==9.8

def test_transitions_and_aliases(tmp_path):
    s=Store(tmp_path/'db');t=tech(s)
    s.reconcile(t,[advisory(None)],['email']);assert not s.inbox()
    s.reconcile(t,[advisory(8),advisory(8,'GHSA-test',['CVE-2025-1234'])],['email']);assert len(s.inbox())==1 and len(s.findings())==1
    s.reconcile(t,[advisory(8)],['email']);assert len(s.inbox())==1
    s.reconcile(t,[advisory(9.5)],['email']);assert len(s.inbox())==2 and s.inbox()[0]['type']=='Escalated'
    assert len(s.rows('SELECT * FROM outbox'))==2
    s.mark(s.inbox()[0]['id'],True);assert s.findings()[0]['status']=='affected'
    s.attempt(t,'timeout');assert s.findings()[0]['status']=='affected'
    s.reconcile(t,[],[]);assert s.findings()[0]['status']=='not_affected'
    s.reconcile(t,[advisory()],[]);assert len(s.inbox())==3
    s.change(t['id'],{'version':'2.0.0'});assert s.findings()[0]['status']=='historical'
    s.reconcile(t,[advisory(10)],[]);assert len(s.inbox())==3
    assert Store(tmp_path/'db').techs()[0]['version']=='2.0.0'

def test_cpe_conservative():
    target='cpe:2.3:a:vendor:example:1.0:*:*:*:*:*:*:*';leaf={'vulnerable':True,'criteria':target}
    c={'configurations':[{'nodes':[{'operator':'OR','cpeMatch':[leaf]}]}]}
    assert applicability(c,target)[0]
    c['configurations'][0]['nodes'][0]['operator']='AND';assert not applicability(c,target)[0]

def test_osv_pagination_and_exact_version():
    calls=[]
    async def f():
        def handler(req):
            import json
            data=json.loads(req.content);calls.append(data)
            assert data['version']=='1.0.0' and data['package']=={'ecosystem':'npm','name':'example'}
            if 'page_token' not in data:return httpx.Response(200,json={'vulns':[],'next_page_token':'p2'})
            return httpx.Response(200,json={'vulns':[{'id':'GHSA-fixture','summary':'Fixture','severity':[{'type':'CVSS_V3','score':'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'}],'affected':[]}]})
        src=Sources(httpx.AsyncClient(transport=httpx.MockTransport(handler)),delay=0)
        out=await src.scan({'kind':'package','ecosystem':'npm','name':'example','version':'1.0.0'});await src.close()
        assert out[0]['severity']=='Critical' and len(calls)==2
    asyncio.run(f())

def test_api_security_and_crud(tmp_path,monkeypatch):
    monkeypatch.setenv('CVEWATCH_DB',str(tmp_path/'db'))
    async def fake(self,t):return [advisory()]
    monkeypatch.setattr(Sources,'scan',fake)
    with TestClient(app,base_url='http://127.0.0.1:8000') as c:
        assert c.get('/').status_code==200
        token=c.get('/api/status').json()['csrf'];h={'X-CVEWatch-Token':token}
        data={'kind':'package','ecosystem':'npm','name':'example','version':'1.0.0'}
        assert c.post('/api/technologies',json=data).status_code==403
        assert c.post('/api/technologies',json=data,headers={**h,'Origin':'https://evil.example'}).status_code==403
        assert c.get('/api/status',headers={'Host':'evil.example'}).status_code==403
        r=c.post('/api/technologies',json=data,headers=h);assert r.status_code==201
        i=r.json()['id'];assert len(c.get('/api/technologies').json())==1
        assert c.patch('/api/technologies/'+str(i),json={'version':'2.0.0'},headers=h).status_code==200
        assert c.delete('/api/technologies/'+str(i),headers=h).status_code==200
        assert not c.get('/api/technologies').json()

def test_nvd_product_query():
    async def f():
        target='cpe:2.3:a:vendor:example:1.0:*:*:*:*:*:*:*'
        def handler(req):
            q=req.url.params;assert q['cpeName']==target and 'isVulnerable' in q and 'noRejected' in q
            c={'id':'CVE-2025-2345','configurations':[{'nodes':[{'operator':'OR','cpeMatch':[{'criteria':target,'vulnerable':True}]}]}],'metrics':{'cvssMetricV31':[{'source':'fixture','type':'Primary','cvssData':{'baseScore':9.8}}]}}
            return httpx.Response(200,json={'startIndex':0,'totalResults':1,'vulnerabilities':[{'cve':c}]})
        src=Sources(httpx.AsyncClient(transport=httpx.MockTransport(handler)),delay=0)
        result=await src.scan({'kind':'product','cpe':target});await src.close();assert result[0]['status']=='affected' and result[0]['severity']=='Critical'
    asyncio.run(f())

def test_durable_delivery_failure(tmp_path,monkeypatch):
    from app import notify
    s=Store(tmp_path/'db');t=tech(s);s.reconcile(t,[advisory()],['email'])
    monkeypatch.setattr(notify,'configured',lambda:{'email':True,'phone':False})
    async def fail(*args):raise RuntimeError('secret must not appear')
    monkeypatch.setattr(notify,'send',fail);asyncio.run(notify.drain(s))
    r=s.rows('SELECT * FROM outbox')[0];assert r['state']=='retrying' and r['attempts']==1 and r['error']=='RuntimeError'
    assert Store(tmp_path/'db').rows('SELECT * FROM outbox')[0]['state']=='retrying'
