import asyncio, os, secrets, contextlib
from pathlib import Path
from datetime import datetime,timezone,timedelta
from typing import Literal
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse,JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ConfigDict
from dotenv import load_dotenv
from app.store import Store,now
from app.sources import Sources,cpe_parts
from app import notify

ROOT=Path(__file__).resolve().parent;load_dotenv(ROOT.parent/'.env')
ECOSYSTEMS=['PyPI','npm','Maven','Go','crates.io','NuGet']
class Add(BaseModel):
    model_config=ConfigDict(extra='forbid')
    kind:Literal['package','product'];version:str=Field(min_length=1,max_length=150);label:str=Field(default='',max_length=150)
    ecosystem:str|None=None;name:str|None=Field(default=None,max_length=300);cpe:str|None=Field(default=None,max_length=1024)
class Edit(BaseModel):
    model_config=ConfigDict(extra='forbid')
    version:str|None=Field(default=None,min_length=1,max_length=150);enabled:bool|None=None;label:str|None=Field(default=None,min_length=1,max_length=150)
class Settings(BaseModel):
    model_config=ConfigDict(extra='forbid')
    interval:Literal[15,30,60]|None=None;paused:bool|None=None;theme:Literal['dark','light']|None=None;email:bool|None=None;phone:bool|None=None
class Read(BaseModel):read:bool
class Test(BaseModel):channel:Literal['email','phone']

def clean_version(v):
    v=v.strip()
    if not v or v in ('*','-','latest') or any(c.isspace() or c in '*?<>^~|=,' for c in v):raise HTTPException(422,'Enter a single exact installed version.')
    return v

def version_cpe(cpe,v):
    try:p=cpe_parts(cpe)
    except ValueError as e:raise HTTPException(422,str(e))
    if not all(c.isalnum() or c in '._+-' for c in v):raise HTTPException(422,'CPE version must use ordinary letters, numbers, dots, underscores, plus or hyphen.')
    p[5]=v;return ':'.join(p)

class Monitor:
    def __init__(self,store,sources):self.store=store;self.sources=sources;self.task=None;self.queued=False;self.run_id=None;self.wake=asyncio.Event()
    def trigger(self):
        if self.task and not self.task.done():self.queued=True;return self.run_id
        self.run_id=self.store.begin(len([t for t in self.store.techs() if t['enabled']]));self.task=asyncio.create_task(self.run(self.run_id));return self.run_id
    async def run(self,i):
        techs=[t for t in self.store.techs() if t['enabled']];errors=0;self.store.run_update(i,status='running',total=len(techs))
        for n,t in enumerate(techs,1):
            self.store.attempt(t)
            try:
                data=await self.sources.scan(t);settings=self.store.settings();channels=[k for k,v in notify.configured().items() if v and settings[k]];self.store.reconcile(t,data,channels)
            except asyncio.CancelledError:raise
            except Exception as e:errors+=1;self.store.attempt(t,type(e).__name__+' — source check incomplete; previous findings retained')
            self.store.run_update(i,completed=n,errors=errors)
        self.store.run_update(i,status='partial' if errors else 'success',finished=now())
        if self.queued:
            self.queued=False;self.task=None;self.trigger()
    async def loop(self):
        while True:
            s=self.store.settings();cutoff=(datetime.now(timezone.utc)-timedelta(minutes=s['interval'])).isoformat(timespec='seconds')
            if not s['paused'] and not (self.task and not self.task.done()) and any(t['enabled'] and (not t['last_attempt'] or t['last_attempt']<=cutoff) for t in self.store.techs()):self.trigger()
            await asyncio.sleep(5)
    async def delivery(self):
        while True:
            await notify.drain(self.store);await asyncio.sleep(5)

@asynccontextmanager
async def lifespan(app):
    app.state.store=Store(os.getenv('CVEWATCH_DB',str(ROOT.parent/'data'/'cvewatch.db')));app.state.sources=Sources();app.state.monitor=Monitor(app.state.store,app.state.sources);app.state.csrf=secrets.token_urlsafe(32)
    jobs=[asyncio.create_task(app.state.monitor.loop()),asyncio.create_task(app.state.monitor.delivery())]
    yield
    if app.state.monitor.task:jobs.append(app.state.monitor.task)
    for j in jobs:j.cancel()
    await asyncio.gather(*jobs,return_exceptions=True);await app.state.sources.close()
app=FastAPI(title='CVEWatch',lifespan=lifespan,docs_url=None,redoc_url=None,openapi_url=None)
@app.middleware('http')
async def guard(request:Request,call_next):
    host=request.headers.get('host',''); valid=host in ('localhost','127.0.0.1','[::1]') or any(host.startswith(h+':') and host[len(h)+1:].isdigit() for h in ('localhost','127.0.0.1','[::1]'))
    if not valid:return JSONResponse({'detail':'Invalid local Host'},403)
    if request.method in ('POST','PATCH','DELETE'):
        origin=request.headers.get('origin');expected='http://'+host
        if (origin and origin!=expected) or request.headers.get('x-cvewatch-token')!=request.app.state.csrf:return JSONResponse({'detail':'Local request verification failed'},403)
        if request.method!='DELETE' and not request.headers.get('content-type','').startswith('application/json'):return JSONResponse({'detail':'JSON required'},415)
    r=await call_next(request);r.headers['Content-Security-Policy']="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";r.headers['X-Content-Type-Options']='nosniff';r.headers['Referrer-Policy']='no-referrer';r.headers['Cache-Control']='no-store';return r
app.mount('/static',StaticFiles(directory=ROOT/'static'),name='static')
def db():return app.state.store
def monitor():return app.state.monitor
@app.get('/')
def index():return FileResponse(ROOT/'static'/'index.html')
@app.get('/api/status')
def status():
    tech=db().techs();s=db().settings();attempts=[t['last_attempt'] for t in tech if t['enabled'] and t['last_attempt']];success=[t['last_success'] for t in tech if t['last_success']]
    next_at=(datetime.fromisoformat(min(attempts))+timedelta(minutes=s['interval'])).isoformat() if attempts else None
    return {'csrf':app.state.csrf,'running':bool(monitor().task and not monitor().task.done()),'paused':s['paused'],'last_success':max(success,default=None),'next_check':next_at,'run':db().one('SELECT * FROM runs ORDER BY id DESC LIMIT 1'),'sources':{k:('degraded' if any(t['kind']==kind and t['error'] for t in tech) else 'checked' if any(t['kind']==kind and t['last_success'] for t in tech) else 'not checked') for k,kind in [('OSV','package'),('NVD','product')]}}
@app.get('/api/technologies')
def techs():return db().techs()
@app.post('/api/technologies',status_code=201)
async def add(body:Add):
    t=body.model_dump();t['version']=clean_version(t['version'])
    if t['kind']=='package':
        if t['ecosystem'] not in ECOSYSTEMS or not t['name'] or not t['name'].strip():raise HTTPException(422,'Choose ecosystem and package name')
        t['name']=t['name'].strip();t['cpe']=None;t['label']=t['label'].strip() or t['name']
    else:
        t['cpe']=version_cpe(t['cpe'],t['version']);t['label']=t['label'].strip() or cpe_parts(t['cpe'])[4];t['ecosystem']=t['name']=None
    i=db().add(t);return {'id':i,'run_id':monitor().trigger()}
@app.patch('/api/technologies/{i}')
async def edit(i:int,body:Edit):
    t=db().one('SELECT * FROM tech WHERE id=? AND deleted=0',(i,))
    if not t:raise HTTPException(404,'Technology not found')
    p=body.model_dump(exclude_none=True)
    if 'version' in p:
        p['version']=clean_version(p['version'])
        if t['kind']=='product':p['cpe']=version_cpe(t['cpe'],p['version'])
    db().change(i,p)
    if (p.get('enabled',t['enabled']) and 'version' in p) or p.get('enabled'):monitor().trigger()
    return {'ok':True}
@app.delete('/api/technologies/{i}')
async def delete(i:int):
    if not db().change(i,{'deleted':1,'enabled':0}):raise HTTPException(404,'Technology not found')
    return {'ok':True}
@app.get('/api/products/search')
async def search(q:str):
    if not 2<=len(q.strip())<=100:raise HTTPException(422,'Enter 2–100 characters')
    try:return await app.state.sources.search(q.strip())
    except Exception:raise HTTPException(502,'NVD product lookup failed; retry or enter CPE directly')
@app.get('/api/findings')
def findings():return db().findings()
@app.get('/api/inbox')
def inbox():return db().inbox()
@app.patch('/api/inbox/{i}')
def read(i:int,body:Read):
    if not db().mark(i,body.read):raise HTTPException(404,'Event not found')
    return {'ok':True}
@app.post('/api/check',status_code=202)
async def check():return {'run_id':monitor().trigger()}
@app.get('/api/check/{i}')
def run(i:int):
    r=db().one('SELECT * FROM runs WHERE id=?',(i,))
    if not r:raise HTTPException(404,'Check not found')
    return r
@app.get('/api/settings')
def settings():return {**db().settings(),'configured':notify.configured(),'deliveries':db().rows('SELECT id,channel,state,attempts,error,sent FROM outbox ORDER BY id DESC LIMIT 20')}
@app.patch('/api/settings')
def set_settings(body:Settings):db().set(body.model_dump(exclude_none=True));return settings()
@app.post('/api/notifications/test')
async def test(body:Test):
    try:await notify.send(body.channel,{'title':'CVEWatch test notification','body':'This is a test. No vulnerability was detected.'})
    except Exception as e:raise HTTPException(502,'Test failed: '+type(e).__name__+'. Check local environment settings.')
    return {'ok':True,'message':'Provider accepted the test; verify receipt on your device.'}
