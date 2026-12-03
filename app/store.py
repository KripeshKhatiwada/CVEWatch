import sqlite3, json, os
from pathlib import Path
from datetime import datetime,timezone,timedelta
from contextlib import contextmanager

def now():return datetime.now(timezone.utc).isoformat(timespec='seconds')
def later(seconds):return (datetime.now(timezone.utc)+timedelta(seconds=seconds)).isoformat(timespec='seconds')
def dump(x):return json.dumps(x,ensure_ascii=False,separators=(',',':'))
class Store:
    def __init__(self,path):
        self.path=Path(path);self.path.parent.mkdir(parents=True,exist_ok=True)
        with self.tx() as c:
            c.executescript('''
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS tech(id INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT NOT NULL, kind TEXT NOT NULL, ecosystem TEXT, name TEXT, cpe TEXT, version TEXT NOT NULL, revision INTEGER DEFAULT 1, enabled INTEGER DEFAULT 1, deleted INTEGER DEFAULT 0, created TEXT NOT NULL, last_attempt TEXT, last_success TEXT, error TEXT);
            CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY AUTOINCREMENT, tech_id INTEGER REFERENCES tech(id), revision INTEGER, canonical TEXT, data TEXT NOT NULL, status TEXT, severity TEXT, first_seen TEXT, last_seen TEXT, UNIQUE(tech_id,revision,canonical));
            CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id INTEGER REFERENCES findings(id), tech_id INTEGER, created TEXT, type TEXT, snapshot TEXT, read INTEGER DEFAULT 0);
            CREATE TABLE IF NOT EXISTS outbox(id INTEGER PRIMARY KEY AUTOINCREMENT, delivery_key TEXT UNIQUE, channel TEXT, payload TEXT, state TEXT DEFAULT 'queued', attempts INTEGER DEFAULT 0, next_retry TEXT, error TEXT, sent TEXT);
            CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY AUTOINCREMENT, started TEXT, finished TEXT, status TEXT, total INTEGER DEFAULT 0, completed INTEGER DEFAULT 0, errors INTEGER DEFAULT 0);
            CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);
            PRAGMA user_version=1;
            ''')
            for k,v in dict(interval=15,paused=False,theme='dark',email=True,phone=True).items():c.execute('INSERT OR IGNORE INTO settings VALUES(?,?)',(k,dump(v)))
            c.execute("UPDATE runs SET status='interrupted',finished=? WHERE status IN ('running','queued')",(now(),))
            c.execute("UPDATE outbox SET state='retrying' WHERE state='sending'")
    @contextmanager
    def tx(self):
        c=sqlite3.connect(self.path,timeout=15);c.row_factory=sqlite3.Row;c.execute('PRAGMA foreign_keys=ON')
        try:yield c;c.commit()
        except BaseException:c.rollback();raise
        finally:c.close()
    def rows(self,q,args=()):
        with self.tx() as c:return [dict(r) for r in c.execute(q,args)]
    def one(self,q,args=()):
        rows=self.rows(q,args);return rows[0] if rows else None
    def settings(self):return {r['key']:json.loads(r['value']) for r in self.rows('SELECT * FROM settings')}
    def set(self,data):
        with self.tx() as c:
            for k,v in data.items():c.execute('UPDATE settings SET value=? WHERE key=?',(dump(v),k))
    def techs(self):return self.rows('SELECT * FROM tech WHERE deleted=0 ORDER BY id DESC')
    def add(self,t):
        with self.tx() as c:return c.execute('INSERT INTO tech(label,kind,ecosystem,name,cpe,version,created) VALUES(?,?,?,?,?,?,?)',(*(t.get(k) for k in ('label','kind','ecosystem','name','cpe','version')),now())).lastrowid
    def change(self,i,patch):
        with self.tx() as c:
            row=c.execute('SELECT * FROM tech WHERE id=? AND deleted=0',(i,)).fetchone()
            if not row:return False
            revision=row['revision'];changed='version' in patch and patch['version']!=row['version']
            if changed or patch.get('deleted'):
                c.execute("UPDATE findings SET status='historical' WHERE tech_id=? AND revision=?",(i,revision))
                patch.update(revision=revision+1,last_attempt=None,last_success=None,error=None)
            if patch:
                c.execute('UPDATE tech SET '+','.join(k+'=?' for k in patch)+' WHERE id=?',(*patch.values(),i))
            return True
    def begin(self,total):
        with self.tx() as c:return c.execute("INSERT INTO runs(started,status,total) VALUES(?,'queued',?)",(now(),total)).lastrowid
    def run_update(self,i,**kwargs):
        with self.tx() as c:c.execute('UPDATE runs SET '+','.join(k+'=?' for k in kwargs)+' WHERE id=?',(*kwargs.values(),i))
    def attempt(self,t,error=None):
        with self.tx() as c:c.execute('UPDATE tech SET last_attempt=?,error=? WHERE id=? AND revision=?',(now(),error,t['id'],t['revision']))
    def reconcile(self,t,records,channels):
        timestamp=now();events=[]
        # Merge transitive alias overlaps within the response.
        merged=[]
        for r in records:
            group=[x for x in merged if set(x['aliases'])&set(r['aliases'])]
            for x in group:
                merged.remove(x)
                winner=max([x,r],key=lambda a:(a['status']=='affected',a['score'] is not None,a['score'] or 0))
                r={**winner,'aliases':sorted(set(x['aliases']+r['aliases']))}
                r['canonical']=next((a for a in r['aliases'] if a.startswith('CVE-')),r['canonical'])
            merged.append(r)
        with self.tx() as c:
            current=c.execute('SELECT * FROM tech WHERE id=? AND deleted=0 AND enabled=1 AND revision=?',(t['id'],t['revision'])).fetchone()
            if not current:return []
            prior=[dict(x) for x in c.execute('SELECT * FROM findings WHERE tech_id=? AND revision=?',(t['id'],t['revision']))];seen=set()
            for r in merged:
                old=next((x for x in prior if x['id'] not in seen and set(json.loads(x['data'])['aliases'])&set(r['aliases'])),None)
                active=r['status']=='affected' and r['severity'] in ('High','Critical')
                old_active=old and old['status']=='affected' and old['severity'] in ('High','Critical')
                if old:
                    r['aliases']=sorted(set(r['aliases']+json.loads(old['data'])['aliases']));r['canonical']=next((a for a in r['aliases'] if a.startswith('CVE-')),r['canonical']);fid=old['id'];c.execute('UPDATE findings SET data=?,status=?,severity=?,last_seen=? WHERE id=?',(dump(r),r['status'],r['severity'],timestamp,fid))
                else:fid=c.execute('INSERT INTO findings(tech_id,revision,canonical,data,status,severity,first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?)',(t['id'],t['revision'],r['canonical'],dump(r),r['status'],r['severity'],timestamp,timestamp)).lastrowid
                seen.add(fid)
                event='New match' if active and not old_active else 'Escalated' if active and old_active and old['severity']=='High' and r['severity']=='Critical' else None
                if event:
                    snap={**r,'technology':t['label'],'version':t['version']};eid=c.execute('INSERT INTO events(finding_id,tech_id,created,type,snapshot) VALUES(?,?,?,?,?)',(fid,t['id'],timestamp,event,dump(snap))).lastrowid
                    events.append((eid,snap))
            for old in prior:
                if old['id'] not in seen and old['status'] not in ('historical','not_affected'):
                    c.execute("UPDATE findings SET status='not_affected' WHERE id=?",(old['id'],))
            c.execute('UPDATE tech SET last_success=?,error=NULL WHERE id=?',(timestamp,t['id']))
            if events:
                # One digest per technology/check, transactionally tied to event IDs.
                title=f'CVEWatch: {len(events)} security finding(s)'
                lines=[f"{s['severity']} | {s['canonical']} | {s['technology']} {s['version']}\n{s['summary'][:350]}\n{(s['refs'] or ['See dashboard'])[0]}" for _,s in events]
                payload={'title':title,'body':'\n\n'.join(lines[:30])+(f'\n\n+ {len(lines)-30} more in the dashboard.' if len(lines)>30 else '')}
                for channel in channels:c.execute('INSERT OR IGNORE INTO outbox(delivery_key,channel,payload,next_retry) VALUES(?,?,?,?)',(f'{events[0][0]}:{events[-1][0]}:{channel}',channel,dump(payload),timestamp))
        return events
    def findings(self):
        return [{**{k:v for k,v in r.items() if k!='data'},**json.loads(r['data']),'status':r['status']} for r in self.rows('SELECT f.*,t.label technology,t.version current_version FROM findings f JOIN tech t ON f.tech_id=t.id ORDER BY f.last_seen DESC,f.id DESC')]
    def inbox(self):
        return [{**{k:v for k,v in r.items() if k!='snapshot'},**json.loads(r['snapshot'])} for r in self.rows('SELECT e.*,f.status current_status FROM events e JOIN findings f ON f.id=e.finding_id ORDER BY e.id DESC LIMIT 1000')]
    def mark(self,i,read):
        with self.tx() as c:return c.execute('UPDATE events SET read=? WHERE id=?',(int(read),i)).rowcount
