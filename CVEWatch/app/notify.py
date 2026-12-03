import os, asyncio, smtplib, ssl, json
from email.message import EmailMessage
from urllib.parse import urlparse,quote
import httpx
from app.store import now,later

def configured():
    return {'email':all(os.getenv(x) for x in ('SMTP_HOST','SMTP_FROM','ALERT_EMAIL_TO')),'phone':all(os.getenv(x) for x in ('NTFY_BASE_URL','NTFY_TOPIC','NTFY_TOKEN'))}

def email(payload):
    msg=EmailMessage();msg['Subject']=payload['title'];msg['From']=os.environ['SMTP_FROM'];msg['To']=os.environ['ALERT_EMAIL_TO'];msg.set_content(payload['body'])
    mode=os.getenv('SMTP_SECURITY','starttls').lower();host=os.environ['SMTP_HOST'];port=int(os.getenv('SMTP_PORT','465' if mode=='ssl' else '587'));ctx=ssl.create_default_context()
    if mode not in ('ssl','starttls'):raise ValueError('SMTP requires TLS')
    server=smtplib.SMTP_SSL(host,port,timeout=20,context=ctx) if mode=='ssl' else smtplib.SMTP(host,port,timeout=20)
    with server:
        if mode=='starttls':server.starttls(context=ctx)
        if os.getenv('SMTP_USERNAME'):server.login(os.environ['SMTP_USERNAME'],os.environ['SMTP_PASSWORD'])
        if server.send_message(msg):raise RuntimeError('Recipient rejected')
async def send(channel,payload):
    if not configured().get(channel):raise ValueError('Channel not configured')
    if channel=='email':await asyncio.to_thread(email,payload);return
    base=os.environ['NTFY_BASE_URL'].rstrip('/');u=urlparse(base)
    if u.scheme!='https' or not u.hostname or u.username or u.password or u.query or u.fragment:raise ValueError('ntfy requires trusted HTTPS URL')
    topic=os.environ['NTFY_TOPIC'];token=os.environ['NTFY_TOKEN']
    async with httpx.AsyncClient(timeout=20,follow_redirects=False) as client:
        response=await client.post(base+'/'+quote(topic,safe=''),content=payload['body'].encode()[:3500],headers={'Title':payload['title'],'Authorization':'Bearer '+token,'Priority':'high'});response.raise_for_status()

async def drain(store):
    for row in store.rows("SELECT * FROM outbox WHERE state IN ('queued','retrying') AND next_retry<=? ORDER BY id LIMIT 20",(now(),)):
        i=row['id'];channel=row['channel']
        with store.tx() as c:c.execute("UPDATE outbox SET state='sending',attempts=attempts+1 WHERE id=?",(i,))
        try:
            if not store.settings()[channel] or not configured().get(channel):
                with store.tx() as c:c.execute("UPDATE outbox SET state='disabled' WHERE id=?",(i,))
                continue
            await send(channel,json.loads(row['payload']))
            with store.tx() as c:c.execute("UPDATE outbox SET state='sent',sent=?,error=NULL WHERE id=?",(now(),i))
        except Exception as exc:
            attempts=row['attempts']+1
            with store.tx() as c:c.execute('UPDATE outbox SET state=?,next_retry=?,error=? WHERE id=?',('failed' if attempts>=8 else 'retrying',later(min(3600,30*2**attempts)),type(exc).__name__,i))
