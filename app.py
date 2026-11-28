import os, json, sqlite3, secrets, hashlib, time, re, hmac
from pathlib import Path
from contextlib import contextmanager
from urllib.parse import urlparse
from fastapi import FastAPI, Request, HTTPException, Response
from fastapi.responses import FileResponse, JSONResponse
from starlette.concurrency import run_in_threadpool
BASE=Path(__file__).resolve().parent
DATABASE_URL=os.getenv('DATABASE_URL') or os.getenv('POSTGRES_URL') or ''
PASSWORD=os.getenv('AYLA_ADMIN_PASSWORD','')
SECURE=True
app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
READY=bool(DATABASE_URL and len(PASSWORD)>=12)
_initialized=False
class PG:
    def __init__(self,c): self.c=c
    def execute(self,q,args=()): return self.c.execute(q.replace('?', '%s'),args)
@contextmanager
def db(write=False):
    import psycopg
    from psycopg.rows import dict_row
    with psycopg.connect(DATABASE_URL, row_factory=dict_row, connect_timeout=10) as conn:
        c=PG(conn)
        if write: c.execute('SELECT pg_advisory_xact_lock(47119203)')
        yield c

def initialize():
    global _initialized
    if _initialized: return
    with db(True) as c:
        c.execute('CREATE TABLE IF NOT EXISTS catalog (id INTEGER PRIMARY KEY, rev INTEGER NOT NULL, data TEXT NOT NULL)')
        c.execute('CREATE TABLE IF NOT EXISTS orders (id TEXT PRIMARY KEY, token TEXT UNIQUE NOT NULL, created BIGINT NOT NULL, data TEXT NOT NULL)')
        c.execute('CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, expires BIGINT NOT NULL)')
        c.execute('CREATE TABLE IF NOT EXISTS limits (key TEXT PRIMARY KEY, since BIGINT NOT NULL, n INTEGER NOT NULL)')
        c.execute('INSERT INTO catalog VALUES(1,1,?) ON CONFLICT (id) DO NOTHING',((BASE/'seed.json').read_text(encoding='utf-8'),))
    _initialized=True
def fail(s,code=400): raise HTTPException(code,s)
def dump(x): return json.dumps(x,ensure_ascii=False,separators=(',',':'))
def catalog(c):
    r=c.execute('SELECT rev,data FROM catalog WHERE id=1').fetchone(); return r['rev'],json.loads(r['data'])
def update_catalog(c,s): c.execute('UPDATE catalog SET rev=rev+1,data=? WHERE id=1',(dump(s),))
def txt(v,n=200,required=False):
    if not isinstance(v,str) or len(v)>n or required and not v.strip(): fail('Некорректное поле / Қате өріс')
    return v.strip()
def integer(v,lo=0,hi=100000000): return type(v) is int and lo<=v<=hi
def image(v): return isinstance(v,str) and len(v)<=2000000 and re.fullmatch(r'data:image/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+',v) is not None
def valid_catalog(s):
    if not isinstance(s,dict) or not isinstance(s.get('settings'),dict) or not isinstance(s.get('products'),list) or len(s['products'])>500: fail('Invalid catalog')
    a=s['settings'];
    for k in ['phone','instagram','heroRu','heroKz','deliveryRu','deliveryKz']: txt(a.get(k),500)
    if not re.fullmatch(r'\d{8,15}',a['phone']) or not re.fullmatch(r'[A-Za-z0-9_.]+',a['instagram']) or not image(a.get('hero')): fail('Invalid settings')
    ids=set()
    for p in s['products']:
        if not isinstance(p,dict): fail('Invalid product')
        i=txt(p.get('id'),100,True); txt(p.get('name'),200,True)
        if i in ids or p.get('category') not in ['knit','tops','outer','pants','dress','suit','access','other']: fail('Invalid product')
        ids.add(i)
        for k in ['nameKz','description','descriptionKz']: txt(p.get(k,''),5000)
        for k in ['price','oldPrice']:
            if p.get(k) is not None and not integer(p[k]): fail('Price must be whole tenge')
        if not isinstance(p.get('active'),bool) or not isinstance(p.get('photos'),list) or len(p['photos'])>6 or not all(image(x) for x in p['photos']): fail('Invalid photos')
        if not isinstance(p.get('variants'),list) or not 1<=len(p['variants'])<=100: fail('Invalid variants')
        keys=set()
        for v in p['variants']:
            if not isinstance(v,dict): fail('Invalid variant')
            key=(txt(v.get('color'),80),txt(v.get('size'),40)); txt(v.get('colorKz',''),80)
            if key in keys or v.get('stock') is not None and not integer(v['stock'],0,1000000): fail('Invalid stock')
            keys.add(key)
    if len(dump(s).encode('utf-8'))>3_500_000: fail('Каталог слишком большой для текущего тестового тарифа. Уменьшите фото.',413)
    return s
async def body(r):
    if r.headers.get('x-ayla-request')!='1' or not r.headers.get('content-type','').startswith('application/json'): fail('Invalid request',403)
    # Custom header and no CORS prevent cross-origin form/JS requests.
    raw=bytearray()
    async for chunk in r.stream():
        raw.extend(chunk)
        if len(raw)>3_800_000: fail('Request too large',413)
    try: v=json.loads(raw)
    except: fail('Invalid JSON')
    if not isinstance(v,dict): fail('Invalid JSON')
    return v
def token_hash(t): return hashlib.sha256(t.encode()).hexdigest()
def admin(r):
    t=r.cookies.get('ayla_session','')
    if not t or len(t)>128: fail('Войдите снова / Қайта кіріңіз',401)
    with db() as c: row=c.execute('SELECT expires FROM sessions WHERE token=?',(token_hash(t),)).fetchone()
    if not row or row['expires']<time.time(): fail('Войдите снова / Қайта кіріңіз',401)
def rate(r,action,maxn,period):
    key=action+':'+(r.client.host if r.client else 'unknown'); now=int(time.time()); blocked=False
    with db(True) as c:
        a=c.execute('SELECT since,n FROM limits WHERE key=?',(key,)).fetchone()
        if not a or now-a['since']>=period: c.execute('INSERT INTO limits VALUES(?,?,1) ON CONFLICT (key) DO UPDATE SET since=EXCLUDED.since,n=1',(key,now))
        elif a['n']>=maxn: blocked=True
        else: c.execute('UPDATE limits SET n=n+1 WHERE key=?',(key,))
    if blocked: fail('Слишком много запросов / Тым көп сұрау',429)
@app.middleware('http')
async def security(r,call_next):
    if not READY:
        from fastapi.responses import HTMLResponse
        if r.url.path.startswith('/api/'): return JSONResponse({'detail':'Store setup required'},503)
        return HTMLResponse('<html lang="kk"><meta charset="utf-8"><title>AYLA | Setup</title><body style="font-family:Arial;background:#f6f0e9;color:#654936;text-align:center;padding:12vh 16px"><h1>AYLA</h1><p>WOMEN’S WEAR</p><h2>Дүкен дайындалып жатыр</h2><p>Жобаны орналастыру сәтті. Деректер базасы мен әкімші параметрлерін қосу қажет.</p></body></html>',headers={'Cache-Control':'no-store'})
    try: await run_in_threadpool(initialize)
    except Exception: return JSONResponse({'detail':'Database unavailable. Check deployment settings.'},503)
    res=await call_next(r); res.headers['X-Content-Type-Options']='nosniff';res.headers['X-Frame-Options']='DENY';res.headers['Referrer-Policy']='no-referrer';res.headers['Cache-Control']='no-store';res.headers['Content-Security-Policy']="default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; script-src 'self' 'unsafe-inline'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    if SECURE: res.headers['Strict-Transport-Security']='max-age=31536000'
    return res
@app.get('/')
@app.get('/admin')
@app.get('/track')
def page(): return FileResponse(BASE/'index.html',media_type='text/html')
@app.get('/api/catalog')
def read_catalog():
    with db() as c: rev,s=catalog(c)
    s['products']=[p for p in s['products'] if p['active']]; return {'rev':rev,'data':s}
@app.get('/api/admin/catalog')
def read_admin(r:Request):
    admin(r)
    with db() as c: rev,s=catalog(c)
    return {'rev':rev,'data':s}
@app.put('/api/admin/catalog')
async def write_catalog(r:Request):
    admin(r); b=await body(r); s=valid_catalog(b.get('data'))
    with db(True) as c:
        rev,_=catalog(c)
        if b.get('rev')!=rev: fail('Каталог изменился. Обновите страницу и повторите.',409)
        # Preserve variants of outstanding orders to permit safe cancellation/restocking.
        variants={(p['id'],v['color'],v['size']):v for p in s['products'] for v in p['variants']}
        for row in c.execute('SELECT data FROM orders'):
            o=json.loads(row['data']);
            if o['status'] in ['new','confirmed','packed','shipped']:
                for x in o['items']:
                    v=variants.get((x['id'],x['color'],x['size']))
                    if v is None or v['stock'] is None: fail('Нельзя удалить вариант с незавершенным заказом',409)
        update_catalog(c,s)
    return {'rev':rev+1}
@app.post('/api/login')
async def login(r:Request):
    rate(r,'login',8,900); b=await body(r); p=b.get('password');
    if not isinstance(p,str) or not hmac.compare_digest(p.encode(),PASSWORD.encode()): fail('Неверный пароль / Қате құпиясөз',401)
    t=secrets.token_urlsafe(32)
    with db(True) as c:
        c.execute('DELETE FROM sessions WHERE expires<?',(int(time.time()),));c.execute('INSERT INTO sessions VALUES(?,?)',(token_hash(t),int(time.time())+43200))
    res=JSONResponse({'ok':True});res.set_cookie('ayla_session',t,max_age=43200,httponly=True,secure=SECURE,samesite='strict',path='/');return res
@app.post('/api/logout')
async def logout(r:Request):
    await body(r); t=r.cookies.get('ayla_session','')
    with db(True) as c: c.execute('DELETE FROM sessions WHERE token=?',(token_hash(t),))
    res=JSONResponse({'ok':True});res.delete_cookie('ayla_session',path='/');return res
@app.post('/api/orders')
async def order(r:Request):
    rate(r,'order',15,600); b=await body(r)
    contact={k:txt(b.get(k,''),n,req) for k,n,req in [('name',100,True),('phone',40,True),('city',100,True),('address',500,False),('comment',500,False)]}
    if len(re.sub(r'\D','',contact['phone']))<10: fail('Введите номер телефона')
    delivery=b.get('delivery'); payment=b.get('payment')
    if delivery not in ['pickup','local','national'] or payment not in ['kaspi','card','cash']: fail('Выберите способ доставки и оплаты')
    if delivery!='pickup' and not contact['address']: fail('Введите адрес доставки')
    items=b.get('items'); idem=txt(b.get('requestId',''),100,True)
    if not re.fullmatch(r'[A-Za-z0-9_-]{20,100}',idem) or not isinstance(items,list) or not 1<=len(items)<=50: fail('Некорректная корзина')
    with db(True) as c:
        for row in c.execute('SELECT data,token FROM orders'):
            old=json.loads(row['data']);
            if old.get('requestId')==idem: return {'id':old['id'],'token':row['token'],'subtotal':old['subtotal']}
        rev,s=catalog(c); products={p['id']:p for p in s['products']}; checked=[]; total=0
        for x in items:
            if not isinstance(x,dict) or not integer(x.get('qty'),1,100): fail('Некорректное количество')
            p=products.get(txt(x.get('id'),100)); col=txt(x.get('color'),80); size=txt(x.get('size'),40); qty=x['qty']; v=next((v for v in p['variants'] if v['color']==col and v['size']==size),None) if p else None
            if not p or not p['active'] or p['price'] is None or not v or not size or not col or not integer(v.get('stock'),qty,1000000): fail('Уточните цену, размер и наличие товара у продавца',409)
            v['stock']-=qty; total+=p['price']*qty;checked.append({'id':p['id'],'name':p['name'],'color':col,'size':size,'qty':qty,'price':p['price']})
        oid='AYLA-'+secrets.token_hex(5).upper(); token=secrets.token_urlsafe(24)
        o={'id':oid,'requestId':idem,'created':int(time.time()),'contact':contact,'delivery':delivery,'payment':payment,'items':checked,'subtotal':total,'deliveryFee':0 if delivery=='pickup' else None,'status':'new','paid':False,'paymentUrl':'','tracking':'','trackingUrl':'','note':''}
        c.execute('INSERT INTO orders VALUES(?,?,?,?)',(oid,token,o['created'],dump(o)));update_catalog(c,s)
    return {'id':oid,'token':token,'subtotal':total}
@app.get('/api/track/{token}')
def track(token:str):
    if len(token)>100: fail('Not found',404)
    with db() as c: row=c.execute('SELECT data FROM orders WHERE token=?',(token,)).fetchone()
    if not row: fail('Заказ не найден',404)
    o=json.loads(row['data']);return {k:o[k] for k in ['id','created','delivery','payment','subtotal','deliveryFee','status','paid','paymentUrl','tracking','trackingUrl','note']}
@app.get('/api/admin/orders')
def orders(r:Request):
    admin(r)
    with db() as c: return [json.loads(row['data']) for row in c.execute('SELECT data FROM orders ORDER BY created DESC')]
def https_url(v):
    v=txt(v,1500)
    if v:
        u=urlparse(v)
        if u.scheme!='https' or not u.hostname or u.username or u.password: fail('Только HTTPS ссылки')
    return v
@app.put('/api/admin/orders/{oid}')
async def change_order(oid:str,r:Request):
    admin(r); b=await body(r)
    with db(True) as c:
        row=c.execute('SELECT data FROM orders WHERE id=?',(oid,)).fetchone()
        if not row: fail('Заказ не найден',404)
        o=json.loads(row['data']); status=b.get('status'); old=o['status']; transitions={'new':['confirmed','cancelled'],'confirmed':['packed','cancelled'],'packed':['shipped','delivered','cancelled'],'shipped':['delivered'],'delivered':[],'cancelled':[]}
        if status!=old and status not in transitions[old]: fail('Недопустимый статус',409)
        fee=b.get('deliveryFee'); paid=b.get('paid')
        if fee is not None and not integer(fee) or not isinstance(paid,bool): fail('Некорректная сумма')
        if o['delivery']=='pickup' and fee!=0: fail('Самовывоз: доставка 0')
        if o['paid'] and fee!=o['deliveryFee']: fail('После оплаты сумму менять нельзя')
        if o['paid'] and not paid: fail('Возврат оформите у платежного провайдера; учет возврата отдельно')
        if paid and fee is None: fail('Сначала укажите стоимость доставки')
        if status=='cancelled' and paid: fail('Оплаченный заказ нельзя отменить автоматически; возврат требуется отдельно')
        if status=='delivered' and not paid: fail('Сначала подтвердите оплату')
        if status=='cancelled' and old!='cancelled':
            _,s=catalog(c); variants={(p['id'],v['color'],v['size']):v for p in s['products'] for v in p['variants']}
            for x in o['items']:
                v=variants.get((x['id'],x['color'],x['size']))
                if not v or v['stock'] is None: fail('Вариант не найден: восстановите товар',409)
                v['stock']+=x['qty']
            update_catalog(c,s)
        o.update(status=status,deliveryFee=fee,paid=paid,paymentUrl=https_url(b.get('paymentUrl','')),tracking=txt(b.get('tracking',''),200),trackingUrl=https_url(b.get('trackingUrl','')),note=txt(b.get('note',''),1000))
        c.execute('UPDATE orders SET data=? WHERE id=?',(dump(o),oid))
    return {'ok':True}
