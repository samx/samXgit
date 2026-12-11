"""Local-only ZIP publisher. Python 3.10+, no third-party dependencies."""
import base64, difflib, hashlib, io, json, re, secrets, stat, time, urllib.error, urllib.parse, urllib.request, webbrowser, zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path, PurePosixPath
import vault, argparse, sys, traceback

ROOT = Path(__file__).resolve().parent
PORT = 8765
SESSION = secrets.token_urlsafe(32)
MAX_ZIP = 40 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
MAX_FILE = 16 * 1024 * 1024
MAX_FILES = 1000
PLANS = {}
AUTH = {"token":None, "login":None, "expires":None}
SKIP_DIRS = {'.git','node_modules','__pycache__','.next','.vercel','dist','coverage','.venv','venv','__macosx'}
BLOCK_NAMES = {'.npmrc','.pypirc','.netrc','credentials.json','service-account.json','id_rsa','id_ed25519','.ds_store','thumbs.db'}

class Problem(Exception): pass
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs): return None
OPENER = urllib.request.build_opener(NoRedirect())
def api(token, path, method='GET', data=None):
    req = urllib.request.Request('https://api.github.com'+path, method=method,
        headers={'Authorization':'Bearer '+token,'Accept':'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28','User-Agent':'samX-Git-Publisher','Content-Type':'application/json'},
        data=None if data is None else json.dumps(data).encode())
    try:
        with OPENER.open(req, timeout=45) as r: return json.load(r)
    except urllib.error.HTTPError as e:
        try: msg=json.loads(e.read(65536)).get('message','Request failed')
        except Exception: msg='Request failed'
        hint={401:' Check token validity or remove saved token and reconnect.',403:' Check Contents: Read and write, repository access and branch rules.',404:' Check repository, branch and token repository access.',409:' Check whether the repository has an initial commit.',422:' Check branch protection, repository state and selected files.'}.get(e.code,'')
        raise Problem(f'GitHub HTTP {e.code}: {msg}'+hint) from None
    except (urllib.error.URLError, TimeoutError): raise Problem('GitHub connection failed; check internet and try again.') from None

def quote(s): return urllib.parse.quote(s, safe='')
def repo_path(repo):
    if not isinstance(repo,str) or not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',repo) or any(x in ('.','..') for x in repo.split('/')): raise Problem('Repository must be owner/repo.')
    return '/repos/'+repo

def safe_path(name):
    if not isinstance(name,str) or not name or '\\' in name or name.startswith('/') or any(ord(c)<32 or ord(c)==127 for c in name): raise Problem('Unsafe ZIP path.')
    parts=name.split('/')
    if any(p in ('','.','..') or ':' in p or p.endswith((' ','.')) for p in parts): raise Problem('Unsafe ZIP path: '+name)
    if len(name.encode('utf-8'))>1024: raise Problem('ZIP path too long.')
    return name

def ignored(name):
    p=name.lower().split('/'); n=p[-1]
    return any(x in SKIP_DIRS for x in p) or n in BLOCK_NAMES or n=='.env' or n.startswith('.env.') or n.endswith(('.pem','.key','.p12','.pfx','.kdbx')) or any(p[i:i+2]==['.github','workflows'] for i in range(len(p)-1))

def extract(raw, strip=False):
    if len(raw)>MAX_ZIP: raise Problem('ZIP exceeds 40 MiB.')
    files={}; skipped=[]; total=0; seen=set()
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            entries=z.infolist()
            if len(entries)>10000: raise Problem('Too many ZIP entries.')
            names=[safe_path(x.filename) for x in entries if not x.is_dir()]
            top={n.split('/')[0] for n in names}
            strip=bool(strip and len(top)==1 and all('/' in n for n in names))
            for x in entries:
                if x.is_dir(): continue
                n=safe_path(x.filename)
                if strip: n=safe_path(n.split('/',1)[1])
                if stat.S_ISLNK(x.external_attr>>16): raise Problem('Symbolic links are not accepted: '+n)
                if ignored(n): skipped.append(n); continue
                if n.casefold() in seen: raise Problem('Duplicate or case-colliding path: '+n)
                seen.add(n.casefold())
                if x.file_size>MAX_FILE or total+x.file_size>MAX_TOTAL or len(files)>=MAX_FILES: raise Problem('ZIP exceeds file count or expanded size limit.')
                if x.flag_bits & 1: raise Problem('Encrypted ZIPs are not supported.')
                with z.open(x) as f: data=f.read(MAX_FILE+1)
                if len(data)!=x.file_size or len(data)>MAX_FILE: raise Problem('ZIP file size mismatch.')
                total+=len(data)
                # Common token patterns; not a complete secret scanner.
                if re.search(rb'(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|AKIA[A-Z0-9]{16})',data): skipped.append(n+' (possible secret)'); continue
                files[n]=data
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError) as e: raise Problem('Invalid or unsupported ZIP.') from None
    if not files: raise Problem('No publishable files in ZIP.')
    return files,skipped

def imports(d):
    if 'uploads' not in d:
        try: raw=base64.b64decode(d.get('zip',''),validate=True)
        except Exception: raise Problem('Invalid ZIP upload.') from None
        return extract(raw,d.get('strip') is True)
    uploads=d['uploads']
    if not isinstance(uploads,list) or not uploads or len(uploads)>MAX_FILES: raise Problem('Select 1–1000 files or ZIPs.')
    files={}; skipped=[]; seen=set(); total=0
    def add(n,b):
        nonlocal total
        n=safe_path(n)
        if ignored(n) or re.search(rb'(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|AKIA[A-Z0-9]{16})',b): skipped.append(n+' (excluded or possible secret)'); return
        if n.casefold() in seen: raise Problem('Duplicate destination: '+n+'. Remove one copy from the upload queue.')
        if len(b)>MAX_FILE or total+len(b)>MAX_TOTAL or len(files)>=MAX_FILES: raise Problem('Expanded upload exceeds 64 MiB, 16 MiB per file, or 1000 files.')
        seen.add(n.casefold()); total+=len(b); files[n]=b
    for u in uploads:
        n=safe_path(u['path']); kind=u.get('kind','file')
        if kind not in ('zip','file'): raise Problem('Invalid upload type.')
        try: b=base64.b64decode(u['data'],validate=True)
        except Exception: raise Problem('Cannot decode '+n) from None
        if kind=='zip':
            sub,skip=extract(b,u.get('strip') is True); skipped.extend(n+': '+x for x in skip)
            for path,data in sub.items(): add(path,data)
        else: add(n,b)
    if not files: raise Problem('No publishable files selected.')
    return files,skipped

def parse_json(data):
    def pairs(items):
        result={}
        for k,v in items:
            if k in result: raise ValueError('duplicate key')
            result[k]=v
        return result
    def bad(x): raise ValueError('nonfinite number')
    return json.loads(data.decode('utf-8-sig'), object_pairs_hook=pairs, parse_constant=bad)

def canonical(value): return json.dumps(value,sort_keys=True,ensure_ascii=False,allow_nan=False,separators=(',',':'))
def merge(old,new, path='$', notes=None):
    if notes is None: notes=[]
    if type(old) is dict and type(new) is dict:
        out=dict(old)
        for k,v in new.items(): out[k]=merge(out[k],v,path+'.'+k,notes) if k in out else v
        return out
    if isinstance(old,list) and isinstance(new,list):
        if not old: return new
        if not new: return old
        if all(not isinstance(x,(dict,list)) for x in old+new):
            seen={canonical(x) for x in old}; out=list(old)
            for x in new:
                k=canonical(x)
                if k not in seen: out.append(x); seen.add(k)
            return out
        for key in ('id','slug','code','key','name'):
            def ids(a):
                if not all(isinstance(x,dict) and type(x.get(key)) in (str,int) and x[key]!='' for x in a): return None
                keys=[canonical(x[key]) for x in a]; return keys if len(set(keys))==len(keys) else None
            a,b=ids(old),ids(new)
            if a is not None and b is not None:
                # A different identity convention is not guessed when no entries overlap.
                out=list(old); index={v:i for i,v in enumerate(a)}
                for k,v in zip(b,new):
                    if k in index: out[index[k]]=merge(out[index[k]],v,path+'['+k+']',notes)
                    else: out.append(v)
                notes.append(path+': matched records by '+key)
                return out
        if canonical(old)==canonical(new): return old
        raise ValueError(path+': array has no unique shared identity key; choose replace or keep.')
    if type(old) is not type(new): raise ValueError(path+': JSON types differ; choose replace or keep.')
    return new

def gitsha(b): return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def diff(old,new):
    try:
        a=old.decode('utf-8'); b=new.decode('utf-8')
        if '\0' in a+b: raise ValueError()
        if len(a)+len(b)>250000: return 'Large text file; full diff omitted.'
        lines=list(difflib.unified_diff(a.splitlines(),b.splitlines(),fromfile='GitHub',tofile='Proposed',lineterm=''))
        return '\n'.join(lines)[:16000] or '(No textual difference; bytes or line endings changed.)'
    except (UnicodeError,ValueError): return 'Binary file: '+str(len(old))+' → '+str(len(new))+' bytes.'

def head(token,base,branch):
    ref=api(token,base+'/git/ref/heads/'+quote(branch)); return ref['object']['sha']
def token_of(d):
    t=d.get('token') or AUTH['token'] or ''
    if not d.get('token') and AUTH['expires'] and time.time()>=AUTH['expires']:
        AUTH.update(token=None,login=None,expires=None)
        raise Problem('Saved token reached its local expiry. Connect again.')
    if not isinstance(t,str) or not t or len(t)>1000 or any(ord(c)<33 or ord(c)>126 for c in t): raise Problem('Enter a valid GitHub token.')
    return t

def auth_status(d):
    if AUTH['token'] and AUTH['expires'] and time.time()>=AUTH['expires']: AUTH.update(token=None,login=None,expires=None)
    try: saved=vault.load(); warning=''
    except vault.VaultError as e: saved=None; warning=str(e)
    return {'saved':bool(saved),'expires':saved['expires'] if saved else None,'connected':bool(AUTH['token']),'login':AUTH['login'],'warning':warning}

def connect(d):
    warning=''; saved=None
    if d.get('restore'):
        try: saved=vault.load()
        except vault.VaultError as e: raise Problem(str(e)) from None
        if not saved: raise Problem('No saved token. Enter a new token.')
        token=saved['token']
    else: token=token_of(d)
    user=api(token,'/user'); repos=[]
    try:
        for page in range(1,11):
            result=api(token,f'/user/repos?per_page=100&sort=updated&page={page}&affiliation=owner,collaborator,organization_member')
            repos.extend({'name':r['full_name'],'branch':r['default_branch']} for r in result if r.get('permissions',{}).get('push'))
            if len(result)<100: break
    except Problem as e: warning='Repository listing unavailable; enter owner/repo manually. '+str(e)
    if d.get('remember') and not saved:
        try:
            vault.save(token); saved=vault.load()
        except vault.VaultError as e: warning=(warning+' '+str(e)).strip()
    AUTH.update(token=token,login=user['login'],expires=saved['expires'] if saved else None)
    PLANS.clear()
    return {'login':user['login'],'repos':repos,'saved':bool(saved),'expires':saved['expires'] if saved else None,'warning':warning}

def disconnect(d):
    AUTH.update(token=None,login=None,expires=None); PLANS.clear()
    if d.get('forget'):
        try: vault.clear()
        except vault.VaultError as e: raise Problem(str(e)) from None
    return {'ok':True}

def branches(d):
    token=token_of(d); base=repo_path(d.get('repo','')); repo=api(token,base)
    names=[]
    for page in range(1,11):
        rows=api(token,base+f'/branches?per_page=100&page={page}')
        names.extend(x['name'] for x in rows)
        if len(rows)<100: break
    if not names: raise Problem('This repository has no branch yet. Initialize it with a README on GitHub first.')
    return {'branches':names,'default':repo['default_branch']}

def preview(d):
    token=token_of(d); repo=d.get('repo',''); base=repo_path(repo)
    branch=d.get('branch','')
    if not isinstance(branch,str) or not branch or len(branch)>250: raise Problem('Enter an existing branch.')
    files,skipped=imports(d)
    target=d.get('target','').strip('/')
    if target:
        safe_path(target); files={target+'/'+p:b for p,b in files.items()}
        if any(ignored(p) for p in files): raise Problem('Destination folder is excluded by safety rules.')
    h=head(token,base,branch); commit=api(token,base+'/git/commits/'+h); tree=commit['tree']['sha']
    listing=api(token,base+'/git/trees/'+tree+'?recursive=1')
    if listing.get('truncated'): raise Problem('Repository tree is too large for a safe complete comparison.')
    remote={x['path']:x for x in listing['tree']}; folded={p.casefold():p for p in remote}; rows=[]; internal={}
    imported_folded={p.casefold() for p in files}
    directories={}
    for path in files:
        for parent in PurePosixPath(path).parents:
            name=str(parent); previous=directories.setdefault(name.casefold(),name)
            if previous!=name: raise Problem('Case-colliding upload directories: '+previous+' and '+name)
    for p,b in sorted(files.items()):
        if p.casefold() in folded and folded[p.casefold()]!=p: raise Problem('Case collision with GitHub path: '+p)
        for parent in PurePosixPath(p).parents:
            parent=str(parent)
            if parent=='.': continue
            existing=remote.get(parent)
            if existing and existing['type']!='tree': raise Problem('Parent path is not a directory: '+parent)
            if parent.casefold() in folded and folded[parent.casefold()]!=parent: raise Problem('Case collision with GitHub directory: '+parent)
            if parent.casefold() in imported_folded: raise Problem('Upload file/directory collision: '+parent)
        r=remote.get(p); old=b''; options={}; note=''; mode='100644'
        if r:
            if r['type']!='blob' or r['mode'] not in ('100644','100755'): raise Problem('Cannot replace directory, submodule, or symbolic link: '+p)
            mode=r['mode']
            if r['sha']==gitsha(b): rows.append({'path':p,'status':'unchanged','choices':[],'default':'keep','diffs':{},'note':''}); continue
            if r.get('size',0)>MAX_FILE: raise Problem('Existing GitHub file exceeds comparison limit: '+p)
            blob=api(token,base+'/git/blobs/'+r['sha']); old=base64.b64decode(blob['content'])
        options['replace']=b
        default='replace' if not r else 'keep'; status='new' if not r else 'changed'
        if p.lower().endswith('.json'):
            try: new_json=parse_json(b)
            except (ValueError,UnicodeError,RecursionError):
                rows.append({'path':p,'status':'blocked','choices':[],'default':'keep','diffs':{},'note':'Incoming JSON is invalid or has duplicate keys.'}); continue
            if r:
                try:
                    notes=[]; result=merge(parse_json(old),new_json,notes=notes)
                    options['merge']=(json.dumps(result,ensure_ascii=False,indent=2,allow_nan=False)+'\n').encode()
                    if len(options['merge'])>MAX_FILE: raise ValueError('Merged JSON exceeds size limit.')
                    default='merge'; status='mergeable'; note='; '.join(notes) or 'Preserves old object keys; new matching values win.'
                except (ValueError,UnicodeError,RecursionError) as e: options.pop('merge',None); note='Automatic merge unavailable: '+str(e)[:300]; status='review'
        internal[p]={'options':options,'mode':mode,'old_sha':r['sha'] if r else None}
        rows.append({'path':p,'status':status,'choices':list(options)+['keep'],'default':default,'diffs':{k:diff(old,v) for k,v in options.items()},'note':note})
    now=time.monotonic()
    for k in list(PLANS):
        if now-PLANS[k]['time']>1800: del PLANS[k]
    PLANS.clear()  # one active review; no tokens are retained
    pid=secrets.token_urlsafe(24); PLANS[pid]={'time':now,'repo':repo,'branch':branch,'head':h,'tree':tree,'files':internal}
    return {'id':pid,'repo':repo,'branch':branch,'head':h,'rows':rows,'skipped':skipped}

def apply(d):
    token=token_of(d); pid=d.get('id'); plan=PLANS.get(pid)
    if not plan or time.monotonic()-plan['time']>1800: raise Problem('Preview expired. Create a new preview.')
    base=repo_path(plan['repo']); branch=plan['branch']; h=plan['head']
    message=d.get('message','').strip()
    if not message or len(message)>300: raise Problem('Commit message must be 1–300 characters.')
    choices=d.get('choices',{}); changes=[]
    if not isinstance(choices,dict) or set(choices)-set(plan['files']): raise Problem('Invalid file selection.')
    for p,f in plan['files'].items():
        choice=choices.get(p,'keep')
        if choice=='keep': continue
        if choice not in f['options']: raise Problem('Invalid choice for '+p)
        data=f['options'][choice]
        if gitsha(data)!=f['old_sha']: changes.append((p,f['mode'],data))
    if not changes: raise Problem('No changes selected.')
    if head(token,base,branch)!=h: raise Problem('Branch changed after preview. Review a new preview before publishing.')
    entries=[]
    for p,mode,data in changes:
        blob=api(token,base+'/git/blobs','POST',{'content':base64.b64encode(data).decode(),'encoding':'base64'})
        entries.append({'path':p,'mode':mode,'type':'blob','sha':blob['sha']})
    newtree=api(token,base+'/git/trees','POST',{'base_tree':plan['tree'],'tree':entries})['sha']
    commit=api(token,base+'/git/commits','POST',{'message':message,'tree':newtree,'parents':[h]})['sha']
    if head(token,base,branch)!=h: raise Problem('Branch moved during publishing. Nothing was applied to the branch; review again.')
    api(token,base+'/git/refs/heads/'+quote(branch),'PATCH',{'sha':commit,'force':False})
    del PLANS[pid]
    return {'sha':commit,'count':len(changes),'url':'https://github.com/'+plan['repo']+'/commit/'+commit}

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def send(self,status,body,kind='application/json'):
        if not isinstance(body,bytes): body=json.dumps(body,ensure_ascii=False).encode()
        self.send_response(status); self.send_header('Content-Type',kind); self.send_header('Content-Length',str(len(body))); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Referrer-Policy','no-referrer'); self.send_header('X-Frame-Options','DENY'); self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"); self.end_headers(); self.wfile.write(body)
    def local(self): return self.headers.get('Host')==f'127.0.0.1:{PORT}'
    def do_GET(self):
        if not self.local(): return self.send(403,{'error':'Local access only.'})
        paths={'/':('index.html','text/html; charset=utf-8'),'/style.css':('style.css','text/css'),'/app.js':('app.js','application/javascript')}
        if self.path not in paths: return self.send(404,{'error':'Not found'})
        name,kind=paths[self.path]; b=(ROOT/'static'/name).read_bytes().replace(b'__SESSION__',SESSION.encode()) if name=='index.html' else (ROOT/'static'/name).read_bytes()
        self.send(200,b,kind)
    def do_POST(self):
        if not self.local() or self.headers.get('Origin')!=f'http://127.0.0.1:{PORT}' or self.headers.get('X-Local-Session')!=SESSION: return self.send(403,{'error':'Invalid local session.'})
        try:
            n=int(self.headers.get('Content-Length','0'))
            if n<1 or n>90*1024*1024: raise Problem('Request too large or empty.')
            d=json.loads(self.rfile.read(n)); fn={'/api/connect':connect,'/api/preview':preview,'/api/apply':apply,'/api/status':auth_status,'/api/disconnect':disconnect,'/api/branches':branches}.get(self.path)
            if not fn: return self.send(404,{'error':'Not found'})
            self.send(200,fn(d))
        except Problem as e: self.send(400,{'error':str(e)})
        except (ValueError,TypeError,KeyError,AttributeError,RecursionError): self.send(400,{'error':'Invalid data or unexpected GitHub response.'})
        except Exception as e: print('Local error:',type(e).__name__,file=sys.stderr); self.send(500,{'error':'Unexpected local error ('+type(e).__name__+'). Check the terminal and retry.'})

if __name__=='__main__':
    parser=argparse.ArgumentParser(); parser.add_argument('--port',type=int,default=8765); parser.add_argument('--no-browser',action='store_true'); args=parser.parse_args()
    PORT=args.port
    try: server=HTTPServer(('127.0.0.1',PORT),Handler)
    except OSError:
        server=HTTPServer(('127.0.0.1',0),Handler); PORT=server.server_port
    url=f'http://127.0.0.1:{PORT}/'; print('samX Git Publisher v2: '+url+'\nKeep this terminal open. Press Ctrl+C to stop.',flush=True)
    if not args.no_browser: webbrowser.open(url)
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()
