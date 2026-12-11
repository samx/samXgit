"""OS-protected storage. Never falls back to a plaintext file."""
import os, sys, json, time, base64
from pathlib import Path
SERVICE='samX Git Publisher'; ACCOUNT='github-token-v2'
PATH=Path(os.environ.get('LOCALAPPDATA',str(Path.home()/'.local'/'share')))/'samXPublisher'/'credential.dpapi'
class VaultError(Exception): pass

def dpapi(data, decrypt=False):
    import ctypes as c
    from ctypes import wintypes as w
    class Blob(c.Structure):
        _fields_=[('cbData',w.DWORD),('pbData',c.POINTER(c.c_ubyte))]
    srcbuf=(c.c_ubyte*len(data)).from_buffer_copy(data)
    src=Blob(len(data),srcbuf); dst=Blob()
    crypt=c.WinDLL('crypt32',use_last_error=True); kernel=c.WinDLL('kernel32',use_last_error=True)
    fn=crypt.CryptUnprotectData if decrypt else crypt.CryptProtectData
    fn.argtypes=[c.POINTER(Blob),c.c_void_p,c.c_void_p,c.c_void_p,c.c_void_p,w.DWORD,c.POINTER(Blob)]; fn.restype=w.BOOL
    kernel.LocalFree.argtypes=[c.c_void_p]; kernel.LocalFree.restype=c.c_void_p
    if not fn(c.byref(src),None,None,None,None,1,c.byref(dst)): raise VaultError('Windows credential protection failed.')
    try: return c.string_at(dst.pbData,dst.cbData)
    finally: kernel.LocalFree(dst.pbData)

def backend():
    try:
        import keyring
        k=keyring.get_keyring()
        # Do not accept alternate plaintext backends or unverified chained stores.
        if type(k).__module__ not in ('keyring.backends.SecretService','keyring.backends.kwallet','keyring.backends.macOS','keyring.backends.Windows'):
            raise VaultError('No supported OS credential vault. Enable your system keyring; session-only still works.')
        return k
    except ImportError: raise VaultError('For remembering on Linux/macOS, install keyring (python3 -m pip install keyring) and unlock the system credential vault.') from None

def save(token, days=30):
    data=json.dumps({'token':token,'expires':time.time()+days*86400})
    try:
        if sys.platform=='win32':
            PATH.parent.mkdir(parents=True,exist_ok=True); temp=PATH.with_suffix('.tmp'); temp.write_bytes(dpapi(data.encode())); os.replace(temp,PATH)
        else: backend().set_password(SERVICE,ACCOUNT,data)
    except VaultError: raise
    except Exception: raise VaultError('Unable to save to OS credential vault; session-only is available.') from None

def clear():
    try:
        if sys.platform=='win32': PATH.unlink(missing_ok=True)
        else:
            k=backend()
            if k.get_password(SERVICE,ACCOUNT) is not None: k.delete_password(SERVICE,ACCOUNT)
    except VaultError: raise
    except Exception: raise VaultError('Could not remove saved credential. Open your OS credential manager and remove samX Git Publisher.') from None

def load():
    try:
        if sys.platform=='win32':
            if not PATH.exists(): return None
            raw=dpapi(PATH.read_bytes(),True).decode()
        else: raw=backend().get_password(SERVICE,ACCOUNT)
        if raw is None: return None
        data=json.loads(raw)
        if data['expires']<=time.time(): clear(); return None
        return data
    except VaultError: raise
    except Exception: raise VaultError('Unable to read the saved credential. Remove it or use a new token.') from None
