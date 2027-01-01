import os, hashlib, secrets, base64, json, hmac
from pathlib import Path
from datetime import datetime, timedelta, timezone
from dotenv import load_dotenv

load_dotenv()
APP_ENV=os.getenv("APP_ENV","development").lower()
SECRET_KEY=os.getenv("SECRET_KEY","").strip()
if not SECRET_KEY:
    if APP_ENV=="production":
        raise RuntimeError("SECRET_KEY must be configured in production.")
    secret_file=Path("data/.secret_key")
    secret_file.parent.mkdir(parents=True,exist_ok=True)
    if secret_file.exists():
        SECRET_KEY=secret_file.read_text(encoding="utf-8").strip()
    else:
        SECRET_KEY=secrets.token_urlsafe(48)
        secret_file.write_text(SECRET_KEY,encoding="utf-8")
        try: secret_file.chmod(0o600)
        except OSError: pass

try:
    from passlib.context import CryptContext
    _pwd=CryptContext(schemes=["bcrypt"],deprecated="auto")
except ImportError:
    _pwd=None

ALGORITHM="HS256"
def hash_password(password:str)->str:
    if _pwd is not None:
        return _pwd.hash(password)
    salt=secrets.token_bytes(16)
    digest=hashlib.pbkdf2_hmac("sha256",password.encode(),salt,310000)
    return "pbkdf2_sha256$310000$"+base64.urlsafe_b64encode(salt).decode()+"$"+base64.urlsafe_b64encode(digest).decode()

def verify_password(password:str,hashed:str)->bool:
    if hashed.startswith("pbkdf2_sha256$"):
        try:
            _,iterations,salt,digest=hashed.split("$",3)
            actual=hashlib.pbkdf2_hmac("sha256",password.encode(),base64.urlsafe_b64decode(salt),int(iterations))
            return hmac.compare_digest(base64.urlsafe_b64encode(actual).decode(),digest)
        except Exception: return False
    if _pwd is None: return False
    try: return _pwd.verify(password,hashed)
    except Exception: return False

def _b64(data:bytes)->str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()
def _unb64(value:str)->bytes:
    return base64.urlsafe_b64decode(value+"="*((4-len(value)%4)%4))

def create_access_token(user_id:int,email:str):
    now=datetime.now(timezone.utc)
    header={"alg":ALGORITHM,"typ":"JWT"}
    payload={"sub":str(user_id),"email":email,"iat":int(now.timestamp()),
             "exp":int((now+timedelta(hours=12)).timestamp())}
    signing_input=_b64(json.dumps(header,separators=(",",":")).encode())+"."+_b64(json.dumps(payload,separators=(",",":")).encode())
    signature=hmac.new(SECRET_KEY.encode(),signing_input.encode(),hashlib.sha256).digest()
    return signing_input+"."+_b64(signature)

def decode_access_token(token:str):
    try:
        head,payload,sig=token.split(".")
        header=json.loads(_unb64(head))
        if header.get("alg")!=ALGORITHM: return None
        signing_input=head+"."+payload
        expected=_b64(hmac.new(SECRET_KEY.encode(),signing_input.encode(),hashlib.sha256).digest())
        if not hmac.compare_digest(sig,expected): return None
        claims=json.loads(_unb64(payload))
        if int(claims.get("exp",0))<=int(datetime.now(timezone.utc).timestamp()): return None
        return claims
    except Exception: return None

def new_reset_token():
    raw=secrets.token_urlsafe(32)
    return raw,hashlib.sha256(raw.encode()).hexdigest()
def token_hash(raw:str):
    return hashlib.sha256(raw.encode()).hexdigest()

def new_reset_otp(email:str):
    code=f"{secrets.randbelow(1_000_000):06d}"
    return code,otp_hash(email,code)

def otp_hash(email:str,code:str):
    payload=f"otp:{email.strip().lower()}:{code.strip()}".encode("utf-8")
    return hmac.new(SECRET_KEY.encode("utf-8"),payload,hashlib.sha256).hexdigest()
