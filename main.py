from datetime import datetime, timezone
import os
from typing import Dict, Any
from dotenv import load_dotenv
import httpx
from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import jwt, JWTError
from zoneinfo import ZoneInfo

load_dotenv()

TENANT_ID = os.getenv("TENANT_ID")
API_CLIENT_ID = os.getenv("API_CLIENT_ID")  # Application (client) ID de la API (aud)
AUTHORITY = f"https://login.microsoftonline.com/{TENANT_ID}/v2.0"
JWKS_URL  = f"https://login.microsoftonline.com/{TENANT_ID}/discovery/v2.0/keys"
TZ = ZoneInfo("Europe/Madrid")
NAME = os.getenv("NAME", "Edgar")

app = FastAPI(title="Demo FastAPI protegida por Entra")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:4200"],
    allow_credentials=True, allow_methods=["*"], allow_headers=["*"],
)
security = HTTPBearer(auto_error=True)

async def verify_token(creds: HTTPAuthorizationCredentials = Depends(security)) -> Dict[str, Any]:
    token = creds.credentials
    try:
        header = jwt.get_unverified_header(token)
        kid = header.get("kid")
        if not kid:
            raise HTTPException(status_code=401, detail="Token sin kid")

        async with httpx.AsyncClient(timeout=10) as client:
            jwks = (await client.get(JWKS_URL)).json()
        key = next((k for k in jwks["keys"] if k.get("kid") == kid), None)
        if not key:
            raise HTTPException(status_code=401, detail="KID no encontrado en JWKS")

        payload = jwt.decode(
            token, key, algorithms=["RS256"],
            audience=API_CLIENT_ID,   # aud debe ser el clientId de la API
            issuer=AUTHORITY,         # .../v2.0
            options={"verify_at_hash": False}
        )
        # verificación mínima del scope
        scopes = (payload.get("scp") or "").split()
        if "access_as_user" not in scopes:
            raise HTTPException(status_code=403, detail="Scope requerido: access_as_user")
        return payload
    except JWTError as e:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=f"Token inválido: {str(e)}")

@app.get("/health")
def health():
    return {"status": "ok"}

@app.get("/")
async def root(claims: Dict[str, Any] = Depends(verify_token)):
    now = datetime.now(timezone.utc).astimezone(TZ)
    start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    seconds_today = int((now - start).total_seconds())
    user = claims.get("preferred_username") or claims.get("name") or claims.get("sub")
    return {
        "name": NAME,
        "user": user,
        "seconds_today": seconds_today,
        "server_time_iso": now.isoformat(),
        "aud": claims.get("aud"),
        "iss": claims.get("iss")
    }
