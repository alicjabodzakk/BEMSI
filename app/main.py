from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
import httpx
import secrets
from urllib.parse import urlencode
from app.config import TOKEN_URL, CLIENT_ID, CLIENT_SECRET, REDIRECT_URI, AUTH_URL
from starlette.middleware.sessions import SessionMiddleware
from itsdangerous import URLSafeSerializer
import jwt
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

app = FastAPI()

app.add_middleware(
    SessionMiddleware,
    secret_key="super-secret-key",
    same_site="lax",
    https_only=False,
    max_age=3600
)

templates = Jinja2Templates(directory="templates")
s = URLSafeSerializer("super-secret-key")


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    return templates.TemplateResponse(request=request, name="index.html")


@app.get("/login")
def login(request: Request):
    state = secrets.token_urlsafe(16)
    signed_state = s.dumps(state)

    params = {
        "client_id": CLIENT_ID,
        "response_type": "code",
        "scope": "openid",
        "redirect_uri": REDIRECT_URI,
        "state": signed_state,
        "prompt": "login"
    }
    return RedirectResponse(f"{AUTH_URL}?{urlencode(params)}", status_code=302)


@app.get("/callback")
async def callback(request: Request):
    try:
        code = request.query_params.get("code")
        state = request.query_params.get("state")

        if not code:
            return HTMLResponse("No code", status_code=400)

        try:
            s.loads(state)
        except Exception:
            return HTMLResponse("Invalid state", status_code=400)

        data = {
            "grant_type": "authorization_code",
            "code": code,
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
            "redirect_uri": REDIRECT_URI
        }

        async with httpx.AsyncClient() as client:
            resp = await client.post(TOKEN_URL, data=data)

        if resp.status_code != 200:
            return HTMLResponse(
                f"Token request failed: {resp.status_code} - {resp.text}",
                status_code=500
            )

        token_data = resp.json()
        access_token = token_data.get("access_token")

        if not access_token:
            return HTMLResponse(
                f"No access_token in response: {token_data}",
                status_code=500
            )

        request.session["token"] = access_token
        return RedirectResponse("/profile", status_code=302)

    except Exception as e:
        return HTMLResponse(f"ERROR CALLBACK: {str(e)}", status_code=500)


@app.get("/profile", response_class=HTMLResponse)
def profile(request: Request):
    try:
        token = request.session.get("token")

        if not token:
            return RedirectResponse("/login", status_code=302)

        payload = jwt.decode(
            token,
            options={"verify_signature": False},
            algorithms=["RS256"]
        )

        client_roles = (
            payload.get("resource_access", {})
            .get("bemsi-client", {})
            .get("roles", [])
        )

        return templates.TemplateResponse(
            request=request,
            name="profile.html",
            context={
                "username": payload.get("preferred_username"),
                "email": payload.get("email"),
                "issuer": payload.get("iss"),
                "client_roles": client_roles
            }
        )

    except Exception as e:
        print("PROFILE ERROR:", e)
        return HTMLResponse(f"PROFILE ERROR: {str(e)}", status_code=500)


@app.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/", status_code=302)