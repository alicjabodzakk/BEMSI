import os
from dotenv import load_dotenv

load_dotenv()

KEYCLOAK_URL = "http://localhost:8080"
REALM = "bemsi"

CLIENT_ID = "bemsi-client"
CLIENT_SECRET = os.getenv("CLIENT_SECRET")

REDIRECT_URI = "http://localhost:8000/callback"

AUTH_URL = f"{KEYCLOAK_URL}/realms/{REALM}/protocol/openid-connect/auth"

TOKEN_URL = f"{KEYCLOAK_URL}/realms/{REALM}/protocol/openid-connect/token"