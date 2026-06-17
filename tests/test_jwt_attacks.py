"""
Test 3 - Ataki na podpis kryptograficzny tokenu JWT
Scenariusze:
  3a. Podatność "alg: none" - token bez podpisu
  3b. Token podpisany obcym kluczem RSA
  3c. Token z błędnym polem iss (wystawca)
"""

import pytest
import jwt
import httpx
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization

ISSUER = "http://localhost:8080/realms/bemsi"
AUDIENCE = "bemsi-client"
CERTS_URL = f"{ISSUER}/protocol/openid-connect/certs"


def get_public_key():
    """Pobiera aktualny klucz publiczny RS256 z Keycloaka."""
    certs = httpx.get(CERTS_URL).json()
    return jwt.algorithms.RSAAlgorithm.from_jwk(certs["keys"][0])


def decode_z_weryfikacja(token: str):
    """
    Docelowa, bezpieczna funkcja dekodowania - weryfikuje podpis,
    wystawcę i ważność tokenu. Zastąpi verify_signature=False w main.py.
    """
    return jwt.decode(
        token,
        key=get_public_key(),
        algorithms=["RS256"],
        audience=AUDIENCE,
        issuer=ISSUER,
        options={"verify_exp": True}
    )


# 3a. Podatność alg:none

def test_atak_alg_none():
    """
    Atakujący tworzy token z nagłówkiem alg:none (brak podpisu).
    PyJWT powinien odrzucić taki token wyjątkiem.
    """
    fake_payload = {
        "sub": "hacker",
        "preferred_username": "admin",
        "iss": ISSUER,
        "aud": AUDIENCE
    }
    fake_token = jwt.encode(fake_payload, key="", algorithm="none")

    with pytest.raises(Exception) as exc_info:
        decode_z_weryfikacja(fake_token)

    print(f" alg:none odrzucony - {exc_info.type.__name__}: {exc_info.value}")


# 3b. Fałszywy klucz RSA

def test_token_z_falsywym_kluczem_rsa():
    """
    Atakujący generuje własną parę kluczy RSA i podpisuje token.
    Weryfikacja kluczem publicznym Keycloaka musi się nie udać.
    """
    # Generuj obcy klucz RSA (nie należący do Keycloaka)
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()
    )

    fake_payload = {
        "sub": "hacker",
        "preferred_username": "admin",
        "iss": ISSUER,
        "aud": AUDIENCE
    }
    fake_token = jwt.encode(fake_payload, private_pem, algorithm="RS256")

    with pytest.raises(Exception) as exc_info:
        decode_z_weryfikacja(fake_token)

    print(f"Obcy klucz RSA odrzucony - {exc_info.type.__name__}: {exc_info.value}")


#  3c. Błędny wystawca (iss)

def test_zly_issuer():
    """
    Token z polem iss wskazującym na złośliwy serwer.
    Walidacja issuer w PyJWT musi odrzucić taki token.
    """
    fake_payload = {
        "sub": "hacker",
        "preferred_username": "admin",
        "iss": "http://evil-keycloak.com/realms/hacker",  # zły issuer
        "aud": AUDIENCE
    }
    # podpisujemy HS256 -- i tak powinien być odrzucony przez zły iss
    fake_token = jwt.encode(fake_payload, "jakis-sekret", algorithm="HS256")

    with pytest.raises(Exception) as exc_info:
        decode_z_weryfikacja(fake_token)

    print(f"Zły issuer odrzucony - {exc_info.type.__name__}: {exc_info.value}")


# 3d. wygasły token

def test_wygasly_token():
    """Token z exp w przeszłości powinien być odrzucony."""
    import time
    fake_payload = {
        "sub": "user",
        "iss": ISSUER,
        "aud": AUDIENCE,
        "exp": int(time.time()) - 3600  # wygasł godzinę temu
    }
    fake_token = jwt.encode(fake_payload, "sekret", algorithm="HS256")

    with pytest.raises(Exception) as exc_info:
        decode_z_weryfikacja(fake_token)

    print(f"Wygasły token odrzucony - {exc_info.type.__name__}: {exc_info.value}")
