"""
Test 2 - Przechwycenie kodu autoryzacyjnego
Scenariusz: atakujący przechwycił Authorization Code i próbuje
samodzielnie wymienić go na token bez znajomości client_secret.
Keycloak powinien odrzucić takie żądanie (400 lub 401).
"""

import httpx

TOKEN_URL = "http://localhost:8080/realms/bemsi/protocol/openid-connect/token"
CLIENT_ID = "bemsi-client"
REDIRECT_URI = "http://localhost:8000/callback"


def test_wymiana_kodu_z_zlym_sekretem():
    """Atakujący zna client_id ale podaje zły client_secret."""
    r = httpx.post(TOKEN_URL, data={
        "grant_type": "authorization_code",
        "code": "wykradziony_kod_xyz_111",
        "client_id": CLIENT_ID,
        "client_secret": "ZLY_SEKRET_ATAKUJACEGO",
        "redirect_uri": REDIRECT_URI
    })
    assert r.status_code in (400, 401), (
        f"Oczekiwano 400/401, dostano {r.status_code} -- Keycloak zaakceptował zły sekret!"
    )
    print(f"✓ Zły client_secret -> {r.status_code}")


def test_wymiana_kodu_bez_sekretu():
    """Atakujący nie podaje żadnego client_secret."""
    r = httpx.post(TOKEN_URL, data={
        "grant_type": "authorization_code",
        "code": "wykradziony_kod_xyz_222",
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI
        # brak client_secret
    })
    assert r.status_code in (400, 401), (
        f"Oczekiwano 400/401, dostano {r.status_code} - Keycloak zaakceptował żądanie bez sekretu."
    )
    print(f"✓ Brak client_secret -> {r.status_code}")


def test_wymiana_nieistniejacego_kodu():
    """Kod autoryzacyjny który nigdy nie istniał."""
    r = httpx.post(TOKEN_URL, data={
        "grant_type": "authorization_code",
        "code": "nieistniejacy_kod_000",
        "client_id": CLIENT_ID,
        "client_secret": "jakikolwiek",
        "redirect_uri": REDIRECT_URI
    })
    assert r.status_code in (400, 401), (
        f"Oczekiwano 400/401, dostano {r.status_code}"
    )
    print(f" Nieistniejący kod - {r.status_code}")
