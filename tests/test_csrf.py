"""
Test 1 - Ochrona przed CSRF (parametr state)
Scenariusz: atakujący próbuje wywołać /callback z fałszywym lub brakującym state.
Aplikacja powinna zwrócić 400 zanim skontaktuje się z Keycloakiem.
"""

import httpx

BASE = "http://127.0.0.1:8000"

def test_callback_bez_code():
    """Brak parametru code - podstawowy błąd żądania."""
    r = httpx.get(f"{BASE}/callback?state=cokolwiek")
    assert r.status_code == 400, f"Oczekiwano 400, dostano {r.status_code}"
    print(" Brak code - 400")


def test_callback_bez_state():
    """Brak parametru state - możliwy atak CSRF."""
    r = httpx.get(f"{BASE}/callback?code=fakeCode123")
    assert r.status_code == 400, f"Oczekiwano 400, dostano {r.status_code}"
    print(" Brak state - 400")


def test_callback_z_falsywym_state():
    """Niepodpisany / sfałszowany state - atak CSRF."""
    r = httpx.get(f"{BASE}/callback?code=fakeCode123&state=ZUPELNIE_ZLY_STATE")
    assert r.status_code == 400, f"Oczekiwano 400, dostano {r.status_code}"
    print("Fałszywy state - 400")


def test_callback_z_zmodyfikowanym_state():
    """State z poprawnym formatem ale zmienionym podpisem."""
    # poprawny format itsdangerous to "payload.podpis" - zmieniamy ostatni znak
    fake = "eyJhbGciOiAibm9uZSJ9.fakepayload.invalidsignature"
    r = httpx.get(f"{BASE}/callback?code=fakeCode123&state={fake}")
    assert r.status_code == 400, f"Oczekiwano 400, dostano {r.status_code}"
    print(" Zmodyfikowany state - 400")
