# Testy bezpieczeństwa BEMSI / OIDC

## Struktura

```
tests/
├── test_csrf.py             # Test 1: ochrona parametru state (CSRF)
├── test_code_interception.py # Test 2: przechwycenie kodu autoryzacyjnego
├── test_jwt_attacks.py      # Test 3: ataki na podpis JWT
└── README.md
```

## Wymagania

```bash
pip install pytest httpx cryptography
```

## Przed uruchomieniem

1. Uruchom Keycloak:
   ```bash
   cd docker/keycloak && docker-compose up -d
   ```

2. Uruchom aplikację:
   ```bash
   uvicorn app.main:app --reload
   ```

## Uruchomienie testów

```bash
# Wszystkie testy naraz
pytest tests/ -v

# Tylko jeden plik
pytest tests/test_csrf.py -v
pytest tests/test_code_interception.py -v
pytest tests/test_jwt_attacks.py -v
```

## Oczekiwane wyniki

| Test | Oczekiwany wynik |
|------|-----------------|
| test_csrf.py (4 testy) | Wszystkie PASSED -- aplikacja zwraca 400 |
| test_code_interception.py (3 testy) | Wszystkie PASSED -- Keycloak zwraca 400/401 |
| test_jwt_attacks.py (4 testy) | Wszystkie PASSED -- PyJWT rzuca wyjątkiem |

