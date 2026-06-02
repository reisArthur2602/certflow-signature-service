# CertFlow Signature Service

API Python FastAPI para validar certificado A1 e assinar PDF.

## Instalação

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn main:app --host 127.0.0.1 --port 8001 --reload
```

## Endpoints

- `GET /health`
- `POST /validate-certificate`
- `POST /sign-pdf`

Sempre envie header:

```txt
Authorization: Bearer change-me
```
