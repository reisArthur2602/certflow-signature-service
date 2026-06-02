from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel
from app.services.certificate_reader import read_certificate_info
from app.services.pdf_signer import sign_pdf
import os
import base64
import tempfile
import traceback

app = FastAPI(title="CertFlow Signature Service", version="1.0.0")

SERVICE_TOKEN = os.getenv("SIGNATURE_SERVICE_TOKEN", "change-me")


def check_auth(authorization: str | None):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Token ausente")

    token = authorization.replace("Bearer ", "").strip()

    if token != SERVICE_TOKEN:
        raise HTTPException(status_code=403, detail="Token inválido")


class CertificatePayload(BaseModel):
    certificate_path: str | None = None
    certificate_base64: str | None = None
    certificate_password: str


class SignPayload(BaseModel):
    document_path: str | None = None
    certificate_path: str | None = None
    output_path: str | None = None

    document_base64: str | None = None
    certificate_base64: str | None = None

    certificate_password: str
    stamp_text: str | None = None
    validation_code: str | None = None

    signature_page: int | None = 1
    signature_x: float | None = 36
    signature_y: float | None = 36
    signature_width: float | None = 344
    signature_height: float | None = 94


@app.get("/health")
def health():
    return {"ok": True}


@app.post("/validate-certificate")
def validate_certificate(
    payload: CertificatePayload,
    authorization: str | None = Header(default=None)
):
    check_auth(authorization)

    temp_path = None

    try:
        certificate_path = payload.certificate_path

        print("========== VALIDANDO CERTIFICADO ==========")
        print("Recebeu certificate_path:", bool(payload.certificate_path))
        print("Recebeu certificate_base64:", bool(payload.certificate_base64))
        print("Senha recebida:", "SIM" if payload.certificate_password else "NÃO")

        if payload.certificate_base64:
            try:
                raw = base64.b64decode(payload.certificate_base64)
            except Exception as exc:
                print("ERRO AO DECODIFICAR BASE64:", repr(exc))
                raise HTTPException(
                    status_code=422,
                    detail="Certificado enviado em base64 inválido."
                )

            with tempfile.NamedTemporaryFile(delete=False, suffix=".pfx") as temp_file:
                temp_file.write(raw)
                temp_path = temp_file.name
                certificate_path = temp_path

            print("Certificado temporário criado em:", certificate_path)
            print("Tamanho do certificado:", len(raw), "bytes")

        if not certificate_path:
            raise HTTPException(
                status_code=422,
                detail="Arquivo do certificado não informado."
            )

        if not os.path.exists(certificate_path):
            raise HTTPException(
                status_code=422,
                detail=f"Arquivo do certificado não encontrado: {certificate_path}"
            )

        result = read_certificate_info(certificate_path, payload.certificate_password)

        print("Certificado validado com sucesso.")
        print("Resultado:", result)

        return result

    except HTTPException:
        raise

    except Exception as exc:
        print("ERRO AO VALIDAR CERTIFICADO:")
        print("Tipo:", type(exc).__name__)
        print("Mensagem:", str(exc))
        print("Representação:", repr(exc))
        traceback.print_exc()

        message = str(exc) or "Erro desconhecido ao validar certificado."

        raise HTTPException(status_code=422, detail=message)

    finally:
        if temp_path and os.path.exists(temp_path):
            try:
                os.remove(temp_path)
                print("Certificado temporário removido:", temp_path)
            except Exception as exc:
                print("Erro ao remover certificado temporário:", repr(exc))


@app.post("/sign-pdf")
def sign_pdf_endpoint(
    payload: SignPayload,
    authorization: str | None = Header(default=None)
):
    check_auth(authorization)

    document_temp_path = None
    certificate_temp_path = None
    output_temp_path = None

    try:
        print("========== ASSINANDO PDF ==========")
        print("Recebeu document_path:", bool(payload.document_path))
        print("Recebeu certificate_path:", bool(payload.certificate_path))
        print("Recebeu output_path:", bool(payload.output_path))
        print("Recebeu document_base64:", bool(payload.document_base64))
        print("Recebeu certificate_base64:", bool(payload.certificate_base64))
        print("Senha recebida:", "SIM" if payload.certificate_password else "NÃO")
        print("stamp_text:", payload.stamp_text)
        print("validation_code:", payload.validation_code)

        print("signature_page:", payload.signature_page)
        print("signature_x:", payload.signature_x)
        print("signature_y:", payload.signature_y)
        print("signature_width:", payload.signature_width)
        print("signature_height:", payload.signature_height)

        document_path = payload.document_path
        certificate_path = payload.certificate_path
        output_path = payload.output_path

        if payload.document_base64:
            try:
                document_raw = base64.b64decode(payload.document_base64)
            except Exception:
                raise HTTPException(status_code=422, detail="PDF enviado em base64 inválido.")

            with tempfile.NamedTemporaryFile(delete=False, suffix=".pdf") as temp_file:
                temp_file.write(document_raw)
                document_temp_path = temp_file.name
                document_path = document_temp_path

        if payload.certificate_base64:
            try:
                certificate_raw = base64.b64decode(payload.certificate_base64)
            except Exception:
                raise HTTPException(status_code=422, detail="Certificado enviado em base64 inválido.")

            with tempfile.NamedTemporaryFile(delete=False, suffix=".pfx") as temp_file:
                temp_file.write(certificate_raw)
                certificate_temp_path = temp_file.name
                certificate_path = certificate_temp_path

        if not output_path:
            with tempfile.NamedTemporaryFile(delete=False, suffix=".pdf") as temp_file:
                output_temp_path = temp_file.name
                output_path = output_temp_path

        if not document_path or not os.path.exists(document_path):
            raise HTTPException(
                status_code=422,
                detail=f"PDF não encontrado: {document_path}"
            )

        if not certificate_path or not os.path.exists(certificate_path):
            raise HTTPException(
                status_code=422,
                detail=f"Certificado não encontrado: {certificate_path}"
            )

        result = sign_pdf(
            document_path=document_path,
            certificate_path=certificate_path,
            certificate_password=payload.certificate_password,
            output_path=output_path,
            stamp_text=payload.stamp_text or "Assinado digitalmente",
            validation_code=payload.validation_code or "",
            signature_page=payload.signature_page or 1,
            signature_x=payload.signature_x if payload.signature_x is not None else 36,
            signature_y=payload.signature_y if payload.signature_y is not None else 36,
            signature_width=payload.signature_width if payload.signature_width is not None else 344,
            signature_height=payload.signature_height if payload.signature_height is not None else 94,
        )

        if not os.path.exists(output_path):
            raise HTTPException(
                status_code=422,
                detail="O serviço tentou assinar, mas o PDF assinado não foi gerado."
            )

        with open(output_path, "rb") as signed_file:
            signed_pdf_base64 = base64.b64encode(signed_file.read()).decode("utf-8")

        print("PDF assinado com sucesso.")

        return {
            "ok": True,
            "signed_pdf_base64": signed_pdf_base64,
            "result": result,
        }

    except HTTPException:
        raise

    except Exception as exc:
        print("ERRO AO ASSINAR PDF:")
        print("Tipo:", type(exc).__name__)
        print("Mensagem:", str(exc))
        print("Representação:", repr(exc))
        traceback.print_exc()

        message = str(exc) or "Erro desconhecido ao assinar PDF."

        raise HTTPException(status_code=422, detail=message)

    finally:
        for temp_path in [document_temp_path, certificate_temp_path, output_temp_path]:
            if temp_path and os.path.exists(temp_path):
                try:
                    os.remove(temp_path)
                    print("Arquivo temporário removido:", temp_path)
                except Exception as exc:
                    print("Erro ao remover arquivo temporário:", repr(exc))
