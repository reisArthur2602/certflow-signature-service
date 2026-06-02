from pyhanko.sign import signers, fields
from pyhanko.sign.fields import SigSeedSubFilter
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.sign.signers import PdfSigner, PdfSignatureMetadata
from pyhanko.stamp import TextStampStyle
from pyhanko.pdf_utils.text import TextBoxStyle
import os
import uuid


def sign_pdf(
    document_path: str,
    certificate_path: str,
    certificate_password: str,
    output_path: str,
    stamp_text: str = "Assinado digitalmente",
    validation_code: str = "",
    signature_page: int = 1,
    signature_x: float = 36,
    signature_y: float = 36,
    signature_width: float = 344,
    signature_height: float = 94,
):
    if not os.path.exists(document_path):
        raise RuntimeError(f"PDF original não encontrado: {document_path}")

    if not os.path.exists(certificate_path):
        raise RuntimeError(f"Certificado não encontrado: {certificate_path}")

    try:
        signer = signers.SimpleSigner.load_pkcs12(
            pfx_file=certificate_path,
            passphrase=certificate_password.encode("utf-8"),
        )
    except Exception as exc:
        raise RuntimeError(
            "Senha do certificado incorreta ou arquivo PFX/P12 inválido."
        ) from exc

    if signer is None:
        raise RuntimeError(
            "Não foi possível carregar o certificado. Verifique a senha e o arquivo PFX/P12."
        )

    output_dir = os.path.dirname(output_path)

    if output_dir:
        os.makedirs(output_dir, exist_ok=True)

    page_index = max(int(signature_page or 1) - 1, 0)

    x1 = float(signature_x or 36)
    y1 = float(signature_y or 36)
    width = float(signature_width or 344)
    height = float(signature_height or 94)

    x2 = x1 + width
    y2 = y1 + height

    with open(document_path, "rb") as inf:
        writer = IncrementalPdfFileWriter(inf)

        # Nome único para evitar conflito quando o PDF já tem assinatura/campo anterior.
        sig_field_name = f"CertFlowSignature_{uuid.uuid4().hex[:12]}"

        fields.append_signature_field(
            writer,
            sig_field_spec=fields.SigFieldSpec(
                sig_field_name=sig_field_name,
                box=(x1, y1, x2, y2),
                on_page=page_index,
            ),
        )

        meta = PdfSignatureMetadata(
            field_name=sig_field_name,
            reason=f"{stamp_text} | Código: {validation_code}",
            location="Brasil",
            subfilter=SigSeedSubFilter.ADOBE_PKCS7_DETACHED,
            signer_key_usage=None,
            validation_context=None,
            embed_validation_info=False,
        )

        pdf_signer = PdfSigner(
            signature_meta=meta,
            signer=signer,
            stamp_style=TextStampStyle(
                stamp_text=(
                    "Assinado digitalmente\n"
                    f"{stamp_text}\n"
                    f"Código: {validation_code}"
                ),
                border_width=1,
                background=None,
                text_box_style=TextBoxStyle(
                    font_size=8,
                    leading=10,
                ),
            ),
        )

        with open(output_path, "wb") as outf:
            pdf_signer.sign_pdf(writer, output=outf)

    if not os.path.exists(output_path):
        raise RuntimeError("Falha ao gerar o PDF assinado.")

    return {
        "ok": True,
        "signed_file": output_path,
        "signature_field_name": sig_field_name,
        "signature_page": signature_page,
        "signature_box": {
            "x1": x1,
            "y1": y1,
            "x2": x2,
            "y2": y2,
            "width": width,
            "height": height,
        },
    }
