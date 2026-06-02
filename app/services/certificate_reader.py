from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography import x509
from cryptography.x509.oid import NameOID
from datetime import timezone
import re


def _get_attr(subject: x509.Name, oid):
    attrs = subject.get_attributes_for_oid(oid)
    return attrs[0].value if attrs else None


def _extract_document(common_name: str | None) -> str | None:
    if not common_name:
        return None
    digits = re.findall(r"\d{11,14}", common_name.replace(".", "").replace("/", "").replace("-", ""))
    return digits[0] if digits else None


def read_certificate_info(certificate_path: str, password: str) -> dict:
    with open(certificate_path, "rb") as f:
        pfx_data = f.read()

    private_key, cert, additional = pkcs12.load_key_and_certificates(
        pfx_data,
        password.encode("utf-8"),
    )

    if private_key is None or cert is None:
        raise ValueError("Certificado sem chave privada ou inválido.")

    subject = cert.subject
    issuer = cert.issuer
    common_name = _get_attr(subject, NameOID.COMMON_NAME)
    issuer_name = _get_attr(issuer, NameOID.COMMON_NAME) or issuer.rfc4514_string()

    return {
        "holder_name": common_name,
        "document": _extract_document(common_name),
        "issuer": issuer_name,
        "serial_number": str(cert.serial_number),
        "valid_from": cert.not_valid_before_utc.astimezone(timezone.utc).isoformat(),
        "valid_until": cert.not_valid_after_utc.astimezone(timezone.utc).isoformat(),
    }
