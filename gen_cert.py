#!/usr/bin/env python3
"""
Generate a self-signed TLS certificate for Pentivo (lab / dev HTTPS), so the
backend and agent talk over TLS instead of plain HTTP. For production, replace
this with a real certificate (Let's Encrypt or your internal CA).

Usage:
    python gen_cert.py                 # for localhost
    python gen_cert.py 192.168.243.10  # for a specific host/IP

Output: certs/cert.pem  and  certs/key.pem
Then run the backend over HTTPS:
    uvicorn backend.main:app --host 0.0.0.0 --port 8000 \
        --ssl-keyfile certs/key.pem --ssl-certfile certs/cert.pem
"""
import datetime
import ipaddress
import os
import sys

try:
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
except ImportError:
    sys.exit("Missing dependency — run: pip install cryptography")

host = sys.argv[1] if len(sys.argv) > 1 else "localhost"
os.makedirs("certs", exist_ok=True)

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])

alt_names = [x509.DNSName("localhost")]
try:
    alt_names.append(x509.IPAddress(ipaddress.ip_address(host)))
except ValueError:
    alt_names.append(x509.DNSName(host))

cert = (
    x509.CertificateBuilder()
    .subject_name(name)
    .issuer_name(name)
    .public_key(key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
    .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=825))
    .add_extension(x509.SubjectAlternativeName(alt_names), critical=False)
    .sign(key, hashes.SHA256())
)

with open("certs/key.pem", "wb") as f:
    f.write(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ))
with open("certs/cert.pem", "wb") as f:
    f.write(cert.public_bytes(serialization.Encoding.PEM))

print(f"Wrote certs/cert.pem and certs/key.pem for '{host}' (valid ~2 years).")
print("Run the backend over HTTPS with:")
print("  uvicorn backend.main:app --host 0.0.0.0 --port 8000 "
      "--ssl-keyfile certs/key.pem --ssl-certfile certs/cert.pem")