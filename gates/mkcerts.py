"""Self-signed cert for the gate's fake GE: SAN = the three GE hosts (+ evil.example for the foreign-redirect
check). Valid 7 days, so a ≥2 h recorded run never outlives it. Writes c.pem (public, goes into the app's CA
volume) and k.pem (stays with the fake)."""
import datetime
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

HOSTS = ["accounts.brillion.geappliances.com", "api.brillion.geappliances.com",
         "ws-us-west-2.brillion.geappliances.com", "evil.example"]

out = sys.argv[1]
key = ec.generate_private_key(ec.SECP256R1())
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "bdh gate-test fake GE")])
now = datetime.datetime.now(datetime.timezone.utc)
cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=7))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(h) for h in HOSTS]), False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True).sign(key, hashes.SHA256()))
os.makedirs(out, exist_ok=True)
with open(os.path.join(out, "c.pem"), "wb") as f:
    f.write(cert.public_bytes(serialization.Encoding.PEM))
with open(os.path.join(out, "k.pem"), "wb") as f:
    f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()))
os.chmod(os.path.join(out, "c.pem"), 0o644)
os.chmod(os.path.join(out, "k.pem"), 0o600)
print("certs:", ", ".join(HOSTS))
