"""TLS Tortoise's shell: a plain TLS handshake (no verification, no payload)
to read a service's certificate. Python ssl only - nothing is executed."""
import os
import socket
import ssl
import tempfile
import time

TIMEOUT = 2.0


def _decode_der(der):
    """DER cert -> dict via the stdlib's own decoder (needs a file path)."""
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
        return ssl._ssl._test_decode_cert(path)  # stdlib helper; stable since 3.x
    finally:
        os.unlink(path)


def _name(rdns):
    out = {}
    for rdn in rdns or ():
        for k, v in rdn:
            out[k] = v
    return out


def handshake(host, port, now=None):
    """-> {"tls": bool, ...cert facts} ; {"tls": False} when the port doesn't speak TLS."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    except (ValueError, AttributeError):
        pass
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as raw:
            with ctx.wrap_socket(raw, server_hostname=host if not host[0].isdigit() else None) as s:
                der = s.getpeercert(binary_form=True)
                ver = s.version()
    except (OSError, ssl.SSLError, ValueError):
        return {"tls": False}
    if not der:
        return {"tls": True, "version": ver}
    try:
        c = _decode_der(der)
    except (OSError, ssl.SSLError, ValueError):
        return {"tls": True, "version": ver}
    subj, iss = _name(c.get("subject")), _name(c.get("issuer"))
    na = c.get("notAfter")
    exp = ssl.cert_time_to_seconds(na) if na else None
    now = now or time.time()
    sans = [v for k, v in c.get("subjectAltName", ()) if k in ("DNS", "IP Address")]
    return {"tls": True, "version": ver, "cn": subj.get("commonName", ""), "issuer": iss.get("commonName", "") or
            iss.get("organizationName", ""), "self_signed": subj == iss, "not_after": na,
            "days_left": None if exp is None else round((exp - now) / 86400, 1), "sans": sans[:6]}
