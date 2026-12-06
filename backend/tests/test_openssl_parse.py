"""Parsing s_client output captured from real handshakes."""

from quantumshield.openssl import parse_output

TLS13_HYBRID = """Connecting to 104.16.132.229
CONNECTED(00000003)
Peer signing digest: SHA256
Peer signature type: ecdsa_secp256r1_sha256
Negotiated TLS1.3 group: X25519MLKEM768
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
    Verify return code: 0 (ok)
"""

TLS12_ECDHE = """Peer signature type: rsa_pss_rsae_sha256
Peer Temp Key: ECDH, prime256v1, 256 bits
Verification error: self-signed certificate
New, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256
Protocol: TLSv1.2
    Verify return code: 18 (self-signed certificate)
"""

TLS10_RSA = """New, SSLv3, Cipher is AES128-SHA
Protocol: TLSv1
    Protocol  : TLSv1
"""

ALERT = """0076801501000000:error:0A00042E:SSL routines:ssl3_read_bytes:tlsv1 alert protocol version:ssl/record/rec_layer_s3.c:918:SSL alert number 70
no peer certificate available
Negotiated TLS1.3 group: <NULL>
New, (NONE), Cipher is (NONE)
Protocol: TLSv1.3
"""


def test_tls13_hybrid():
    h = parse_output(TLS13_HYBRID)
    assert (h.ok, h.protocol, h.cipher, h.group, h.peer_signature, h.verify_code) == (
        True, "TLSv1.3", "TLS_AES_256_GCM_SHA384", "X25519MLKEM768", "ecdsa_secp256r1_sha256", 0)


def test_tls12_temp_keys():
    h = parse_output(TLS12_ECDHE)
    assert (h.protocol, h.group, h.verify_code, h.verify_message) == ("TLSv1.2", "P-256", 18, "self-signed certificate")
    assert parse_output("Peer Temp Key: DH, 2048 bits\nNew, TLSv1.2, Cipher is DHE-RSA-AES128-GCM-SHA256\n").group == "DH-2048"
    assert parse_output("Peer Temp Key: X25519, 253 bits\nNew, TLSv1.2, Cipher is X\n").group == "X25519"


def test_protocol_comes_from_the_protocol_line_not_the_cipher_version():
    h = parse_output(TLS10_RSA)
    assert (h.protocol, h.cipher, h.group) == ("TLSv1", "AES128-SHA", None)


def test_failures_are_classified():
    assert parse_output(ALERT).error == "rejected"
    assert parse_output("Call to SSL_CONF_cmd(-groups, NOTAGROUP) failed\n").untestable
    assert parse_output("error:0A0000B9:SSL routines:SSL_CTX_set_cipher_list:no cipher match:ssl/ssl_lib.c\n").untestable
    assert parse_output("BIO_connect:Connection refused:crypto\nconnect:errno=61\n").error == "refused"
    assert parse_output("error:0A000126:SSL routines::unexpected eof while reading\n").error == "reset"
    assert parse_output("").error == "failed"


def test_certificates_are_captured():
    pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
    h = parse_output(f"{pem}\n{pem}\nNew, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256\n")
    assert len(h.certs_pem) == 2
