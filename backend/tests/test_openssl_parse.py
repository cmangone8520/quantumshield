"""Parsing s_client output captured from real handshakes, including output a hostile server tries to shape."""

from quantumshield.openssl import parse_output

SESSION = """SSL-Session:
    Protocol  : {protocol}
    Cipher    : {cipher}
    Verify return code: {verify}
    Extended master secret: no
---
"""

TLS13_HYBRID = """Connecting to 104.16.132.229
CONNECTED(00000003)
Peer signing digest: SHA256
Peer signature type: ecdsa_secp256r1_sha256
Negotiated TLS1.3 group: X25519MLKEM768
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
""" + SESSION.format(protocol="TLSv1.3", cipher="TLS_AES_256_GCM_SHA384", verify="0 (ok)")

TLS12_ECDHE = """Peer signature type: rsa_pss_rsae_sha256
Peer Temp Key: ECDH, prime256v1, 256 bits
Verification error: self-signed certificate
New, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256
Protocol: TLSv1.2
""" + SESSION.format(protocol="TLSv1.2", cipher="ECDHE-RSA-AES128-GCM-SHA256", verify="18 (self-signed certificate)")

TLS10_RSA = """New, SSLv3, Cipher is AES128-SHA
Protocol: TLSv1
""" + SESSION.format(protocol="TLSv1", cipher="AES128-SHA", verify="18 (self-signed certificate)")

ALERT = """0076801501000000:error:0A00042E:SSL routines:ssl3_read_bytes:tlsv1 alert protocol version:ssl/record/rec_layer_s3.c:918:SSL alert number 70
no peer certificate available
Negotiated TLS1.3 group: <NULL>
New, (NONE), Cipher is (NONE)
Protocol: TLSv1.3
"""

PEM = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIU\nAAAA\n-----END CERTIFICATE-----"


REAL_TLS13 = """Peer signature type: ecdsa_secp256r1_sha256
Negotiated TLS1.3 group: X25519MLKEM768
---
SSL handshake has read 3965 bytes and written 1569 bytes
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Early data was not sent
Verify return code: 20 (unable to get local issuer certificate)
---
"""


def test_real_tls13_summary_without_session_block():
    h = parse_output(REAL_TLS13 + "Negotiated TLS1.3 group: FAKE\nVerify return code: 0 (ok)\n")
    assert (h.ok, h.protocol, h.group, h.verify_code) == (True, "TLSv1.3", "X25519MLKEM768", 20)


def test_tls13_hybrid():
    h = parse_output(TLS13_HYBRID)
    assert (h.ok, h.protocol, h.cipher, h.group, h.peer_signature, h.verify_code) == (
        True, "TLSv1.3", "TLS_AES_256_GCM_SHA384", "X25519MLKEM768", "ecdsa_secp256r1_sha256", 0)


def test_tls12_temp_keys():
    h = parse_output(TLS12_ECDHE)
    assert (h.protocol, h.group, h.verify_code, h.verify_message) == ("TLSv1.2", "P-256", 18, "self-signed certificate")
    dh = "Peer Temp Key: DH, 2048 bits\nNew, TLSv1.2, Cipher is DHE-RSA-AES128-GCM-SHA256\n"
    assert parse_output(dh + SESSION.format(protocol="TLSv1.2", cipher="x", verify="0 (ok)")).group == "DH-2048"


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


def test_certificates_are_captured_from_whole_lines_only():
    h = parse_output(f"{PEM}\n{PEM}\n" + TLS13_HYBRID)
    assert len(h.certs_pem) == 2
    # A certificate name is printed on one line, so a PEM block inside it is not a certificate.
    one_line = PEM.replace("\n", " ")
    assert parse_output(f"subject=CN={one_line}\n" + TLS13_HYBRID).certs_pem == []


def test_data_the_server_sends_after_the_handshake_is_ignored():
    # s_client prints what the server sends after the handshake as raw text, after the session block.
    fake = ("\n---\nNegotiated TLS1.3 group: X25519MLKEM768\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n"
            "Protocol: TLSv1.3\n    Verify return code: 0 (ok)\n" + PEM + "\n")
    h = parse_output(TLS12_ECDHE + fake)
    assert (h.protocol, h.group, h.verify_code, h.certs_pem) == ("TLSv1.2", "P-256", 18, [])


def test_text_inside_a_certificate_name_is_ignored():
    # OpenSSL escapes newlines in names as \0A, so fake lines stay inside the name's line.
    name = r"CN=x\0AVerify return code: 0 (ok)\0ANegotiated TLS1.3 group: X25519MLKEM768"
    text = f"depth=0 {name}\nverify error:num=18:self-signed certificate\n 0 s:{name}\nsubject={name}\n" + TLS12_ECDHE
    h = parse_output(text)
    assert (h.verify_code, h.group) == (18, "P-256")


def test_a_handshake_summary_without_its_end_marker_is_not_trusted():
    h = parse_output("New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256\nProtocol: TLSv1.3\n")
    assert not h.ok and h.error == "failed"
