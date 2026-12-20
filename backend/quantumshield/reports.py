"""Report exports: JSON (everything), Markdown and a standalone HTML page that prints well to PDF.

Text that came from the scanned server (certificate names, issuers) is escaped in every format.
"""

from __future__ import annotations

import html
import json
import re

GRADE_TEXT = {"A": "Strong", "B": "Good", "C": "Fair", "D": "Weak", "F": "Poor"}
PQ_TEXT = {"ready": "Post-quantum ready", "partial": "Partially ready", "not_ready": "Not post-quantum ready",
           "unknown": "Post-quantum support unknown"}
PQ_KEX_TEXT = {"default": "Hybrid ML-KEM, used by default", "supported": "Supported, not preferred",
               "none": "Not supported", "untestable": "Couldn’t test"}
AI_READINESS = {"ready": "Ready", "partially_ready": "Partially ready", "not_ready": "Not ready"}
PRIORITY_TEXT = {"now": "Now", "next_quarter": "Next quarter", "this_year": "This year", "when_available": "When available"}
STATUS_TEXT = {"yes": "Accepted", "no": "Not accepted", "untestable": "Can’t test here",
               "inconclusive": "Inconclusive"}


def confidential_notice(record: dict) -> str:
    client = f" prepared for {record['client']}" if record.get("client") else ""
    return (f"CONFIDENTIAL: this report{client} describes security weaknesses of {record['target']['host']}. "
            "Share it only with people responsible for that site, and delete copies you no longer need.")


def filename(record: dict, ext: str) -> str:
    host = re.sub(r"[^a-z0-9.-]", "_", record["target"]["host"])
    return f"quantumshield-{host}-{record['created_at'][:10]}.{ext}"


def to_json(record: dict) -> str:
    return json.dumps({"generator": "QuantumShield", "classification": "confidential",
                       "notice": confidential_notice(record), **record}, indent=2, ensure_ascii=False)


# ---------- Markdown ----------

def md(text: object) -> str:
    """Escapes server-provided text so it can't add links, HTML, formatting or table cells."""
    s = str(text if text is not None else "—").replace("\n", " ").replace("\r", " ")
    s = html.escape(s, quote=False)
    return re.sub(r"([\\`*_{}\[\]()#+!|~])", r"\\\1", s)


def _table(headers: list[str], rows: list[list[object]]) -> str:
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join(md(c) for c in row) + " |" for row in rows]
    return "\n".join(out)


def to_markdown(record: dict) -> str:
    a, t = record["assessment"], record["target"]
    s = a["summary"]
    lines = [
        f"# QuantumShield report: {md(t['host'])}:{t['port']}",
        "",
        f"> **{md(confidential_notice(record))}**",
        "",
        f"Scanned {md(record['created_at'][:19].replace('T', ' '))} UTC · address {md(t['address'])} · "
        f"{record['handshakes']} handshakes · OpenSSL {md(record['openssl_version'])}",
        "",
        "## Summary",
        "",
        _table(["Measure", "Result"], [
            ["Score", f"{a['score']}/100 (grade {a['grade']}, {GRADE_TEXT[a['grade']]})"],
            ["Post-quantum readiness", PQ_TEXT[a["pq_readiness"]]],
            ["Overall risk", a["risk_level"].capitalize()],
            ["Negotiated", f"{s['protocol']} · {s['cipher']} · {s['key_exchange'] or '—'}"],
            ["Post-quantum key exchange", PQ_KEX_TEXT[s["pq_key_exchange"]]],
            ["Certificate", f"{s['certificate']} · {s['signature']}"],
            ["Issuer", s["issuer"]],
            ["Valid until", (s["valid_until"] or "")[:10]],
            ["Trusted", "Yes" if s["trusted"] else f"No ({s['verify_message']})"],
        ]),
        "",
        "## Score breakdown",
        "",
        _table(["Category", "Points"], [[c["label"], f"{c['score']}/{c['max']}"] for c in a["categories"]]),
        "",
        "## Findings",
        "",
    ]
    if a["findings"]:
        for f in a["findings"]:
            lines += [f"### [{f['severity'].upper()}] {md(f['title'])}", "",
                      f"*{md(f['category'])}.* {md(f['detail'])}", "", f"**Recommendation:** {md(f['recommendation'])}", ""]
    else:
        lines += ["No issues found.", ""]
    if a["strengths"]:
        lines += ["## Strengths", ""] + [f"- {md(x)}" for x in a["strengths"]] + [""]
    lines += _ai_markdown(record.get("ai"))
    lines += [
        "## Quantum-vulnerable cryptography inventory", "",
        _table(["Component", "Algorithm", "Family", "Risk", "Threat", "Note"],
               [[i["component"], i["algorithm"], i["family"], i["quantum_risk"], i["threat"], i["note"]] for i in a["inventory"]]),
        "", "Already quantum-safe: " + (md("; ".join(a["quantum_safe"])) if a["quantum_safe"] else "nothing yet."), "",
        "## Protocols", "",
        _table(["Protocol", "Status"], [[p["label"], STATUS_TEXT[p["status"]]] for p in a["protocols"]]), "",
        "## Key exchange groups", "",
        _table(["Group", "Type", "Status"], [[g["label"], g["kind"], STATUS_TEXT[g["status"]]] for g in a["groups"]]), "",
        "## TLS 1.3 cipher suites", "",
        _table(["Suite", "Status"], [[x["id"], STATUS_TEXT[x["status"]]] for x in a["tls13"]]), "",
        "## TLS 1.2 cipher suites", "",
        _table(["Suite", "Key exchange", "Encryption", "Status"],
               [[x["id"], x["kex"], x["enc"], STATUS_TEXT[x["status"]]] for x in a["tls12"]]), "",
        "## Certificate chain", "",
        _table(["#", "Subject", "Issuer", "Key", "Signature", "Valid until"],
               [[i, c.get("subject"), c.get("issuer"), c.get("key_label"), c.get("signature_algorithm"),
                 (c.get("not_after") or "")[:10]] for i, c in enumerate(a["chain"])]), "",
        "## Certificate types offered", "",
        _table(["Type", "Status", "Certificate"],
               [[x["label"], STATUS_TEXT[x["status"]], x["leaf"]["key_label"] if x["leaf"] else ""] for x in a["cert_types"]]),
        "",
        "---",
        "Generated by QuantumShield. Results reflect what this computer's OpenSSL could test from one network "
        "location against one server address.",
        "",
    ]
    return "\n".join(lines)


def _ai_markdown(ai: dict | None) -> list[str]:
    if not ai:
        return []
    out = [
        "## AI overview: post-quantum readiness", "",
        f"*AI-generated by {md(ai.get('model'))} on {md((ai.get('created_at') or '')[:10])}. Check it against the "
        "findings above.*", "",
        f"**{md(ai['headline'])}**", "", md(ai["overview"]), "",
        _table(["Measure", "Assessment"], [
            ["Readiness", AI_READINESS.get(ai["readiness"], ai["readiness"])],
            ["Quantum risk", ai["quantum_risk"].capitalize()],
            ["Harvest now, decrypt later", ai["harvest_now_decrypt_later"]],
            ["Authentication", ai["authentication_risk"]],
        ]), "",
    ]
    if ai["already_protected"]:
        out += ["Already protected: " + md("; ".join(ai["already_protected"])), ""]
    out += ["### Recommendations", "",
            _table(["#", "Step", "Priority", "Effort", "Owner", "Details"],
                   [[i + 1, r["title"], PRIORITY_TEXT.get(r["priority"], r["priority"]), r["effort"], r["owner"],
                     r["details"]] for i, r in enumerate(ai["recommendations"])]), ""]
    if ai["technical_notes"]:
        out += ["### Technical notes", ""] + [f"- {md(n)}" for n in ai["technical_notes"]] + [""]
    if ai["caveats"]:
        out += ["### Caveats", ""] + [f"- {md(c)}" for c in ai["caveats"]] + [""]
    return out


# ---------- HTML ----------

def e(text: object) -> str:
    return html.escape(str(text if text is not None else "—"))


_CSS = """
body{font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;color:#0f172a;margin:32px auto;max-width:960px;padding:0 24px}
h1{font-size:22px;margin:0 0 4px}h3{font-size:14px;margin:16px 0 6px}h2{font-size:16px;margin:28px 0 8px;border-bottom:1px solid #e2e8f0;padding-bottom:4px}
.confidential{border:1px solid #dc3c3d;color:#991b1b;background:#fef2f2;border-radius:8px;padding:8px 12px;margin:0 0 16px;font-size:12.5px;font-weight:600}
.meta{color:#64748b;font-size:12px}.hero{display:flex;gap:24px;align-items:center;margin:20px 0;padding:16px;border:1px solid #e2e8f0;border-radius:10px}
.grade{font-size:44px;font-weight:700;width:84px;height:84px;border-radius:12px;display:flex;align-items:center;justify-content:center;color:#fff}
.gA,.gB{background:#0aac23}.gC{background:#fbb315;color:#0b0b0b}.gD{background:#f18a59;color:#0b0b0b}.gF{background:#dc3c3d}
table{border-collapse:collapse;width:100%;font-size:12.5px}th,td{text-align:left;padding:5px 8px;border-bottom:1px solid #e2e8f0;vertical-align:top}
th{background:#f8fafc;font-weight:600}.sev{display:inline-block;padding:1px 7px;border-radius:9px;font-size:11px;font-weight:600;color:#fff}
.critical{background:#dc3c3d}.high{background:#f18a59;color:#0b0b0b}.medium{background:#fbb315;color:#0b0b0b}.low{background:#257de0}.info{background:#6b7686}
.yes{color:#15803d}.no{color:#64748b}.bad{color:#b91c1c;font-weight:600}.finding{border-left:3px solid #cbd5e1;padding:4px 12px;margin:10px 0}
.foot{margin-top:32px;color:#64748b;font-size:11px}@media print{body{margin:0}h2{break-after:avoid}.finding,tr{break-inside:avoid}}
"""


def _rows(rows: list[list[str]]) -> str:
    return "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)


def _status_cell(status: str, bad_if_yes: bool = False) -> str:
    cls = "bad" if bad_if_yes and status == "yes" else status
    return f'<span class="{cls}">{e(STATUS_TEXT[status])}</span>'


def _ai_html(ai: dict | None) -> str:
    if not ai:
        return ""
    parts = [
        "<h2>AI overview: post-quantum readiness</h2>",
        f'<p class="meta">AI-generated by {e(ai.get("model"))} on {e((ai.get("created_at") or "")[:10])}. '
        "Check it against the findings above.</p>",
        f'<p><b>{e(ai["headline"])}</b></p><p>{e(ai["overview"])}</p>',
        "<table>" + _rows([
            ["Readiness", e(AI_READINESS.get(ai["readiness"], ai["readiness"]))],
            ["Quantum risk", e(ai["quantum_risk"].capitalize())],
            ["Harvest now, decrypt later", e(ai["harvest_now_decrypt_later"])],
            ["Authentication", e(ai["authentication_risk"])],
        ]) + "</table>",
    ]
    if ai["already_protected"]:
        parts.append(f'<p>Already protected: {e("; ".join(ai["already_protected"]))}</p>')
    parts.append("<h3>Recommendations</h3><table><tr><th>#</th><th>Step</th><th>Priority</th><th>Effort</th>"
                 "<th>Owner</th><th>Details</th></tr>" + _rows([
                     [str(i + 1), e(r["title"]), e(PRIORITY_TEXT.get(r["priority"], r["priority"])), e(r["effort"]),
                      e(r["owner"]), e(r["details"])] for i, r in enumerate(ai["recommendations"])]) + "</table>")
    for title, key in (("Technical notes", "technical_notes"), ("Caveats", "caveats")):
        if ai[key]:
            parts.append(f"<h3>{title}</h3><ul>" + "".join(f"<li>{e(x)}</li>" for x in ai[key]) + "</ul>")
    return "".join(parts)


def to_html(record: dict) -> str:
    a, t, s = record["assessment"], record["target"], record["assessment"]["summary"]
    findings = "".join(
        f'<div class="finding"><span class="sev {f["severity"]}">{e(f["severity"].upper())}</span> '
        f'<b>{e(f["title"])}</b> <span class="meta">· {e(f["category"])}</span><br>{e(f["detail"])}'
        f'<br><i>Recommendation:</i> {e(f["recommendation"])}</div>' for f in a["findings"]) or "<p>No issues found.</p>"
    head = (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>QuantumShield report: {e(t["host"])}</title>'
            f'<meta name="viewport" content="width=device-width,initial-scale=1"><style>{_CSS}</style></head><body>')
    body = [
        f'<div class="confidential">{e(confidential_notice(record))}</div>',
        f'<h1>QuantumShield report: {e(t["host"])}:{t["port"]}</h1>',
        f'<div class="meta">Scanned {e(record["created_at"][:19].replace("T", " "))} UTC · address {e(t["address"])} · '
        f'{record["handshakes"]} handshakes · OpenSSL {e(record["openssl_version"])}</div>',
        f'<div class="hero"><div class="grade g{a["grade"]}">{a["grade"]}</div><div>'
        f'<div style="font-size:20px;font-weight:600">{a["score"]}/100 · {e(GRADE_TEXT[a["grade"]])}</div>'
        f'<div>{e(PQ_TEXT[a["pq_readiness"]])} · overall risk {e(a["risk_level"])}</div>'
        f'<div class="meta">{e(s["protocol"])} · {e(s["cipher"])} · {e(s["key_exchange"])} · {e(s["certificate"])}</div></div></div>',
        "<h2>Score breakdown</h2><table><tr><th>Category</th><th>Points</th></tr>"
        + _rows([[e(c["label"]), f'{c["score"]}/{c["max"]}'] for c in a["categories"]]) + "</table>",
        "<h2>Summary</h2><table>" + _rows([
            ["Post-quantum key exchange", e(PQ_KEX_TEXT[s["pq_key_exchange"]])],
            ["Certificate", f'{e(s["certificate"])} · {e(s["signature"])}'],
            ["Issuer", e(s["issuer"])],
            ["Valid until", e((s["valid_until"] or "")[:10])],
            ["Trusted", "Yes" if s["trusted"] else f'<span class="bad">No ({e(s["verify_message"])})</span>'],
        ]) + "</table>",
        f"<h2>Findings</h2>{findings}",
    ]
    if a["strengths"]:
        body.append("<h2>Strengths</h2><ul>" + "".join(f"<li>{e(x)}</li>" for x in a["strengths"]) + "</ul>")
    body.append(_ai_html(record.get("ai")))
    body += [
        "<h2>Quantum-vulnerable cryptography inventory</h2><table><tr><th>Component</th><th>Algorithm</th><th>Family</th>"
        "<th>Risk</th><th>Threat</th><th>Note</th></tr>"
        + _rows([[e(i["component"]), e(i["algorithm"]), e(i["family"]), e(i["quantum_risk"]), e(i["threat"]), e(i["note"])]
                 for i in a["inventory"]]) + "</table>",
        f'<p>Already quantum-safe: {e("; ".join(a["quantum_safe"])) if a["quantum_safe"] else "nothing yet."}</p>',
        "<h2>Protocols</h2><table><tr><th>Protocol</th><th>Status</th></tr>"
        + _rows([[e(p["label"]), _status_cell(p["status"], p["legacy"])] for p in a["protocols"]]) + "</table>",
        "<h2>Key exchange groups</h2><table><tr><th>Group</th><th>Type</th><th>Status</th></tr>"
        + _rows([[e(g["label"]), e(g["kind"]), _status_cell(g["status"])] for g in a["groups"]]) + "</table>",
        "<h2>Cipher suites</h2><table><tr><th>Suite</th><th>Key exchange</th><th>Encryption</th><th>Status</th></tr>"
        + _rows([[e(x["id"]), "ECDHE (TLS 1.3)", e(x["enc"]), _status_cell(x["status"])] for x in a["tls13"]]
                + [[e(x["id"]), e(x["kex"]), e(x["enc"]), _status_cell(x["status"], x["weak"] or not x["forward_secret"])]
                   for x in a["tls12"]]) + "</table>",
        "<h2>Certificate chain</h2><table><tr><th>#</th><th>Subject</th><th>Issuer</th><th>Key</th><th>Signature</th>"
        "<th>Valid until</th></tr>"
        + _rows([[str(i), e(c.get("subject")), e(c.get("issuer")), e(c.get("key_label")), e(c.get("signature_algorithm")),
                  e((c.get("not_after") or "")[:10])] for i, c in enumerate(a["chain"])]) + "</table>",
        '<div class="foot">Generated by QuantumShield. Results reflect what this computer’s OpenSSL could test from '
        "one network location against one server address.</div></body></html>",
    ]
    return head + "".join(body)
