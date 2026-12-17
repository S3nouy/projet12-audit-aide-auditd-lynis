#!/usr/bin/env python3
"""
Projet 12 — Générateur du rapport d'audit (Markdown + HTML autonome).

Lit les preuves d'un run (metadata.json, results.jsonl, rapports Lynis,
matrices…) et produit un rapport structuré selon les consignes du module :
contexte, objectifs, architecture, méthodologie, outils, tests, vulnérabilités,
résultats, recommandations, et « Lien du dépôt GitHub du projet ».

Bibliothèque standard uniquement (Python ≥ 3.8).

Usage :
    python3 tools/report.py --evidence <dossier du run> --out rapport/ \
        [--triage config/lynis/triage.csv] [--seal <run>.scellement.json] \
        [--repo-url https://github.com/…]
"""
from __future__ import annotations

import argparse
import csv
import html
import json
import re
import sys
from collections import OrderedDict
from pathlib import Path

# ---------------------------------------------------------------------------
#  Lecture des preuves
# ---------------------------------------------------------------------------


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def parse_lynis(path: Path) -> dict:
    """Analyse un fichier lynis-report.dat (clé=valeur, clé[]=valeur)."""
    data: dict = {"warnings": [], "suggestions": [], "values": {}}
    for line in read_text(path).splitlines():
        if "=" not in line or line.startswith("#"):
            continue
        key, _, value = line.partition("=")
        if key == "warning[]":
            data["warnings"].append(_lynis_item(value))
        elif key == "suggestion[]":
            data["suggestions"].append(_lynis_item(value))
        elif not key.endswith("[]"):
            data["values"][key] = value
    data["index"] = _int(data["values"].get("hardening_index"))
    data["tests"] = _int(data["values"].get("lynis_tests_done"))
    data["version"] = data["values"].get("lynis_version", "?")
    return data


def _lynis_item(value: str) -> dict:
    parts = value.split("|")
    parts += [""] * (4 - len(parts))
    details = parts[2] if parts[2] not in ("-", "") else ""
    return {"id": parts[0], "texte": parts[1], "details": details}


def _int(v) -> int | None:
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def load_results(path: Path) -> "OrderedDict[str, dict]":
    """Dernier résultat de chaque identifiant, dans l'ordre d'apparition."""
    res: "OrderedDict[str, dict]" = OrderedDict()
    for line in read_text(path).splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        if r.get("id") not in res:
            res[r["id"]] = r
        else:
            res[r["id"]].update(r)
    return res


def load_triage(path: Path) -> dict:
    triage = {}
    if not path or not path.exists():
        return triage
    with path.open(encoding="utf-8") as fh:
        for row in csv.DictReader(fh, delimiter=";"):
            triage[row["identifiant"].strip()] = row
    return triage


def load_tsv(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with path.open(encoding="utf-8") as fh:
        return list(csv.DictReader(fh, delimiter="\t"))


def first_line(path: Path, pattern: str = "") -> str:
    for line in read_text(path).splitlines():
        if line.startswith("#") or not line.strip():
            continue
        if not pattern or re.search(pattern, line):
            return line.strip()
    return ""


# ---------------------------------------------------------------------------
#  Modèle de document minimal → Markdown et HTML
# ---------------------------------------------------------------------------


class Doc:
    def __init__(self):
        self.blocks: list[tuple] = []

    def h(self, level, text, anchor=None):
        self.blocks.append(("h", level, text, anchor))

    def p(self, text):
        self.blocks.append(("p", text))

    def ul(self, items):
        self.blocks.append(("ul", items))

    def ol(self, items):
        self.blocks.append(("ol", items))

    def table(self, header, rows, status_col=None):
        self.blocks.append(("table", header, rows, status_col))

    def code(self, text, lang=""):
        self.blocks.append(("code", text, lang))

    def note(self, text):
        self.blocks.append(("note", text))

    def raw(self, md, html_):
        self.blocks.append(("raw", md, html_))

    # ---- Markdown
    def to_markdown(self) -> str:
        out = []
        for b in self.blocks:
            kind = b[0]
            if kind == "h":
                out.append(f"{'#' * b[1]} {b[2]}\n")
            elif kind == "p":
                out.append(f"{b[1]}\n")
            elif kind == "note":
                out.append("> " + b[1].replace("\n", "\n> ") + "\n")
            elif kind in ("ul", "ol"):
                for i, it in enumerate(b[1], 1):
                    out.append(f"{i}. {it}" if kind == "ol" else f"- {it}")
                out.append("")
            elif kind == "table":
                header, rows = b[1], b[2]
                out.append("| " + " | ".join(header) + " |")
                out.append("|" + "|".join("---" for _ in header) + "|")
                for r in rows:
                    cells = [str(c).replace("|", "\\|").replace("\n", " ") for c in r]
                    out.append("| " + " | ".join(cells) + " |")
                out.append("")
            elif kind == "code":
                out.append(f"```{b[2]}\n{b[1].rstrip()}\n```\n")
            elif kind == "raw":
                out.append(b[1] + "\n")
        return "\n".join(out)

    # ---- HTML
    def to_html(self, title: str) -> str:
        body = []
        toc = []
        for b in self.blocks:
            kind = b[0]
            if kind == "h":
                anchor = b[3] or _slug(b[2])
                if b[1] == 2:
                    toc.append(f'<a href="#{anchor}">{_inline(b[2])}</a>')
                body.append(f'<h{b[1]} id="{anchor}">{_inline(b[2])}</h{b[1]}>')
            elif kind == "p":
                body.append(f"<p>{_inline(b[1])}</p>")
            elif kind == "note":
                body.append(f'<div class="note">{_inline(b[1])}</div>')
            elif kind in ("ul", "ol"):
                items = "".join(f"<li>{_inline(i)}</li>" for i in b[1])
                body.append(f"<{kind}>{items}</{kind}>")
            elif kind == "table":
                header, rows, scol = b[1], b[2], b[3]
                th = "".join(f"<th>{_inline(h)}</th>" for h in header)
                trs = []
                for r in rows:
                    tds = []
                    for i, c in enumerate(r):
                        c = str(c)
                        if scol is not None and i == scol:
                            tds.append(f'<td><span class="badge {_badge(c)}">{html.escape(c)}</span></td>')
                        else:
                            tds.append(f"<td>{_inline(c)}</td>")
                    trs.append("<tr>" + "".join(tds) + "</tr>")
                body.append(f'<div class="tw"><table><thead><tr>{th}</tr></thead>'
                            f'<tbody>{"".join(trs)}</tbody></table></div>')
            elif kind == "code":
                body.append(f"<pre><code>{html.escape(b[1].rstrip())}</code></pre>")
            elif kind == "raw":
                body.append(b[2])
        return HTML_TEMPLATE.format(title=html.escape(title), toc="".join(toc), body="\n".join(body))


def _slug(text: str) -> str:
    t = re.sub(r"[^\w\s-]", "", text.lower())
    return re.sub(r"[\s_]+", "-", t).strip("-")


def _inline(text: str) -> str:
    """Markdown en ligne minimal : `code`, **gras**, [lien](url)."""
    t = html.escape(str(text))
    t = re.sub(r"`([^`]+)`", r"<code>\1</code>", t)
    t = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", t)
    t = re.sub(r"\[([^\]]+)\]\((https?://[^)\s]+)\)", r'<a href="\2">\1</a>', t)
    return t


def _badge(status: str) -> str:
    s = status.upper()
    if s.startswith(("PASS", "CORRIG", "CONFORME", "OUI")):
        return "ok"
    if s.startswith(("FAIL", "ÉLEV", "ELEV", "NON CONFORME", "NON")):
        return "ko"
    if s.startswith(("WARN", "MOYEN", "À PLANIFIER", "A PLANIFIER", "PARTIEL", "À ANALYSER")):
        return "warn"
    return "info"


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
:root{{--ink:#1c2430;--mut:#5b6573;--line:#dfe3e8;--bg:#fafbfc;--acc:#1f5f8b;
--ok:#1e7a46;--okb:#e3f4ea;--ko:#b42318;--kob:#fde8e7;--wa:#9a5b00;--wab:#fff3dc;--in:#3b5998;--inb:#e9eef8}}
*{{box-sizing:border-box}}
body{{margin:0;font:15px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:var(--ink);background:var(--bg)}}
header{{background:#14202e;color:#fff;padding:40px 6vw 32px}}
header h1{{margin:0 0 6px;font-size:28px;letter-spacing:-.01em}}
header p{{margin:0;color:#b8c4d2}}
nav{{background:#fff;border-bottom:1px solid var(--line);padding:10px 6vw;
display:flex;gap:16px;flex-wrap:wrap;font-size:13px;z-index:2}}
nav a{{color:var(--acc);text-decoration:none}}
main{{max-width:1100px;margin:0 auto;padding:24px 6vw 80px}}
h2{{margin-top:48px;padding-bottom:6px;border-bottom:2px solid var(--line);font-size:22px}}
h3{{margin-top:28px;font-size:17px}}
.tw{{overflow-x:auto;margin:12px 0}}
table{{border-collapse:collapse;width:100%;background:#fff;font-size:13.5px}}
th,td{{border:1px solid var(--line);padding:7px 10px;text-align:left;vertical-align:top}}
th{{background:#f1f4f7;font-weight:600}}
code{{font:12.5px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:#eef1f4;padding:1px 5px;border-radius:4px}}
pre{{background:#14202e;color:#e4e9ef;padding:14px 16px;border-radius:8px;overflow-x:auto}}
pre code{{background:none;color:inherit;padding:0}}
.badge{{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600;white-space:nowrap}}
.ok{{background:var(--okb);color:var(--ok)}}.ko{{background:var(--kob);color:var(--ko)}}
.warn{{background:var(--wab);color:var(--wa)}}.info{{background:var(--inb);color:var(--in)}}
.note{{border-left:4px solid var(--acc);background:#eef5fa;padding:10px 14px;margin:14px 0;border-radius:0 6px 6px 0}}
.kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:18px 0}}
.kpi{{background:#fff;border:1px solid var(--line);border-radius:10px;padding:14px 16px}}
.kpi b{{display:block;font-size:26px;line-height:1.2}}.kpi span{{color:var(--mut);font-size:13px}}
svg text{{font-family:system-ui,sans-serif}}
@media print{{nav{{display:none}}header{{background:#fff;color:#000}}header p{{color:#333}}h2{{break-after:avoid}}}}
</style></head><body>
<header><h1>{title}</h1><p>Rapport généré automatiquement à partir des preuves scellées de la mission.</p></header>
<nav>{toc}</nav>
<main>
{body}
</main></body></html>
"""

# ---------------------------------------------------------------------------
#  Visualisations SVG
# ---------------------------------------------------------------------------


def svg_index(before: int | None, after: int | None) -> str:
    if before is None or after is None:
        return ""
    w, h, pad = 520, 120, 140
    scale = (w - pad - 40) / 100

    def bar(y, val, color, label):
        return (f'<text x="0" y="{y + 17}" font-size="13" fill="#1c2430">{label}</text>'
                f'<rect x="{pad}" y="{y}" width="{100 * scale:.0f}" height="24" rx="4" fill="#eef1f4"/>'
                f'<rect x="{pad}" y="{y}" width="{val * scale:.0f}" height="24" rx="4" fill="{color}"/>'
                f'<text x="{pad + val * scale + 8:.0f}" y="{y + 17}" font-size="13" font-weight="600">{val}</text>')

    return (f'<svg viewBox="0 0 {w} {h}" width="{w}" role="img" '
            f'aria-label="Indice de durcissement Lynis avant {before}, après {after}">'
            + bar(20, before, "#9aa5b1", "Avant remédiation")
            + bar(64, after, "#1f5f8b", "Après remédiation")
            + "</svg>")


ARCH_SVG = """<svg viewBox="0 0 900 260" width="100%" role="img" aria-label="Architecture de la mission">
<defs><marker id="a" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
<path d="M0,0 L8,4 L0,8 z" fill="#5b6573"/></marker></defs>
<rect x="10" y="10" width="880" height="240" rx="12" fill="#fff" stroke="#dfe3e8"/>
<text x="26" y="36" font-size="14" font-weight="600" fill="#1c2430">Serveur Linux audité (VM Ubuntu / Debian)</text>
<g font-size="13">
<rect x="30" y="56" width="180" height="70" rx="8" fill="#e9eef8" stroke="#3b5998"/>
<text x="120" y="84" text-anchor="middle" font-weight="600">Fichiers critiques</text>
<text x="120" y="104" text-anchor="middle" fill="#5b6573">/etc /boot /usr/bin PAM…</text>
<rect x="30" y="150" width="180" height="70" rx="8" fill="#e9eef8" stroke="#3b5998"/>
<text x="120" y="178" text-anchor="middle" font-weight="600">Noyau Linux</text>
<text x="120" y="198" text-anchor="middle" fill="#5b6573">sous-système d'audit</text>
<rect x="290" y="56" width="180" height="70" rx="8" fill="#e3f4ea" stroke="#1e7a46"/>
<text x="380" y="84" text-anchor="middle" font-weight="600">AIDE</text>
<text x="380" y="104" text-anchor="middle" fill="#5b6573">base SHA-512 scellée</text>
<rect x="290" y="150" width="180" height="70" rx="8" fill="#e3f4ea" stroke="#1e7a46"/>
<text x="380" y="178" text-anchor="middle" font-weight="600">auditd</text>
<text x="380" y="198" text-anchor="middle" fill="#5b6573">règles + journaux 0600</text>
<rect x="540" y="100" width="150" height="70" rx="8" fill="#fff3dc" stroke="#9a5b00"/>
<text x="615" y="128" text-anchor="middle" font-weight="600">Lynis</text>
<text x="615" y="148" text-anchor="middle" fill="#5b6573">avant / après</text>
<rect x="730" y="56" width="145" height="164" rx="8" fill="#14202e"/>
<text x="802" y="100" text-anchor="middle" fill="#fff" font-weight="600">Preuves</text>
<text x="802" y="122" text-anchor="middle" fill="#b8c4d2">root 0700</text>
<text x="802" y="142" text-anchor="middle" fill="#b8c4d2">SHA-256</text>
<text x="802" y="162" text-anchor="middle" fill="#b8c4d2">chattr +i</text>
<text x="802" y="190" text-anchor="middle" fill="#b8c4d2">→ rapport</text>
</g>
<g stroke="#5b6573" stroke-width="1.6" fill="none" marker-end="url(#a)">
<path d="M210 91 H286"/><path d="M210 185 H286"/>
<path d="M380 126 V146"/><path d="M470 91 Q520 91 536 120"/><path d="M470 185 Q520 185 536 150"/>
<path d="M690 135 H726"/><path d="M470 75 Q600 40 726 75"/><path d="M470 200 Q600 235 726 200"/>
</g>
<text x="388" y="141" font-size="11" fill="#5b6573">corrélation</text>
</svg>"""

# ---------------------------------------------------------------------------
#  Construction du rapport
# ---------------------------------------------------------------------------

SEVERITY = {"warning": "Élevée", "suggestion": "Moyenne"}


def build(ev: Path, triage_path: Path, seal_path: Path | None, repo_url: str) -> tuple[Doc, dict]:
    meta = {}
    try:
        meta = json.loads(read_text(ev / "metadata.json") or "{}")
    except json.JSONDecodeError:
        pass
    results = load_results(ev / "results.jsonl")
    triage = load_triage(triage_path)
    before = parse_lynis(ev / "01-lynis-avant" / "lynis-report.dat")
    after = parse_lynis(ev / "09-lynis-apres" / "lynis-report.dat")
    seal = {}
    if seal_path and seal_path.exists():
        seal = json.loads(read_text(seal_path) or "{}")
    elif (ev / "SCELLEMENT.json").exists():
        seal = json.loads(read_text(ev / "SCELLEMENT.json") or "{}")
    remediations = load_tsv(ev / "07-remediation" / "remediations.tsv")
    correlation = load_tsv(ev / "06-correlation" / "matrice-correlation.tsv")

    def R(i):
        return results.get(i, {})

    def st(i):
        return R(i).get("statut", "N/A")

    counts = {"PASS": 0, "FAIL": 0, "WARN": 0, "INFO": 0}
    for r in results.values():
        counts[r.get("statut", "INFO")] = counts.get(r.get("statut", "INFO"), 0) + 1

    aide_v = first_line(ev / "03-aide" / "version.txt", r"AIDE") or "AIDE"
    audit_v = first_line(ev / "02-auditd" / "version.txt", r"[Vv]ersion|auditctl") or "auditd"
    os_name = meta.get("os", "Linux")
    run_id = meta.get("run_id", ev.name)

    d = Doc()
    title = "Rapport d'audit — Intégrité et traçabilité Linux (AIDE, auditd, Lynis)"

    # ------------------------------------------------------------------ Fiche
    d.h(2, "Fiche de la mission", "fiche")
    d.table(["Élément", "Valeur"], [
        ["Projet", "Projet 12 — Audit d'intégrité et de traçabilité Linux avec AIDE, auditd et Lynis"],
        ["Organisation", meta.get("organisation", "")],
        ["Auditeur", meta.get("auditeur", "")],
        ["Système audité", f"`{meta.get('host', '?')}` — {os_name}, noyau {meta.get('kernel', '?')} ({meta.get('arch', '?')}), {meta.get('virtualisation', '?')}"],
        ["Période d'audit", f"{meta.get('debut', '?')} → {meta.get('fin', 'en cours')}"],
        ["Identifiant du run", f"`{run_id}`"],
        ["Outil", f"projet12.sh v{meta.get('version_outil', '?')}"],
        ["Empreinte du manifeste de preuves", f"`{seal.get('sha256_manifeste', 'non scellé')}`"],
    ])
    d.raw("", '<div class="kpis">'
          f'<div class="kpi"><b>{before.get("index", "–")} → {after.get("index", "–")}</b><span>Indice de durcissement Lynis</span></div>'
          f'<div class="kpi"><b>{counts["PASS"]}</b><span>Contrôles conformes</span></div>'
          f'<div class="kpi"><b>{counts["FAIL"]}</b><span>Non-conformités</span></div>'
          f'<div class="kpi"><b>{counts["WARN"]}</b><span>Points d\'attention</span></div>'
          f'<div class="kpi"><b>{seal.get("fichiers", "–")}</b><span>Preuves scellées</span></div>'
          "</div>")

    # --------------------------------------------------------- Synthèse
    d.h(2, "Synthèse pour la direction", "synthese")
    p_ids = [k for k in results if re.fullmatch(r"P\d+", k)]
    p_all, p_ok = len(p_ids), sum(1 for k in p_ids if st(k) == "PASS")
    verdict_ok = all(st(t) == "PASS" for t in ("T34", "T35", "T36")) and counts["FAIL"] == 0
    d.p(
        f"L'audit a évalué la capacité du serveur `{meta.get('host', '?')}` à **détecter les modifications non "
        "autorisées** (AIDE), à **tracer les événements sensibles** (auditd) et à **révéler ses faiblesses de "
        "configuration** (Lynis). "
        + ("Les trois tests d'audit prescrits sont concluants et aucune non-conformité ne subsiste à l'issue de la mission."
           if verdict_ok else
           "Certains contrôles ne sont pas conformes ; ils sont détaillés dans la section « Résultats » et repris dans le plan d'action.")
    )
    d.ul([
        f"**Intégrité** — {R('T34').get('detail', 'non exécuté')}. L'altération de la base de référence elle-même est également détectée ({st('T34-S7')}).",
        f"**Traçabilité** — {R('T35').get('detail', 'non exécuté')} ; {R('T35-IMP').get('detail', '').rstrip('.')}.",
        f"**Configuration** — {R('T36').get('detail', 'non exécuté')}.",
        f"**Corrélation** — {R('COR').get('detail', 'non exécutée')}.",
        f"**Preuves** — accès refusé aux comptes ordinaires sur {p_ok}/{p_all} tentatives ; "
        "preuves scellées par manifeste SHA-256"
        + (" et attribut immuable." if seal.get("attribut_immuable") == "oui" else "."),
    ])

    # --------------------------------------------------------- 1 Contexte
    d.h(2, "1. Contexte du projet", "contexte")
    d.p("Un serveur Linux compromis l'est rarement de façon visible : l'attaquant modifie un fichier de configuration, "
        "dépose un script de persistance, ajoute un compte ou s'octroie des droits sudo, puis tente d'effacer ses traces. "
        "La capacité d'une organisation à **savoir ce qui a changé, quand, et qui l'a fait** conditionne sa capacité à "
        "détecter un incident, à y répondre et à le prouver.")
    d.p("Ce projet s'inscrit dans le module « Audit de sécurité » (Projet 12). Il met en œuvre et audite trois "
        "outils complémentaires sur un serveur Linux de laboratoire : **AIDE** (contrôle d'intégrité des fichiers), "
        "**auditd** (journalisation des événements au niveau du noyau) et **Lynis** (audit de configuration).")

    # --------------------------------------------------------- 2 Objectifs
    d.h(2, "2. Objectifs de l'audit", "objectifs")
    d.p("**Finalité** : évaluer la capacité d'un système Linux à détecter les modifications non autorisées, à tracer "
        "les événements sensibles et à révéler les faiblesses de configuration.")
    d.p("**Périmètre** : fichiers critiques, base AIDE, règles auditd, journaux système, configuration de sécurité et résultats Lynis.")
    d.table(["Réf.", "Contrôle à effectuer", "Vérifié par"], [
        ["C1", "Qualité et protection de la base de référence AIDE, fréquence des contrôles", "V1.1–V1.6, T34, T34-S7"],
        ["C2", "Règles auditd couvrant les fichiers sensibles, changements de privilèges et événements pertinents", "A0, V2.1–V2.6, T35"],
        ["C3", "Conservation, rotation, horodatage et accès aux journaux", "V3.1–V3.7"],
        ["C4", "Recommandations Lynis : constats applicables vs contextuels", "L1, L2, T36, V4.1, triage"],
        ["C5", "Preuves d'audit protégées contre l'altération par les comptes ordinaires", "P1–P10, P-TRACE, scellement"],
    ])
    d.table(["Test", "Test d'audit prescrit"], [
        ["34", "Modifier un fichier de test surveillé et vérifier la détection AIDE"],
        ["35", "Effectuer une action administrative contrôlée et confirmer la présence d'un événement auditd pertinent"],
        ["36", "Exécuter Lynis, traiter des écarts sélectionnés puis comparer les résultats"],
    ])

    # --------------------------------------------------------- 3 Architecture
    d.h(2, "3. Architecture mise en place", "architecture")
    d.raw("""```mermaid
flowchart LR
  F[Fichiers critiques<br>/etc /boot /usr/bin PAM] --> AIDE[AIDE<br>base SHA-512 scellée]
  K[Noyau Linux<br>sous-système d'audit] --> AUD[auditd<br>règles + journaux 0600]
  AIDE -- corrélation --- AUD
  AIDE --> L[Lynis avant / après]
  AUD --> L
  AIDE --> P[(Preuves<br>root 0700 · SHA-256 · chattr +i)]
  AUD --> P
  L --> P
  P --> R[Rapport]
```""", ARCH_SVG)
    d.table(["Composant", "Rôle", "Configuration clé"], [
        ["Serveur audité", f"{os_name}", f"noyau {meta.get('kernel', '?')}, {meta.get('virtualisation', '?')}"],
        ["AIDE", "Détection des modifications de fichiers", "`/etc/aide/aide.conf` (dédiée, original sauvegardé) — SHA-512, ACL, xattrs ; base `/var/lib/aide/projet12/` (0700) ; timer systemd quotidien"],
        ["auditd", "Traçabilité au niveau noyau", "`/etc/audit/rules.d/*-p12-*.rules` — identités, privilèges, accès refusés, modules, heure, anti-altération ; auditd.conf durci"],
        ["Lynis", "Audit de configuration", "profil `config/lynis/projet12.prf`, aucun test désactivé ; triage `config/lynis/triage.csv`"],
        ["journald / rsyslog", "Journaux système", "stockage persistant, scellement FSS, rotation"],
        ["Magasin de preuves", "Conservation des preuves", "`/var/lib/projet12/evidence/<run>/` root 0700, manifeste SHA-256, attribut immuable"],
        ["Compte de test", "Preuves de refus d'accès", "`p12_auditeur` — système, sans shell, sans sudo"],
    ])

    # --------------------------------------------------------- 4 Méthodologie
    d.h(2, "4. Méthodologie d'audit", "methodologie")
    d.p("La mission suit une démarche **mesurer → déployer → tester → corriger → re-mesurer → prouver**, entièrement "
        "automatisée par `projet12.sh` afin d'être reproductible à l'identique par le correcteur.")
    d.ol([
        "**Pré-requis et inventaire** — système, comptes, ports, binaires SUID/SGID, paquets (état initial documenté).",
        "**Audit Lynis initial** — mesure de référence de l'indice de durcissement, avant toute modification.",
        "**Déploiement de auditd** — règles inspirées du CIS Benchmark, filtrage des chemins absents, règles générées (binaires SUID), configuration de conservation.",
        "**Déploiement d'AIDE** — périmètre ciblé, base de référence initiale, scellement SHA-512, contrôle planifié.",
        "**Test 34** — six modifications contrôlées (dont une modification furtive à taille et date identiques), puis altération de la base AIDE.",
        "**Test 35** — sept actions administratives contrôlées, recherche des événements par clé, vérification de l'imputabilité (auid).",
        "**Scénario transverse** — incident simulé (compte dérobé + sudo + cron) : AIDE détecte, auditd attribue, puis neutralisation.",
        "**Test 36** — remédiation d'écarts Lynis sélectionnés, gestion du changement (AIDE), audit Lynis final et comparaison.",
        "**Vérification C1–C4** et **contrôle C5** (tentatives d'altération par un compte ordinaire).",
        "**Scellement** des preuves, génération du rapport, export vers le dépôt Git.",
    ])
    d.note("Principe de prudence : chaque fichier système est sauvegardé avant modification "
           "(`./projet12.sh rollback`), la configuration SSH est validée par `sshd -t` avant rechargement, "
           "et les tests d'altération sont conçus pour être inoffensifs même en cas d'échec du contrôle.")

    # --------------------------------------------------------- 5 Outils
    d.h(2, "5. Outils utilisés", "outils")
    d.table(["Outil", "Version", "Usage dans la mission"], [
        ["AIDE", aide_v, "Base de référence, contrôles d'intégrité, mises à jour contrôlées"],
        ["auditd / auditctl / ausearch / aureport", audit_v, "Règles d'audit, recherche et synthèse des événements"],
        ["Lynis", before.get("version", "?"), f"Audit de configuration ({before.get('tests') or '?'} tests)"],
        ["sha256sum / sha512sum, chattr", "coreutils / e2fsprogs", "Scellement et immuabilité des preuves"],
        ["systemd (timer), journald", "—", "Planification du contrôle, journaux persistants"],
        ["projet12.sh, tools/report.py", meta.get("version_outil", "?"), "Orchestration, collecte des preuves, rapport"],
    ])

    # --------------------------------------------------------- 6 Tests
    d.h(2, "6. Tests effectués", "tests")
    d.h(3, "Test 34 — Détection AIDE")
    d.table(["Réf.", "Scénario", "Résultat", "Détail"],
            [[i, R(i).get("titre", ""), st(i), R(i).get("detail", "")]
             for i in ("T34-S1", "T34-S2", "T34-S3", "T34-S4", "T34-S5", "T34-S6", "T34-S7", "T34")], status_col=2)
    det = read_text(ev / "04-test34-aide" / "detail-modification-furtive.txt").strip()
    if det:
        d.p("Extrait — **modification furtive** (S6) : taille et date de modification sont identiques, "
            "seules l'empreinte SHA-512 et la date de changement d'inode (ctime) trahissent l'altération :")
        d.code(det)

    d.h(3, "Test 35 — Traçabilité auditd")
    d.table(["Réf.", "Action contrôlée", "Résultat", "Détail"],
            [[i, R(i).get("titre", ""), st(i), R(i).get("detail", "")]
             for i in ("T35-A1", "T35-A2", "T35-A3", "T35-A4", "T35-A5", "T35-A6", "T35-A7", "T35-IMP", "T35")
             if i in results], status_col=2)
    sample = [ln for ln in read_text(ev / "05-test35-auditd" / "cle-identity.lisible.txt").splitlines() if ln.strip()][:6]
    if sample:
        d.p("Extrait — événements `identity` interprétés (`ausearch --format text`) :")
        d.code("\n".join(sample))

    d.h(3, "Scénario transverse — incident simulé et corrélation AIDE ↔ auditd")
    d.p("Un compte de porte dérobée `svc_maint` est créé, doté de droits `sudo` sans mot de passe et d'une "
        "persistance `cron`, et un script d'administration est modifié. AIDE détecte **quoi** a changé ; "
        "auditd établit **qui**, **quand** et **avec quelle commande**.")
    d.table(["Résultat", "Détail"], [[st("COR"), R("COR").get("detail", "")]], status_col=0)
    if correlation:
        d.table(["Fichier détecté par AIDE", "Événements auditd", "Premier événement (qui / quoi)"],
                [[f"`{c['fichier']}`", c.get("evenements_auditd", ""), c.get("premier_evenement", "")]
                 for c in correlation[:25]])
    if "COR-GAP" in results:
        d.note("Angles morts identifiés : " + R("COR-GAP").get("detail", ""))

    d.h(3, "Test 36 — Lynis avant / après remédiation")
    d.raw("", svg_index(before.get("index"), after.get("index")))
    d.table(["Indicateur", "Avant", "Après", "Évolution"], [
        ["Indice de durcissement", before.get("index"), after.get("index"),
         _delta(before.get("index"), after.get("index"))],
        ["Avertissements", len(before["warnings"]), len(after["warnings"]),
         _delta(len(before["warnings"]), len(after["warnings"]))],
        ["Suggestions", len(before["suggestions"]), len(after["suggestions"]),
         _delta(len(before["suggestions"]), len(after["suggestions"]))],
        ["Tests exécutés", before.get("tests"), after.get("tests"), ""],
    ])
    d.table(["Résultat", "Détail"], [[st("T36"), R("T36").get("detail", "")]], status_col=0)
    if remediations:
        d.p("Écarts sélectionnés et traités :")
        d.table(["Remédiation", "Constats Lynis visés", "Mesure", "Statut"],
                [[f"`{r['remediation']}`", r["lynis"], r["description"], r["statut"]] for r in remediations],
                status_col=3)

    d.h(3, "Contrôle C5 — Protection des preuves")
    d.table(["Réf.", "Tentative par le compte ordinaire `p12_auditeur`", "Résultat", "Réponse du système"],
            [[i, R(i).get("titre", ""), st(i), R(i).get("detail", "")]
             for i in results if re.fullmatch(r"P\d+|P-TRACE", i)], status_col=2)
    if seal:
        d.p(f"Scellement : **{seal.get('fichiers')}** fichiers, manifeste SHA-256 `{seal.get('sha256_manifeste')}`, "
            f"attribut immuable : **{seal.get('attribut_immuable')}**, modification par root bloquée : "
            f"**{seal.get('modification_par_root_bloquee')}**.")

    # --------------------------------------------------------- 7 Vulnérabilités
    d.h(2, "7. Vulnérabilités et constats identifiés", "constats")
    d.p("Constats issus de l'audit **initial** (avant remédiation), avec la décision de triage de l'auditeur. "
        "Un constat est **applicable** lorsqu'il expose réellement le système dans son contexte ; il est "
        "**contextuel** lorsque la recommandation générique de Lynis ne s'applique pas au rôle de la machine.")
    resolved = {x["id"] for x in before["warnings"] + before["suggestions"]} - \
               {x["id"] for x in after["warnings"] + after["suggestions"]}
    rows = []
    for kind, items in (("warning", before["warnings"]), ("suggestion", before["suggestions"])):
        seen = set()
        for it in items:
            if it["id"] in seen:
                continue
            seen.add(it["id"])
            t = triage.get(it["id"]) or triage.get(it["id"].split(":")[0], {})
            decision = t.get("decision", "À ANALYSER")
            etat = "Résolu" if it["id"] in resolved else "Persistant"
            rows.append([f"`{it['id']}`", SEVERITY[kind], it["texte"] + (f" ({it['details']})" if it["details"] else ""),
                         decision, etat, t.get("justification", "")])
    order = {"Élevée": 0, "Moyenne": 1}
    rows.sort(key=lambda r: (order.get(r[1], 2), r[0]))
    d.table(["Constat", "Sévérité", "Description (Lynis)", "Décision", "État final", "Justification"], rows, status_col=3)
    extra = [[i, r.get("controle", ""), r.get("titre", ""), r.get("statut", ""), r.get("detail", "")]
             for i, r in results.items() if r.get("statut") in ("FAIL", "WARN")]
    if extra:
        d.p("Constats issus des contrôles de l'auditeur (hors Lynis) :")
        d.table(["Réf.", "Contrôle", "Point de contrôle", "Statut", "Constat"], extra, status_col=3)

    # --------------------------------------------------------- 8 Résultats
    d.h(2, "8. Résultats obtenus", "resultats")
    matrix = []
    for ctrl in ("C1 — AIDE", "C2 — auditd", "C3 — Journaux", "C4 — Lynis", "C5 — Preuves", "C1+C2 — Corrélation"):
        rs = [r for r in results.values() if r.get("controle") == ctrl and r.get("statut") in ("PASS", "FAIL", "WARN")]
        if not rs:
            continue
        p = sum(r["statut"] == "PASS" for r in rs)
        f = sum(r["statut"] == "FAIL" for r in rs)
        w = sum(r["statut"] == "WARN" for r in rs)
        verdict = "CONFORME" if f == 0 and w == 0 else ("PARTIEL" if f == 0 else "NON CONFORME")
        matrix.append([ctrl, p, w, f, verdict])
    d.table(["Contrôle", "Conformes", "Attention", "Non conformes", "Verdict"], matrix, status_col=4)
    d.h(3, "Détail de tous les points de contrôle")
    d.table(["Réf.", "Contrôle", "Point de contrôle", "Statut", "Détail", "Preuve"],
            [[i, r.get("controle", ""), r.get("titre", ""), r.get("statut", ""), r.get("detail", ""),
              f"`{r['preuve']}`" if r.get("preuve") else ""] for i, r in results.items()], status_col=3)

    # --------------------------------------------------------- 9 Recommandations
    d.h(2, "9. Recommandations et mesures correctives", "recommandations")
    d.h(3, "Mesures correctives appliquées pendant la mission")
    d.ul([f"{r['description']} (`{r['remediation']}`, {r['lynis']}) — {r['statut']}" for r in remediations]
         or ["Aucune (remédiation désactivée)."])
    d.h(3, "Plan d'action recommandé")
    recos = [
        ["Élevée", "Rendre les règles d'audit immuables en production (`-e 2`, `AUDIT_IMMUTABLE=1`)",
         "Empêche un attaquant devenu root de désactiver la traçabilité sans redémarrer (événement visible)."],
        ["Élevée", "Exporter les journaux d'audit hors de la machine (audisp-remote / rsyslog TLS vers un SIEM)",
         "Une preuve stockée sur la machine compromise peut être détruite ; la centralisation la préserve."],
        ["Élevée", "Conserver la base AIDE et son empreinte hors ligne (support en lecture seule ou serveur dédié)",
         "Le scellement local détecte l'altération ; seule une copie externe permet de reconstruire la référence."],
        ["Moyenne", "Ajouter `audit=1 audit_backlog_limit=8192` à la ligne de commande du noyau (GRUB)",
         "Trace aussi les processus lancés avant le démarrage d'auditd."],
        ["Moyenne", "Désactiver l'authentification SSH par mot de passe une fois les clés déployées",
         "Supprime le risque de force brute ; non appliqué ici pour ne pas bloquer l'accès à la VM."],
        ["Moyenne", "Appliquer les mises à jour de sécurité et activer unattended-upgrades",
         "Corrige les vulnérabilités connues des paquets (PKGS-7392)."],
        ["Faible", "Intégrer les alertes `projet12-aide` (syslog) à la supervision",
         "Une détection qui n'est lue par personne n'a pas de valeur opérationnelle."],
    ]
    for it in triage.values():
        if it.get("decision") == "À PLANIFIER" and it["identifiant"] in {x["id"] for x in after["warnings"] + after["suggestions"]}:
            recos.append(["Faible", f"{it['identifiant']} — {it['justification']}", "Constat Lynis résiduel."])
    if "COR-GAP" in results:
        recos.append(["Moyenne", "Étendre les règles auditd aux fichiers modifiés sans trace : "
                      + R("COR-GAP").get("detail", "").split(":", 1)[-1].strip(),
                      "Angle mort révélé par la corrélation AIDE ↔ auditd."])
    d.table(["Priorité", "Recommandation", "Justification"], recos, status_col=0)

    # --------------------------------------------------------- 10 Conclusion
    d.h(2, "10. Conclusion", "conclusion")
    d.p(f"La mission montre qu'un serveur Linux correctement équipé d'AIDE et d'auditd est capable de **détecter** "
        f"une altération même furtive, de **l'attribuer** à l'utilisateur d'origine malgré l'usage de `sudo`, et de "
        f"**préserver** les preuves contre un compte ordinaire. Lynis a objectivé le gain de la remédiation "
        f"(indice {before.get('index')} → {after.get('index')}). Les limites restantes — preuves conservées sur "
        f"la machine elle-même, règles d'audit modifiables par root — relèvent d'une architecture de "
        f"journalisation centralisée, traitée dans le plan d'action.")

    # --------------------------------------------------------- GitHub
    d.h(2, "Lien du dépôt GitHub du projet", "github")
    if repo_url:
        d.p(f"[{repo_url}]({repo_url})")
    else:
        d.p("**À compléter** : `https://github.com/<votre-compte>/<votre-depot>` "
            "(ou définir `GITHUB_URL` dans `config/projet12.conf`, puis relancer `sudo ./projet12.sh report`).")

    # --------------------------------------------------------- Annexes
    d.h(2, "Annexe — Preuves et vérification", "annexe")
    d.p(f"Les preuves du run `{run_id}` sont exportées dans `evidence/{run_id}/`. Leur intégrité se vérifie par :")
    d.code(f"cd evidence/{run_id}\nsha256sum -c MANIFEST.sha256\nsha256sum MANIFEST.sha256   # = {seal.get('sha256_manifeste', '…')}", "bash")
    tree = sorted({str(p.relative_to(ev).parts[0]) for p in ev.rglob("*") if p.is_file() and len(p.relative_to(ev).parts) > 1})
    d.table(["Dossier de preuves", "Contenu"], [[f"`{t}/`", EVIDENCE_DESC.get(t, "")] for t in tree])

    summary = {
        "run_id": run_id, "host": meta.get("host"), "lynis_avant": before.get("index"),
        "lynis_apres": after.get("index"), "compteurs": counts,
        "tests": {t: st(t) for t in ("T34", "T35", "T36", "COR")},
        "scellement": seal,
        "resultats": list(results.values()),
    }
    return d, {"title": title, "summary": summary}


EVIDENCE_DESC = {
    "00-systeme": "Inventaire initial : OS, comptes, ports, SUID/SGID, paquets",
    "01-lynis-avant": "Rapport Lynis initial (référence)",
    "02-auditd": "Règles chargées, auditd.conf, statut du noyau",
    "03-aide": "Configuration AIDE, base initiale, empreinte, planification",
    "04-test34-aide": "Test 34 : états avant/après, rapport AIDE, altération de la base",
    "05-test35-auditd": "Test 35 : événements par clé (brut + lisible), aureport",
    "06-correlation": "Incident simulé : détection AIDE, matrice de corrélation, chronologie",
    "07-remediation": "Remédiations appliquées, configuration SSH effective, pare-feu",
    "08-gestion-changement": "Contrôle AIDE post-remédiation, journal des mises à jour de la base",
    "09-lynis-apres": "Rapport Lynis final, constats résolus / nouveaux",
    "10-protection-preuves": "Tentatives d'altération par un compte ordinaire, permissions",
    "11-verification": "Vérification des contrôles C1–C4",
}


def _delta(a, b):
    if a is None or b is None:
        return ""
    diff = b - a
    return f"{'+' if diff > 0 else ''}{diff}"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--evidence", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--triage", type=Path, default=Path(__file__).resolve().parent.parent / "config/lynis/triage.csv")
    ap.add_argument("--seal", type=Path)
    ap.add_argument("--repo-url", default="")
    args = ap.parse_args(argv)

    if not (args.evidence / "results.jsonl").exists():
        print(f"Aucun résultat dans {args.evidence}", file=sys.stderr)
        return 1
    doc, extra = build(args.evidence, args.triage, args.seal, args.repo_url)
    args.out.mkdir(parents=True, exist_ok=True)
    md = f"# {extra['title']}\n\n" + doc.to_markdown()
    (args.out / "RAPPORT_RESULTATS.md").write_text(md, encoding="utf-8")
    (args.out / "RAPPORT_RESULTATS.html").write_text(doc.to_html(extra["title"]), encoding="utf-8")
    (args.out / "resultats.json").write_text(json.dumps(extra["summary"], ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Rapport : {args.out / 'RAPPORT_RESULTATS.html'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
