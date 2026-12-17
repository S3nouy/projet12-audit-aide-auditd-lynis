"""Tests unitaires du générateur de rapport (bibliothèque standard uniquement)."""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import report  # noqa: E402

FIX = ROOT / "tests" / "fixtures" / "run-exemple"
TRIAGE = ROOT / "config" / "lynis" / "triage.csv"


class TestLynis(unittest.TestCase):
    def test_parse_values_and_findings(self):
        data = report.parse_lynis(FIX / "01-lynis-avant" / "lynis-report.dat")
        self.assertEqual(data["index"], 60)
        self.assertEqual(data["tests"], 250)
        self.assertEqual([w["id"] for w in data["warnings"]], ["FINT-4316"])
        self.assertEqual(len(data["suggestions"]), 3)
        self.assertEqual(data["suggestions"][0]["details"], "net.ipv4.conf.all.send_redirects")

    def test_missing_file_is_empty(self):
        data = report.parse_lynis(FIX / "inexistant.dat")
        self.assertIsNone(data["index"])
        self.assertEqual(data["warnings"], [])


class TestResults(unittest.TestCase):
    def test_last_result_wins_and_order_kept(self):
        res = report.load_results(FIX / "results.jsonl")
        self.assertEqual(list(res)[:3], ["T34", "T35", "T36"])
        self.assertEqual(res["T34"]["statut"], "PASS")


class TestTriage(unittest.TestCase):
    def test_triage_file_is_well_formed(self):
        triage = report.load_triage(TRIAGE)
        self.assertGreater(len(triage), 40)
        allowed = {"CORRIGÉ", "CONTEXTUEL", "À PLANIFIER", "À ANALYSER", "RISQUE ACCEPTÉ"}
        for ident, row in triage.items():
            self.assertIn(row["decision"], allowed, ident)
            self.assertTrue(row["justification"].strip(), ident)


class TestBuild(unittest.TestCase):
    def setUp(self):
        self.doc, self.extra = report.build(FIX, TRIAGE, None, "https://github.com/etudiant/projet12")
        self.md = self.doc.to_markdown()

    def test_required_sections_present(self):
        for heading in ("Contexte du projet", "Objectifs de l'audit", "Architecture mise en place",
                        "Méthodologie d'audit", "Outils utilisés", "Tests effectués",
                        "Vulnérabilités et constats identifiés", "Résultats obtenus",
                        "Recommandations et mesures correctives", "Lien du dépôt GitHub du projet"):
            self.assertIn(heading, self.md)

    def test_github_link_and_scores(self):
        self.assertIn("https://github.com/etudiant/projet12", self.md)
        self.assertEqual(self.extra["summary"]["lynis_avant"], 60)
        self.assertEqual(self.extra["summary"]["lynis_apres"], 78)

    def test_compound_lynis_id_uses_parent_triage(self):
        self.assertIn("`MAIL-8820:disable_vrfy_command`", self.md)
        row = next(l for l in self.md.splitlines() if "MAIL-8820:" in l)
        self.assertNotIn("À ANALYSER", row)

    def test_resolved_vs_persistent(self):
        row = next(l for l in self.md.splitlines() if l.startswith("| `FINT-4316`"))
        self.assertIn("Résolu", row)
        row = next(l for l in self.md.splitlines() if l.startswith("| `BOOT-5122`"))
        self.assertIn("Persistant", row)

    def test_html_is_self_contained(self):
        html = self.doc.to_html("Rapport")
        self.assertTrue(html.startswith("<!DOCTYPE html>"))
        self.assertNotIn("<script src=", html)
        self.assertIn('class="badge ok"', html)

    def test_cli_writes_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc = report.main(["--evidence", str(FIX), "--out", tmp, "--triage", str(TRIAGE)])
            self.assertEqual(rc, 0)
            for name in ("RAPPORT_RESULTATS.md", "RAPPORT_RESULTATS.html", "resultats.json"):
                self.assertTrue((Path(tmp) / name).stat().st_size > 1000, name)


if __name__ == "__main__":
    unittest.main()
