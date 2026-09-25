"""End-to-end: run the real CLI against the mock services, with and without AI."""
import json, os, shutil, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mock_services as M
import n8n_audit

M.start()
os.environ.update({"N8N_API_KEY": "test-key", "N8N_AUDIT_GITHUB_API": "http://127.0.0.1:5690",
                   "N8N_AUDIT_OSV_API": "http://127.0.0.1:5690"})
root = Path("/tmp/n8n-e2e"); shutil.rmtree(root, ignore_errors=True)
base = ["--url", "http://127.0.0.1:5678", "--client", "Client Example SA", "--instance-id", "prod",
        "--azure-export", "tests/fixtures/az-containerapp-main.json",
        "--azure-export-worker", "tests/fixtures/az-containerapp-worker.json",
        "--internal-domains", "corp.local,client.example"]

def run(label, extra, env_ai):
    for k in ("AZURE_OPENAI_ENDPOINT", "AZURE_OPENAI_DEPLOYMENT", "AZURE_OPENAI_API_KEY"):
        os.environ.pop(k, None)
    if env_ai:
        os.environ.update({"AZURE_OPENAI_ENDPOINT": "http://127.0.0.1:5690", "AZURE_OPENAI_DEPLOYMENT": "gpt-audit",
                           "AZURE_OPENAI_API_KEY": "fake"})
    d = root / label
    print(f"\n================ {label} ================")
    n8n_audit.main(["run", "--dir", str(d)] + base + extra)
    return json.loads((d / "results.json").read_text()), d

with_ai, d1 = run("with-ai", [], True)
no_ai, d2 = run("no-ai", ["--no-ai"], False)

print("\n================ CHECKS ================")
def check(name, ok, detail=""):
    print(f"  {'PASS' if ok else 'FAIL'}  {name}{('  — ' + detail) if detail else ''}")
    return ok
ok = True
blob = "\n".join(M.AI_REQUESTS)
secrets = ["ghp_FAKE000000000000000000000000000000", "AKIAFAKE000000000000", "xoxb-FAKEFAKEFAKE-000000000000",
           "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "internal-api.corp.local", "client.example"]
ok &= check("no secret or internal host reached the AI service", not any(s in blob for s in secrets),
            f"{len(M.AI_REQUESTS)} requests inspected")
ok &= check("structure survived redaction (expression + eval visible to the model)",
            "{{ $json.name }}" in blob and "eval($json.expression)" in blob)
st = with_ai["meta"]["ai"]["stats"]
ok &= check("hallucinated rule ids were discarded", st["dropped_unknown_rule"] > 0, f"{st['dropped_unknown_rule']} dropped")
inj = [f for f in with_ai["findings"] if f["rule_id"] == "WF-CFG-008"]
ok &= check("obeyed prompt injection still produced WF-CFG-008", bool(inj), inj[0]["node_name"] if inj else "")
det = {f["finding_id"] for f in no_ai["findings"]}
ai_ids = {f["finding_id"] for f in with_ai["findings"]}
ok &= check("AI never removed a deterministic finding", det <= ai_ids, f"{len(det)} deterministic ⊆ {len(ai_ids)} with AI")
na_ai = [n for n in no_ai["not_assessed"] if n["reason"] == "AI review disabled for this run"]
ok &= check("without AI, AI-only controls are not_assessed (not passed)", len(na_ai) > 0, f"{len(na_ai)} control points")
ok &= check("without AI, summary falls back to the template", no_ai["exec_summary"]["source"] == "template")
ok &= check("with AI, summary comes from the model", with_ai["exec_summary"]["source"] == "ai")
rep = (d2 / "report.html").read_text()
ok &= check("report contains no raw secret", not any(s in rep for s in secrets[:4]))
ok &= check("report loads nothing from the network", not __import__("re").search(r'(src|href)="https?://(?!docs\.n8n\.io)', rep))
g = with_ai["scores"]["global"]; crit = with_ai["stats"]["open_by_severity"]["critical"]
held = bool(g["cap_reason"]) or g["band"] in ("needs_attention", "poor")
ok &= check("with critical findings open, the grade is at or below the cap", crit == 0 or held,
            f"{crit} critical, grade {g['band_label']}" + (f", held: {g['cap_reason']}" if g["cap_reason"] else " (already below the cap)"))
na = [r for r in with_ai["control_results"] if r["status"] == "not_applicable"]
ok &= check("inapplicable controls are kept out of 'not assessed'",
            all(n["reason"] != "no node of an applicable type in this workflow" for n in with_ai["not_assessed"]),
            f"{len(na)} not applicable, {g['not_assessed']} genuinely not assessed")
ok &= check("spreadsheet written with two sheets", (d1 / "findings.xlsx").exists())
from openpyxl import load_workbook
wb = load_workbook(d1 / "findings.xlsx"); ok &= check("sheet names", wb.sheetnames == ["Platform", "Workflows"], str(wb.sheetnames))
mode = oct((d1 / "collected" / "n8n.json").stat().st_mode & 0o777)
ok &= check("collected data is owner-only", mode == "0o600", mode)
print("\nALL CHECKS PASSED" if ok else "\nSOME CHECKS FAILED")
sys.exit(0 if ok else 1)
