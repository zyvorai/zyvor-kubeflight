import json
import subprocess
import sys


def test_every_sarif_result_has_a_physical_location(tmp_path):
    out = tmp_path / "o.sarif"
    subprocess.run([sys.executable, "-m", "kubeflight.cli", "check", "examples/demo/app.yaml", "--baseline", "examples/demo/baseline.yaml",
                    "--cluster-snapshot", "examples/demo/cluster-snapshot.json", "--format", "sarif", "--output", str(out), "--fail-on", "never"], check=True)
    results = json.loads(out.read_text())["runs"][0]["results"]
    assert results
    for r in results:
        loc = r["locations"][0]
        assert loc["physicalLocation"]["artifactLocation"]["uri"], r["ruleId"]
        assert loc["physicalLocation"]["region"]["startLine"] >= 1
