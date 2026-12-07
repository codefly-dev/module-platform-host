"""Verify which services a consuming Codefly product actually selects."""
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


def main():
    root = Path(__file__).resolve().parents[2]
    with TemporaryDirectory() as directory:
        product = Path(directory)
        modules = product / "modules"
        modules.mkdir()
        (modules / "host").symlink_to(root / "module")
        (modules / "audit-warehouse").symlink_to(root / "modules/audit-warehouse")
        manifest = product / "workspace.codefly.yaml"
        host = "name: consumer\nlayout: modules\nmodules:\n  - name: host\n"
        for enabled in (False, True):
            manifest.write_text(host + ("  - name: audit-warehouse\n" if enabled else ""))
            result = subprocess.check_output(
                ["codefly", "ci", "plan", "--all", "--changed-file", "README.md", "--format", "json"],
                cwd=product,
            )
            selected = {s["service"] for s in json.loads(result)["services"]}
            assert "host/accounts" in selected, selected
            gateways = {s for s in selected if s.startswith("audit-warehouse/")}
            expected = {"audit-warehouse/audit-read", "audit-warehouse/audit-write"} if enabled else set()
            assert gateways == expected, (gateways, expected)


if __name__ == "__main__":
    main()
