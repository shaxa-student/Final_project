"""Build the local MITRE ATT&CK Mobile technique list from MITRE's official STIX bundle.

Download the bundle (public, MITRE's GitHub) and run:
    curl -L -o mobile-attack.json \
      https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/mobile-attack/mobile-attack.json
    python scripts/build_attack_data.py mobile-attack.json

Writes services/analysis/data/attack_mobile.json: ID, name, tactics and URL of every current
(not revoked, not deprecated) technique, plus the dataset version. Technique names are never
written by hand or by the AI; services/analysis/attack.py only refers to these IDs.
"""

import json
import sys
from pathlib import Path

TARGET = Path(__file__).resolve().parents[1] / "services/analysis/data/attack_mobile.json"


def main(source):
    objects = json.loads(Path(source).read_text(encoding="utf-8"))["objects"]
    collection = next(o for o in objects if o["type"] == "x-mitre-collection")
    techniques = {}
    for o in objects:
        if o["type"] != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ref = next(r for r in o["external_references"] if r.get("source_name") == "mitre-attack")
        techniques[ref["external_id"]] = {
            "name": o["name"],
            "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", [])],
            "url": ref["url"],
        }
    data = {
        "source": "MITRE ATT&CK Mobile (mitre-attack/attack-stix-data)",
        "version": collection.get("x_mitre_version"),
        "modified": collection.get("modified"),
        "techniques": dict(sorted(techniques.items())),
    }
    TARGET.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print("wrote", len(techniques), "techniques, ATT&CK Mobile", data["version"])


if __name__ == "__main__":
    main(sys.argv[1])
