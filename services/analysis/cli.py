"""Analyzer child process; outputs JSON only."""

import json
import sys
from pathlib import Path

from services.analysis.extract import metadata, strings, yara_scan

if __name__ == "__main__":
    action, path = sys.argv[1:]
    methods = {"metadata": metadata, "strings": strings, "yara": yara_scan}
    print(json.dumps(methods[action](Path(path))))
