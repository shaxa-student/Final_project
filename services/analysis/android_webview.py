"""Correlate a packaged extortion page with its native private-provider bridge.

Only reads inert text. No JavaScript execution, network retrieval or attribution.
English threat language is deliberately a narrow supported subset.
"""

import posixpath
import re
from html.parser import HTMLParser
from urllib.parse import unquote, urlsplit


class Document(HTMLParser):
    def __init__(self, text):
        super().__init__(convert_charrefs=True)
        self.visible = []
        self.scripts = []
        self.inline = []
        self.hidden = []
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in {"script", "style", "template", "code", "pre", "blockquote"}:
            self.hidden.append(tag)
        if tag == "script" and attrs.get("src"):
            self.scripts.append(attrs["src"])

    def handle_endtag(self, tag):
        if self.hidden and self.hidden[-1] == tag:
            self.hidden.pop()

    def handle_data(self, data):
        if not self.hidden:
            self.visible.append(data)
        elif self.hidden == ["script"]:
            self.inline.append(data)


def bridge_calls(script, name):
    # Strip quoted strings/comments before recognizing member call tokens.
    # These are code references, not proof that a JS branch executes.
    code = re.sub(
        r"""//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`""", " ", script
    )
    return set(re.findall(r"(?<![\w$.])" + re.escape(name) + r"\s*\.\s*([\w$]+)\s*\(", code))


def inspect(nodes, path, documents):
    findings, warnings = [], []
    for row in nodes.values():
        assets = [s for s in row["sites"] if s.get("tag") == "webview_asset"]
        bridges = [s for s in row["sites"] if s.get("tag") == "webview_bridge"]
        for asset in assets:
            field = asset["webview"].get("this_field")
            if not field:
                continue
            member = "assets/" + unquote(urlsplit(asset["url"]).path.removeprefix("/android_asset/"))
            if member not in documents:
                continue
            doc = Document(documents[member])
            text = re.sub(r"\s+", " ", " ".join(doc.visible))
            private = re.search(
                r"\b(?:your|personal|private)\b.{0,70}\b(?:data|photos|files|messages|contacts)\b", text, re.I
            )
            threat = re.search(
                r"\b(?:data|photos|files|messages)\b.{0,90}\b(?:will be|will)\s+(?:sent|send|published|publish|leaked|leak|shared|share)\b.{0,100}\b(?:contacts|friends|everyone|public|person|family)\b",
                text,
                re.I,
            )
            demand = re.search(
                r"\b(?:have to|must|need to)\s+pay\b.{0,90}(?:\bransom\b|\bBTC\b|\bbitcoin\b|[$€£]\s*\d)",
                text,
                re.I,
            )
            if not (private and threat and demand):
                continue
            scripts = list(doc.inline)
            if len(doc.scripts) > 16:
                warnings.append("WebView linked-script inspection limit reached: " + member)
            linked = []
            for src in doc.scripts[:16]:
                url = urlsplit(src)
                if url.scheme or url.netloc or url.path.startswith("/"):
                    continue
                target = posixpath.normpath(posixpath.join(posixpath.dirname(member), unquote(url.path)))
                if target.startswith("assets/") and target in documents:
                    scripts.append(documents[target])
                    linked.append(target)
            for bridge in bridges:
                if bridge["webview"].get("this_field") != field:
                    continue
                interface = bridge["interface"]
                owner = interface.get("instance") or row["owner"]
                called = set().union(*(bridge_calls(s, bridge["name"]) for s in scripts))
                roots = [
                    n
                    for n, node in nodes.items()
                    if node["owner"] == owner and n[len(owner) :].split("(", 1)[0] in called
                ]
                if len(roots) > 32:
                    warnings.append("WebView bridge method budget reached")
                collections = {}
                for root in roots[:32]:
                    for category in ("contacts", "sms", "call_logs", "browser_history", "media_images"):
                        if category not in collections and (p := path(root, "query_" + category)):
                            if "cursor_read" in nodes[p["sink"]]["tags"]:
                                collections[category] = p
                if not collections:
                    continue
                findings.append(
                    {
                        "id": "android.webview_private_data_extortion",
                        "title": "A loaded extortion page has a native bridge reaching personal-data collection",
                        "points": 75,
                        "origin": "Android packaged WebView and native call-path correlation",
                        "evidence": [
                            {
                                "member": member,
                                "threat_excerpt": threat[0],
                                "payment_excerpt": demand[0],
                                "private_data_excerpt": private[0],
                                "linked_scripts": linked,
                                "loader": row["location"],
                                "load_site": asset,
                                "bridge_site": bridge,
                                "referenced_bridge_methods": sorted(called),
                                "collection_paths": collections,
                            }
                        ],
                        "interpretation": "The exact packaged page passed to WebView.loadUrl threatens disclosure of personal data and demands payment. Its linked scripts reference methods on a bridge registered on the same WebView field; those native methods reach a resolved personal-data provider query and cursor reads. This supports an extortion-interface finding, not proof of successful JavaScript execution, upload, payment, encryption or every threatened capability. A deliberate security demonstration can resemble this behavior and needs context.",
                    }
                )
                return findings, warnings
    return findings, warnings
