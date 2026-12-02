"""Attacker-facing intelligence from an analysed app: servers it talks to and embedded secrets.

Malware often ships its own infrastructure: a command server, a Telegram bot token used to
exfiltrate stolen data, a Firebase database or hard-coded credentials. These values let
defenders block the servers and report or revoke the accounts. Everything here is
extracted from the app's own code and resources or observed in the isolated sandbox; it is
not proof that the app connected anywhere, and ordinary SDK and platform hosts are left out.
"""

import re

# Embedded secrets with distinctive shapes (few false matches). Order matters: first match wins.
SECRET_PATTERNS = {
    "url_with_credentials": r"(?i)(?<![\w])(?:ftps?|sftp|https?|smtps?|imaps?|mysql|postgres(?:ql)?|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@\"'<>]{1,64}:[^\s/@\"'<>]{1,64}@[^\s\"'<>]{3,200}",
    "telegram_bot_token": r"(?<![\w:])\d{8,10}:[A-Za-z0-9_-]{35}(?![\w-])",
    "discord_webhook": r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{5,30}/[\w-]{20,100}",
    "firebase_database": r"https://[a-z0-9-]{3,63}(?:-default-rtdb)?\.(?:firebaseio\.com|[a-z0-9-]+\.firebasedatabase\.app)",
    "google_api_key": r"(?<![\w-])AIza[0-9A-Za-z_-]{35}(?![\w-])",
    "aws_access_key": r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])",
    "private_key": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
    "credential_assignment": r"(?i)(?<![\w])(?:password|passwd|pwd|secret|api[_-]?key|auth[_-]?token)[\"']?\s*[:=]\s*[\"']([^\s\"'<>{}]{6,80})[\"']",
}
SECRET_LABELS = {
    "telegram_bot_token": "Telegram bot token",
    "discord_webhook": "Discord webhook",
    "firebase_database": "Firebase database",
    "google_api_key": "Google API key",
    "aws_access_key": "AWS access key",
    "private_key": "Private key",
    "credential_assignment": "Hard-coded credential",
    "url_with_credentials": "URL with embedded login",
}
# Strong: a dedicated account or server the author controls. Others are common in normal apps.
STRONG_SECRETS = {
    "telegram_bot_token",
    "discord_webhook",
    "private_key",
    "url_with_credentials",
    "aws_access_key",
}

# Hosts of platforms and libraries that ordinary apps reference (documentation, schemas, SDKs).
COMMON_HOSTS = (
    "android.com",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "goo.gl",
    "googlesyndication.com",
    "doubleclick.net",
    "google-analytics.com",
    "crashlytics.com",
    "app-measurement.com",
    "firebase.google.com",
    "firebaseinstallations.googleapis.com",
    "w3.org",
    "xmlpull.org",
    "apache.org",
    "jetbrains.com",
    "kotlinlang.org",
    "jetbrains.org",
    "github.com",
    "githubusercontent.com",
    "schema.org",
    "mozilla.org",
    "oracle.com",
    "java.com",
    "sun.com",
    "facebook.com",
    "fb.com",
    "fbcdn.net",
    "instagram.com",
    "twitter.com",
    "x.com",
    "youtube.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "amazonaws.com",
    "cloudflare.com",
    "jsdelivr.net",
    "unpkg.com",
    "openstreetmap.org",
    "wikipedia.org",
    "example.com",
    "example.org",
    "example.net",
    "localhost",
    "ns.adobe.com",
    "adobe.com",
    "purl.org",
    "xml.org",
    "opengis.net",
    "openxmlformats.org",
    "bouncycastle.org",
    "squareup.com",
    "okhttp",
    "sentry.io",
    "goo.gle",
    "googlesource.com",
    "flutter.dev",
    "dart.dev",
    "dartbug.com",
    "reactnative.dev",
    "unity3d.com",
    "gradle.org",
    "maven.org",
    "slf4j.org",
    "json.org",
    "ietf.org",
    "iana.org",
    "creativecommons.org",
    "gnu.org",
    # advertising, analytics, payments and push SDKs bundled in many ordinary apps
    "inmobi.com",
    "revenuecat.com",
    "applovin.com",
    "appsflyer.com",
    "adjust.com",
    "onesignal.com",
    "branch.io",
    "mixpanel.com",
    "amplitude.com",
    "bugsnag.com",
    "chartboost.com",
    "vungle.com",
    "ironsrc.com",
    "adcolony.com",
    "startapp.com",
    "yandex.net",
    "paypal.com",
    "stripe.com",
)
NETWORK_TYPES = {"url", "domain", "ip", "ipv6"}
# First labels of Java/Kotlin package and class names that look like domains (com.vendor.app).
CODE_PREFIXES = {
    "com",
    "org",
    "net",
    "io",
    "android",
    "androidx",
    "kotlin",
    "kotlinx",
    "java",
    "javax",
    "dalvik",
    "libcore",
    "sun",
    "dagger",
    "okhttp3",
    "okio",
    "retrofit2",
    "rx",
    "clazz",
    "this",
}
# Two-label bare names (no URL) count as hosts only in zones malware and services actually use;
# this keeps Java property names such as os.name or user.country out.
BARE_TLDS = {
    "com",
    "net",
    "org",
    "ru",
    "uz",
    "kz",
    "ua",
    "by",
    "tr",
    "ir",
    "cn",
    "br",
    "in",
    "de",
    "uk",
    "us",
    "xyz",
    "top",
    "info",
    "io",
    "app",
    "me",
    "cc",
    "su",
    "pw",
    "site",
    "online",
    "club",
    "shop",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "biz",
    "co",
    "live",
    "store",
    "tech",
    "website",
    "space",
    "fun",
    "icu",
    "vip",
}
RESOURCE_WORDS = {
    "appcompat",
    "textappearance",
    "widget",
    "rtloverlay",
    "themeoverlay",
    "material",
    "theme",
    "style",
    "attr",
    "layout",
    "drawable",
    "dimen",
    "color",
    "styleable",
    "preference",
    "actionbar",
}
OID = re.compile(r"\d+(?:\.\d+){4,}")
PATTERN_CHARS = set("%{}\\()|^$*[]")


def address_noise(kind, value, host, source):
    """True for values that only look like servers: templates, regexes, code names, OIDs."""
    if any(c in PATTERN_CHARS for c in value):
        return True
    first_label, last_label = host.split(".")[0], host.rsplit(".", 1)[-1]
    if kind in {"domain", "observed"} and (
        last_label in {"so", "prof", "bin", "dat", "txt", "kt", "md"}
        or first_label in {"config", "split", "primary", "base", "lib"}
        or (first_label.startswith("lib") and last_label == "so")
    ):
        return True  # file names (libc.so, config.af split names, primary.prof)
    if kind == "domain" and not (last_label in BARE_TLDS or (len(last_label) == 2 and last_label.isalpha())):
        return True  # last label is not a real zone: Android resource or style names (….title)
    if kind == "domain" and RESOURCE_WORDS & set(host.split(".")):
        return True  # 00base.textappearance.appcompat.…: compiled resource identifiers
    if kind == "domain" and host.count(".") == 1 and last_label not in BARE_TLDS:
        return True  # os.name, user.country, current.work: property names, not hosts
    if kind == "ipv6":
        return True  # in app code these are almost always masks or constants; observed ones still show
    if kind == "domain" and (first_label in CODE_PREFIXES or source.strip() != value):
        # Bare names count only when the whole string is the host (a config value), never inside
        # a dotted Java/Kotlin identifier or longer text.
        return True
    if kind in {"ip", "ipv6"}:
        first = value.split(".")[0]
        if first.isdigit() and (224 <= int(first) <= 239 or int(first) <= 2):
            # multicast (mDNS 224.0.0.251) and 0./1./2. values, which in app code are almost
            # always object identifiers (1.3.101.110 = X25519) or version numbers
            return True
        near = re.escape(value)
        return bool(OID.search(source) or re.search(r"\d\." + near + r"|" + near + r"\.\d", source))
    return False


def common_host(host):
    host = (host or "").lower().strip(".")
    return any(host == h or host.endswith("." + h) for h in COMMON_HOSTS)


def host_of(kind, value):
    if kind == "url":
        match = re.match(r"^[a-z][a-z0-9+.-]*://([^/:?#]+)", value, re.I)
        return match.group(1).lower() if match else ""
    return value.lower()


def counter_intel(indicators, runtime=None, limit=12):
    """Servers and secrets worth acting on. indicators: stored indicator facts."""
    observed = set()
    data = (runtime or {}) if isinstance(runtime, dict) else {}
    for row in (data.get("network") or {}).get("dns") or []:
        observed.add(str(row.get("request", "")).lower().strip("."))
    for row in (data.get("network") or {}).get("connections") or []:
        observed.add(str(row.get("destination", "")))
    servers, secrets, seen_hosts, seen_secrets = [], [], set(), set()
    for fact in indicators:
        kind, value = fact.get("type"), str(fact.get("value", ""))
        if kind in SECRET_LABELS:
            if value in seen_secrets:
                continue
            seen_secrets.add(value)
            secrets.append(
                {
                    "type": kind,
                    "label": SECRET_LABELS[kind],
                    "value": value,
                    "strong": kind in STRONG_SECRETS,
                    "source": str(fact.get("source_string", ""))[:160],
                }
            )
            continue
        if kind not in NETWORK_TYPES:
            continue
        context = fact.get("context") or {}
        if kind in {"ip", "ipv6"} and (
            context.get("private") or context.get("reserved") or not context.get("global", True)
        ):
            continue
        host = host_of(kind, value)
        if not host or common_host(host) or context.get("reserved_example"):
            continue
        if address_noise(kind, value, host, str(fact.get("source_string", ""))):
            continue
        if host in seen_hosts and kind != "url":
            continue
        seen_hosts.add(host)
        servers.append(
            {
                "type": kind,
                "value": value,
                "host": host,
                "observed": host in observed,
                "source": str(fact.get("source_string", ""))[:160],
            }
        )
    for host in sorted(observed):
        if (
            host
            and not common_host(host)
            and host not in seen_hosts
            and not host.startswith(("10.", "192.168.", "127.", "172.16."))
            and not address_noise("ip" if re.fullmatch(r"[\d.]+", host) else "observed", host, host, host)
        ):
            seen_hosts.add(host)
            servers.append({"type": "observed", "value": host, "host": host, "observed": True, "source": ""})
    servers.sort(key=lambda s: (not s["observed"], s["type"] != "url", s["host"]))
    secrets.sort(key=lambda s: (not s["strong"], s["type"]))
    return {
        "servers": servers[:limit],
        "server_count": len(servers),
        "secrets": secrets[:limit],
        "secret_count": len(secrets),
        "observed_count": sum(s["observed"] for s in servers),
    }


def useful_indicator(kind, value):
    """True when a stored indicator is worth showing: a secret, or an address that is not
    platform/library noise. Used by the Indicators page; stored rows are never deleted."""
    if kind in SECRET_LABELS:
        return True
    if kind not in NETWORK_TYPES:
        return False
    host = host_of(kind, value)
    if kind == "ip":
        import ipaddress

        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return False
        octets = [int(x) for x in value.split(".")] if ip.version == 4 else []
        if not ip.is_global or (
            octets and (max(octets) <= 9 or value.endswith(".0.0") or value == "255.255.255.255")
        ):
            return False  # private/loopback/broadcast, version numbers (3.1.2.1), network masks
    return bool(host) and not common_host(host) and not address_noise(kind, value, host, value)
