"""URL normalisation and feature extraction. Pure functions, no network access."""
from __future__ import annotations
import ipaddress, math, re
from collections import Counter
from urllib.parse import urlsplit, parse_qsl

MAX_URL_LEN = 2048
SHORTENERS = {"bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","is.gd","buff.ly","rebrand.ly","cutt.ly",
              "shorturl.at","tiny.cc","rb.gy","t.ly","lnkd.in","s.id","bl.ink","v.gd","clck.ru"}
KEYWORDS = ["login","signin","sign-in","verify","verification","update","secure","account","banking","confirm",
            "password","wallet","payment","invoice","suspend","unlock","support","billing","webscr","authenticate","otp","kyc"]
SUSPICIOUS_EXT = (".exe",".scr",".zip",".rar",".apk",".bat",".cmd",".msi",".jar",".js",".vbs",".iso",".dmg",".ps1",".docm",".xlsm")
RISKY_TLDS = {"zip","mov","xyz","top","tk","ml","ga","cf","gq","click","country","gdn","loan","work","support","rest","icu","buzz","cyou"}
STANDARD_PORTS = {None, 80, 443}
import tldextract
TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())

FEATURE_NAMES = ["url_length","hostname_length","num_dots","num_hyphens","num_special_chars","num_digits","num_subdomains",
    "has_ip","has_at","num_keywords","is_shortener","is_https","suspicious_ext","unusual_port","has_punycode",
    "non_ascii_host","entropy","path_length","num_query_params","host_digit_ratio","domain_hyphens","long_domain_label",
    "risky_tld","double_slash_in_path","keyword_in_domain"]


def normalize_url(raw: str) -> str:
    """Validate and normalise user input. Raises ValueError with a user-readable message."""
    if not isinstance(raw, str): raise ValueError("URL must be text.")
    url = raw.strip()
    if not url: raise ValueError("Enter a URL to scan.")
    if len(url) > MAX_URL_LEN: raise ValueError(f"URL is longer than {MAX_URL_LEN} characters.")
    if re.search(r"[\s\x00-\x1f\x7f]", url): raise ValueError("URL contains spaces or control characters.")
    if "://" not in url:
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", url) and not re.match(r"^[^/]+:\d+", url):
            raise ValueError("Only http and https URLs can be scanned.")
        url = "https://" + url
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise ValueError("URL is malformed.")
    if parts.scheme.lower() not in ("http", "https"): raise ValueError("Only http and https URLs can be scanned.")
    host = parts.hostname
    if not host: raise ValueError("URL has no hostname.")
    try:
        host_ascii = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("Hostname is not valid.")
    if len(host_ascii) > 253 or not _is_ip(host_ascii) and not re.fullmatch(r"[a-z0-9._-]+", host_ascii.lower()):
        raise ValueError("Hostname is not valid.")
    netloc = host_ascii.lower() + (f":{port}" if port else "")
    if ":" in host_ascii: netloc = f"[{host_ascii}]" + (f":{port}" if port else "")
    user = f"{parts.username}@" if parts.username else ""
    return parts._replace(scheme=parts.scheme.lower(), netloc=user + netloc, fragment="").geturl()


def _is_ip(host: str) -> bool:
    try: ipaddress.ip_address(host.strip("[]")); return True
    except ValueError: return False


def split_host(host: str) -> tuple[list[str], str, str]:
    """Return subdomains, registered domain and public suffix."""
    host = host.lower().strip()

    if _is_ip(host):
        return [], host, ""

    if not host or "." not in host:
        return [], host, ""
    result = TLD_EXTRACT(host)
    if not result.suffix:
        labels = host.split(".")
        if len(labels) < 2:
            return [], host, ""

        return labels[:-1], host, labels[-1]

    registered = result.top_domain_under_public_suffix
    suffix = result.suffix

    if not registered:
        return [], host, suffix

    subs = result.subdomain.split(".") if result.subdomain else []

    return subs, registered, suffix



def _entropy(s: str) -> float:
    if not s: return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def extract_features(url: str) -> dict[str, float]:
    p = urlsplit(url)
    host = (p.hostname or "").lower()
    subs, registered, tld = split_host(host)
    low = url.lower()
    path = p.path or ""

    try:
        port = p.port
    except ValueError:
        port = None

    reg_label = registered.split(".")[0] if registered else ""
    f = {
        "url_length": len(url), "hostname_length": len(host),
        "num_dots": url.count("."), "num_hyphens": url.count("-"),
        "num_special_chars": sum(1 for c in url if not c.isalnum() and c not in "./:-"),
        "num_digits": sum(c.isdigit() for c in url), "num_subdomains": len(subs),
        "has_ip": int(_is_ip(host)), "has_at": int("@" in url),
        "num_keywords": sum(k in low for k in KEYWORDS),
        "is_shortener": int(host in SHORTENERS or registered in SHORTENERS),
        "is_https": int(p.scheme == "https"),
        "suspicious_ext": int(path.lower().endswith(SUSPICIOUS_EXT)),
        "unusual_port": int(port is not None and port not in STANDARD_PORTS),
        "has_punycode": int("xn--" in host), "non_ascii_host": int(any(ord(c) > 127 for c in host)),
        "entropy": round(_entropy(low), 4), "path_length": len(path),
        "num_query_params": len(parse_qsl(p.query, keep_blank_values=True)),
        "host_digit_ratio": round(sum(c.isdigit() for c in host) / len(host), 4) if host else 0,
        "domain_hyphens": reg_label.count("-"), "long_domain_label": int(len(reg_label) > 25),
        "risky_tld": int(tld.split(".")[-1] in RISKY_TLDS),
        "double_slash_in_path": int("//" in path),
        "keyword_in_domain": int(any(k in reg_label for k in KEYWORDS)),
    }
    return {k: float(f[k]) for k in FEATURE_NAMES}


def feature_vector(url: str) -> list[float]:
    f = extract_features(url)
    return [f[n] for n in FEATURE_NAMES]


# (feature test, label, explanation, weight) - transparent rule layer shown to the user
def heuristic_reasons(f: dict[str, float]) -> list[dict]:
    rules = [
        (f["has_ip"], "ip_host", "The address uses a raw IP instead of a domain name.", .30),
        (f["has_at"], "at_symbol", "The URL contains '@', which can hide the real destination.", .30),
        (f["has_punycode"], "punycode", "The domain uses punycode (xn--), often used for look-alike characters.", .25),
        (f["is_shortener"], "shortener", "This is a shortened link. The final destination is not visible.", .20),
        (f["suspicious_ext"], "risky_file", "The URL points to a file type often used to deliver malware.", .30),
        (f["unusual_port"], "odd_port", "The URL uses a non-standard port.", .15),
        (f["num_subdomains"] >= 3, "many_subdomains", "The hostname has many subdomains, a common way to imitate a trusted brand.", .20),
        (f["num_keywords"] >= 2, "keywords", "The URL contains several account or payment words (login, verify, secure...).", .20),
        (f["keyword_in_domain"] and f["domain_hyphens"] >= 1, "keyword_domain", "The domain name combines hyphens with account or payment words.", .20),
        (f["risky_tld"], "risky_tld", "The domain ends in a TLD that is frequently abused.", .15),
        (f["long_domain_label"], "long_domain", "The domain name is unusually long.", .10),
        (f["url_length"] > 120, "long_url", "The URL is unusually long.", .10),
        (f["entropy"] > 4.8, "high_entropy", "The URL looks randomly generated (high entropy).", .10),
        (f["double_slash_in_path"], "double_slash", "The path contains '//', sometimes used in redirect tricks.", .10),
    ]
    return [{"flag": k, "text": t, "weight": w} for ok, k, t, w in rules if ok]

