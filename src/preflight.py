import hashlib
import re
from typing import Dict, List


REQUIRED_SECTIONS = [
    "goal",
    "readonly_steps",
    "exec_steps",
    "boundaries",
    "evidence",
]


def _heading_contains(line: str, keyword: str) -> bool:
    return bool(re.search(rf"^\s*#+.*\b{keyword}\b", line, re.IGNORECASE))


def check_sections(text: str) -> List[str]:
    """Return a list of required section names that are missing."""
    missing = []
    lines = text.splitlines()
    for sec in REQUIRED_SECTIONS:
        # map required name to possible heading keywords
        if sec == "readonly_steps":
            keywords = ["read-only", "readonly"]
        elif sec == "exec_steps":
            keywords = ["execution", "exec"]
        else:
            keywords = [sec]
        if not any(any(_heading_contains(l, kw) for kw in keywords) for l in lines):
            missing.append(sec)
    return missing


def _find_real_hostnames(text: str) -> List[str]:
    pattern = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")
    excluded_suffixes = (
        ".test",
        ".local",
        ".example",
        "example.com",
        "example.org",
        "example.net",
    )
    hosts = set()
    for m in pattern.finditer(text):
        h = m.group(0).lower()
        if any(h.endswith(s) for s in excluded_suffixes):
            continue
        hosts.add(m.group(0))
    return sorted(hosts)


def _find_prod_paths(text: str) -> List[str]:
    pattern = re.compile(
        r"/(?:home/[^/\s]+|etc|var|root)(?:/[^\s]*?)?(?=[\s\'\",;:)\]]|$)"
    )
    return sorted(set(m.group(0) for m in pattern.finditer(text)))


def _find_credential_vars(text: str) -> List[str]:
    pattern = re.compile(
        r"\b[A-Z][A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|API_KEY|PRIVATE_KEY)\b"
    )
    return sorted(set(m.group(0) for m in pattern.finditer(text)))


def _find_live_channels(text: str) -> List[str]:
    words = set(re.findall(r"\b(?:ssh|scp|rsync)\b", text, re.IGNORECASE))
    curl_urls = re.findall(r"\bcurl\s+(https?://\S+)", text, re.IGNORECASE)
    words.update(curl_urls)
    return sorted(words)


def scan_payload(text: str) -> Dict[str, List[str]]:
    """Return a dict mapping category name to sorted list of matches."""
    return {
        "real_hostname": _find_real_hostnames(text),
        "prod_path": _find_prod_paths(text),
        "credential_var": _find_credential_vars(text),
        "live_channel": _find_live_channels(text),
    }


def decide(missing_sections: List[str], hits: Dict[str, List[str]]) -> Dict:
    categories_hit = sorted(k for k, v in hits.items() if v)
    if missing_sections:
        verdict = "fail_sections"
        reason = "missing required sections"
    elif "real_hostname" in hits and hits["real_hostname"] and len(categories_hit) >= 3:
        verdict = "fail_split"
        reason = "payload too diverse, must split"
    else:
        verdict = "pass"
        reason = "all checks passed"
    return {
        "verdict": verdict,
        "categories_hit": categories_hit,
        "reason": reason,
    }


def pass_hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def evaluate(draft_text: str, payload_text: str = "") -> Dict:
    missing = check_sections(draft_text)
    hits = scan_payload(payload_text)
    decision = decide(missing, hits)
    result = {
        "verdict": decision["verdict"],
        "missing_sections": missing,
        "categories_hit": decision["categories_hit"],
        "hits": hits,
        "hash": pass_hash(draft_text) if decision["verdict"] == "pass" else None,
    }
    return result
