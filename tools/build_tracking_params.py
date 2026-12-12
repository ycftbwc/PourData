#!/usr/bin/env python3
"""Build compact tracking_params.json from ClearURLs, AdGuard TrackParam, and uBO privacy."""

import json
import os
import re
import urllib.request
from datetime import datetime, timezone

CLEARURLS_URL = "https://rules2.clearurls.xyz/data.minify.json"
ADGUARD_URL = "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_17_TrackParam/filter.txt"
UBO_PRIVACY_URL = "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/privacy.txt"

OUTPUT_PATH = os.path.join("app", "src", "main", "assets", "rules", "tracking_params.json")

UNSUPPORTED_MODIFIERS = (
    "app=",
    "redirect=",
    "redirect-rule=",
    "csp=",
    "replace=",
    "header=",
    "permissions=",
    "denyallow=",
    "webrtc",
    "popunder",
    "popup",
)


def fetch_text(url: str) -> str:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "PourData-RuleBuilder/1.0"}
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read().decode("utf-8", errors="replace")


def is_simple_exact_param(pattern: str) -> bool:
    return bool(re.fullmatch(r"[a-zA-Z0-9_.\-]+", pattern))


def add_global_param(param: str, global_exact: set, global_regex: set) -> None:
    if not param:
        return
    if param.startswith("/") and param.endswith("/") and len(param) > 2:
        regex = param[1:-1]
        global_regex.add(regex)
    elif is_simple_exact_param(param):
        global_exact.add(param.lower())
    else:
        global_regex.add(param)


def parse_clearurls(raw_json: str, global_exact: set, global_regex: set, providers_out: list) -> None:
    data = json.loads(raw_json)
    providers = data.get("providers", {})
    for name, pdata in providers.items():
        url_pattern = pdata.get("urlPattern", "")
        rules = pdata.get("rules", []) or []
        exceptions = pdata.get("exceptions", []) or []
        # Skip redirections-only providers if they have no rules
        if not rules:
            continue

        if name == "globalRules" or url_pattern in (".*", "^https?://.*"):
            for r in rules:
                add_global_param(r, global_exact, global_regex)
            continue

        if not url_pattern:
            continue

        providers_out.append({
            "name": name,
            "urlPattern": url_pattern,
            "rules": sorted(set(rules)),
            "exceptions": sorted(set(exceptions)),
        })


def parse_removeparam_filters(
    raw_text: str,
    source_prefix: str,
    global_exact: set,
    global_regex: set,
    domain_providers: dict,
) -> None:
    for line in raw_text.splitlines():
        line = line.strip()
        if not line or line.startswith("!") or line.startswith("#") or line.startswith("["):
            continue
        if line.startswith("@@"):
            continue
        if "$removeparam=" not in line and ",removeparam=" not in line:
            continue

        if "$" not in line:
            continue

        url_part, mod_part = line.split("$", 1)
        # Skip complex URL patterns that aren't simple global or wildcard
        if url_part and url_part not in ("*", "||*", "http://", "https://"):
            # If it's a domain-anchored rule like ||example.com^$removeparam=...
            m_dom = re.match(r"^\|\|([a-zA-Z0-9.\-]+)\^?$", url_part)
            if not m_dom:
                continue
            anchored_domain = m_dom.group(1)
        else:
            anchored_domain = None

        mods = [m.strip() for m in mod_part.split(",") if m.strip()]
        if any(any(m.startswith(u) or m == u for u in UNSUPPORTED_MODIFIERS) for m in mods):
            continue

        removeparam_val = None
        domains_pos = []
        domains_neg = []

        for m in mods:
            if m.startswith("removeparam="):
                removeparam_val = m[len("removeparam="):]
            elif m.startswith("domain="):
                dom_list = m[len("domain="):].split("|")
                for d in dom_list:
                    d = d.strip()
                    if not d:
                        continue
                    if d.startswith("~"):
                        domains_neg.append(d[1:])
                    else:
                        domains_pos.append(d)

        if not removeparam_val:
            continue

        if anchored_domain:
            domains_pos.append(anchored_domain)

        # Convert removeparam_val to rule string
        if removeparam_val.startswith("/") and removeparam_val.endswith("/") and len(removeparam_val) > 2:
            rule_str = removeparam_val[1:-1]
            is_regex = True
        else:
            rule_str = removeparam_val
            is_regex = not is_simple_exact_param(rule_str)

        if not domains_pos and not domains_neg:
            if is_regex:
                global_regex.add(rule_str)
            else:
                global_exact.add(rule_str.lower())
        elif domains_pos:
            key = tuple(sorted(set(domains_pos)))
            entry = domain_providers.setdefault(key, {
                "name": f"{source_prefix}:{','.join(key[:3])}",
                "domains": key,
                "rules": set(),
                "exceptions": set(),
            })
            entry["rules"].add(rule_str if is_regex else f"^{re.escape(rule_str)}$")
            for neg in domains_neg:
                entry["exceptions"].add(rf"^https?://([^/]+\.)?{re.escape(neg)}(/|$)")


def main() -> None:
    global_exact = {
        "utm_source",
        "utm_medium",
        "utm_campaign",
        "utm_term",
        "utm_content",
        "fbclid",
        "gclid",
        "dclid",
        "gbraid",
        "wbraid",
        "msclkid",
        "mc_eid",
        "mc_cid",
        "igshid",
        "twclid",
        "si",
        "yclid",
        "oly_anon_id",
        "oly_enc_id",
        "_hsenc",
        "_hsmi",
        "mkt_tok",
        "vero_id",
        "ref_src",
        "ref_url",
        "s_cid",
        "spm",
        "_openstat",
        "irclickid",
    }
    global_regex = {"^utm_.*"}
    providers_out = []
    domain_providers = {}
    sources = []

    print("Fetching ClearURLs...")
    clearurls_raw = fetch_text(CLEARURLS_URL)
    parse_clearurls(clearurls_raw, global_exact, global_regex, providers_out)
    sources.append("clearurls")

    print("Fetching AdGuard TrackParam...")
    adguard_raw = fetch_text(ADGUARD_URL)
    parse_removeparam_filters(adguard_raw, "adguard", global_exact, global_regex, domain_providers)
    sources.append("adguard_trackparam")

    try:
        print("Fetching uBO privacy...")
        ubo_raw = fetch_text(UBO_PRIVACY_URL)
        parse_removeparam_filters(ubo_raw, "ubo", global_exact, global_regex, domain_providers)
        sources.append("ubo_privacy")
    except Exception as e:
        print(f"Warning: failed to fetch uBO privacy ({e}), continuing without it.")

    for key, entry in domain_providers.items():
        dom_regex = "|".join(re.escape(d) for d in entry["domains"])
        url_pattern = rf"^https?://([^/]+\.)?({dom_regex})(/|$)"
        providers_out.append({
            "name": entry["name"],
            "urlPattern": url_pattern,
            "rules": sorted(entry["rules"]),
            "exceptions": sorted(entry["exceptions"]),
        })

    providers_out.sort(key=lambda p: p["name"])

    output = {
        "version": 1,
        "generatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sources": sources,
        "globalExact": sorted(global_exact),
        "globalRegex": sorted(global_regex),
        "providers": providers_out,
    }

    os.makedirs(os.path.dirname(OUTPUT_PATH), exist_ok=True)
    with open(OUTPUT_PATH, "w", encoding="utf-8") as f:
        json.dump(output, f, separators=(",", ":"), ensure_ascii=False)

    size_kb = os.path.getsize(OUTPUT_PATH) / 1024.0
    print(
        f"Wrote {OUTPUT_PATH}: {size_kb:.1f} KB | "
        f"globalExact={len(output['globalExact'])}, "
        f"globalRegex={len(output['globalRegex'])}, "
        f"providers={len(output['providers'])}"
    )


if __name__ == "__main__":
    main()
