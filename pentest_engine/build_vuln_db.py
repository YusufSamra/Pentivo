#!/usr/bin/env python3
"""
Build Pentivo's offline vulnerability set from the CISA KEV catalog
(Known Exploited Vulnerabilities — the CVEs that are actually being exploited
in the wild). Run this ONCE on a machine with internet; it writes
pentest_engine/vuln_db_generated.json, which vuln_db.py loads automatically.

Re-run it any time to refresh (CISA updates the catalog regularly).

    python build_vuln_db.py

This is the "big, real, maintainable" layer on top of the curated VULN_DB.
Matching is by product name (substring of the nmap product/service), so only
server-relevant entries actually fire during a scan.
"""
import json
import os
import sys

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pentest_engine", "vuln_db_generated.json")


def main():
    try:
        import requests
    except ImportError:
        sys.exit("requests not installed — run: pip install requests")

    print(f"Downloading CISA KEV catalog…\n  {KEV_URL}")
    try:
        r = requests.get(KEV_URL, timeout=60)
        r.raise_for_status()
        data = r.json()
    except Exception as e:
        sys.exit(f"Download failed: {type(e).__name__}: {e}\n"
                 f"Check your internet connection, or download the JSON manually and point OUT at it.")

    vulns = data.get("vulnerabilities", [])
    db = {}
    for v in vulns:
        product = (v.get("product") or "").strip().lower()
        if not product:
            continue
        entry = {
            "cve_id": v.get("cveID"),
            "cvss_score": None,                       # KEV doesn't carry CVSS
            "severity": "HIGH",                       # KEV = actively exploited
            "description": v.get("shortDescription") or v.get("vulnerabilityName") or "",
            "source": "cisa-kev",
        }
        if entry["cve_id"]:
            db.setdefault(product, []).append(entry)

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(db, f, ensure_ascii=False, indent=1)

    print(f"\nDone. {len(vulns)} KEV records -> {len(db)} products, "
          f"{sum(len(x) for x in db.values())} CVEs.")
    print(f"Written: {OUT}")
    print("vuln_db.py will load it automatically on the next backend start.")


if __name__ == "__main__":
    main()