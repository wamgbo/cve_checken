from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
import os
import requests

SEEN_FILE = Path("data/seen_cves.json")
LATEST_FILE = Path("data/latest_cves.json")


def load_seen_ids() -> set[str]:
    if not SEEN_FILE.exists():
        return set()
    data = json.loads(SEEN_FILE.read_text(encoding="utf-8"))
    return set(data) if isinstance(data, list) else set()


def save_seen_ids(seen_ids: set[str]) -> None:
    SEEN_FILE.parent.mkdir(parents=True, exist_ok=True)
    # 保留最近 2000 筆避免檔案無限膨脹
    sorted_ids = sorted(seen_ids)[-2000:]
    SEEN_FILE.write_text(json.dumps(sorted_ids, ensure_ascii=False, indent=2), encoding="utf-8")


def fetch_nvd_cves(days: int = 2, max_items: int = 20, api_key: str | None = None) -> list[dict]:
    now_utc = datetime.now(timezone.utc)
    start_utc = now_utc - timedelta(days=days)

    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    params = {
        "pubStartDate": start_utc.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "pubEndDate": now_utc.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "resultsPerPage": max_items,
    }
    headers = {"apiKey": api_key} if api_key else {}

    def get(start_index: int) -> dict:
        resp = requests.get(url, params={**params, "startIndex": start_index}, headers=headers, timeout=30)
        resp.raise_for_status()
        return resp.json()

    # NVD 由舊到新排序，第一頁是最舊的；超過一頁時改抓最後 max_items 筆
    raw = get(0)
    total = raw.get("totalResults", 0)
    if total > max_items:
        raw = get(total - max_items)

    items = []
    for entry in raw.get("vulnerabilities", []):
        cve = entry.get("cve", {})
        cve_id = cve.get("id", "N/A")
        published = cve.get("published", "N/A")

        descriptions = cve.get("descriptions", [])
        en_desc = next((d["value"] for d in descriptions if d.get("lang") == "en"), "No description available.")

        severity_info = "N/A"
        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            m_list = metrics.get(key)
            if m_list:
                cvss_data = m_list[0].get("cvssData", {})
                score = cvss_data.get("baseScore", "N/A")
                sev = m_list[0].get("baseSeverity") or cvss_data.get("baseSeverity") or "N/A"
                severity_info = f"{sev} ({score})"
                break

        items.append({
            "id": cve_id,
            "published": published,
            "severity": severity_info,
            "description": en_desc.strip(),
        })
    return items


def build_discord_payloads(cves: list[dict]) -> list[dict]:
    # Discord 一則訊息最多 10 個 embed，且所有 embed 文字加總 ≤ 6000 字，描述截短，全文點標題看 NVD
    embeds = [{
        "title": c["id"],
        "url": f"https://nvd.nist.gov/vuln/detail/{c['id']}",
        "description": c["description"][:400],
        "fields": [
            {"name": "Severity", "value": c["severity"], "inline": True},
            {"name": "Published", "value": c["published"], "inline": True},
        ],
    } for c in cves]
    return [{"embeds": embeds[i:i + 10]} for i in range(0, len(embeds), 10)]


def notify_discord(cves: list[dict], webhook_url: str) -> None:
    for payload in build_discord_payloads(cves):
        try:
            requests.post(webhook_url, json=payload, timeout=30).raise_for_status()
        except requests.RequestException as e:
            # 通知失敗不擋資料更新，只留紀錄
            print(f"Discord notify failed: {e}")
            return


def main() -> None:
    api_key = os.getenv("NVD_API_KEY")
    seen_ids = load_seen_ids()
    fetched = fetch_nvd_cves(days=2, max_items=20, api_key=api_key)

    new_cves = [c for c in fetched if c["id"] not in seen_ids]

    LATEST_FILE.parent.mkdir(parents=True, exist_ok=True)
    LATEST_FILE.write_text(
        json.dumps({
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "count": len(new_cves),
            "cves": new_cves,
        }, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    if new_cves:
        for c in new_cves:
            seen_ids.add(c["id"])
        save_seen_ids(seen_ids)
        print(f"Found {len(new_cves)} new CVEs.")
        webhook_url = os.getenv("DISCORD_WEBHOOK_URL")
        if webhook_url:
            notify_discord(new_cves, webhook_url)
    else:
        print("No new CVEs found.")


if __name__ == "__main__":
    main()