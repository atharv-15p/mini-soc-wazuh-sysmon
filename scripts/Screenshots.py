"""Capture locally matched Wazuh alerts and the localhost dashboard in a fresh Edge profile."""
import re
import sys
import csv
from datetime import datetime, timedelta
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / ".lab/browser"))
from playwright.sync_api import sync_playwright

out = root / "evidence"
url = "https://127.0.0.1:8443"
config = (root / ".lab/wazuh-docker/single-node/lab.yml").read_text()
password = re.search(r"INDEXER_PASSWORD=([^\r\n]+)", config)[1].strip()
with sync_playwright() as p:
    browser = p.chromium.launch(channel="msedge", headless=True)
    page = browser.new_page(viewport={"width": 1560, "height": 900}, ignore_https_errors=True)
    for report in out.glob("1101??.html"):
        page.goto(report.as_uri())
        page.screenshot(path=report.with_suffix(".png"), full_page=True)
    page.goto(url, wait_until="domcontentloaded")
    page.locator('input[type=password]').wait_for(timeout=45000)
    if not page.url.startswith(url + "/"):
        raise RuntimeError("Unexpected login address")
    page.locator('input[type=text]').first.fill("admin")
    page.locator('input[type=password]').fill(password)
    page.locator('input[type=password]').press("Enter")
    page.wait_for_timeout(14000)
    with max(out.glob("sysmon-*.csv")).open(encoding="utf-8-sig") as f:
        stamp = datetime.fromisoformat(next(csv.DictReader(f))["UTC"][:19])
    start, end = [(stamp + timedelta(seconds=n)).isoformat()+"Z" for n in (-10,60)]
    page.goto(url + f"/app/discover#/?_g=(time:(from:'{start}',to:'{end}'))&_a=(columns:!(rule.id,rule.description,agent.name,data.win.eventdata.commandLine),index:'wazuh-alerts-*',query:(language:kuery,query:'rule.groups%20:%20mini_soc'))")
    page.wait_for_timeout(12000)
    page.screenshot(path=out / "dashboard.png")
    print(ascii(page.locator("body").inner_text()[:550]))
    browser.close()
