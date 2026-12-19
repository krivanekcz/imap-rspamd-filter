"""Download the free DB-IP country database (CC BY 4.0, https://db-ip.com).

Run at image build time. DB-IP publishes one file per month; early in a month
the new one may not be out yet, so fall back to the previous month.
"""
import datetime
import gzip
import shutil
import sys
import urllib.request

DEST = sys.argv[1] if len(sys.argv) > 1 else "/app/geoip/dbip-country-lite.mmdb"
today = datetime.date.today()
prev = (today.replace(day=1) - datetime.timedelta(days=1))
for d in (today, prev):
    url = f"https://download.db-ip.com/free/dbip-country-lite-{d:%Y-%m}.mmdb.gz"
    try:
        # DB-IP refuses Python's default user-agent.
        req = urllib.request.Request(url, headers={"User-Agent": "mail-filter-dashboard/1.0"})
        with urllib.request.urlopen(req, timeout=60) as resp, open(DEST, "wb") as out:
            shutil.copyfileobj(gzip.GzipFile(fileobj=resp), out)
        print(f"GeoIP: {url}")
        break
    except Exception as exc:  # noqa: BLE001 - try the next month
        print(f"GeoIP: {url} failed: {exc}")
else:
    print("GeoIP: no database downloaded; flags will be missing")
