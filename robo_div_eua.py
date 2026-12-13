"""Contrapeso: dividendos das acoes e ETFs dos EUA (Nasdaq; Yahoo para ETFs)."""
import json, time, urllib.request
from datetime import date, datetime, timedelta, timezone

HOJE = (datetime.now(timezone.utc) - timedelta(hours=3)).date()
INI = HOJE - timedelta(days=760)
H = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36", "Accept": "application/json, text/plain, */*", "Accept-Language": "en-US,en;q=0.9"}


FALHA = {"nasdaq": 0, "yahoo": 0}
INICIO = time.time()


def pega(u):
    k = "nasdaq" if "nasdaq" in u else "yahoo"
    if FALHA[k] >= 8 or time.time() - INICIO > 600:
        return None
    try:
        with urllib.request.urlopen(urllib.request.Request(u, headers=H), timeout=10) as r:
            FALHA[k] = 0
            return json.loads(r.read().decode("utf-8"))
    except Exception as e:
        FALHA[k] += 1
        print("EUA div erro", e, u[:90], flush=True)
        return None


def dus(s):
    try:
        m, d, a = s.split("/")
        return date(int(a), int(m), int(d))
    except Exception:
        return None


def nasdaq(t, cls):
    j = pega(f"https://api.nasdaq.com/api/quote/{t}/dividends?assetclass={cls}")
    rows = (((j or {}).get("data") or {}).get("dividends") or {}).get("rows") or []
    out = []
    for r in rows:
        ex, pg = dus(r.get("exOrEffDate", "")), dus(r.get("paymentDate", ""))
        try:
            v = float(str(r.get("amount", "")).replace("$", "").replace(",", ""))
        except ValueError:
            continue
        if ex and ex >= INI and v > 0 and (r.get("type") or "Cash").lower().startswith("cash"):
            out.append(["D", round(v, 6), ex.isoformat(), pg.isoformat() if pg else ""])
    return out


def yahoo(t):
    j = pega(f"https://query1.finance.yahoo.com/v8/finance/chart/{t}?range=3y&interval=1mo&events=div")
    d = ((((j or {}).get("chart") or {}).get("result") or [{}])[0].get("events") or {}).get("dividends") or {}
    out = []
    for x in d.values():
        ex = datetime.fromtimestamp(x["date"], timezone.utc).date()
        if ex >= INI and x.get("amount", 0) > 0:
            out.append(["D", round(x["amount"], 6), ex.isoformat(), ""])
    return out


def principal():
    acoes = list(json.load(open("base_eua.json")))
    etfs = json.load(open("base_etf_eua.json"))
    u = {}
    for t in acoes + etfs:
        l = nasdaq(t, "etf" if t in etfs else "stocks")
        if not l and t in etfs:
            l = nasdaq(t, "stocks")
        if not l:
            l = yahoo(t)
        if l:
            u[t] = sorted({x[2] + str(x[1]): x for x in l}.values(), key=lambda y: y[2])
        time.sleep(0.3)
    try:
        pv = json.load(open("proventos.json"))
    except Exception:
        pv = {"ck": HOJE.isoformat(), "p": {}}
    if len(u) < 0.3 * len(acoes + etfs) and pv.get("u"):
        print(f"EUA div: so {len(u)} lidos; mantive os anteriores")
        return
    pv["u"] = u
    pv["uck"] = HOJE.isoformat()
    json.dump(pv, open("proventos.json", "w"), ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    print(f"EUA div: {len(u)} de {len(acoes + etfs)} com dividendos")


if __name__ == "__main__":
    principal()
