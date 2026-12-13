"""Contrapeso: precos de fim de mes (Yahoo) e indices (CDI e IPCA do Banco Central) para a rentabilidade da carteira."""
import json, time, urllib.request
from datetime import datetime, timedelta, timezone

H = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36", "Accept": "application/json"}
INICIO = time.time()
FALHA = [0]
HOJE = (datetime.now(timezone.utc) - timedelta(hours=3)).date()
MESES = []
y, m = HOJE.year - 3, HOJE.month
while (y, m) <= (HOJE.year, HOJE.month):
    MESES.append(f"{y}-{m:02d}")
    m += 1
    if m > 12:
        y, m = y + 1, 1


def pega(u, t=15):
    if FALHA[0] >= 10 or time.time() - INICIO > 900:
        return None
    try:
        with urllib.request.urlopen(urllib.request.Request(u, headers=H), timeout=t) as r:
            FALHA[0] = 0
            return json.loads(r.read().decode("utf-8"))
    except Exception as e:
        FALHA[0] += 1
        print("hist erro", e, u[:90], flush=True)
        return None


def mensal(sym):
    j = pega(f"https://query1.finance.yahoo.com/v8/finance/chart/{sym}?range=5y&interval=1mo")
    r = (((j or {}).get("chart") or {}).get("result") or [None])[0]
    if not r or not r.get("timestamp"):
        return None
    cl = (((r.get("indicators") or {}).get("quote") or [{}])[0]).get("close") or []
    tz = (r.get("meta") or {}).get("gmtoffset") or 0
    d = {}
    for ts, c in zip(r["timestamp"], cl):
        if c:
            d[datetime.fromtimestamp(ts + tz + 43200, timezone.utc).strftime("%Y-%m")] = round(c, 4)
    return [d.get(k) for k in MESES]


def sgs(cod):
    j = pega(f"https://api.bcb.gov.br/dados/serie/bcdata.sgs.{cod}/dados?formato=json&dataInicial=01/01/{HOJE.year - 4}", 30)
    if not isinstance(j, list):
        return None
    d = {}
    for x in j:
        dd, mm, aa = x["data"].split("/")
        d[f"{aa}-{mm}"] = float(x["valor"])
    return [d.get(k) for k in MESES]


def principal():
    br = list(json.load(open("base.json"))) + json.load(open("base_fii.json")) + json.load(open("base_etf_br.json"))
    us = list(json.load(open("base_eua.json"))) + json.load(open("base_etf_eua.json"))
    try:
        velho = json.load(open("hist.json"))
    except Exception:
        velho = {}
    b = {}
    for k, s in [("IBOV", "^BVSP"), ("SMLL", "SMAL11.SA"), ("IDIV", "DIVO11.SA"), ("SPX", "^GSPC"), ("IVVB11", "IVVB11.SA"), ("USD", "BRL=X")]:
        v = mensal(s)
        if v:
            b[k] = v
        time.sleep(0.3)
    for k, c in [("CDI", 4391), ("IPCA", 433)]:
        v = sgs(c)
        if v and any(x is not None for x in v):
            b[k] = v
    if "CDI" not in b:
        v = mensal("LFTS11.SA")
        if v and any(v):
            r = [None] + [(v[i] / v[i - 1] - 1) * 100 if v[i] and v[i - 1] else None for i in range(1, len(v))]
            b["CDI"] = [round(x, 4) if x is not None else None for x in r]
            b["CDIfonte"] = "LFTS11"
    if "IPCA" not in b:
        j = pega("https://apisidra.ibge.gov.br/values/t/1737/n1/all/v/63/p/last%2048?formato=json", 30)
        if isinstance(j, list) and len(j) > 1:
            d = {}
            for x in j[1:]:
                p = str(x.get("D3C", ""))
                try:
                    d[p[:4] + "-" + p[4:6]] = float(x.get("V"))
                except (TypeError, ValueError):
                    pass
            v = [d.get(k) for k in MESES]
            if any(x is not None for x in v):
                b["IPCA"] = v
    p = {}
    for k in ["BTC", "ETH", "SOL"]:
        v = mensal(k + "-BRL")
        if not (v and any(v)) and b.get("USD"):
            u = mensal(k + "-USD")
            if u:
                v = [round(a * c, 2) if a and c else None for a, c in zip(u, b["USD"])]
        print("cripto", k, "ok" if v and any(v) else "falhou", flush=True)
        if v and any(v):
            p[k] = v
        time.sleep(0.3)
    for t in br + us:
        v = mensal(t.replace(".", "-") + (".SA" if t in br else ""))
        if v and any(v):
            p[t] = v
        time.sleep(0.25)
    if len(p) < 0.3 * len(br + us) and velho.get("p"):
        print(f"hist: so {len(p)} lidos; mantive os anteriores")
        return
    json.dump({"ck": HOJE.isoformat(), "m": MESES, "b": b, "p": p}, open("hist.json", "w"), separators=(",", ":"))
    print(f"hist: {len(p)} de {len(br + us)} ativos, indices: {sorted(b)}")


if __name__ == "__main__":
    principal()
