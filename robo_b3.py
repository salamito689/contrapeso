"""Contrapeso: le na B3 os proventos de cada acao e fundo, e o ultimo preco de quem falta no Google."""
import base64, json, sys, time, urllib.request
from datetime import date, datetime, timedelta, timezone

HOJE = (datetime.now(timezone.utc) - timedelta(hours=3)).date()
H = {"User-Agent": "Mozilla/5.0 (Contrapeso; estudo pessoal)", "Accept": "application/json"}
URL = "https://sistemaswebb3-listados.b3.com.br/"
SUF = {"3": "ACNOR", "4": "ACNPR", "5": "ACNPA", "6": "ACNPB", "7": "ACNPC", "8": "ACNPD"}
TIPO = {"DIVIDENDO": "D", "JRS CAP PROPRIO": "J", "RENDIMENTO": "R"}


def pega(u):
    for i in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(u, headers=H), timeout=20) as r:
                j = json.loads(r.read().decode("utf-8"))
                while isinstance(j, str) and j[:1] in "[{":
                    j = json.loads(j)
                return j
        except Exception as e:
            erro = e
            time.sleep(2 * (i + 1))
    print("B3 erro", erro, u[:120])
    return None


def b64(o):
    return base64.b64encode(json.dumps(o, separators=(",", ":")).encode()).decode()


def dia(s):
    try:
        d, m, a = (s or "").strip().split("/")
        x = date(int(a), int(m), int(d))
        return x if x.year < 9000 else None
    except Exception:
        return None


def num(s):
    try:
        return float(str(s).replace(".", "").replace(",", "."))
    except Exception:
        return 0.0


def casa(t, isin):
    s, p = t[4:], (isin or "")[6:]
    if s in SUF:
        return p.startswith(SUF[s])
    if s == "11":
        return p.startswith(("CDAM", "CTF", "UNT"))
    return False


def proventos(lista):
    vistos, out = set(), []
    for x in lista or []:
        k = TIPO.get((x.get("label") or "").strip().upper())
        c, v = dia(x.get("lastDatePrior")), num(x.get("rate"))
        if not k or not c or v <= 0:
            continue
        chave = (x.get("isinCode"), c, round(v, 8), x.get("paymentDate"))
        if chave in vistos:
            continue
        vistos.add(chave)
        out.append({"isin": x.get("isinCode") or "", "k": k, "v": v, "c": c, "p": dia(x.get("paymentDate"))})
    return out


def principal():
    try:
        velho = json.load(open("dados.json"))
    except Exception:
        velho = {}
    vb = velho.get("b3") or {}
    acoes = list(json.load(open("base.json")))
    fiis = json.load(open("base_fii.json"))
    todos = acoes + fiis
    raizes, dv, ag, ok, tr = {}, {}, [], 0, []
    for t in acoes:
        raizes.setdefault(t[:4], []).append(t)
    lidos = {}
    for r, ts in raizes.items():
        j = pega(URL + "listedCompaniesProxy/CompanyCall/GetListedSupplementCompany/" + b64({"issuingCompany": r, "language": "pt-br"}))
        if isinstance(j, list) and j:
            lidos[r] = proventos(j[0].get("cashDividends"))
        time.sleep(0.15)
    for t in fiis:
        j = pega(URL + "fundsProxy/fundsCall/GetListedSupplementFunds/" + b64({"cnpj": "0", "identifierFund": t[:4], "typeFund": 7}))
        if isinstance(j, dict) and "cashDividends" in j:
            lidos[t[:4] + "#F"] = proventos(j.get("cashDividends"))
        time.sleep(0.15)
    for t in todos:
        l = lidos.get(t[:4] + "#F") if t in fiis else lidos.get(t[:4])
        if l is None:
            if t in (vb.get("dv") or {}):
                dv[t] = vb["dv"][t]
            continue
        ok += 1
        meus = [x for x in l if casa(t, x["isin"])]
        if not meus and t.endswith("11") and t not in fiis and not any(casa(t, x["isin"]) for x in l):
            continue
        if len(l) >= 10 and min(x["c"] for x in l) > HOJE - timedelta(days=365):
            tr.append(t)
        else:
            dv[t] = round(sum(x["v"] for x in meus if HOJE - timedelta(days=365) < x["c"] <= HOJE), 6)
        for x in meus:
            if x["c"] >= HOJE - timedelta(days=40) and (x["p"] is None or x["p"] >= HOJE):
                ag.append([t, x["k"], round(x["v"], 8), x["c"].isoformat(), x["p"].isoformat() if x["p"] else ""])
    if ok >= 0.5 * len(todos):
        ini = HOJE - timedelta(days=760)
        hist = {}
        for t in todos:
            l = lidos.get(t[:4] + "#F") if t in fiis else lidos.get(t[:4])
            if not l:
                continue
            meus = [x for x in l if casa(t, x["isin"]) and x["c"] >= ini]
            if meus:
                hist[t] = sorted([[x["k"], round(x["v"], 8), x["c"].isoformat(), x["p"].isoformat() if x["p"] else ""] for x in meus], key=lambda y: y[2])
        try:
            pv = json.load(open("proventos.json"))
        except Exception:
            pv = {}
        pv.update({"ck": HOJE.isoformat(), "p": hist})
        json.dump(pv, open("proventos.json", "w"), ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        print(f"B3: historico de proventos de {len(hist)} ativos salvo")
    if ok < 0.5 * len(todos):
        print(f"B3: so {ok} de {len(todos)} responderam; uso a ultima lista salva")
        dv, ag = vb.get("dv") or dv, vb.get("ag") or ag
        try:
            sd = json.load(open("b3_seed.json"))
            iso = lambda x: f"{x[:4]}-{x[4:6]}-{x[6:]}" if x else ""
            if not vb.get("dv") or sd.get("ck", "") >= vb.get("ck", ""):
                dv = sd["dv"]
                ag = [[t, k, v, iso(c), iso(p)] for t, k, v, c, p in sd["ag"]]
                print("B3: usei a lista lida pelo navegador")
        except Exception as e:
            print("B3: sem lista do navegador", e)
    ag = [x for x in ag if not x[4] or x[4] >= HOJE.isoformat()]
    px, nt, nd = dict(vb.get("px") or {}), dict(vb.get("nt") or {}), dict(vb.get("nd") or {})
    ref = pega("https://cotacao.b3.com.br/mds/api/v1/DailyFluctuationHistory/PETR4")
    dref = (ref or {}).get("TradgFlr", {}).get("date")
    if dref and (ref.get("TradgFlr", {}).get("scty", {}).get("lstQtn")):
        for t in todos + ["RAIZ55", "PCIP11"]:
            j = pega("https://cotacao.b3.com.br/mds/api/v1/DailyFluctuationHistory/" + t)
            q = ((j or {}).get("TradgFlr") or {}).get("scty", {}).get("lstQtn") or []
            if q:
                px[t] = [q[-1].get("closPric"), dref]
                nt[t] = 0
            elif j is not None and px.get(t, [0, ""])[1] != dref and nd.get(t) != dref:
                nt[t] = nt.get(t, 0) + 1
                nd[t] = dref
            time.sleep(0.1)
    else:
        print("B3: pregao sem negocios agora; precos mantidos")
    ag.sort(key=lambda x: (x[3], x[0]))
    velho["b3"] = {"ck": HOJE.isoformat(), "dv": dv, "tr": tr, "ag": ag, "px": px, "nt": {k: v for k, v in nt.items() if v}, "nd": {k: v for k, v in nd.items() if nt.get(k)}}
    json.dump(velho, open("dados.json", "w"), ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    print(f"B3: {ok} ativos lidos, {len(dv)} com proventos de 12 meses, {len(ag)} proventos a receber, {len(px)} precos, sem negocio: {sorted(k for k, v in nt.items() if v >= 3)}")


if __name__ == "__main__":
    principal()
