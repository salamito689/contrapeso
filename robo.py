"""Contrapeso: le os balancos publicos da CVM e atualiza dados.json. So usa a biblioteca padrao."""
import csv, io, json, re, sys, time, unicodedata, urllib.request, urllib.error, zipfile
from datetime import date, datetime, timedelta, timezone

URL = "https://dados.cvm.gov.br/dados/CIA_ABERTA/DOC/{k}/DADOS/{a}_cia_aberta_{y}.zip"
HOJE = (datetime.now(timezone.utc) - timedelta(hours=3)).date()
TOL_BASE, TOL_SALTO = 0.10, 0.60
csv.field_size_limit(10**8)

def norm(s):
    return unicodedata.normalize("NFD", s or "").encode("ascii", "ignore").decode().lower().strip()

def baixar(kind, year):
    u = URL.format(k=kind.upper(), a=kind.lower(), y=year)
    for i in range(4):
        try:
            rq = urllib.request.Request(u, headers={"User-Agent": "contrapeso-robo/1.0"})
            with urllib.request.urlopen(rq, timeout=180) as r:
                return zipfile.ZipFile(io.BytesIO(r.read()))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            print("erro", e.code, u)
        except Exception as e:
            print("erro", e, u)
        time.sleep(10 * (i + 1))
    print("AVISO: nao consegui baixar", u)
    return False

def linhas(z, trecho):
    for n in z.namelist():
        if trecho in n.lower():
            with z.open(n) as f:
                yield from csv.DictReader(io.TextIOWrapper(f, "latin-1", newline=""), delimiter=";", quoting=csv.QUOTE_NONE)
            return

def so(c):
    return re.sub(r"\D", "", c or "")

def num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0

def mapa_tickers(tickers):
    cod = {}
    for y in (HOJE.year, HOJE.year - 1, HOJE.year - 2):
        z = baixar("fca", y)
        if not z:
            continue
        for r in linhas(z, "valor_mobiliario"):
            t = (r.get("Codigo_Negociacao") or "").strip().upper()
            if re.fullmatch(r"[A-Z][A-Z0-9]{3}\d{1,2}", t):
                cod.setdefault(t, so(r.get("CNPJ_Companhia")))
    raiz = {}
    for t, c in cod.items():
        raiz.setdefault(t[:4], c)
    return {t: cod.get(t) or raiz.get(t[:4]) for t in tickers if cod.get(t) or raiz.get(t[:4])}

def ler_docs(z, kind, cnpjs):
    docs = {}
    for tipo in ("con", "ind"):
        for dem in ("dre", "bpp"):
            for r in linhas(z, f"{kind}_cia_aberta_{dem}_{tipo}_"):
                c = so(r["CNPJ_CIA"])
                if c not in cnpjs:
                    continue
                cd = r["CD_CONTA"].strip()
                if cd.count(".") > 2 or (dem == "bpp" and not cd.startswith("2.0")):
                    continue
                k = (c, r["DT_REFER"], tipo)
                v = int(num(r.get("VERSAO")) or 1)
                d = docs.get(k)
                if d is None or v > d["v"]:
                    d = docs[k] = {"v": v, "dre": {}, "bpp": {}}
                if v < d["v"]:
                    continue
                val = num(r["VL_CONTA"]) * (1000 if norm(r.get("ESCALA_MOEDA")).startswith("mil") else 1)
                ult = not norm(r["ORDEM_EXERC"]).startswith("pen")
                if dem == "dre":
                    p = (ult, r.get("DT_INI_EXERC") or "", r["DT_FIM_EXERC"])
                    d["dre"].setdefault(p, {})[cd] = (norm(r["DS_CONTA"]), val)
                elif ult:
                    d["bpp"][cd] = (norm(r["DS_CONTA"]), val)
    fcx = {}
    try:
        for tipo in ("con", "ind"):
            for r in linhas(z, f"{kind}_cia_aberta_dfc_mi_{tipo}_"):
                c = so(r["CNPJ_CIA"])
                if c not in cnpjs:
                    continue
                cd = r["CD_CONTA"].strip()
                if not cd.startswith("6.0"):
                    continue
                k = (c, r["DT_REFER"], tipo)
                v = int(num(r.get("VERSAO")) or 1)
                d = fcx.get(k)
                if d is None or v > d["v"]:
                    d = fcx[k] = {"v": v, "p": {}}
                if v < d["v"]:
                    continue
                val = num(r["VL_CONTA"]) * (1000 if norm(r.get("ESCALA_MOEDA")).startswith("mil") else 1)
                ult = not norm(r["ORDEM_EXERC"]).startswith("pen")
                p = d["p"].setdefault((ult, r.get("DT_INI_EXERC") or "", r["DT_FIM_EXERC"]), {"cfo": None, "capex": 0.0, "dep": 0.0, "div": 0.0})
                n = norm(r["DS_CONTA"])
                if cd == "6.01":
                    p["cfo"] = val
                elif cd.startswith("6.02.") and cd.count(".") == 2 and ("imobilizado" in n or "intangive" in n or "ativo de contrato" in n or "ativos de contrato" in n or "ativo contratual" in n or "ativos contratuais" in n or "concess" in n or "infraestrutura" in n) and val < 0 and "venda" not in n and "alienac" not in n:
                    p["capex"] += -val
                elif cd.startswith("6.01.01.") and cd.count(".") == 3 and ("deprecia" in n or "amortiza" in n or "exaust" in n) and "direito de uso" not in n and val > 0:
                    p["dep"] += val
                elif cd.startswith("6.03.") and cd.count(".") == 2 and ("dividend" in n or "juros sobre" in n or "jscp" in n or "jcp" in n) and val < 0:
                    p["div"] += -val
    except Exception as ex:
        print("DFC falhou", kind, ex)
        fcx = {}
    qt = {}
    for r in linhas(z, "composicao_capital"):
        c = so(r.get("CNPJ_CIA"))
        if c in cnpjs:
            q = num(r.get("QT_ACAO_TOTAL_CAP_INTEGR")) - num(r.get("QT_ACAO_TOTAL_TESOURO"))
            if q > 0:
                qt[(c, r["DT_REFER"])] = q
    out = {}
    for (c, dt, tipo), d in docs.items():
        if tipo == "ind" and (c, dt) in out:
            continue
        e = patrimonio(d["bpp"])
        if e is None or not d["dre"]:
            continue
        f = fcx.get((c, dt, tipo)) or fcx.get((c, dt, "ind" if tipo == "con" else "con"))
        out[(c, dt)] = {"dre": d["dre"], "pl": e, "qt": qt.get((c, dt)), "fc": f["p"] if f else {}}
    return out

def lucro(d):
    for cd, (n, v) in d.items():
        if cd.count(".") == 2 and "atribuido" in n and ("controlador" in n or "socios" in n) and "nao control" not in n and v:
            return v
    for cd in sorted(d, reverse=True):
        n, v = d[cd]
        if re.fullmatch(r"3\.\d\d", cd) and "lucro" in n and "periodo" in n and "antes" not in n:
            return v
    return None

def patrimonio(b):
    for cd, (n, v) in b.items():
        if re.fullmatch(r"patrimonio liquido( consolidado)?", n) and v:
            menos = sum(x for c2, (n2, x) in b.items() if c2.startswith(cd + ".") and c2.count(".") == cd.count(".") + 1 and "nao controlador" in n2)
            return v - menos
    return None

def caixa(doc, p):
    f = (doc.get("fc") or {}).get(p)
    if not f or f["cfo"] is None:
        return None
    return [f["cfo"], f["capex"], f["dep"], f["div"]]

def receita(d):
    return d.get("3.01", ("", 0.0))[1] or None

def dias(a, b):
    return (date.fromisoformat(b) - date.fromisoformat(a)).days

def periodos(doc, dt):
    """acumulado atual, acumulado anterior, trimestre atual, trimestre anterior"""
    u = [p for p in doc["dre"] if p[0] and p[1] and p[2] == dt]
    a = [p for p in doc["dre"] if not p[0] and p[1]]
    if not u:
        return None
    ac, tr = min(u, key=lambda p: p[1]), max(u, key=lambda p: p[1])
    def par(p):
        l = [q for q in a if abs(dias(q[1], q[2]) - dias(p[1], p[2])) <= 5 and 350 <= dias(q[2], p[2]) <= 380]
        return l[0] if l else None
    return ac, par(ac), tr, par(tr)

def principal():
    base = json.load(open("base.json"))
    try:
        velho = json.load(open("dados.json"))
    except Exception:
        velho = {}
    tic = mapa_tickers(list(base))
    if len(tic) < 0.5 * len(base):
        sys.exit("ERRO: poucos codigos encontrados na CVM; nada foi alterado")
    cnpjs = set(tic.values())
    hist = velho.get("hist", {})
    fch = velho.get("fch", {})
    anos = range(HOJE.year - 2, HOJE.year + 1) if hist and fch else range(HOJE.year - 10, HOJE.year + 1) if not hist else range(HOJE.year - 6, HOJE.year + 1)
    anual, ultimo, sem = {}, {}, 0
    for y in anos:
        z = baixar("dfp", y)
        if not z:
            sem += z is False
            continue
        for (c, dt), doc in ler_docs(z, "dfp", cnpjs).items():
            p = [q for q in doc["dre"] if q[0] and q[2] == dt]
            if not p:
                continue
            p = min(p, key=lambda q: q[1])
            x = {"lucro": lucro(doc["dre"][p]), "rec": receita(doc["dre"][p]), "fc": caixa(doc, p)}
            anual.setdefault(c, {})[dt] = x
            if x["fc"]:
                fch.setdefault(c, {})[dt[:4]] = [round(v / 1e6, 1) for v in x["fc"]] + [round(doc["pl"] / 1e6, 1) if doc["pl"] else None]
            if x["lucro"] is not None:
                hist.setdefault(c, {})[dt[:4]] = [round(x["lucro"] / 1e6, 2), round((x["rec"] or 0) / 1e6, 1)]
                if dt > ultimo.get(c, {}).get("ref", ""):
                    ultimo[c] = {"ref": dt, "ni": x["lucro"], "pl": doc["pl"], "qt": doc["qt"], "q": None}
    n_itr = 0
    for y in (HOJE.year - 1, HOJE.year):
        z = baixar("itr", y)
        if not z:
            sem += z is False
            continue
        for (c, dt), doc in ler_docs(z, "itr", cnpjs).items():
            n_itr += 1
            if dt <= ultimo.get(c, {}).get("ref", ""):
                continue
            ps = periodos(doc, dt)
            if not ps or not ps[1]:
                continue
            ac, ant, tr, tra = ps
            fim = (date.fromisoformat(ac[1]) - timedelta(days=1)).isoformat()
            an = anual.get(c, {}).get(fim)
            la, lb = lucro(doc["dre"][ac]), lucro(doc["dre"][ant])
            if not an or None in (an["lucro"], la, lb):
                continue
            q = None
            if tra:
                q = [tr[1], lucro(doc["dre"][tr]), lucro(doc["dre"][tra]), receita(doc["dre"][tr]), receita(doc["dre"][tra])]
                q = [q[0]] + [None if v is None else round(v / 1e6, 1) for v in q[1:]]
            fq = None
            fa, fb = caixa(doc, (True,) + ac[1:]), caixa(doc, (False,) + ant[1:])
            if an.get("fc") and fa and fb:
                fq = [dt] + [round((an["fc"][i] + fa[i] - fb[i]) / 1e6, 1) for i in range(3)]
            ultimo[c] = {"ref": dt, "ni": an["lucro"] + la - lb, "pl": doc["pl"], "qt": doc["qt"], "q": q, "fq": fq}
    if sem or not n_itr:
        print("ERRO: a CVM nao respondeu por completo; balancos mantidos")
        return
    cal, sai, avisos = velho.get("cal", {}), {}, []
    for t, c in sorted(tic.items()):
        u, (l0, v0) = ultimo.get(c), base[t]
        if not u or not v0 or not u["pl"] or u["pl"] * v0 <= 0:
            continue
        if t not in cal:
            cal[t] = {"pl": u["pl"], "qt": u["qt"], "ref": u["ref"]}
        k = cal[t]
        acoes = k["pl"] / v0
        seg = False
        if u["qt"] and k["qt"] and u["ref"] > k["ref"]:
            r = u["qt"] / k["qt"]
            if 900 < r < 1100 or 0.0009 < r < 0.0011:
                r = 1
            if r > 3 or r < 0.33:
                seg = True
            else:
                acoes *= r
        l, v = u["ni"] / acoes, u["pl"] / acoes
        novo = u["ref"] > k["ref"]
        x = {"l": round(l, 4), "v": round(v, 4), "r": round(u["ni"] / u["pl"], 4), "ref": u["ref"], "n": int(novo)}
        if novo:
            ant = velho.get("t", {}).get(t, {})
            la = ant.get("l", l0) if ant.get("ok") else l0
            if not k.get("ok"):
                seg = True
            elif abs(l - la) / max(abs(la), 0.05 * v0) > TOL_SALTO and ant.get("ref") != u["ref"]:
                seg = True
            elif ant.get("ref") == u["ref"] and ant.get("s"):
                seg = True
            x["ok"] = int(bool(k.get("ok")))
            x["s"] = int(seg)
            if seg:
                avisos.append(f"{t}: balanco {u['ref']} segurado, lucro por acao {la:.2f} -> {l:.2f}")
        else:
            k["ok"] = int(abs(l - l0) <= max(TOL_BASE * abs(l0), 0.01 * abs(v0)))
            x["ok"] = k["ok"]
            if not k["ok"]:
                avisos.append(f"{t}: CVM {l:.2f} x site {l0:.2f} ({u['ref']})")
        sai[t] = x
    emp = {}
    for c in cnpjs:
        h = hist.get(c, {})
        ys = [str(y) for y in range(max(map(int, h)) - 9, max(map(int, h)) + 1)] if h else []
        e = {"a": int(ys[0]) if ys else None, "h": [h.get(y, [None])[0] for y in ys]}
        rec = [h[y][1] for y in ys if y in h and h[y][1]]
        g = sorted(b / a - 1 for a, b in zip(rec[-6:], rec[-5:]) if a > 0 and b > 0)
        e["g"] = round(g[len(g) // 2], 4) if len(g) >= 3 else None
        e["q"] = ultimo.get(c, {}).get("q")
        e["ni"] = round(ultimo[c]["ni"] / 1e6, 2) if c in ultimo else None
        fh = fch.get(c, {})
        e["fc"] = [[int(y)] + fh[y] for y in sorted(fh)[-6:]] if fh else None
        e["fq"] = ultimo.get(c, {}).get("fq")
        emp[c] = e
    sem_dado = sorted(set(base) - set(sai))
    res = {"checagem": HOJE.isoformat(), "t": {t: dict(x, c=tic[t]) for t, x in sai.items()}, "c": emp, "cal": cal, "hist": hist, "fch": fch, "sem": sem_dado, "avisos": avisos}
    try:
        import robo_eua
        res["us"] = robo_eua.ler(velho.get("us"))
    except Exception as e:
        print("EUA: falhou,", e)
        res["us"] = velho.get("us")
    res["b3"] = velho.get("b3")
    json.dump(res, open("dados.json", "w"), ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    print(f"{len(sai)} acoes lidas, {sum(x['ok'] for x in sai.values())} conferem, {sum(x['n'] for x in sai.values())} com balanco novo, {len(sem_dado)} sem dado")
    print("SEM DADO:", " ".join(sem_dado))
    print("\n".join(avisos))

if __name__ == "__main__":
    principal()
