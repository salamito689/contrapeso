"""Contrapeso: le na SEC (dados publicos dos EUA) os numeros das empresas de base_eua.json."""
import gzip, json, time, urllib.request, urllib.error
from datetime import date, timedelta
import os
UA = {"User-Agent": os.environ.get("SEC_UA") or "Contrapeso estudo pessoal salamito689@users.noreply.github.com", "Accept-Encoding": "gzip", "Host": None}
UA = {k: v for k, v in UA.items() if v}
NI = ["NetIncomeLossAvailableToCommonStockholdersBasic", "NetIncomeLoss", "ProfitLoss"]
EQ = ["StockholdersEquity", "StockholdersEquityIncludingPortionAttributableToNoncontrollingInterest"]
DV = ["PaymentsOfDividendsCommonStock", "PaymentsOfDividends", "PaymentsOfOrdinaryDividends", "DividendsCommonStockCash"]
OCF = ["NetCashProvidedByUsedInOperatingActivities", "NetCashProvidedByUsedInOperatingActivitiesContinuingOperations"]
CPX = ["PaymentsToAcquirePropertyPlantAndEquipment", "PaymentsToAcquireProductiveAssets", "PaymentsForCapitalImprovements", "PaymentsToAcquireOtherPropertyPlantAndEquipment"]
RC = ["RevenueFromContractWithCustomerExcludingAssessedTax", "Revenues", "RevenuesNetOfInterestExpense", "SalesRevenueNet", "RealEstateRevenueNet"]
D = date.fromisoformat

def pega(u):
    for i in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(u, headers=UA), timeout=60) as r:
                b = r.read()
                return json.loads(gzip.decompress(b) if b[:2] == b"\x1f\x8b" else b)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            err = e
        except Exception as e:
            err = e
        time.sleep(3 * (i + 1))
    print("SEC erro", err, u)
    return False

def serie(g, tag, un="USD"):
    out = {}
    for x in g.get(tag, {}).get("units", {}).get(un, []):
        k = (x.get("start"), x["end"])
        if k not in out or x.get("filed", "") >= out[k][1]:
            out[k] = (x["val"], x.get("filed", ""))
    return {k: v[0] for k, v in out.items()}

def n_dias(k):
    return (D(k[1]) - D(k[0])).days

def ttm(s):
    an = [k for k in s if k[0] and 350 <= n_dias(k) <= 380]
    if not an:
        return None
    a = max(an, key=lambda k: k[1])
    ini = D(a[1]) + timedelta(days=1)
    y = [k for k in s if k[0] and abs((D(k[0]) - ini).days) <= 7 and k[1] > a[1] and n_dias(k) < 300]
    if not y:
        return s[a], a[1]
    y = max(y, key=lambda k: k[1])
    p = [k for k in s if k[0] and abs((D(k[0]) - D(a[0])).days) <= 7 and abs((D(y[1]) - D(k[1])).days - 365) <= 10]
    return (s[a] + s[y] - s[p[0]], y[1]) if p else (s[a], a[1])

def melhor(g, tags):
    r = None
    for t in tags:
        x = ttm(serie(g, t))
        if x and (r is None or x[1] > r[0][1]):
            r = (x, t)
    return r

def anual(g, tags, un="USD"):
    o = {}
    for t in reversed(tags):
        for k, v in serie(g, t, un).items():
            if k[0] and 350 <= n_dias(k) <= 380:
                o[k[1]] = v
    return o

def extra(g, ref, dq):
    """Numeros extras que os analistas dos EUA usam: margens, ROIC, divida, juros, recompras, FFO."""
    o = {}
    def tt(tags):
        r = melhor(g, tags)
        return r[0][0] if r and abs((D(r[0][1]) - D(ref)).days) <= 100 else None
    def ins(tags):
        for t in tags:
            s = {k: v for k, v in serie(g, t).items() if k[0] is None}
            if s:
                k = max(s, key=lambda k: k[1])
                if abs((D(k[1]) - D(dq)).days) <= 100:
                    return s[k]
        return None
    M = lambda v: None if v is None else round(v / 1e6, 1)
    o["op"] = M(tt(["OperatingIncomeLoss"]))
    o["gp"] = M(tt(["GrossProfit"]))
    o["rt"] = M(tt(RC))
    o["ie"] = M(tt(["InterestExpense", "InterestExpenseNonoperating", "InterestExpenseDebt", "InterestExpenseDebtExcludingAmortization"]))
    o["da"] = M(tt(["DepreciationDepletionAndAmortization", "DepreciationAndAmortization", "DepreciationAmortizationAndAccretionNet", "Depreciation"]))
    o["bb"] = M(tt(["PaymentsForRepurchaseOfCommonStock"]))
    o["sbc"] = M(tt(["ShareBasedCompensation"]))
    o["tx"] = M(tt(["IncomeTaxExpenseBenefit"]))
    o["pt"] = M(tt(["IncomeLossFromContinuingOperationsBeforeIncomeTaxesExtraordinaryItemsNoncontrollingInterest", "IncomeLossFromContinuingOperationsBeforeIncomeTaxesMinorityInterestAndIncomeLossFromEquityMethodInvestments"]))
    o["gs"] = M(tt(["GainLossOnSaleOfProperties", "GainLossOnSaleOfPropertiesNetOfApplicableIncomeTaxes", "GainsLossesOnSalesOfInvestmentRealEstate", "GainLossOnSaleOfRealEstateInvestmentPropertyNet"]))
    lt = ins(["LongTermDebt", "LongTermDebtAndCapitalLeaseObligationsIncludingCurrentMaturities", "DebtLongtermAndShorttermCombinedAmount"])
    if lt is not None:
        d = lt + (ins(["ShortTermBorrowings"]) or 0) + (ins(["CommercialPaper"]) or 0)
    else:
        nc = ins(["LongTermDebtNoncurrent", "LongTermDebtAndCapitalLeaseObligations"])
        cu = ins(["DebtCurrent"])
        if cu is None:
            cu = (ins(["LongTermDebtCurrent", "LongTermDebtAndCapitalLeaseObligationsCurrent"]) or 0) + (ins(["ShortTermBorrowings"]) or 0) + (ins(["CommercialPaper"]) or 0)
        d = None if nc is None else nc + cu
    o["dbt"] = M(d)
    c = ins(["CashAndCashEquivalentsAtCarryingValue", "CashCashEquivalentsRestrictedCashAndRestrictedCashEquivalents", "Cash"])
    if c is not None:
        c += ins(["ShortTermInvestments", "MarketableSecuritiesCurrent", "AvailableForSaleSecuritiesDebtSecuritiesCurrent"]) or 0
    o["cx"] = M(c)
    oa = anual(g, ["OperatingIncomeLoss"])
    o["oh"] = [[e[:10], round(oa[e] / 1e6, 1)] for e in sorted(oa)[-7:]]
    dp = anual(g, ["CommonStockDividendsPerShareCashPaid", "CommonStockDividendsPerShareDeclared"], "USD/shares")
    o["dh"] = [[e[:10], round(dp[e], 4)] for e in sorted(dp)[-16:]]
    return {k: v for k, v in o.items() if v not in (None, [])}

def empresa(j):
    g = j.get("facts", {}).get("us-gaap", {})
    ni = melhor(g, NI)
    if not ni:
        return None
    (lucro, ref), tag = ni
    if (date.today() - D(ref)).days > 300:
        return None
    eq = None
    for t in EQ:
        s = serie(g, t)
        if s:
            k = max(s, key=lambda k: k[1])
            if eq is None or k[1] > eq[1]:
                eq = (s[k], k[1])
    if not eq or abs((D(eq[1]) - D(ref)).days) > 100:
        return None
    pref = serie(g, "PreferredStockValue")
    p = 0
    if pref:
        k = max(pref, key=lambda k: k[1])
        p = pref[k] if k[1] == eq[1] else 0
    dv = melhor(g, DV)
    d = dv[0][0] if dv and abs((D(dv[0][1]) - D(ref)).days) <= 100 else 0
    if dv and not d and abs((D(dv[0][1]) - D(ref)).days) <= 370:
        d = dv[0][0]
    rc = sorted(anual(g, RC).items())[-6:]
    cr = None
    if len(rc) >= 4 and rc[0][1] > 0 and rc[-1][1] > 0:
        cr = round((rc[-1][1] / rc[0][1]) ** (1 / (len(rc) - 1)) - 1, 4)
    h = {}
    for e, v in anual(g, NI).items():
        h[e[:4]] = round(v / 1e6, 1)
    sh = None
    s = [x for x in j.get("facts", {}).get("dei", {}).get("EntityCommonStockSharesOutstanding", {}).get("units", {}).get("shares", [])]
    if s:
        u = max(s, key=lambda x: (x["end"], x.get("filed", "")))
        if (date.today() - D(u["end"])).days < 300:
            sh = round(u["val"] / 1e6, 2)
    fcf = None
    oc = melhor(g, OCF)
    if oc and abs((D(oc[0][1]) - D(ref)).days) <= 100:
        cx = melhor(g, CPX)
        c = cx[0][0] if cx and abs((D(cx[0][1]) - D(oc[0][1])).days) <= 100 else 0
        fcf = round((oc[0][0] - c) / 1e6, 1)
    ao, ac = anual(g, OCF), anual(g, CPX)
    fh = [[e[:10], round((ao[e] - ac.get(e, 0)) / 1e6, 1)] for e in sorted(ao)[-6:]]
    rv = anual(g, RC)
    rh = [[e[:10], round(rv[e] / 1e6, 1)] for e in sorted(rv)[-7:]]
    ep = anual(g, ["EarningsPerShareDiluted", "EarningsPerShareBasic"], "USD/shares")
    eh = [[e[:10], round(ep[e], 3)] for e in sorted(ep)[-7:]]
    xi = extra(g, ref, eq[1])
    return {**xi, "ni": round(lucro / 1e6, 1), "eq": round((eq[0] - p) / 1e6, 1), "dv": round(d / 1e6, 1), "g": cr, "sh": sh, "ref": ref, "h": [[k, h[k]] for k in sorted(h)[-10:]], "fcf": fcf, "fh": fh, "eh": eh, "rh": rh}

def ler(velho):
    base = json.load(open("base_eua.json"))
    m = pega("https://www.sec.gov/files/company_tickers.json")
    if not m:
        raise RuntimeError("lista da SEC indisponivel")
    cik = {x["ticker"].replace("-", "."): x["cik_str"] for x in m.values()}
    out, sem = {}, []
    for t in base:
        j = pega(f"https://data.sec.gov/api/xbrl/companyfacts/CIK{cik[t]:010d}.json") if t in cik else None
        x = None
        if j:
            try:
                x = empresa(j)
            except Exception as e:
                print("EUA", t, "erro", e)
        elif j is False and velho and t in velho:
            x = velho[t]
        if x:
            out[t] = x
        else:
            sem.append(t)
        time.sleep(0.25)
    print(f"EUA: {len(out)} empresas lidas, {len(sem)} sem dado:", " ".join(sem))
    return out
