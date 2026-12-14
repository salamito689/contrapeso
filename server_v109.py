#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Servidor do catálogo SalamitoSkins (UUSKINS Open API v4.0).

Consulta a API em segundo plano, guarda os anúncios em memória e entrega ao site.
Os clientes do site NUNCA chamam a UUSKINS: só leem este cache.
"""
import base64, math, colorsys, hashlib, hmac, io, json, os, re, threading, time, urllib.error, urllib.parse, urllib.request, zlib
try:
    from PIL import Image                 # opcional: sem ele o filtro de cor fica desligado e o resto funciona igual
except Exception:  # noqa
    Image = None
from datetime import datetime, timedelta, timezone
import ipaddress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).parent
BASE = "https://api.uuskins.com/api/vertex/commodity/query"
EP_NAMES = BASE + "/market/openapi/list"
EP_V2 = BASE + "/openapi/sku/list"
EP_ADV = BASE + "/market/advance/sku/list"


def env(k, d=""):
    return os.environ.get(k, d).strip()


APP_KEY = env("UUSKINS_APP_KEY")
PRICE_MODE = env("PRICE_MODE", "usd_direct")  # "usd_direct" (a API devolve dólar; confirmado), "usd_direct_cny_margin" ou "cny" (se a API devolvesse yuan)
UU_CNY_PER_USD = float(env("UU_CNY_PER_USD", "6.4427"))   # taxa própria da UUSKINS: yuan que o app mostra por 1 dólar da API (conferida em 6 itens)
YUAN_RULE = env("YUAN_RULE", "1") != "0"                  # 1 = preço = yuan do app x (Wise CNY->BRL x 1,01 + R$ 0,025)
MARGIN_PCT = float(env("MARGIN_PCT", "1")) / 100
MARGIN_FIXED = float(env("MARGIN_FIXED", "0.025"))
ADV_DAILY_LIMIT = int(env("ADV_DAILY_LIMIT", "50"))      # limite documentado do endpoint Advanced
V2_INTERVAL = float(env("V2_INTERVAL", "60"))            # segundos entre consultas V2
BAND_TTL = float(env("BAND_TTL", "14400"))                 # idade máxima de uma faixa antes de renovar
BAND_MAXAGE = float(env("BAND_MAXAGE", "1800"))             # faixa de float mais velha que isso NUNCA é mostrada (preço velho): o site usa os anúncios do V2, que renovam a cada minuto
BAND_AGE = min(BAND_TTL, BAND_MAXAGE)
V2_MAXAGE = float(env("V2_MAXAGE", "300"))                  # anúncios do V2 mais velhos que isso (worker parado/429) NUNCA são mostrados nem usados no pedido
CART_STALE = float(env("CART_STALE", "7200"))               # anúncio caro (fora dos 50 mais baratos do V2) já visto numa faixa: aceito no pedido por até 2 h, só se o V2 de agora não mostra que ele sumiu
KNIFE_MODELS = int(env("KNIFE_MODELS", "20"))
V2_TTL = float(env("V2_TTL", "60"))                      # idade máxima dos anúncios de um item antes de renovar
HOT_WINDOW = float(env("HOT_WINDOW", "600"))             # só renova o que algum cliente olhou nos últimos 10 min
NAMES_REFRESH = float(env("NAMES_REFRESH", "600"))       # atualização da lista de preços mínimos por desgaste
IMAGE_DB_URL = env("IMAGE_DB_URL", "https://raw.githubusercontent.com/ByMykel/CSGO-API/main/public/api/en/skins_not_grouped.json")
NAME_PAGE_SIZE = int(env("NAME_PAGE_SIZE", "1000"))
NAME_MAX_PAGES = int(env("NAME_MAX_PAGES", "500"))
TRUSTED_HOPS = 1        # (sem uso desde a v47: o IP é decidido por client_ip, que reconhece sozinho o Cloudflare; a variável TRUSTED_HOPS no Render pode ser apagada)
RATE_MAX_AGE = 900
STICKER_URL = env("STICKER_URL", "https://raw.githubusercontent.com/ByMykel/CSGO-API/main/public/api/en/stickers.json")
STATE = Path(env("STATE_FILE", str(HERE / "state.json")))
CATALOG = json.loads((HERE / "catalog.json").read_text(encoding="utf-8"))
WHATSAPP = env("WHATSAPP", CATALOG.get("whatsapp", ""))


CF_NETS = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32")]


def parse_ip(s):
    try:
        return ipaddress.ip_address(s)
    except ValueError:
        return None


def in_cloudflare(ip):
    return any(ip.version == n.version and ip in n for n in CF_NETS)



def log(*a):
    print(datetime.now(timezone.utc).strftime("%H:%M:%S"), *a, flush=True)


# ---------------------------------------------------------------- assinatura RSA
def get_key():
    from cryptography.hazmat.primitives import serialization
    raw = env("UUSKINS_PRIVATE_KEY").replace("\\n", "\n")
    if not raw:
        raise SystemExit("Falta a variável UUSKINS_PRIVATE_KEY")
    if "BEGIN" in raw:
        return serialization.load_pem_private_key(raw.encode(), password=None)
    return serialization.load_der_private_key(base64.b64decode(raw), password=None)


def canonical(params):
    return "".join(k + json.dumps(v, ensure_ascii=False, separators=(",", ":"))
                   for k, v in sorted(params.items()) if v is not None)


def sign(params, key):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    sig = key.sign(canonical(params).encode("utf-8"), padding.PKCS1v15(), hashes.SHA256())
    return base64.b64encode(sig).decode()


class ApiError(Exception):
    def __init__(self, code, msg=""):
        super().__init__(f"{code}: {msg}")
        self.code, self.msg = code, msg


_KEY = None
SIGN_MODE = {}  # url -> "all" | "basic" (descoberto sozinho se a UUSKINS assinar menos campos)


def call(url, params):
    global _KEY
    _KEY = _KEY or get_key()
    p = dict(params, appKey=APP_KEY)
    modes = [SIGN_MODE[url]] if url in SIGN_MODE else ["all", "basic"]
    last = ApiError(0, "sem tentativa")
    for mode in modes:
        to_sign = p if mode == "all" else {k: v for k, v in p.items() if k in ("appKey", "marketHashName", "phase")}
        body = json.dumps(dict(p, sign=sign(to_sign, _KEY)), ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(url, body, method="POST", headers={
            "Content-Type": "application/json", "Accept": "application/json", "User-Agent": "SalamitoSkins/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                payload = json.load(r)
        except urllib.error.HTTPError as e:
            raise ApiError(e.code, "http")
        except (urllib.error.URLError, TimeoutError, ValueError):
            raise ApiError(0, "rede")
        code = payload.get("code")
        if code in (0, 200):
            SIGN_MODE[url] = mode
            return payload.get("data") or {}
        last = ApiError(code, str(payload.get("message") or payload.get("msg") or ""))
        if code != 400:
            break
    raise last


# ---------------------------------------------------------------- cotação e preço
RATES = {"at": 0.0, "USDBRL": None, "USDCNY": None, "CNYBRL": None}


def wise(src, dst):
    req = urllib.request.Request(f"https://api.wise.com/v1/rates?source={src}&target={dst}",
                                 headers={"Authorization": "Bearer " + env("WISE_TOKEN"), "User-Agent": "SalamitoSkins/1.0"})
    with urllib.request.urlopen(req, timeout=20) as r:
        data = json.load(r)
    row = data[0] if isinstance(data, list) else data
    return float(row["rate"])


def refresh_rates():
    try:
        RATES.update(USDBRL=wise("USD", "BRL"), USDCNY=wise("USD", "CNY"), CNYBRL=wise("CNY", "BRL"), at=time.time())
    except Exception as e:  # noqa
        log("Wise falhou:", type(e).__name__)


def rate_mult(rates=None, fixed=None):
    """Multiplicador USD -> R$ já com Wise + margem. None se a cotação estiver velha. fixed = margem em R$ por yuan (padrão MARGIN_FIXED)"""
    r = rates or RATES
    fx = MARGIN_FIXED if fixed is None else fixed
    if PRICE_MODE == "cny":  # o número da API é yuan: R$ = yuan x (Wise CNY->BRL x 1,01 + R$ 0,025)
        if not r.get("CNYBRL") or time.time() - r["at"] > RATE_MAX_AGE:
            return None
        return r["CNYBRL"] * (1 + MARGIN_PCT) + fx
    if not r.get("USDBRL") or time.time() - r["at"] > RATE_MAX_AGE:
        return None
    if PRICE_MODE == "usd_direct" and YUAN_RULE:
        if not r.get("CNYBRL"):
            return None
        return UU_CNY_PER_USD * (r["CNYBRL"] * (1 + MARGIN_PCT) + fx)   # dólar da API -> yuan do app -> regra em cima do yuan
    if PRICE_MODE == "usd_direct":
        return r["USDBRL"] * (1 + MARGIN_PCT) + fx
    return r["USDBRL"] * (1 + MARGIN_PCT) + fx * r["USDCNY"]  # margem por yuan, em dólar


def brl_price(usd, rates=None, fixed=None):
    m = rate_mult(rates, fixed)
    return None if m is None else round(float(usd) * m, 2)


# ---------------------------------------------------------------- adesivos (código de inspeção)
STICKERS = {}


def _varint(b, i):
    n = s = 0
    while True:
        c = b[i]; i += 1
        n |= (c & 0x7F) << s
        if not c & 0x80:
            return n, i
        s += 7


def canon_inspect(link):
    """link de inspeção em formato único e seguro (o da UUSKINS pode vir em formatos variados); vazio se não houver certificado legível"""
    if not isinstance(link, str) or not link.startswith("steam://"):
        return ""
    if _INSP_RE.fullmatch(link):
        return link
    m = re.search(r"csgo_econ_action_preview(?:\s|%20|/|\+)+([A-Za-z0-9]{10,400})(?![A-Za-z0-9])", urllib.parse.unquote(link))
    return ("steam://run/730//+csgo_econ_action_preview%20" + m.group(1)) if m else ""


def _insp_raw(link):
    """corpo do código de inspeção; o 1º byte é a chave do XOR (0 = sem máscara)"""
    m = re.search(r"csgo_econ_action_preview(?:\s|%20|/|\+)+([A-Fa-f0-9]{24,})", urllib.parse.unquote(link or ""))
    if not m:
        return None
    code = m.group(1)
    if len(code) % 2:
        code = code[1:]
    b = bytes.fromhex(code)
    key, body = b[0], b[1:-4]
    return bytes(x ^ key for x in body) if key else body


def decode_stickers(link):
    try:
        raw = _insp_raw(link)
        if raw is None:
            return []
        out, i = [], 0
        while i < len(raw):
            key, i = _varint(raw, i)
            fn, wt = key >> 3, key & 7
            if wt == 0:
                _, i = _varint(raw, i)
            elif wt == 2:
                ln, i = _varint(raw, i)
                chunk, i = raw[i:i + ln], i + ln
                if fn == 12:
                    j, sid = 0, None
                    while j < len(chunk):
                        k2, j = _varint(chunk, j)
                        if k2 & 7 == 0:
                            v, j = _varint(chunk, j)
                            if k2 >> 3 == 2:
                                sid = v
                        elif k2 & 7 == 5:
                            j += 4
                        else:
                            break
                    if sid:
                        out.append(sid)
            elif wt == 5:
                i += 4
            elif wt == 1:
                i += 8
            else:
                break
        return [{"name": STICKERS[s]} for s in out if s in STICKERS]   # sem nome conhecido, não mostra
    except Exception:
        return []


def load_stickers():
    try:
        with urllib.request.urlopen(STICKER_URL, timeout=60) as r:
            for s in json.load(r):
                m = re.search(r"(\d+)$", str(s.get("def_index") or s.get("id") or ""))
                if m and s.get("name"):
                    STICKERS[int(m.group(1))] = re.sub(r"^Sticker \| ", "", s["name"])
        log("Tabela de adesivos:", len(STICKERS))
    except Exception as e:  # noqa
        log("Tabela de adesivos indisponível:", type(e).__name__)


# ---------------------------------------------------------------- normalização
_ID_KEY = hashlib.sha256((os.environ.get("UUSKINS_PRIVATE_KEY", "") + "|id").encode("utf-8")).digest()


def opaque_id(v):
    """o navegador nunca vê o número do anúncio na fonte, só um código derivado dele"""
    if v is None:
        return None
    return hmac.new(_ID_KEY, str(v).encode("utf-8"), hashlib.sha256).hexdigest()[:16]


def norm(row, model):
    try:
        usd = float(row["price"])
    except (KeyError, TypeError, ValueError):
        return None
    try:
        flt = float(row["wearValue"])
    except (KeyError, TypeError, ValueError):
        if WEAR_RE.match(model or ""):
            return None
        flt = None                       # caixa, adesivo, agente... não têm float
    link = row.get("inspectUrl") or ""
    if row.get("stickers"):
        stk = [{"name": s.get("name", "?")} for s in row["stickers"] if isinstance(s, dict)]
    else:
        stk = decode_stickers(link)
    try:
        seed = int(row.get("paintSeed"))
    except (TypeError, ValueError):
        seed = None
    fade = None
    for fk in ("fade", "fadePercentage", "fadePercent", "fadeValue"):
        try:
            if row.get(fk) not in (None, ""):
                fade = round(float(row[fk]), 1)
                break
        except (TypeError, ValueError):
            pass
    return {"id": opaque_id(row.get("id")), "fade": fade, "model": model, "float": flt, "seed": seed, "phase": row.get("phase") or "",
            "usd": usd, "stickers": stk, "inspect": canon_inspect(link)}


def phase_key(p):  # "Phase2" / "P2" -> "P2"
    return re.sub(r"(?i)^phase\s*", "P", p or "")


# ---------------------------------------------------------------- catálogo de itens
WEARS = ["Factory New", "Minimal Wear", "Field-Tested", "Well-Worn", "Battle-Scarred"]
WEAR_RANGE = {"Factory New": (0.0, 0.07), "Minimal Wear": (0.07, 0.15), "Field-Tested": (0.15, 0.38),
              "Well-Worn": (0.38, 0.45), "Battle-Scarred": (0.45, 1.0)}
BANDS_BY_WEAR = {
    "Factory New": [[0.0, 0.01], [0.01, 0.02], [0.02, 0.03], [0.03, 0.04], [0.04, 0.07]],
    "Minimal Wear": [[0.07, 0.08], [0.08, 0.09], [0.09, 0.11], [0.11, 0.15]],
    "Field-Tested": [[0.15, 0.18], [0.18, 0.21], [0.21, 0.24], [0.24, 0.27], [0.27, 0.30], [0.30, 0.33], [0.33, 0.38]],
    "Well-Worn": [[0.38, 0.41], [0.41, 0.45]],
    "Battle-Scarred": [[0.45, 0.50], [0.50, 0.60], [0.60, 0.80], [0.80, 1.0]],
}
CATS = {
    "Rifles": {"AK-47", "M4A4", "M4A1-S", "AUG", "SG 553", "FAMAS", "Galil AR"},
    "Snipers": {"AWP", "SSG 08", "SCAR-20", "G3SG1"},
    "Pistolas": {"Desert Eagle", "Glock-18", "USP-S", "P2000", "P250", "Five-SeveN", "Tec-9", "CZ75-Auto", "Dual Berettas", "R8 Revolver", "Zeus x27"},
    "SMGs": {"MP9", "MAC-10", "MP7", "MP5-SD", "UMP-45", "P90", "PP-Bizon"},
    "Escopetas": {"Nova", "XM1014", "MAG-7", "Sawed-Off"},
    "Metralhadoras": {"M249", "Negev"},
}
WEAR_RE = re.compile(r"^(.*) \((Factory New|Minimal Wear|Field-Tested|Well-Worn|Battle-Scarred)\)$")
PHASES_DOPPLER = ["P1", "P2", "P3", "P4", "Ruby", "Sapphire", "Black Pearl"]
PHASES_GAMMA = ["P1", "P2", "P3", "P4", "Emerald"]


NOWEAR = "Único"   # itens sem desgaste (caixas, adesivos, agentes...) têm uma linha só, com este rótulo


AGENT_NAMES = set()   # nomes de agentes (banco público); com ele carregado, só estes entram em "Agentes"
EXCLUDED_CATS = {"Chaves", "Terminais", "ChaveiroSouvenir", "PlacaAdesivo"}   # não entram no catálogo


def other_cat(name):
    n = re.sub(r"^(StatTrak™ |Souvenir )", "", name)
    if name.startswith("★"):                                   # faca "lisa", sem acabamento nem desgaste
        return "Luvas" if ("Gloves" in name or "Wraps" in name) else "Facas"
    if n.startswith("Sticker Slab |"):                          # adesivo dentro de uma placa: só existe dentro do jogo, fica fora
        return "PlacaAdesivo"
    if n.startswith("Sticker |"):
        return "Adesivos"
    if n.startswith(("Sealed Graffiti |", "Graffiti |")):
        return "Grafites"
    if n.startswith("Patch |"):
        return "Patches"
    if n.startswith("Charm |"):
        return "ChaveiroSouvenir" if (name.startswith("Souvenir") or "Highlight" in n or "Souvenir" in n) else "Chaveiros"
    if n.startswith("Music Kit |"):
        return "Músicas"
    if re.search(r"\bPin$", n) and " | " not in n:            # broches (ex.: "Dust II Pin", "Guardian Elite Pin")
        return "Broches"
    if n.startswith("Autograph Capsule") or re.search(r"Capsule( \d+| Series \d+)?$", n):
        return "Cápsulas"
    if " | " not in n and re.search(r"\b(Challengers|Legends|Contenders)\b", n):   # cápsulas de times de campeonato
        return "Cápsulas"
    if re.search(r"Terminal$", n):
        return "Terminais"
    if re.search(r"(Case|Package|Box|Pass|Crate|Pack)( \d+| Series \d+)?$", n):
        return "Caixas"
    if re.search(r"Key$", n):
        return "Chaves"
    if AGENT_NAMES:
        return "Agentes" if (name in AGENT_NAMES or n in AGENT_NAMES) else "Outros"
    return "Agentes" if " | " in n else "Outros"


def parse_other(name, min_price=None, count=None):
    try:
        usd = float(min_price) if min_price not in (None, "") else None
    except (TypeError, ValueError):
        usd = None
    try:
        cnt = int(count) if count not in (None, "") else None
    except (TypeError, ValueError):
        cnt = None
    cat = other_cat(name)
    if cat in EXCLUDED_CATS:             # chaves, terminais e chaveiros souvenir ficam fora do catálogo
        return None
    return {"name": name, "base": name, "wear": NOWEAR, "cat": cat,
            "kind": "StatTrak" if "StatTrak™" in name else "Normal",
            "phases": [], "usd": usd, "count": cnt, "doppler": {}}


def parse_name(name, min_price=None, count=None, doppler=None):
    m = WEAR_RE.match(name or "")
    if not name:
        return None
    if not m or " | " not in m.group(1):
        return parse_other(name, min_price, count)
    base, wear = m.group(1), m.group(2)
    weapon = re.sub(r"^(★ )?(StatTrak™ )?(Souvenir )?", "", base.split(" | ")[0]).strip()
    if base.startswith("★"):
        cat = "Luvas" if ("Gloves" in weapon or "Wraps" in weapon) else "Facas"
    else:
        cat = next((c for c, ws in CATS.items() if weapon in ws), "Outros")
    kind = "StatTrak" if "StatTrak™" in base else ("Souvenir" if base.startswith("Souvenir ") else "Normal")
    phases = PHASES_GAMMA if "Gamma Doppler" in base else (PHASES_DOPPLER if "Doppler" in base else [])
    try:
        usd = float(min_price) if min_price not in (None, "") else None
    except (TypeError, ValueError):
        usd = None
    try:
        cnt = int(count) if count not in (None, "") else None
    except (TypeError, ValueError):
        cnt = None
    return {"name": name, "base": base, "wear": wear, "cat": cat, "kind": kind, "phases": phases, "usd": usd, "count": cnt,
            "doppler": parse_doppler(doppler)}


def norm_phase(k):
    t = re.sub(r"[\s_\-]+", "", str(k)).lower()
    m = re.fullmatch(r"(?:phase|p)(\d)", t)
    if m:
        return "P" + m.group(1)
    return {"ruby": "Ruby", "sapphire": "Sapphire", "blackpearl": "Black Pearl", "emerald": "Emerald"}.get(t)


def parse_doppler(d):
    """Mapa de phases do endpoint 01: {phase: {min_price, count}} -> {P1: {usd, count}}."""
    out = {}
    if isinstance(d, dict):
        for k, v in d.items():
            ph = norm_phase(k)
            if ph and isinstance(v, dict):
                try:
                    usd = float(v.get("min_price"))
                except (TypeError, ValueError):
                    continue
                try:
                    cnt = int(v.get("count"))
                except (TypeError, ValueError):
                    cnt = None
                if usd > 0:
                    out[ph] = {"usd": usd, "count": cnt}
    return out


NAMES = {"at": 0.0, "by_name": {}}          # nome completo -> dados
IMAGES = {}                                  # nome (com ou sem desgaste) -> url https
IMAGES.update({k: v for k, v in CATALOG.get("images", {}).items()})


RARITY_COLORS = {"consumer grade": "#b0c3d9", "industrial grade": "#5e98d9", "mil-spec grade": "#4b69ff", "mil-spec": "#4b69ff",
                 "restricted": "#8847ff", "classified": "#d32ce6", "covert": "#eb4b4b", "contraband": "#e4ae39", "extraordinary": "#ffd700"}
HEX = re.compile(r"^#[0-9a-fA-F]{6}$")
KG_COLOR = env("KNIFE_GLOVE_COLOR", "#eb4b4b")   # facas e luvas; o jogo costuma mostrar dourado (#ffd700), troque aqui se preferir
RARITY = {}                                       # base -> cor
FRANGE = {}                                       # base -> (float mín, float máx)
FRANGE_OVERRIDE = CATALOG.get("float_ranges", {})  # acabamento -> [mín, máx], confirmado à mão


def base_of(name):
    m = WEAR_RE.match(name or "")
    return m.group(1) if m else name


PHASE_IMAGES = {}                            # skin (base) -> {"P1": url, "Ruby": url, ...}


def cover_image(base, current):
    """Foto de capa de uma Doppler: Safira (chamativa); Gamma Doppler: Phase 2 (esverdeada)."""
    imgs = PHASE_IMAGES.get(base) or {}
    want = "P2" if "Gamma Doppler" in base else "Sapphire"
    return imgs.get(want) or current


def ingest_image_entry(e):
    """Uma linha da base pública. Dopplers vêm repetidas, uma por phase, cada uma com a sua imagem."""
    nm = e.get("market_hash_name") or e.get("name")
    if not isinstance(nm, str):
        return 0
    im = e.get("image")
    ok = 0
    ph = norm_phase(e.get("phase")) if isinstance(e.get("phase"), str) else None
    if isinstance(im, str) and im.startswith("https://"):
        if ph:
            PHASE_IMAGES.setdefault(base_of(nm), {}).setdefault(ph, im)
            IMAGES.setdefault(nm, im)
        else:
            IMAGES[nm] = im
        ok = 1
    return ok


def load_images():
    try:
        with urllib.request.urlopen(IMAGE_DB_URL, timeout=90) as r:
            data = json.load(r)
        n = 0
        for e in data if isinstance(data, list) else []:
            nm = e.get("market_hash_name") or e.get("name")
            if not isinstance(nm, str):
                continue
            n += ingest_image_entry(e)
            base = base_of(nm)
            ra = e.get("rarity")
            col = (ra.get("color") if isinstance(ra, dict) else None) or ""
            if not HEX.match(str(col)):
                nmr = (ra.get("name") if isinstance(ra, dict) else ra) or ""
                col = RARITY_COLORS.get(str(nmr).strip().lower(), "")
            if HEX.match(str(col)):
                RARITY[base] = col
            try:
                lo, hi = float(e.get("min_float")), float(e.get("max_float"))
                if 0 <= lo < hi <= 1:
                    FRANGE[base] = (lo, hi)
            except (TypeError, ValueError):
                pass
        log("Base pública: imagens", n, "| raridades", len(RARITY), "| faixas de float", len(FRANGE))
    except Exception as e:  # noqa
        log("Base de imagens indisponível:", type(e).__name__)


EXTRA_IMAGE_FILES = env("EXTRA_IMAGE_FILES", "stickers,crates,agents,patches,graffiti,music_kits,keychains,collectibles,keys").split(",")
EXTRA_IMAGE_BASE = env("EXTRA_IMAGE_BASE", "https://raw.githubusercontent.com/ByMykel/CSGO-API/main/public/api/en/")


def load_extra_images():
    """Imagens e cores de caixas, adesivos, agentes etc. Cada arquivo que falhar é ignorado."""
    ok = []
    for f in [x.strip() for x in EXTRA_IMAGE_FILES if x.strip()]:
        try:
            with urllib.request.urlopen(EXTRA_IMAGE_BASE + f + ".json", timeout=60) as r:
                data = json.load(r)
        except Exception:  # noqa
            continue
        n = 0
        for e in data if isinstance(data, list) else []:
            if not isinstance(e, dict):
                continue
            im = e.get("image")
            names = {e.get("market_hash_name"), e.get("name")}
            if f == "agents":
                AGENT_NAMES.update(x for x in names if isinstance(x, str))
            for nm in names:
                if isinstance(nm, str) and isinstance(im, str) and im.startswith("https://"):
                    IMAGES.setdefault(nm, im)
                    n += 1
                ra = e.get("rarity")
                col = (ra.get("color") if isinstance(ra, dict) else None) or ""
                if isinstance(nm, str) and HEX.match(str(col)):
                    RARITY.setdefault(nm, col)
        ok.append(f"{f}:{n}")
    log("Imagens extras:", " ".join(ok) or "nenhuma")


def color_for(p):
    if p["cat"] in ("Facas", "Luvas"):
        return KG_COLOR
    return RARITY.get(p["base"], "")


def frange_for(p):
    if p["base"] in FRANGE:
        return FRANGE[p["base"]]
    finish = p["base"].split(" | ", 1)[1] if " | " in p["base"] else ""
    ov = FRANGE_OVERRIDE.get(finish)
    return tuple(ov) if ov else None


def bands_for(p):
    """Faixas de float do desgaste, cortadas pelo float mínimo/máximo que a skin realmente tem."""
    if p["wear"] not in BANDS_BY_WEAR:
        return []
    fr = frange_for(p)
    out = []
    for lo, hi in BANDS_BY_WEAR[p["wear"]]:
        if fr:
            lo, hi = max(lo, fr[0]), min(hi, fr[1])
            if hi - lo < 1e-9:
                continue
        out.append([round(lo, 4), round(hi, 4)])
    return out


def image_for(name):
    if name in IMAGES:
        return IMAGES[name]
    p = parse_name(name)
    if p:
        for w in WEARS:
            alt = f"{p['base']} ({w})"
            if alt in IMAGES:
                return IMAGES[alt]
    plain = re.sub(r"(StatTrak™ |Souvenir )", "", name)      # StatTrak/Souvenir usam a foto da versão normal
    if plain != name:
        return image_for(plain)
    return ""


def valid_band(name, phase, lo, hi):
    p = (NAMES["by_name"].get(name) or parse_name(name))
    if not p:
        return False
    if phase and phase not in p["phases"]:
        return False
    if lo is None:
        return bool(phase)
    return any(abs(a - lo) < 1e-9 and abs(b - hi) < 1e-9 for a, b in bands_for(p))


# ---------------------------------------------------------------- cache e orçamento
LOCK = threading.Lock()
V2 = {}                                   # modelo -> (ts, anúncios)
BANDS = {}                                # (modelo, fase, lo, hi) -> (ts, anúncios)
HOT_V2 = {}                               # modelo -> última vez que um cliente pediu
HOT_BANDS = {}                            # chave -> última vez que um cliente pediu
KNIVES = {"at": 0.0, "items": []}
QUEUE = []
BUDGET = {"day": "", "used": 0, "blocked": False}
ADV_LOG = []                                       # ultimas chamadas do Advanced: quantos anuncios a fonte devolveu (aparece em /api/health)
BAND_RENEW = env("BAND_RENEW", "0") == "1"      # renovar faixas sozinho gasta a cota do Advanced; desligado: toda a cota vai para o que o cliente pedir


def _today():
    return datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d")  # reinicia à meia-noite de Xangai


BAND_BURST = int(env("BAND_BURST", "20"))        # consultas liberadas logo apos o reinicio da cota (13h em Brasilia); o resto e liberado aos poucos ate o fim do dia


def pace_allowed():
    """quantas consultas ja podem ter sido gastas agora: um bloco inicial + o resto distribuido ao longo das 24h, para a cota nao acabar em 3 horas"""
    cap = max(0, ADV_DAILY_LIMIT - STK_RESERVE)
    burst = min(BAND_BURST, cap)
    hrs = ((time.time() - 16 * 3600) % 86400) / 3600.0          # 16h UTC = meia-noite de Xangai = 13h em Brasilia
    return burst + (cap - burst) * (hrs / 24.0)


STK_RESERVE = int(env("STK_RESERVE", "5"))      # consultas do dia guardadas só para a busca por adesivo


def budget_ok(reserve=0):
    with LOCK:
        if BUDGET["day"] != _today():
            BUDGET.update(day=_today(), used=0, blocked=False)
        return not BUDGET["blocked"] and BUDGET["used"] < ADV_DAILY_LIMIT - reserve


def mark_daily_limit():
    """a UUSKINS devolve 429 quando as 50 consultas do dia acabam; o contador volta à meia-noite de Xangai (13h em Brasília)"""
    with LOCK:
        BUDGET["day"] = _today()
        BUDGET["blocked"] = True
        try:
            STATE.write_text(json.dumps(BUDGET))
        except OSError:
            pass
    if REMOTE_ON:
        _PUSH.set()


def spend():
    with LOCK:
        BUDGET["used"] += 1
        try:
            STATE.write_text(json.dumps(BUDGET))
        except OSError:
            pass
    if REMOTE_ON:
        _PUSH.set()                                                # a contagem do dia sobrevive aos deploys


def fetch_band(job):
    model, phase, lo, hi = job
    p = {"marketHashName": model}
    if phase:
        p["phase"] = phase
    if lo is not None:
        p["wearRange"] = {"minValue": str(round(lo, 4)), "maxValue": str(round(hi, 4))}
    data = call(EP_ADV, p)
    items = [norm(r, model) for r in data.get("items", [])]
    ADV_LOG.append([model[-40:], phase or "", lo, hi, len(data.get("items", []))])
    del ADV_LOG[:-15]
    items = [i for i in items if i and (lo is None or lo <= i["float"] < hi or (hi >= 1.0 and i["float"] <= hi))
             and (not phase or phase_key(i["phase"]) == phase)]
    items.sort(key=lambda i: i["usd"])
    return items[:10]


def next_job():
    with LOCK:
        if QUEUE:
            return QUEUE.pop(0)
        now = time.time()
        for j, seen in sorted(HOT_BANDS.items(), key=lambda kv: -kv[1]):
            if now - seen < HOT_WINDOW and now - BANDS.get(j, (0, []))[0] > BAND_AGE and BAND_RENEW and BUDGET["used"] < ADV_DAILY_LIMIT - STK_RESERVE - 15:
                return j      # renovar faixa já carregada só se sobrar folga na cota; faixas novas (QUEUE) têm prioridade
    return None


def band_worker():
    while True:
        try:
            if not budget_ok(STK_RESERVE) or BUDGET["used"] >= pace_allowed():
                time.sleep(30)
                continue
            job = next_job()
            if job is None:
                time.sleep(2)
                continue
            spend()
            items = fetch_band(job)
            with LOCK:
                BANDS[job] = (time.time(), items)
            if REMOTE_ON:
                _PUSH.set()                                    # a faixa buscada sobrevive ao deploy
            time.sleep(1.5)
        except ApiError as e:
            log("Advanced:", e)
            if e.code == 429:
                mark_daily_limit()
            time.sleep(15)
        except Exception as e:  # noqa
            log("band_worker:", type(e).__name__)
            time.sleep(15)


V2_ITEMS = {"n": max(20, int(env("V2_ITEM_SIZE", "50")))}   # anúncios por item no V2 (não gasta a cota do Advanced): quanto mais, mais faixas de float dá para responder sem o Advanced


def v2_call(chunk):
    try:
        return call(EP_V2, {"marketHashNameList": chunk, "marketHashNamePageIndex": 1, "marketHashNamePageSize": 20, "itemSize": V2_ITEMS["n"]})
    except ApiError as e:
        if V2_ITEMS["n"] > 20 and e.code != 429:        # a fonte recusou o tamanho maior: volta para 20 e não tenta de novo
            log("V2 itemSize %d recusado (%s); usando 20" % (V2_ITEMS["n"], e.code))
            V2_ITEMS["n"] = 20
            return call(EP_V2, {"marketHashNameList": chunk, "marketHashNamePageIndex": 1, "marketHashNamePageSize": 20, "itemSize": 20})
        raise


def v2_fetch(names):
    out = {}
    for i in range(0, len(names), 20):
        data = v2_call(names[i:i + 20])
        for g in data.get("items", []):
            rows = [norm(r, g.get("marketHashName")) for r in g.get("skus", [])]
            out[g.get("marketHashName")] = sorted([r for r in rows if r], key=lambda r: r["usd"])
        time.sleep(1)
    return out


def v2_get(model):
    """anúncios do V2 só se forem recentes; velho demais = como se não tivesse (o site mostra "buscando" em vez de preço velho)"""
    ts, items = V2.get(model, (0, []))
    if ts and time.time() - ts > V2_MAXAGE:
        return 0, []
    return ts, items


def v2_fresh(names):
    """ao montar o pedido: renova na hora o V2 (grátis) dos itens com mais de V2_TTL; no máximo 20 por vez; se falhar, segue com o que tem"""
    now = time.time()
    need = [n for n in dict.fromkeys(names) if n in NAMES["by_name"] and now - V2.get(n, (0, []))[0] > V2_TTL][:20]
    if not need or not rl_allow("global", "qv2", 20, 60.0):
        return
    try:
        got = v2_fetch(need)
    except Exception:  # noqa
        return
    with LOCK:
        t = time.time()
        for n in need:
            V2[n] = (t, got.get(n, []))
            HOT_V2[n] = t


def live_usd(name, phase=""):
    """menor preço de agora do item (V2 renovado); None se o V2 não tem anúncio (aí vale a lista de preços)"""
    items = v2_get(name)[1]
    if phase:
        items = [i for i in items if phase_key(i["phase"]) == phase]
    return min(i["usd"] for i in items) if items else None


PAGE = {"size": None}   # tamanho de página que a UUSKINS aceitou


def fetch_names_page(page):
    """Pede uma página da lista de modelos; se a UUSKINS recusar o tamanho (erro 400), tenta menores."""
    ladder = sorted({NAME_PAGE_SIZE, 1000, 500, 200, 100, 50, 20, 10}, reverse=True)
    sizes = [PAGE["size"]] if PAGE["size"] else [s for s in ladder if s <= NAME_PAGE_SIZE]
    last = None
    for size in sizes:
        try:
            items = call(EP_NAMES, {"pageIndex": page, "pageSize": size}).get("items") or []
            PAGE["size"] = size
            return items
        except ApiError as e:
            last = e
            if e.code not in (400, 18121008):
                raise
    raise last


PINRAW = {"n": 0, "amostra": []}   # diagnóstico: nomes brutos da UUSKINS que parecem broche (aparece em /api/health)


def merge_names(rows, into):
    for x in rows:
        _nm = x.get("market_hash_name", "") or ""
        if re.search(r"\bpins?\b|collectible|broche|badge|brooch|emblem", _nm, re.I):
            PINRAW["n"] += 1
            if len(PINRAW["amostra"]) < 25 and _nm not in PINRAW["amostra"]:
                PINRAW["amostra"].append(_nm)
        p = parse_name(x.get("market_hash_name", ""), x.get("min_price"), x.get("count"), x.get("doppler"))
        if p:
            into[p["name"]] = p


def names_worker():
    first = True
    while True:
        try:
            by, seen, page, total = {}, set(), 1, 0
            while page <= NAME_MAX_PAGES:
                items = fetch_names_page(page)
                new = [x for x in items if x.get("market_hash_name") not in seen]
                if not new:
                    break
                seen.update(x.get("market_hash_name") for x in new)
                merge_names(new, by)
                total += len(new)
                NAMES["progress"] = {"page": page, "names_seen": total}
                if first and (page % 5 == 0 or (PAGE["size"] or 0) >= 500):             # na primeira carga o site já mostra o que chegou
                    with LOCK:
                        NAMES.update(at=time.time(), by_name=dict(by))
                page += 1
                time.sleep(1)
            if by:
                with LOCK:
                    NAMES.update(at=time.time(), by_name=by)
            NAMES["stats"] = {"pages": page - 1, "page_size": PAGE["size"], "names_seen": total, "skins": len(by),
                              "hit_page_cap": page > NAME_MAX_PAGES}
            log("Catálogo de itens:", NAMES["stats"])
            first = False
            time.sleep(NAMES_REFRESH)
        except ApiError as e:
            log("Lista de modelos:", e)
            time.sleep(60)
        except Exception as e:  # noqa
            log("names_worker:", type(e).__name__)
            time.sleep(60)


def v2_worker():
    knives_at = 0.0
    while True:
        try:
            now = time.time()
            with LOCK:
                stale = [n for n, seen in HOT_V2.items() if now - seen < HOT_WINDOW and now - V2.get(n, (0, []))[0] > V2_TTL]
            stale = stale[:20]
            if stale:
                got = v2_fetch(stale)
                with LOCK:
                    for n in stale:
                        V2[n] = (time.time(), got.get(n, []))
            if now - knives_at > V2_INTERVAL and NAMES["by_name"]:
                ks = sorted([p for p in NAMES["by_name"].values() if p["cat"] == "Facas" and p["usd"]], key=lambda p: p["usd"])
                rows = [r for v in v2_fetch([p["name"] for p in ks[:KNIFE_MODELS]]).values() for r in v]
                rows.sort(key=lambda r: r["usd"])
                with LOCK:
                    KNIVES.update(at=time.time(), items=rows[:8])
                knives_at = time.time()
            time.sleep(1 if stale else 3)
        except ApiError as e:
            log("V2:", e)
            time.sleep(max(V2_INTERVAL, 60) * (4 if e.code == 429 else 1))
        except Exception as e:  # noqa
            log("v2_worker:", type(e).__name__)
            time.sleep(30)


def rate_worker():
    while True:
        refresh_rates()
        time.sleep(60)


# ---------------------------------------------------------------- visões para o site
def priced(item):
    note_insp(item.get("inspect"))
    b = brl_price(item["usd"])
    return dict(item, usd=(b if b is not None else 0), brl=b)       # "usd" já sai em reais: o dólar da fonte nunca chega ao navegador


BAND_HOURLY = int(env("BAND_HOURLY", "20"))          # buscas novas por faixa de float por hora, somando todos os visitantes
BAND_IP_HOURLY = int(env("BAND_IP_HOURLY", "8"))      # e por visitante: ninguém esgota as consultas do dia sozinho


def view_listings(model, phase, fmin, fmax, ip="?"):
    p = NAMES["by_name"].get(model)
    if not p:
        return None
    now = time.time()
    lo = hi = None
    throttled = False
    if fmin is not None:
        lo, hi = float(fmin), float(fmax)
    if lo is None and not phase:
        HOT_V2[model] = now
        ts, items = v2_get(model)
        src, partial = "v2", ts == 0
    else:
        key = (model, phase or "", lo, hi)
        if not valid_band(model, phase or "", lo, hi):
            return None
        HOT_BANDS[key] = now
        ts, items = BANDS.get(key, (0, []))
        old_ts = ts
        if ts > 0 and now - ts > BAND_MAXAGE:     # faixa velha demais: o preço já pode ter mudado, então não mostra (usa o V2, que é de agora)
            ts, items = 0, []
        loaded = ts > 0                           # a faixa já foi buscada (mesmo que vazia) e ainda é recente
        src, partial = "advanced", False
        if now - old_ts > BAND_AGE:
            with LOCK:
                queued = key in QUEUE
            if not queued:                                  # busca nova: gasta 1 consulta do dia, então tem teto por visitante e geral
                if rl_allow(ip, "bandq", BAND_IP_HOURLY, 3600.0) and rl_allow("global", "bandq", BAND_HOURLY, 3600.0):
                    with LOCK:
                        if key not in QUEUE and len(QUEUE) < 300:
                            QUEUE.append(key)           # pedido do cliente: vai para a frente da fila
                else:
                    throttled = not loaded
        if not items:                           # enquanto a faixa não carrega, usa o que o V2 já trouxe
            HOT_V2[model] = now
            v2 = v2_get(model)[1]
            items = [i for i in v2 if (lo is None or lo <= i["float"] < hi) and (not phase or phase_key(i["phase"]) == phase)][:10]
            if not loaded:
                ts, src, partial = v2_get(model)[0], "v2-local", True
    day_out = not budget_ok(STK_RESERVE)
    paced = (not day_out) and BUDGET["used"] >= pace_allowed()
    limit = (bool(partial) and (day_out or paced)) or (lo is not None and throttled)     # cota do dia esgotada, liberada aos poucos, ou teto por hora: a faixa não vai carregar agora
    nearest = False
    if limit and len(items) < 10 and lo is not None:          # sem cota: completa a lista com os anúncios conhecidos de float mais perto da faixa
        have = {id(i) for i in items}
        v2 = [i for i in v2_get(model)[1] if id(i) not in have and (not phase or phase_key(i["phase"]) == phase)]
        c = (lo + hi) / 2
        extra = sorted(v2, key=lambda i: (abs(i["float"] - c), i["usd"]))[:10 - len(items)]
        items = list(items) + extra
        nearest = bool(extra)
    return {"model": model, "phase": phase or "", "source": src, "partial": partial, "updated_at": ts, "limit": limit, "limit_kind": (("dia" if day_out else ("ritmo" if (paced and partial) else "hora")) if limit else ""), "nearest": nearest,
            "items": [priced(i) for i in items[:10]]}


# ---------------------------------------------------------------- busca por adesivo dentro de uma skin
# A UUSKINS tem filtro de adesivo no endpoint Advanced (stickerMarketHashName): cada busca gasta 1 das consultas do dia.
STK_CACHE = {}                             # (modelo, fase, lo, hi, adesivo) -> (hora, anúncios)
STK_LOCK = threading.Lock()
STK_TTL = float(env("STK_TTL", "600"))
STK_HOURLY = int(env("STK_HOURLY", "20"))                # buscas novas por adesivo por hora, somando todos os visitantes
STK_COOL = {"until": 0.0}                       # pausa depois de um 429 da UUSKINS
STK_PT = {"holografico": "holo", "holografica": "holo", "holograficos": "holo", "dourado": "gold", "dourada": "gold",
          "brilhante": "glitter", "foil": "foil", "lenticular": "lenticular", "glitter": "glitter"}


def snorm(t):
    t = re.sub(r"[\u0300-\u036f]", "", __import__("unicodedata").normalize("NFD", str(t))).lower()
    return re.sub(r"[^a-z0-9]+", " ", t).strip()


def resolve_sticker(text):
    """Nome de mercado do adesivo (do nosso catálogo). Devolve (nome, []) se for único, (None, opções) se houver vários."""
    t = re.sub(r"^\s*sticker\s*\|\s*", "", text.strip(), flags=re.I)
    key = snorm(t)
    toks = [STK_PT.get(x, x) for x in key.split() if x]
    exact, cands = None, []
    for name, p in NAMES["by_name"].items():
        if p.get("cat") != "Adesivos" or not name.startswith("Sticker | ") or p.get("kind") == "StatTrak":
            continue
        k = snorm(name[len("Sticker | "):])
        if k == key:
            exact = name
        if toks and all(x in k for x in toks):
            cands.append(name)
    if exact:
        return exact, []
    if len(cands) == 1:
        return cands[0], []
    return None, sorted(cands, key=lambda n: (len(n), n))[:8]


def view_sticker(model, phase, fmin, fmax, stk, smin):
    if not NAMES["by_name"].get(model):
        return None
    lo = float(fmin) if fmin is not None else None
    hi = float(fmax) if fmax is not None else None
    for v in (lo, hi):
        if v is not None and not (0.0 <= v <= 1.0):                  # recusa nan, inf e valores fora do float
            return None
    if (lo is None) != (hi is None) or (phase and phase not in (NAMES["by_name"][model]["phases"] or [])):
        return None
    if lo is not None and not valid_band(model, phase or "", lo, hi):    # só as faixas que o site oferece
        return None
    sname, opts = resolve_sticker(stk)
    if not sname:
        return {"error": "escolha", "opcoes": [o[len("Sticker | "):] for o in opts]}
    key = (model, phase or "", lo, hi, sname)
    now = time.time()
    ts, rows = STK_CACHE.get(key, (0, None))
    if rows is None or now - ts > STK_TTL:
        with STK_LOCK:
            ts, rows = STK_CACHE.get(key, (0, None))
            if rows is None or time.time() - ts > STK_TTL:
                if time.time() < STK_COOL["until"] or not budget_ok():
                    return {"error": "limite", "detalhe": "limite"}
                if not rl_allow("global", "stk-hora", STK_HOURLY, 3600.0):       # teto geral: ninguém esgota as consultas do dia
                    return {"error": "limite", "detalhe": "hora"}
                if len(STK_CACHE) > 3000:
                    for k in sorted(STK_CACHE, key=lambda k: STK_CACHE[k][0])[:1000]:
                        STK_CACHE.pop(k, None)
                p = {"marketHashName": model, "stickerMarketHashName": sname}
                if phase:
                    p["phase"] = phase
                if lo is not None:
                    p["wearRange"] = {"minValue": str(round(lo, 4)), "maxValue": str(round(hi, 4))}
                spend()
                try:
                    data = call(EP_ADV, p)
                except ApiError as e:
                    log("busca por adesivo (Advanced):", e.code)
                    if e.code == 429:
                        mark_daily_limit()
                        return {"error": "limite", "detalhe": "limite"}
                    return {"error": "ocupado", "detalhe": "erro %s" % e.code}
                rows = [norm(r, model) for r in data.get("items", [])]
                rows = [i for i in rows if i and (not phase or phase_key(i["phase"]) == phase)]
                rows.sort(key=lambda i: i["usd"])
                ts = time.time()
                STK_CACHE[key] = (ts, rows)
    core = [STK_PT.get(x, x) for x in snorm(sname.split("|")[1] if "|" in sname else sname).split() if x]
    def cnt(i):
        return sum(1 for x in i["stickers"] if all(t in snorm(x["name"]) for t in core))
    shown = rows
    aviso = ""
    if smin > 1:
        counted = [i for i in rows if cnt(i) >= smin]
        if counted or any(cnt(i) for i in rows):
            shown = counted
        else:
            aviso = "Não consegui contar os adesivos iguais; mostrando todos os anúncios com esse adesivo."
    return {"model": model, "phase": phase or "", "source": "advanced-sticker", "partial": False, "updated_at": ts,
            "scanned": len(rows), "matched": len(shown), "sticker": sname[len("Sticker | "):], "aviso": aviso,
            "items": [priced(i) for i in shown[:20]]}


# ---------------------------------------------------------------- busca por porcentagem de fade
# O endpoint Advanced filtra por fadeRange (em %, de 0 a 100). Cada busca gasta 1 das consultas do dia.
FADE_BANDS = [(80, 90), (90, 93), (93, 95), (95, 97), (97, 99), (99, 100), (0, 80)]  # as do app da UU (80-90 ... 99-100); (0,80) so por compatibilidade
FADE_HOURLY = int(env("FADE_HOURLY", "20"))


def is_fade_skin(model):
    return bool(re.search(r"\| Fade \(", model or ""))


def view_fade(model, phase, fmin, fmax, fade):
    if not NAMES["by_name"].get(model) or not is_fade_skin(model) or phase:
        return None
    m = re.fullmatch(r"(\d{1,3})-(\d{1,3})", fade or "")
    if not m or (int(m.group(1)), int(m.group(2))) not in FADE_BANDS:
        return None
    fa, fb = int(m.group(1)), int(m.group(2))
    lo = float(fmin) if fmin is not None else None
    hi = float(fmax) if fmax is not None else None
    for v in (lo, hi):
        if v is not None and not (0.0 <= v <= 1.0):
            return None
    if (lo is None) != (hi is None) or (lo is not None and not valid_band(model, "", lo, hi)):
        return None
    key = ("fade", model, lo, hi, fa, fb)
    now = time.time()
    ts, rows = STK_CACHE.get(key, (0, None))
    if rows is None or now - ts > STK_TTL:
        with STK_LOCK:
            ts, rows = STK_CACHE.get(key, (0, None))
            if rows is None or time.time() - ts > STK_TTL:
                if not budget_ok():
                    return {"error": "limite", "detalhe": "limite"}
                if not rl_allow("global", "fade-hora", FADE_HOURLY, 3600.0):
                    return {"error": "limite", "detalhe": "hora"}
                if len(STK_CACHE) > 3000:
                    for k in sorted(STK_CACHE, key=lambda k: STK_CACHE[k][0])[:1000]:
                        STK_CACHE.pop(k, None)
                p = {"marketHashName": model, "fadeRange": {"minValue": str(fa), "maxValue": str(fb)}}
                if lo is not None:
                    p["wearRange"] = {"minValue": str(round(lo, 4)), "maxValue": str(round(hi, 4))}
                spend()
                try:
                    data = call(EP_ADV, p)
                except ApiError as e:
                    log("busca por fade (Advanced):", e.code)
                    if e.code == 429:
                        mark_daily_limit()
                        return {"error": "limite", "detalhe": "limite"}
                    return {"error": "ocupado", "detalhe": "erro %s" % e.code}
                rows = [norm(r, model) for r in data.get("items", [])]
                rows = [i for i in rows if i]
                rows.sort(key=lambda i: i["usd"])
                ts = time.time()
                STK_CACHE[key] = (ts, rows)
    return {"model": model, "phase": "", "source": "advanced-fade", "partial": False, "updated_at": ts,
            "fade": "%d-%d" % (fa, fb), "items": [priced(i) for i in rows[:20]]}


# ---------------------------------------------------------------- Instagram (perfil e feedbacks)
IG_URL = env("IG_URL", "https://www.instagram.com/salamitoskins/")                  # link do perfil, ex.: https://www.instagram.com/seuusuario/
IG_POST = env("IG_POST_URL", "https://www.instagram.com/p/DQX2jdGEe7q/")            # link da postagem "Contribua com seu feedback"
IG_TOKEN = env("IG_TOKEN", "")              # token de acesso (opcional): sem ele, usa só feedbacks.json
IG_MEDIA = env("IG_MEDIA_ID", "")           # id numérico da postagem
IG_API_ENV = env("IG_API_BASE", "").rstrip("/")
IG_USER = env("IG_USER_ID", "17841457141469083")
IG_OWNER = (IG_URL.rstrip("/").rsplit("/", 1)[-1] if IG_URL else "").lower()
IG_STATE = {"token": IG_TOKEN, "last": None, "err": None, "media": IG_MEDIA}


def ig_api():
    """token IGAA... (login do Instagram) usa graph.instagram.com; token EAA... (usuário do sistema / login unificado) usa graph.facebook.com"""
    if IG_API_ENV:
        return IG_API_ENV
    return "https://graph.facebook.com" if IG_STATE["token"].startswith("EAA") else "https://graph.instagram.com"


def ig_me():
    return IG_USER if IG_STATE["token"].startswith("EAA") and not IG_API_ENV else "me"


def _http_json(url, timeout=8):
    req = urllib.request.Request(url, headers={"User-Agent": "salamito"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read(2_000_000).decode("utf-8", "replace"))


def ig_find_media():
    """acha o id da postagem pelo código do link (/p/CÓDIGO/), sem precisar copiar id nenhum"""
    m = re.search(r"/(?:p|reel)/([A-Za-z0-9_-]+)", IG_POST)
    if not m:
        return ""
    url = "%s/v21.0/%s/media?%s" % (ig_api(), ig_me(), urllib.parse.urlencode({"fields": "id,permalink", "limit": 100, "access_token": IG_STATE["token"]}))
    for _ in range(5):
        d = _http_json(url)
        for x in d.get("data") or []:
            if ("/" + m.group(1) + "/") in str(x.get("permalink") or ""):
                return str(x.get("id") or "")
        nxt = ((d.get("paging") or {}).get("next") or "")
        if not nxt.startswith(ig_api() + "/"):
            break
        url = nxt
    return ""


def ig_fetch():
    """lê os comentários da postagem pela API oficial do Instagram (nome, texto e data; a API não entrega foto)"""
    if not IG_STATE["media"]:
        IG_STATE["media"] = ig_find_media()
    if not IG_STATE["media"]:
        raise ValueError("postagem não encontrada")
    url = "%s/v21.0/%s/comments?%s" % (ig_api(), urllib.parse.quote(IG_STATE["media"], safe=""),
          urllib.parse.urlencode({"fields": "id,text,timestamp,username,hidden", "limit": 100, "access_token": IG_STATE["token"]}))
    out = []
    for _ in range(3):
        d = _http_json(url)
        out.extend(d.get("data") or [])
        nxt = ((d.get("paging") or {}).get("next") or "")
        if not nxt.startswith(ig_api() + "/"):
            break
        url = nxt
    return out


def ig_worker():
    while True:
        if IG_STATE["token"] and not IG_STATE["token"].startswith("EAA") and not IG_API_ENV.startswith("http://"):
            try:                                   # renova o token (vale 60 dias) enquanto o servidor estiver ligado
                d = _http_json("%s/refresh_access_token?%s" % (ig_api(), urllib.parse.urlencode({"grant_type": "ig_refresh_token", "access_token": IG_STATE["token"]})))
                if d.get("access_token"):
                    IG_STATE["token"] = d["access_token"]
            except Exception as e:
                log("instagram: falha ao renovar token:", type(e).__name__)
        time.sleep(86400)


def fb_clean(rows):
    seen, out = set(), []
    hide = {str(x).lower().lstrip("@") for x in (FB_FILE.get("ocultar") or [])}
    for r in sorted(rows, key=lambda x: str(x.get("timestamp") or x.get("d") or ""), reverse=True):
        u = str(r.get("username") or r.get("u") or "").strip().lstrip("@")[:40]
        t = " ".join(str(r.get("text") or r.get("t") or "").split())
        if not u or not re.fullmatch(r"[A-Za-z0-9._]{1,40}", u) or r.get("hidden"):
            continue
        if u.lower() in hide or u.lower() == IG_OWNER or u.lower() in seen:
            continue
        if len(t) < 6 or re.search(r"https?:|www\.|\.com\b", t, re.I):
            continue
        seen.add(u.lower())
        out.append({"u": u, "t": (t[:237] + "…") if len(t) > 240 else t, "d": str(r.get("timestamp") or r.get("d") or "")[:10]})
    return out


def _fb_file():
    try:
        d = json.loads((HERE / "feedbacks.json").read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


FB_FILE = _fb_file()


def fb_build():
    rows, live = [], False
    if IG_STATE["token"]:
        try:
            rows = ig_fetch(); live = True; IG_STATE["last"] = rows; IG_STATE["err"] = None
        except Exception as e:
            IG_STATE["err"] = type(e).__name__
            log("instagram: falha ao ler comentários:", type(e).__name__)
            rows = IG_STATE["last"] or []
    if not rows:
        rows = FB_FILE.get("manual") or []
    items = fb_clean(rows)
    return {"items": items[:24], "total": len(items), "ao_vivo": live}


def config_view():
    return {"min_order": float(env("MIN_ORDER_BRL", "20")), "foto": bool(SHOT_KEY), "whatsapp": WHATSAPP, "ig": IG_URL, "ig_post": IG_POST, "bands": BANDS_BY_WEAR, "wears": WEARS, "wear_range": WEAR_RANGE}


MIN_BRL = {"skin": float(env("MIN_BRL_SKIN", "5")), "Adesivos": float(env("MIN_BRL_STICKER", "10")),
           "Grafites": float(env("MIN_BRL_GRAFFITI", "10")), "Patches": float(env("MIN_BRL_PATCH", "10")),
           "Cápsulas": float(env("MIN_BRL_CAPSULE", "5")),
           "Chaveiros": float(env("MIN_BRL_CHARM", "5")),
           "Broches": float(env("MIN_BRL_PIN", "5"))}


# ---------------------------------------------------------------- cores (filtro de cor)
COLOR_NAMES = ["Vermelho", "Laranja", "Amarelo", "Verde", "Azul", "Roxo", "Rosa", "Marrom", "Branco", "Cinza", "Preto"]
COLOR_CATS = {"Rifles", "Pistolas", "SMGs", "Snipers", "Escopetas", "Metralhadoras", "Facas", "Luvas"}
# Ajustes manuais de cor: (trecho do nome, cores a tirar, cores a colocar, se True a lista vira só as cores a colocar)
COLOR_RULES = [
    ("Dragon King", ["Vermelho"], [], False), ("Mjölnir", ["Vermelho"], [], False), ("MP9 | Capillary", ["Vermelho"], [], False),
    ("USP-S | Caiman", ["Vermelho"], [], False), ("AUG | Momentum", ["Vermelho"], [], False), ("Galil AR | Firefight", ["Vermelho"], [], False),
    ("P2000 | Urban Hazard", ["Vermelho"], [], False),
    ("King Snake", ["Laranja"], [], False), ("Hand Wraps | Leather", ["Laranja"], [], False), ("M4A4 | Desert-Strike", ["Laranja"], [], False),
    ("Desert Storm", ["Laranja"], [], False), ("CaliCamo", ["Laranja"], [], False), ("P250 | Red Rock", ["Laranja"], [], False),
    ("SSG 08 | Sand Dune", ["Laranja"], [], False), ("MAG-7 | Sand Dune", ["Laranja"], [], False), ("Hand Wraps | Constrictor", ["Laranja"], [], False),
    ("Driver Gloves | Convoy", ["Laranja"], [], False), ("M4A4 | Hellfire", ["Laranja"], [], False), ("MP7 | Gunsmoke", ["Laranja"], [], False),
    ("UMP-45 | Grand Prix", ["Laranja"], [], False), ("Amber Fade", ["Laranja"], [], False), ("XM1014 | Grassland", ["Laranja"], [], False),
    ("Bloodhound Gloves | Shard", ["Laranja"], [], False),
    ("Needle Point", ["Laranja"], ["Vermelho"], False),
    ("Rust Coat", [], ["Marrom"], True), ("Desert Shamagh", [], ["Marrom"], True),
    ("FAMAS | Mecha Industries", [], ["Branco"], True), ("Nova | Rising Skull", [], ["Branco"], True),
    ("Gungnir", ["Amarelo"], ["Azul"], False), ("Hedge Maze", ["Amarelo"], ["Verde"], False),
    ("Moto Gloves | Boom", [], ["Cinza"], True), ("AWP | BOOM", ["Vermelho"], ["Laranja"], False),
    ("M4A4 | Cyber Security", [], ["Preto", "Azul", "Amarelo", "Vermelho"], True),
    ("Glock-18 | Water Elemental", [], ["Vermelho", "Azul"], True),
    ("USP-S | Cortex", ["Vermelho"], ["Rosa"], False), ("FAMAS | Survivor Z", ["Vermelho"], [], False),
    ("CZ75-Auto | Polymer", [], ["Branco", "Vermelho"], True),
    ("Bloodhound Gloves | Charred", ["Laranja"], ["Cinza"], False),
    ("Driver Gloves | Overtake", ["Laranja"], ["Amarelo"], False), ("Driver Gloves | Convoy", [], ["Marrom", "Verde"], True),
    ("Marble Fade", [], ["Azul", "Vermelho"], True),
    ("MAG-7 | Firestarter", ["Laranja"], ["Branco"], False),
    ("Hydra Gloves | Emerald", ["Laranja"], ["Verde"], False),
    ("MP7 | Special Delivery", ["Laranja"], [], False), ("MAC-10 | Tornado", ["Laranja"], [], False), ("MAC-10 | Grassland", ["Laranja"], [], False),
    ("Driver Gloves | Rezan the Red", [], ["Vermelho"], True),
    ("M4A4 | Tooth Fairy", ["Laranja"], [], False), ("Case Hardened", ["Laranja"], ["Amarelo"], False),
    ("| Slaughter", [], ["Vermelho"], True),
    ("Boreal Forest", [], ["Verde"], True), ("Forest DDPAT", [], ["Verde"], True), ("Spruce DDPAT", [], ["Verde"], True),
    ("P2000 | Granite Marbleized", ["Amarelo"], [], False), ("Galil AR | Cerberus", [], ["Amarelo", "Verde"], False),
    ("CZ75-Auto | Green Plaid", ["Amarelo"], ["Verde"], False), ("R8 Revolver | Llama Cannon", [], ["Preto"], True),
    ("MAC-10 | Nuclear Garden", [], ["Verde"], True), ("| Kami", [], ["Branco"], True), ("Mecha Industries", [], ["Branco"], True),
    ("MAC-10 | Disco Tech", ["Amarelo"], [], False), ("MP7 | Impire", [], ["Amarelo"], False), ("3rd Commando", [], ["Verde"], True),
    ("G3SG1 | Contractor", ["Laranja"], ["Verde"], False), ("| X-Ray", ["Laranja"], ["Vermelho"], False),
    ("XM1014 | Monster Melt", ["Laranja"], [], False), ("Consequence of the Jinn", [], ["Laranja", "Vermelho"], True),
    ("Glock-18 | Sand Dune", ["Laranja"], [], False), ("Sport Gloves | Red Racer", [], ["Vermelho"], True),
    ("Damascus Steel", [], ["Cinza"], True), ("Blue Steel", [], ["Azul"], True),
    ("AK-47 | The Outsiders", [], ["Laranja", "Verde"], True), ("Glock-18 | Block-18", [], ["Branco"], True),
    ("Tiger Tooth", [], ["Laranja"], True), ("Hydra Gloves | Mangrove", [], ["Verde"], True), ("USP-S | Overgrowth", [], ["Verde"], False),
    ("Safari Mesh", [], ["Verde"], True), ("MP9 | Airlock", [], ["Branco"], True), ("M4A1-S | Fatal Glitch", [], ["Verde"], True),
    ("MAG-7 | Counter Terrace", [], ["Verde", "Branco"], True), ("SSG 08 | Spring Twilly", [], ["Verde"], True),
    ("Five-SeveN | Neon Kimono", [], ["Verde"], True), ("Sport Gloves | Occult", [], ["Vermelho"], False),
    ("Five-SeveN | Coolant", ["Amarelo"], [], False), ("Hydra Gloves | Rattler", [], ["Verde"], True),
    ("Hand Wraps | Arboreal", [], ["Verde"], True), ("CZ75-Auto | Eco", [], ["Verde"], True),
    ("Sport Gloves | Pandora's Box", [], ["Roxo"], True), ("| Neon Rider", [], ["Rosa"], True), ("Freehand", [], ["Roxo"], True),
    ("AWP | Queen's Gambit", [], ["Amarelo"], True), ("Sport Gloves | Ultra Violent", [], ["Rosa", "Roxo"], True),
    ("P90 | Astral", [], ["Verde"], True), ("Sport Gloves | Violet Beadwork", [], ["Roxo"], True),
    ("Specialist Gloves | Sunburst", [], ["Laranja", "Azul"], True),
]
FADE_COLORS = ["Rosa", "Roxo"]


# Ajustes do dono (v76): valem por ultimo, inclusive sobre Fade/Doppler. (trecho, tirar, por, so_estas)
USER_COLORS = [
    ("CZ75-Auto | Polymer", ["Vermelho"], ["Cinza"], False), ("R8 Revolver | Memento", ["Laranja"], ["Cinza"], False),
    ("Driver Gloves | Diamondback", [], ["Marrom"], False), ("| Tornado", ["Amarelo"], ["Azul"], False),
    ("Bloodhound Gloves | Guerrilla", ["Amarelo"], [], False), ("M4A4 | Bullet Rain", ["Verde"], ["Vermelho"], False),
    ("Specialist Gloves | Lt. Commander", [], ["Amarelo"], True), ("Sport Gloves | Vice", [], ["Rosa"], True),
    ("Tec-9 | Decimator", [], ["Rosa"], False), ("Negev | Power Loader", [], ["Amarelo"], True),
    ("Desert Eagle | Kumicho Dragon", [], ["Roxo"], True), ("Hand Wraps | Overprint", [], ["Verde"], False),
    ("M4A4 | Temukau", [], ["Branco"], False), ("Case Hardened", [], ["Azul", "Amarelo"], True),
    ("Galil AR | Sugar Rush", [], ["Rosa"], True), ("Moto Gloves | Finish Line", [], ["Cinza", "Verde", "Branco"], True),
    ("AK-47 | Inheritance", [], ["Branco"], False), ("M4A1-S | Decimator", [], ["Rosa"], False),
    ("Specialist Gloves | Sunburst", [], ["Vermelho"], False), ("Glock-18 | Fade", [], ["Rosa"], True),
    ("Five-SeveN | Monkey Business", ["Azul"], ["Amarelo"], False), ("CaliCamo", [], ["Verde", "Vermelho", "Azul"], True),
    ("Catfight", [], ["Amarelo", "Verde"], True), ("MP5-SD | Phosphor", [], ["Verde"], False),
    ("USP-S | Monster Mashup", [], ["Verde"], True), ("AK-47 | Nightwish", [], ["Vermelho"], False),
    ("UMP-45 | Plastique", [], ["Verde"], True), ("CZ75-Auto | Pole Position", ["Azul"], [], False),
    ("Desert Eagle | Trigger Discipline", [], ["Preto", "Rosa"], True),
    ("Gold Toof", ["Rosa"], ["Roxo"], False),
    ('Desert Eagle | Blaze', ["Marrom"], [], False),
    ('AK-47 | Empress', ["Marrom"], [], False),
    ('AK-47 | Hydroponic', ["Marrom"], [], False),
    ('Bloodsport', ["Marrom"], [], False),
    ('Fire Serpent', ["Marrom"], [], False),
    ('King Snake', ["Marrom"], [], False),
    ('Neo-Noir', ["Marrom"], [], False),
    ('Asiimov', ["Marrom"], [], False),
    ('Crimson Kimono', ["Marrom"], [], False),
    ('Wild Lotus', ["Marrom"], [], False),
    ('Scarlet Shamagh', ["Marrom"], [], False),
    ('Wasteland Princess', ["Marrom"], [], False),
    ('| Palm', ["Marrom"], [], False),
    ('Mjölnir', ["Marrom"], [], False),
    ('Flip Knife | Black Laminate', ["Marrom"], [], False),
    ('Berries And Cherries', ["Marrom"], [], False),
    ('Gloves | Badlands', ["Marrom"], [], False),
    ('Nova | Blaze Orange', ["Marrom"], [], False),
    ('Specialist Gloves | Tiger Strike', ["Marrom"], [], False),
    ('Wildfire', ["Marrom"], [], False),
    ('Elite 1.6', ["Marrom"], [], False),
    ('MAG-7 | Prism Terrace', ["Marrom"], [], False),
    ('SSG 08 | Orange Filigree', ["Marrom"], [], False),
    ('UMP-45 | Crime Scene', ["Marrom"], [], False),
    ('AK-47 | Nightwish', ["Marrom"], [], False),
    ('Black Tie', ["Marrom"], [], False),
    ('Autotronic', ["Marrom"], [], False),
    ('| Bloodshot', ["Marrom"], [], False),
    ('Blood Pressure', ["Marrom"], [], False),
    ('XM1014 | Bone Machine', ["Marrom"], [], False),
    ('Baroque Sand', ["Marrom"], [], False),
    ('Tec-9 | Army Mesh', ["Marrom"], [], False),
    ('PP-Bizon | High Roller', ["Marrom"], [], False),
    ('Crimson Web', ["Marrom"], [], False),
    ('G3SG1 | Contractor', ["Marrom"], [], False),
    ('Specialist Gloves | Foundation', [], ['Laranja'], True),
    ('Ghost Protocol', [], ['Vermelho'], True),
    ('P90 | Shapewood', [], ['Amarelo'], True),
    ('Slingshot', [], ['Vermelho'], True),
    ('Chantico', [], ['Amarelo', 'Vermelho'], True),
    ('Kraken', [], ['Vermelho', 'Verde'], True),
    ('M249 | System Lock', [], ['Vermelho'], True),
    ('Red DDPAT', [], ['Vermelho'], True),
    ('Yellow-banded', [], ['Amarelo'], True),
    ('MP5-SD | Oxide Blaze', [], ['Laranja'], True),
    ('| Black Laminate', [], ['Preto'], True),
]


def color_fix(base, cs):
    cs = _color_fix0(base, cs)
    for key, rem, add, only in USER_COLORS:
        if key in base:
            cs = [c for c in cs if c not in rem]
            for a in add:
                if a not in cs:
                    cs.append(a)
            if only:
                cs = list(add)
    return cs


def _color_fix0(base, cs):
    cs = list(cs)
    if re.search(r"\| Fade$", base):
        return list(FADE_COLORS)
    if "Gamma Doppler" in base:
        return ["Verde"]
    if re.search(r"\| Doppler", base):
        return ["Azul"]
    if re.search(r"\bLore\b", base):
        return ["Amarelo"]
    if re.search(r"\| Night$", base):
        return ["Cinza"]
    if re.search(r"\| Stained$", base):
        return ["Cinza"]
    if base.startswith("★") and "|" not in base:       # faca lisa (Vanilla)
        return ["Cinza"]
    for key, rem, add, only in COLOR_RULES:
        if key in base:
            cs = [c for c in cs if c not in rem]
            for a in add:
                if a not in cs:
                    cs.append(a)
            if only:
                cs = list(add)
    return cs


COLORS = {"by_url": {}, "done": 0, "total": 0, "failed": 0}


def classify_image(img):
    """Cores dominantes da imagem de uma skin (até 2), a partir dos pixels visíveis."""
    img = img.convert("RGBA")
    img.thumbnail((48, 36))
    cnt, tot = {}, 0
    for r, g, b, a in img.getdata():
        if a < 110:
            continue
        h, sat, v = colorsys.rgb_to_hsv(r / 255, g / 255, b / 255)
        h *= 360
        if v < 0.2:
            n = "Preto"
        elif sat < 0.16:
            n = "Branco" if v > 0.78 else "Cinza"
        elif h >= 345 or h < 14:
            n = "Marrom" if (v < 0.5 and sat < 0.85) else "Vermelho"
        elif h < 40:
            n = "Marrom" if v < 0.55 else "Laranja"
        elif h < 68:
            n = "Marrom" if (v < 0.45) else "Amarelo"
        elif h < 165:
            n = "Verde"
        elif h < 258:
            n = "Azul"
        elif h < 300:
            n = "Roxo"
        else:
            n = "Rosa"
        cnt[n] = cnt.get(n, 0) + 1
        tot += 1
    if not tot:
        return []
    chroma = {k: c for k, c in cnt.items() if k not in ("Branco", "Cinza", "Preto")}
    if sum(chroma.values()) >= 0.18 * tot:
        pool = chroma
    else:
        pool = cnt
    ranked = sorted(pool.items(), key=lambda kv: -kv[1])
    out = [ranked[0][0]]
    if len(ranked) > 1 and ranked[1][1] >= 0.22 * sum(pool.values()):
        out.append(ranked[1][0])
    return out


def _fetch_color(url):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "SalamitoSkins/1.0"})
        with urllib.request.urlopen(req, timeout=20) as r:
            data = r.read(3_000_000)
        COLORS["by_url"][url] = classify_image(Image.open(io.BytesIO(data)))
    except Exception:  # noqa
        COLORS["failed"] += 1
        COLORS["by_url"][url] = None
    COLORS["done"] += 1


def color_worker():
    if Image is None:
        log("Pillow ausente: filtro de cor desligado")
        return
    from concurrent.futures import ThreadPoolExecutor
    while True:
        try:
            if not NAMES["by_name"]:
                time.sleep(20)
                continue
            urls = sorted({g["image"] for g in catalog_view(False)["items"] if g.get("image", "").startswith("https://")} - set(COLORS["by_url"]))
            if urls:
                COLORS["total"] = len(COLORS["by_url"]) + len(urls)
                COLORS["done"] = len(COLORS["by_url"])
                with ThreadPoolExecutor(max_workers=6) as ex:
                    list(ex.map(_fetch_color, urls))
                log("Cores analisadas:", {k: v for k, v in COLORS.items() if k != "by_url"})
        except Exception as e:  # noqa
            log("color_worker:", type(e).__name__)
        time.sleep(300)


def catalog_view(strict=True):
    groups = {}
    low = {}                       # skin -> desgastes que existem mas ficaram abaixo do preço mínimo (o site não os mostra)
    mult0 = rate_mult()
    for p in list(NAMES["by_name"].values()):
        if p["wear"] == NOWEAR:
            p = dict(p, cat=other_cat(p["name"]))
            if p["cat"] in EXCLUDED_CATS:
                continue
        if not (p["usd"] and p["usd"] > 0):
            continue
        floor = MIN_BRL["skin"] if (p["wear"] != NOWEAR or p["cat"] in ("Facas", "Luvas")) else MIN_BRL.get(p["cat"], 0)
        if mult0 and p["usd"] * mult0 < floor:      # abaixo do mínimo que compensa vender
            low.setdefault(p["base"], []).append(p["wear"])
            continue
        g = groups.setdefault(p["base"], {"base": p["base"], "cat": p["cat"], "kind": p["kind"], "phases": p["phases"],
                                          "image": "", "color": color_for(p), "wears": {}, "bands": {},
                                          "frange": list(frange_for(p)) if frange_for(p) else None})
        g["wears"][p["wear"]] = {"name": p["name"], "usd": p["usd"], "count": p["count"],
                                 "phases": p["doppler"] or None}
        g["bands"][p["wear"]] = bands_for(p)
        if not g["image"]:
            g["image"] = image_for(p["name"])
        if p["cat"] in ("Facas", "Luvas") and p["wear"] != NOWEAR:       # foto de cada desgaste (usada nos kits)
            _wi = image_for(p["name"])
            if _wi:
                g.setdefault("wear_images", {})[p["wear"]] = _wi
        if p["phases"] and p["base"] in PHASE_IMAGES and "phase_images" not in g:
            g["phase_images"] = PHASE_IMAGES[p["base"]]
            g["image"] = cover_image(p["base"], g["image"])
            g["color"] = "#27b5a0" if "Gamma Doppler" in p["base"] else "#2457e6"       # fundo combinando com a capa
    if strict and len(IMAGES) > 1000:      # adesivo sem foto (item novo ou nome diferente na base de imagens) não aparece
        for b in [b for b, g in groups.items() if g["cat"] == "Adesivos" and not g["image"]]:
            del groups[b]
    for g in groups.values():
        cs = COLORS["by_url"].get(g["image"]) or []
        if g["cat"] in COLOR_CATS:                    # filtro de cor só para skins (sem caixas, adesivos, agentes, músicas...)
            fixed = color_fix(g["base"], cs)
            if fixed:
                g["cores"] = fixed
    for b, ws in low.items():
        if b in groups:
            groups[b]["low"] = ws
    mult = rate_mult()
    top = max([w["usd"] for g in groups.values() for w in g["wears"].values() if w["usd"]] or [0])
    if mult:                                       # converte aqui: o navegador só recebe reais (e mult=1), nunca o valor de origem
        for g in groups.values():
            for w in g["wears"].values():
                w["usd"] = round(w["usd"] * mult, 2)
                if w["phases"]:
                    w["phases"] = {k: (dict(v, usd=round(v["usd"] * mult, 2)) if isinstance(v, dict) and v.get("usd") else v) for k, v in w["phases"].items()}
    return {"updated_at": NAMES["at"], "complete": bool(NAMES.get("stats")), "cores_ok": Image is not None,
            "cores_pct": (round(100 * COLORS["done"] / COLORS["total"]) if COLORS["total"] else 0), "mult": (1 if mult else None), "max_brl": round(top * mult, 2) if mult else None, "items": list(groups.values())}


def _cat_counts():
    out = {}
    for p in list(NAMES["by_name"].values()):
        c = other_cat(p["name"]) if p["wear"] == NOWEAR else p["cat"]
        out[c] = out.get(c, 0) + 1
    return out


def health_view():
    return {"inventario_cliente": dict(TR_STAT, caminho_configurado=("api" if INV_API_URL else ("proxy" if STEAM_PROXY else "só direto (Steam costuma dar 429 no Render)"))), "rates_age_s": round(time.time() - RATES["at"]) if RATES["at"] else None, "advanced_used_today": BUDGET["used"],
            "advanced_limit": ADV_DAILY_LIMIT, "v2_item_size": V2_ITEMS["n"], "advanced_ultimas": ADV_LOG[-10:], "salvamento_externo": ("ok" if REMOTE["ok"] else ("erro" if REMOTE_ON else "desligado")), "cotacoes_wise": {k: RATES.get(k) for k in ("USDBRL", "USDCNY", "CNYBRL")}, "multiplicador_usd": rate_mult(), "advanced_blocked": BUDGET["blocked"], "advanced_ritmo_liberado": round(pace_allowed(), 1), "faixas_em_memoria": len(BANDS), "lista_precos_idade_s": (round(time.time() - NAMES["at"]) if NAMES.get("at") else None), "v2_mais_velho_s": (round(time.time() - min([t for t, _ in V2.values() if t] or [time.time()]))), "v2_maxage_s": V2_MAXAGE,
            "items_in_catalog": len(NAMES["by_name"]), "catalog_stats": NAMES.get("stats"),
            "conferir": [{"item": n, "usd_da_api": p["usd"], "brl_no_site": brl_price(p["usd"]) if p["usd"] else None,
                          "se_o_numero_da_api_for_dolar_equivale_a_yuan": round(p["usd"] * RATES["USDCNY"], 2) if p["usd"] and RATES.get("USDCNY") else None}
                         for n, p in sorted(NAMES["by_name"].items(), key=lambda kv: kv[1]["usd"] or 0, reverse=True)[:1]
                         + sorted(NAMES["by_name"].items())[:4]], "images": len(IMAGES), "rarities": len(RARITY), "float_ranges": len(FRANGE),
            "knives_updated_at": KNIVES["at"], "price_mode": PRICE_MODE, "stickers_loaded": len(STICKERS), "categorias": _cat_counts(), "carga": NAMES.get("progress"), "pins_brutos": PINRAW}



# ---------------------------------------------------------------- inventário próprio (Steam)
# Lê o inventário PÚBLICO de CS2 da loja (sem login, sem bot, sem chave) e o publica como anúncios:
# "Entrega imediata" (liberado para troca) e "Trade Protect" (com os dias que faltam). A troca é sempre feita à mão.
STEAM_ID = env("STEAM_ID", "76561199823313958")
INV_REFRESH = float(env("INV_REFRESH", "300"))                # segundos entre leituras do inventário
INV_MARGIN = float(env("INV_MARGIN", "0.015"))                # R$ por yuan acima da cotação Wise (sem o 1% do catálogo)
INV_PAGE = int(env("INV_PAGE", "200"))
INV_STATE = Path(env("INV_STATE_FILE", str(STATE.parent / "inv_state.json")))
INV_FILE = HERE / "inventario.json"                           # opcional: {"preco": {"<nome ou id da peça>": R$}, "ocultar": ["<nome ou id>"]}
INV_IMG = "https://community.cloudflare.steamstatic.com/economy/image/"
INV_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"
INV_LOCK = threading.Lock()
INV = {"at": 0.0, "ok_at": 0.0, "items": [], "err": "", "fails": 0}
INV_RES = {}                                                  # id da peça -> quantidade reservada
INV_MIN_BRL = float(env("INV_MIN_BRL", "100"))                 # abaixo disso a peça não aparece no site
INV_PRICES = {}                                               # id da peça -> preço manual em R$ (definido no painel)
INV_MODE = {"modo": env("INV_MODO", "auto")}                # "manual": só aparece peça com preço definido por você; "auto": preço sugerido, com ajuste manual
INV_SNAP = {"at": 0.0, "items": []}                           # inventário COMPLETO importado do navegador do dono (logado): inclui o Trade Protect, que a Steam não mostra ao público, e serve de reserva se a Steam recusar o servidor
INV_OV = {"preco": {}, "ocultar": set()}
BRT = timezone(timedelta(hours=-3))
_MON = {m: i + 1 for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}


def parse_steam_date(s):
    if not isinstance(s, str):
        return None
    m = re.search(r"(\d{1,2}) ([A-Z][a-z]{2})(?:,? (\d{4}))? @ (\d{1,2}):(\d{2})\s*([ap]m)", s)
    try:
        if m and m.group(2) in _MON:                       # texto do Trade Protect na conta do dono: "until 20 Nov @ 9:00am"
            now = datetime.now(BRT)
            dt = datetime(int(m.group(3) or now.year), _MON[m.group(2)], int(m.group(1)), int(m.group(4)) % 12 + (12 if m.group(6) == "pm" else 0), int(m.group(5)), tzinfo=BRT)
            if not m.group(3) and dt < now - timedelta(days=2):
                dt = dt.replace(year=dt.year + 1)
            return dt.timestamp()
    except ValueError:
        return None
    m = re.search(r"([A-Z][a-z]{2}) (\d{1,2}), (\d{4}) \((\d{1,2}):(\d{2}):(\d{2})\) GMT", s)
    try:
        if m and m.group(1) in _MON:
            return datetime(int(m.group(3)), _MON[m.group(1)], int(m.group(2)), int(m.group(4)), int(m.group(5)), int(m.group(6)), tzinfo=timezone.utc).timestamp()
        m = re.search(r"(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})", s)
        if m:
            return datetime(*[int(x) for x in m.groups()], tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None
    return None


def inv_hold_ts(d):
    """momento em que o Trade Protect acaba, se a Steam informar (campo cache_expiration ou texto 'Tradable After')"""
    cands = [d.get("cache_expiration")]
    for lst in (d.get("owner_descriptions") or [], d.get("descriptions") or []):
        for x in lst:
            v = x.get("value") if isinstance(x, dict) else None
            if isinstance(v, str) and re.search(r"(?i)(tradable|tradeable|marketable) after|trade-protected|trade protect", v):
                cands.append(v)
    ts = [t for t in (parse_steam_date(c) for c in cands) if t]
    return max(ts) if ts else None


def inv_parse(pages):
    now = time.time()
    singles, stacks = [], {}
    for j in pages:
        dm = {(d.get("classid"), d.get("instanceid")): d for d in (j.get("descriptions") or []) if isinstance(d, dict)}
        pm = {}
        for a in j.get("asset_properties") or []:
            if isinstance(a, dict):
                pm[str(a.get("assetid"))] = a.get("asset_properties") or []
        for a in j.get("assets") or []:
            d = dm.get((a.get("classid"), a.get("instanceid")))
            name = (d or {}).get("market_hash_name") or ""
            if not name:
                continue
            p = parse_name(name)
            if not p or p["cat"] in EXCLUDED_CATS or p["cat"] == "Outros":
                continue
            hold = inv_hold_ts(d)
            if not (hold and hold > now) and d.get("tradable") != 1 and not hold:
                continue                                              # medalhas, caixas de armazenamento, itens que nunca saem da conta
            asset = str(a.get("assetid"))
            props = pm.get(asset, [])
            flt = seed = cert = None
            for pr in props:
                try:
                    if pr.get("propertyid") == 2:
                        flt = float(pr.get("float_value"))
                    elif pr.get("propertyid") == 1:
                        seed = int(pr.get("int_value"))
                    elif pr.get("propertyid") == 6:
                        cert = str(pr.get("string_value") or "")
                except (TypeError, ValueError):
                    pass
            img = d.get("icon_url") or ""
            image = (INV_IMG + img + "/256fx256f") if re.fullmatch(r"[\w-]{10,300}", img) else ""
            if p["wear"] != NOWEAR and flt is None:
                continue                                              # skin sem float informado: não anuncia com dado faltando
            if p["wear"] != NOWEAR or flt is not None:
                insp = ("steam://run/730//+csgo_econ_action_preview%20" + cert) if cert and re.fullmatch(r"[0-9A-Fa-f]{20,400}", cert) else ""
                stk = decode_stickers(insp) if insp else []
                if not stk:
                    html = " ".join(x.get("value", "") for x in (d.get("descriptions") or []) if isinstance(x, dict))
                    stk = [{"name": s} for s in re.findall(r"title=[\"']Sticker: ([^\"']{1,120})[\"']", html)]
                singles.append({"id": opaque_id("inv|" + asset), "asset": asset, "model": name, "cat": p["cat"], "float": flt, "seed": seed,
                                "stickers": stk, "image": image, "inspect": insp, "hold": hold, "count": 1, "wear": p["wear"], "maxusd": 0})
            else:
                try:
                    n = max(1, int(a.get("amount") or 1))
                except (TypeError, ValueError):
                    n = 1
                key = (a.get("classid"), a.get("instanceid"), int(hold or 0))
                if key in stacks:
                    stacks[key]["count"] += n
                else:
                    stacks[key] = {"id": opaque_id("inv|stack|%s|%s|%d" % key), "asset": "", "model": name, "cat": p["cat"], "float": None, "seed": None,
                                   "stickers": [], "image": image, "inspect": "", "hold": hold, "count": n, "wear": NOWEAR, "maxusd": 0}
    return singles + list(stacks.values())


def inv_fetch():
    pages, last = [], ""
    for _ in range(40):
        q = {"l": "english", "count": str(INV_PAGE)}
        if last:
            q["start_assetid"] = last
        req = urllib.request.Request("https://steamcommunity.com/inventory/%s/730/2?%s" % (STEAM_ID, urllib.parse.urlencode(q)),
                                     headers={"User-Agent": INV_UA, "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=30) as r:
            j = json.load(r)
        if not isinstance(j, dict) or not j.get("success"):
            raise RuntimeError("resposta sem sucesso")
        pages.append(j)
        if not j.get("more_items"):
            return pages
        last = str(j.get("last_assetid") or "")
        if not last:
            break
        time.sleep(1.5)
    raise RuntimeError("inventário incompleto")                        # melhor manter a última lista boa do que publicar pela metade


# Salvamento externo (v79): o Render gratis apaga o disco a cada deploy. Com UPSTASH_REDIS_REST_URL e UPSTASH_REDIS_REST_TOKEN
# (Redis gratis da Upstash) os precos salvos, reservas, modo e a ultima importacao do inventario ficam fora do Render e voltam sozinhos.
REDIS_URL = env("UPSTASH_REDIS_REST_URL", "").rstrip("/")
REDIS_TOKEN = env("UPSTASH_REDIS_REST_TOKEN", "")
REDIS_KEY = env("STATE_REDIS_KEY", "salamito:inv_state")
REMOTE_ON = REDIS_URL.startswith("https://") and bool(REDIS_TOKEN)
REMOTE = {"ok": None, "at": 0.0, "err": "", "bytes": 0}
_PUSH = threading.Event()


def redis_cmd(cmd, timeout=20):
    req = urllib.request.Request(REDIS_URL, json.dumps(cmd).encode(), method="POST",
                                 headers={"Authorization": "Bearer " + REDIS_TOKEN, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read(8000000)).get("result")


def bands_dump():
    with LOCK:
        rows = sorted(BANDS.items(), key=lambda kv: -kv[1][0])[:150]
        return [[list(k), ts, list(items)[:10]] for k, (ts, items) in rows if ts > 0]


def bands_restore(rows):
    now, n = time.time(), 0
    for r in rows if isinstance(rows, list) else []:
        try:
            k, ts, items = r
            model, phase, lo, hi = k
            ts = float(ts)
            if not isinstance(model, str) or not isinstance(phase, str) or now - ts > 86400 or ts > now + 60:
                continue
            lo = None if lo is None else float(lo)
            hi = None if hi is None else float(hi)
            if not isinstance(items, list) or not all(isinstance(i, dict) and isinstance(i.get("usd"), (int, float)) and isinstance(i.get("float"), (int, float)) for i in items):
                continue
            with LOCK:
                if (model, phase, lo, hi) not in BANDS:
                    BANDS[(model, phase, lo, hi)] = (ts, items[:10])
                    n += 1
        except (TypeError, ValueError):
            continue
    return n


def inv_state_dict():
    bands = bands_dump()                                           # fora do INV_LOCK: nunca segura os dois travas ao mesmo tempo
    with INV_LOCK:
        return {"res": dict(INV_RES), "snap": {"at": INV_SNAP["at"], "items": list(INV_SNAP["items"])}, "prices": dict(INV_PRICES), "modo": INV_MODE["modo"], "budget": dict(BUDGET), "bands": bands}


def remote_pull():
    try:
        v = redis_cmd(["GET", REDIS_KEY])
        REMOTE.update(ok=True, at=time.time(), err="")
        if not v:
            return None
        return json.loads(zlib.decompress(base64.b64decode(v)).decode())
    except Exception as e:  # noqa
        REMOTE.update(ok=False, err=type(e).__name__)
        log("Salvamento externo (leitura) falhou:", type(e).__name__)
        return None


def remote_worker():
    while True:
        _PUSH.wait()
        time.sleep(2)                                              # junta varias mudancas seguidas
        _PUSH.clear()
        try:
            blob = base64.b64encode(zlib.compress(json.dumps(inv_state_dict()).encode(), 6)).decode()
            redis_cmd(["SET", REDIS_KEY, blob])
            REMOTE.update(ok=True, at=time.time(), err="", bytes=len(blob))
        except Exception as e:  # noqa
            REMOTE.update(ok=False, err=type(e).__name__)
            log("Salvamento externo falhou:", type(e).__name__)
            time.sleep(30)
            _PUSH.set()


def inv_apply_state(s):
    b = s.get("budget")
    if isinstance(b, dict) and b.get("day") == _today():           # mesmo dia da fonte: nunca volta a contagem para tras
        with LOCK:
            if BUDGET["day"] != _today():
                BUDGET.update(day=_today(), used=0, blocked=False)
            BUDGET["used"] = max(BUDGET["used"], int(b.get("used") or 0))
            BUDGET["blocked"] = bool(BUDGET["blocked"] or b.get("blocked"))
    nb = bands_restore(s.get("bands"))
    if nb:
        log("Faixas de float restauradas do salvamento externo:", nb)
    INV_RES.update({k: int(v) for k, v in (s.get("res") or {}).items() if re.fullmatch(r"[0-9a-f]{16}", str(k)) and int(v) > 0})
    INV_PRICES.update({k: float(v) for k, v in (s.get("prices") or {}).items() if re.fullmatch(r"[0-9a-f]{16}", str(k)) and 0 < float(v) <= 1000000})
    if s.get("modo") in ("manual", "auto"):
        INV_MODE["modo"] = s["modo"]
    h = s.get("snap") or s.get("held") or {}
    if isinstance(h.get("items"), list):
        INV_SNAP.update(at=float(h.get("at") or 0), items=[i for i in h["items"] if isinstance(i, dict) and re.fullmatch(r"[0-9a-f]{16}", str(i.get("id")))])


def inv_load_files():
    s = None
    if REMOTE_ON:
        threading.Thread(target=remote_worker, daemon=True).start()
        s = remote_pull()
        if s:
            log("Estado do inventario restaurado do salvamento externo:", len(s.get("prices") or {}), "precos")
    try:
        if not s:
            s = json.loads(INV_STATE.read_text())
            if REMOTE_ON and REMOTE["ok"]:
                _PUSH.set()                                        # primeira vez: sobe o que ja existe
        if s:
            inv_apply_state(s)
    except (OSError, ValueError, TypeError, AttributeError):
        pass


def inv_save_state():
    resp_clear("inv")                                              # mudou preço, reserva ou importação: a lista pública se refaz já
    try:
        INV_STATE.write_text(json.dumps({"res": INV_RES, "snap": INV_SNAP, "prices": INV_PRICES, "modo": INV_MODE["modo"]}))
    except OSError:
        pass
    if REMOTE_ON:
        _PUSH.set()


def inv_load_overrides():
    try:
        o = json.loads(INV_FILE.read_text(encoding="utf-8"))
        pv = {str(k): float(v) for k, v in (o.get("preco") or {}).items() if float(v) > 0}
        INV_OV.update(preco=pv, ocultar={str(x) for x in (o.get("ocultar") or [])})
    except (OSError, ValueError, TypeError, AttributeError):
        pass


def inv_worker():
    inv_load_files()
    while True:
        try:
            inv_load_overrides()
            items = inv_parse(inv_fetch())
            with INV_LOCK:
                INV.update(items=items, at=time.time(), ok_at=time.time(), err="", fails=0)
            log("Inventário próprio:", len(items), "anúncios")
        except Exception as e:  # noqa
            with INV_LOCK:
                INV.update(at=time.time(), err=("HTTP %s" % e.code) if isinstance(e, urllib.error.HTTPError) else type(e).__name__, fails=INV["fails"] + 1)
            log("Inventário falhou:", type(e).__name__)
        time.sleep(INV_REFRESH * min(1 + INV["fails"], 6))


def inv_mult(rates=None):
    r = rates or RATES
    if not r.get("at") or time.time() - r["at"] > RATE_MAX_AGE:
        return None
    if PRICE_MODE == "cny":
        return (r["CNYBRL"] + INV_MARGIN) if r.get("CNYBRL") else None
    if PRICE_MODE == "usd_direct" and YUAN_RULE:
        return UU_CNY_PER_USD * (r["CNYBRL"] + INV_MARGIN) if r.get("CNYBRL") else None
    return (r["USDBRL"] + INV_MARGIN * r["USDCNY"]) if r.get("USDBRL") and r.get("USDCNY") else None


def inv_price(it):
    """preço do anúncio: o que você definiu no painel; sem ele, só vale a sugestão se o modo for automático"""
    m = INV_PRICES.get(it["id"])
    if m:
        return round(m, 2), None
    if INV_MODE["modo"] == "manual":
        return None, "aguardando o seu preço"
    return inv_auto(it)


DOPPLER_PHASE = {415: "Ruby", 416: "Sapphire", 417: "Black Pearl", 418: "P1", 419: "P2", 420: "P3", 421: "P4",
                 568: "Emerald", 569: "P1", 570: "P2", 571: "P3", 572: "P4"}


def inv_paint(link):
    """índice da pintura (campo 4) do código de inspeção; dá a phase dos Dopplers e Gamma Dopplers de faca"""
    try:
        raw = _insp_raw(link)
        if raw is None:
            return None
        i = 0
        while i < len(raw):
            key, i = _varint(raw, i)
            fn, wt = key >> 3, key & 7
            if wt == 0:
                v, i = _varint(raw, i)
                if fn == 4:
                    return v
            elif wt == 2:
                ln, i = _varint(raw, i)
                i += ln
            elif wt == 5:
                i += 4
            elif wt == 1:
                i += 8
            else:
                break
    except Exception:
        pass
    return None


def inv_phase(it):
    if "Doppler" not in it["model"] or it.get("cat") != "Facas":
        return ""
    return DOPPLER_PHASE.get(inv_paint(it.get("inspect")), "")


try:
    FADE_TAB = json.loads((HERE / "fade.json").read_text(encoding="utf-8"))   # porcentagem de Fade por pattern, de cada arma (tabela aberta chescos/csgo-fade-percentage-calculator)
except Exception:
    FADE_TAB = {}


def inv_fade(it):
    m = re.fullmatch(r"(?:★ )?(?:StatTrak™ )?(?:Souvenir )?(.+?) \| Fade \([^)]+\)", it.get("model") or "")
    seed = it.get("seed")
    arr = FADE_TAB.get(m.group(1)) if m else None
    if arr and isinstance(seed, int) and 0 <= seed < len(arr):
        return arr[seed]
    return None


def inv_auto(it):
    """sugestão: menor preço do mesmo item no mercado x (cotação Wise do yuan + R$ 0,015). Preço do inventario.json vence."""
    pv = INV_OV["preco"]
    for k in (it.get("asset"), it["model"]):
        if k and k in pv:
            return round(pv[k], 2), None
    p = NAMES["by_name"].get(it["model"])
    usd = p.get("usd") if p else None
    if "Doppler" in it["model"]:
        ph = inv_phase(it)
        d = ((p or {}).get("doppler") or {}).get(ph) if ph else None
        if not (isinstance(d, dict) and d.get("usd")):
            return None, "Doppler: phase não reconhecida (pintura %s), defina o preço manual" % inv_paint(it.get("inspect"))
        usd = d["usd"]
    m = inv_mult()
    if not p or not usd:
        return None, "sem preço de referência no catálogo"
    if m is None:
        return None, "cotação Wise indisponível"
    brl = round(usd * m, 2)
    floor = MIN_BRL["skin"] if (p["wear"] != NOWEAR or it["cat"] in ("Facas", "Luvas")) else MIN_BRL.get(it["cat"], 0)
    if brl < floor:
        return None, "abaixo do preço mínimo do site"
    return brl, None


def inv_color(it):
    """cor do fundo do card na loja: facas/luvas vermelho; skins pela raridade (vermelha, rosa, roxa, azul...); Doppler sem phase fica como estava"""
    name = it.get("model") or ""
    if it.get("cat") in ("Facas", "Luvas") or name.startswith("\u2605"):
        return "" if ("Doppler" in name) else KG_COLOR
    base = base_of(name)
    return RARITY.get(base) or RARITY.get(re.sub(r"^(StatTrak\u2122 |Souvenir )", "", base)) or ""


def inv_rows(admin=False):
    now = time.time()
    with INV_LOCK:
        pub_ok = bool(INV["ok_at"]) and now - INV["ok_at"] < INV_REFRESH * 4
        if pub_ok:                                                    # leitura pública da Steam em dia: ela manda; só o Trade Protect vem da importação
            items = list(INV["items"])
            have = {i["id"] for i in items}
            items += [h for h in INV_SNAP["items"] if h["id"] not in have and h.get("hold") and h["hold"] > now]
        else:                                                         # a Steam recusou o servidor: vale a última importação completa
            items = list(INV_SNAP["items"])
    out = []
    for it in items:
        hidden = it["model"] in INV_OV["ocultar"] or (it["asset"] and it["asset"] in INV_OV["ocultar"])
        res = INV_RES.get(it["id"], 0)
        left = it["count"] - res
        price, why = inv_price(it)
        sug = inv_auto(it)[0] if admin else None
        if price is not None and price < INV_MIN_BRL and not admin:
            price = None                                              # abaixo do mínimo: não aparece no site
        hold = it["hold"] if it["hold"] and it["hold"] > now else None
        note_insp(it["inspect"])
        row = {"id": it["id"], "model": it["model"], "cat": it["cat"], "float": it["float"], "seed": it["seed"], "phase": inv_phase(it), "fade": inv_fade(it),
               "stickers": it["stickers"], "image": it["image"], "color": inv_color(it), "inspect": it["inspect"], "usd": price, "brl": price, "count": max(left, 0),
               "hold_until": int(hold) if hold else None, "hold_days": (int((hold - now) // 86400) + 1) if hold else None}
        if admin:
            row.update(asset=it["asset"], total=it["count"], reservado=res, oculto=bool(hidden), motivo=why, sug=sug, preco=INV_PRICES.get(it["id"]),
                       adesivos=len(it["stickers"]), pintura=inv_paint(it.get("inspect")) if "Doppler" in it["model"] and not inv_phase(it) else None, no_site=bool(not hidden and left > 0 and price is not None and price >= INV_MIN_BRL))
            out.append(row)
        elif not hidden and left > 0 and price is not None:
            out.append(row)
    return out


def inv_view():
    now = time.time()
    with INV_LOCK:
        ok_at, snap_at = INV["ok_at"], INV_SNAP["at"]
    pub_ok = bool(ok_at) and now - ok_at < INV_REFRESH * 4
    at = ok_at if pub_ok else snap_at
    return {"updated_at": at, "stale": bool(at and now - at > (INV_REFRESH * 4 if pub_ok else 86400)), "ready": bool(at), "items": inv_rows()}


def inv_find(iid):
    for r in inv_rows():
        if r["id"] == iid:
            return r
    return None


def inv_reserve(data):
    if not isinstance(data, dict) or not re.fullmatch(r"[0-9a-f]{16}", str(data.get("id", ""))):
        return {"ok": False, "motivo": "id inválido"}
    try:
        n = int(data.get("n", 0))
    except (TypeError, ValueError):
        return {"ok": False, "motivo": "quantidade inválida"}
    with INV_LOCK:
        tot = next((it["count"] for it in INV["items"] + INV_SNAP["items"] if it["id"] == data["id"]), None)
    if tot is None:
        return {"ok": False, "motivo": "peça não encontrada"}
    n = max(0, min(n, tot))
    if n:
        INV_RES[data["id"]] = n
    else:
        INV_RES.pop(data["id"], None)
    inv_save_state()
    return {"ok": True, "reservado": n}


def inv_import(data):
    """recebe o inventário COMPLETO copiado da página logada do dono (contextos 2 e 16 da Steam): liberado + Trade Protect"""
    if not isinstance(data, dict) or not isinstance(data.get("assets"), list) or not 0 < len(data["assets"]) <= 6000:
        return {"ok": False, "motivo": "dados inválidos"}
    try:
        items = inv_parse([data])
    except Exception:  # noqa
        return {"ok": False, "motivo": "não consegui ler esse conteúdo"}
    now = time.time()
    em = data.get("em")                                               # cópia guardada no navegador do dono: mantém a hora original da importação
    at = float(em) if isinstance(em, (int, float)) and not isinstance(em, bool) and now - 7 * 86400 <= em <= now else now
    with INV_LOCK:
        INV_SNAP.update(at=at, items=items)
    inv_save_state()
    held = [i for i in items if i.get("hold") and i["hold"] > now]
    return {"ok": True, "pecas": sum(i["count"] for i in items), "anuncios": len(items), "em_protecao": sum(i["count"] for i in held)}


def inv_set_prices(data):
    if not isinstance(data, dict):
        return {"ok": False, "motivo": "dados inválidos"}
    n = 0
    st = data.get("set")
    if isinstance(st, dict):
        if len(st) > 3000:
            return {"ok": False, "motivo": "itens demais"}
        for k, v in st.items():
            if not re.fullmatch(r"[0-9a-f]{16}", str(k)):
                continue
            if v is None:
                if INV_PRICES.pop(k, None) is not None:
                    n += 1
                continue
            try:
                v = round(float(v), 2)
            except (TypeError, ValueError):
                continue
            if 0 < v <= 1000000:
                INV_PRICES[k] = v
                n += 1
    if data.get("modo") in ("manual", "auto"):
        INV_MODE["modo"] = data["modo"]
    inv_save_state()
    return {"ok": True, "alterados": n, "modo": INV_MODE["modo"], "precos": len(INV_PRICES)}


def inv_band_ref(iid):
    """referência pelo float: menor preço entre os anúncios do mesmo item na mesma faixa de float (usa 1 consulta do dia, guardada por 10 min)"""
    with INV_LOCK:
        it = next((i for i in INV["items"] + INV_SNAP["items"] if i["id"] == iid), None)
    if not it or it.get("float") is None:
        return {"ok": False, "motivo": "peça sem float"}
    p = NAMES["by_name"].get(it["model"])
    if not p or p.get("phases"):
        return {"ok": False, "motivo": "sem referência por faixa para este item (Doppler ou fora do catálogo)"}
    f = it["float"]
    band = next(([lo, hi] for lo, hi in bands_for(p) if lo <= f < hi or (hi >= 1.0 and f <= hi)), None)
    if not band:
        return {"ok": False, "motivo": "float fora das faixas conhecidas"}
    key = (it["model"], "", band[0], band[1])
    now = time.time()
    with LOCK:
        HOT_BANDS[key] = now
        ts, items = BANDS.get(key, (0, []))
        if now - ts > BAND_TTL and key not in QUEUE and len(QUEUE) < 300:
            QUEUE.insert(0, key)
    m = inv_mult()
    out = {"ok": True, "faixa": band, "float": f, "carregando": ts == 0, "n": len(items), "cota_ok": budget_ok(STK_RESERVE)}
    if items and m:
        out["min"] = round(min(i["usd"] for i in items) * m, 2)
        out["top"] = [{"preco": round(i["usd"] * m, 2), "float": i["float"]} for i in items[:3]]
    return out


def hold_txt(ts):
    return datetime.fromtimestamp(ts, BRT).strftime("%d/%m/%Y")


# ---------------------------------------------------------------- segurança
import collections
ADMIN_KEY = env("ADMIN_KEY", "")                  # sem chave (ou com menos de 16 caracteres), as rotas de conferência ficam desligadas
RL = {}
RL_LOCK = threading.Lock()
SEC_HEADERS = [("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"), ("Referrer-Policy", "no-referrer"),
               ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()"),
               ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
               ("Cross-Origin-Opener-Policy", "same-origin"), ("Cross-Origin-Resource-Policy", "same-origin")]
CSP_BASE = "default-src 'none'; img-src 'self' data: https://*.steamstatic.com; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'"
CSP_API = "default-src 'none'; frame-ancestors 'none'"
_CSP_CACHE = {}


def csp_for_html(path, body):
    """política de conteúdo: só roda o script que está no próprio arquivo (conferido por hash)"""
    key = (str(path), len(body), hash(body))
    if key not in _CSP_CACHE:
        hs = ["'sha256-%s'" % base64.b64encode(hashlib.sha256(m.encode("utf-8")).digest()).decode()
              for m in re.findall(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", body.decode("utf-8", "replace"), re.S)]
        _CSP_CACHE.clear()
        _CSP_CACHE[key] = "script-src " + " ".join(hs or ["'none'"]) + "; " + CSP_BASE
    return _CSP_CACHE[key]


def rl_allow(ip, bucket, limit, window=60.0):
    now = time.time()
    with RL_LOCK:
        if len(RL) > 20000:
            for k in [k for k, d in RL.items() if not d or now - d[-1] > 300]:
                RL.pop(k, None)
        d = RL.setdefault((ip, bucket), collections.deque())
        while d and now - d[0] > window:
            d.popleft()
        if len(d) >= limit:
            return False
        d.append(now)
        return True


# ---------------------------------------------------------------- QR Code (modo byte, correção M, versões 1 a 12) e Pix copia e cola
_QR_EC = {1: (10, [(1, 16)]), 2: (16, [(1, 28)]), 3: (26, [(1, 44)]), 4: (18, [(2, 32)]), 5: (24, [(2, 43)]), 6: (16, [(4, 27)]),
          7: (18, [(4, 31)]), 8: (22, [(2, 38), (2, 39)]), 9: (22, [(3, 36), (2, 37)]), 10: (26, [(4, 43), (1, 44)]),
          11: (30, [(1, 50), (4, 51)]), 12: (22, [(6, 36), (2, 37)])}
_QR_ALIGN = {1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46],
             10: [6, 28, 50], 11: [6, 30, 54], 12: [6, 32, 58]}
_GF_EXP, _GF_LOG = [0] * 512, [0] * 256


def _gf_init():
    x = 1
    for i in range(255):
        _GF_EXP[i] = x
        _GF_LOG[x] = i
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    for i in range(255, 512):
        _GF_EXP[i] = _GF_EXP[i - 255]


_gf_init()


def _rs_ecc(data, n):
    gen = [1]
    for i in range(n):
        nxt = [0] * (len(gen) + 1)
        for j, c in enumerate(gen):
            nxt[j] ^= c
            if c:
                nxt[j + 1] ^= _GF_EXP[_GF_LOG[c] + i]
        gen = nxt
    rem = [0] * n
    for b in data:
        f = b ^ rem[0]
        rem = rem[1:] + [0]
        if f:
            for j in range(n):
                if gen[j + 1]:
                    rem[j] ^= _GF_EXP[_GF_LOG[gen[j + 1]] + _GF_LOG[f]]
    return rem


def _bch(value, poly, top):
    """resto da divisão de value (já deslocado) pelo polinômio poly, com 'top' sendo o grau do polinômio"""
    shift = poly.bit_length() - 1
    v = value << shift
    for i in range(v.bit_length() - 1, shift - 1, -1):
        if v >> i & 1:
            v ^= poly << (i - shift)
    return v


def qr_matrix(text):
    """devolve a matriz do QR (lista de listas de 0/1) para o texto, ou None se não couber (até a versão 12, nível M)"""
    raw = text.encode("utf-8")
    ver = None
    for v in range(1, 13):
        ec, groups = _QR_EC[v]
        cap = sum(n * k for n, k in groups)
        if len(raw) + (2 if v >= 10 else 1) + 1 <= cap:
            ver = v
            break
    if ver is None:
        return None
    ec, groups = _QR_EC[ver]
    cap = sum(n * k for n, k in groups)
    bits = "0100" + format(len(raw), "016b" if ver >= 10 else "08b") + "".join(format(b, "08b") for b in raw)
    bits += "0" * min(4, cap * 8 - len(bits))
    bits += "0" * (-len(bits) % 8)
    cw = [int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)]
    pad = [0xEC, 0x11]
    while len(cw) < cap:
        cw.append(pad[(len(cw) - len(bits) // 8) % 2])
    blocks, pos = [], 0
    for n, k in groups:
        for _ in range(n):
            blocks.append(cw[pos:pos + k])
            pos += k
    eccs = [_rs_ecc(b, ec) for b in blocks]
    final = []
    for i in range(max(len(b) for b in blocks)):
        for b in blocks:
            if i < len(b):
                final.append(b[i])
    for i in range(ec):
        for e in eccs:
            final.append(e[i])
    stream = "".join(format(b, "08b") for b in final)
    size = 17 + 4 * ver
    M = [[0] * size for _ in range(size)]
    F = [[False] * size for _ in range(size)]          # módulos de função (não recebem dados nem máscara)

    def put(r, c, v):
        M[r][c] = 1 if v else 0
        F[r][c] = True

    def finder(r0, c0):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = r0 + dr, c0 + dc
                if 0 <= r < size and 0 <= c < size:
                    on = 0 <= dr <= 6 and 0 <= dc <= 6 and (dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4))
                    put(r, c, on)

    finder(0, 0)
    finder(0, size - 7)
    finder(size - 7, 0)
    for i in range(8, size - 8):
        put(6, i, i % 2 == 0)
        put(i, 6, i % 2 == 0)
    ap = _QR_ALIGN[ver]
    for r in ap:
        for c in ap:
            if (r == 6 and c == 6) or (r == 6 and c == ap[-1]) or (r == ap[-1] and c == 6):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    put(r + dr, c + dc, max(abs(dr), abs(dc)) != 1)
    put(size - 8, 8, 1)                                  # módulo escuro fixo
    for i in range(9):                                   # reserva a área do formato
        if not F[8][i]:
            put(8, i, 0)
        if not F[i][8]:
            put(i, 8, 0)
    for i in range(8):
        put(8, size - 1 - i, 0)
        put(size - 1 - i, 8, 0)
    put(size - 8, 8, 1)
    if ver >= 7:                                         # informação da versão
        vi = (ver << 12) | _bch(ver, 0x1F25, 12)
        for i in range(18):
            b = vi >> i & 1
            put(i // 3, size - 11 + i % 3, b)
            put(size - 11 + i % 3, i // 3, b)
    # posiciona os dados em zigue-zague
    idx, up, c = 0, True, size - 1
    cells = []
    while c > 0:
        if c == 6:
            c -= 1
        rows = range(size - 1, -1, -1) if up else range(size)
        for r in rows:
            for cc in (c, c - 1):
                if not F[r][cc]:
                    cells.append((r, cc))
        up = not up
        c -= 2
    for i, (r, cc) in enumerate(cells):
        M[r][cc] = int(stream[i]) if i < len(stream) else 0
    masks = [lambda r, c: (r + c) % 2 == 0, lambda r, c: r % 2 == 0, lambda r, c: c % 3 == 0, lambda r, c: (r + c) % 3 == 0,
             lambda r, c: (r // 2 + c // 3) % 2 == 0, lambda r, c: (r * c) % 2 + (r * c) % 3 == 0,
             lambda r, c: ((r * c) % 2 + (r * c) % 3) % 2 == 0, lambda r, c: ((r + c) % 2 + (r * c) % 3) % 2 == 0]

    def with_mask(mk):
        G = [row[:] for row in M]
        for r, cc in cells:
            if masks[mk](r, cc):
                G[r][cc] ^= 1
        fmt = ((0b00 << 3) | mk)                          # nível M = 00
        fv = ((fmt << 10) | _bch(fmt, 0x537, 10)) ^ 0x5412
        for i in range(15):
            b = fv >> i & 1
            if i < 6:
                G[i][8] = b
            elif i < 8:
                G[i + 1][8] = b
            elif i == 8:
                G[8][7] = b
            else:
                G[8][14 - i] = b
            if i < 8:
                G[8][size - 1 - i] = b
            else:
                G[size - 15 + i][8] = b
        G[size - 8][8] = 1
        return G

    def penalty(G):
        p = 0
        for g in (G, [list(x) for x in zip(*G)]):
            for row in g:
                run = 1
                for i in range(1, size):
                    if row[i] == row[i - 1]:
                        run += 1
                        if run == 5:
                            p += 3
                        elif run > 5:
                            p += 1
                    else:
                        run = 1
                s = "".join(map(str, row))
                p += 40 * (s.count("10111010000") + s.count("00001011101"))
        for r in range(size - 1):
            for cc in range(size - 1):
                if G[r][cc] == G[r][cc + 1] == G[r + 1][cc] == G[r + 1][cc + 1]:
                    p += 3
        dark = sum(map(sum, G))
        p += 10 * (abs(dark * 100 // (size * size) - 50) // 5)
        return p

    best = min((with_mask(m) for m in range(8)), key=penalty)
    return best


def _crc16(s):
    crc = 0xFFFF
    for ch in s.encode("ascii"):
        crc ^= ch << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return "%04X" % crc


def _tlv(i, v):
    return "%s%02d%s" % (i, len(v), v)


def pix_payload(key, name, city, cents, txid):
    """Pix 'copia e cola' estático (BR Code) com valor. name até 25 e city até 15 letras ASCII maiúsculas; txid até 25 letras/números"""
    mai = _tlv("00", "br.gov.bcb.pix") + _tlv("01", key)
    s = _tlv("00", "01") + _tlv("01", "11") + _tlv("26", mai) + _tlv("52", "0000") + _tlv("53", "986")
    if cents and cents > 0:
        s += _tlv("54", "%d.%02d" % divmod(int(cents), 100))
    s += _tlv("58", "BR") + _tlv("59", name) + _tlv("60", city) + _tlv("62", _tlv("05", txid)) + "6304"
    return s + _crc16(s)


# ---------------------------------------------------------------- troca de skins: login Steam, inventário, crédito e Pix
TROCA_ON = env("TROCA", "1") == "1"
PUBLIC_URL = env("PUBLIC_URL", "https://salamitoskins.com.br").rstrip("/")
TRADE_DISCOUNT = min(max(float(env("TRADE_DISCOUNT", "0.15")), 0.0), 0.9)          # desconto sobre o valor de referência das skins do cliente
UPGRADE_FIXED = float(env("UPGRADE_FIXED", "0.01"))                                   # margem fixa (R$ por yuan) dos itens do site quando há troca; o 1% continua
UPGRADE_MIN_PCT = min(max(float(env("UPGRADE_MIN_PCT", "30")), 0.0), 100.0) / 100.0  # crédito mínimo, em % do carrinho, para valer o preço de upgrade
UPGRADE_MIN_BRL = float(env("UPGRADE_MIN_BRL", "100"))                               # e crédito mínimo em R$
UPGRADE_ITEM_MIN = float(env("UPGRADE_ITEM_MIN", "20"))                              # itens do site abaixo disso ficam no preço normal
TRADE_STICKER_MIN = float(env("TRADE_STICKER_MIN", "50"))                               # só avisa de adesivo se algum valer mais que isso (R$)
TRADE_CHEAP_BRL = float(env("TRADE_CHEAP_BRL", "5"))                                 # skin de referência abaixo disso conta como "barata"
TRADE_CHEAP_CAP = float(env("TRADE_CHEAP_CAP", "10"))                                 # teto de crédito por pedido vindo de skins baratas (soma)
TRADE_FLOOR_USD = float(env("TRADE_FLOOR_USD", "0.30"))                              # a API da fonte não mostra anúncios abaixo de ~US$ 0,24: preço até aqui é "piso", o real pode ser bem menor
TRADE_FLOOR_CREDIT = float(env("TRADE_FLOOR_CREDIT", "0.01"))                         # crédito fixo (R$) por skin de centavos no piso
TRADE_MIN_SKIN = float(env("TRADE_MIN_SKIN", "1"))                                # skin do cliente abaixo disso (valor de mercado) não é aceita
TRADE_REVIEW_BRL = float(env("TROCA_REVISAO_BRL", "1500"))                          # skin acima disso entra "a combinar" (float e pattern pesam muito)
_pk = env("PIX_KEY", "64879450000189").strip()
PIX_KEY = re.sub(r"\D", "", _pk) if re.fullmatch(r"[\d./-]{14,18}", _pk) else _pk
PIX_NAME = (re.sub(r"[^A-Z0-9 ]", "", env("PIX_NAME", "SALAMITOSKINS").upper()) or "SALAMITOSKINS")[:25]
PIX_CITY = (re.sub(r"[^A-Z0-9 ]", "", env("PIX_CITY", "BRASIL").upper()) or "BRASIL")[:15]
TRADE_EXCESS_MSG = env("TROCA_EXCEDENTE", "O valor excedente é pago em 7 dias a partir do recebimento das suas skins (prazo de reversão de trocas da Steam). Se quiser mais algum item, você paga só a diferença.")[:400]
STEAM_BASE = 76561197960265728
SESSION_KEY = hashlib.sha256((env("SESSION_SECRET", "") or os.environ.get("UUSKINS_PRIVATE_KEY", "") or os.urandom(32).hex()).encode("utf-8") + b"|sessao").digest()   # sem SESSION_SECRET usa a chave privada (estável entre deploys)
ORIGIN_SECRET = env("ORIGIN_SECRET", "")        # opcional: se definido, só atende quem manda o cabeçalho X-Origin-Secret (o Cloudflare coloca; acesso direto ao Render é recusado)
OID_SEEN = {}                  # nonces do login já usados (impede repetir um login interceptado)
TR_INV = {}                    # steamid -> (hora, resultado do inventário)
TR_SKIP = {}                   # steamid -> nomes de itens que a Steam não detalhou (diagnóstico)
TR_STK = {}                    # steamid -> (hora, nomes de skins com adesivo)


class TrocaErro(Exception):
    pass


# Inventário do CLIENTE (tela Upgrade): a Steam bloqueia (erro 429) o IP compartilhado do Render. Há 3 saídas, todas opcionais (variáveis no Render):
#   INV_API_URL  = endereço de um serviço que devolve o inventário no MESMO formato da Steam (ex.: steamapis.com), com {steam} {start} {count} {ts} no texto
#                  ex.: https://api.steamapis.com/steam/inventory/{steam}/730/2?api_key=SUA_CHAVE&l=english&count={count}&start_assetid={start}
#   INV_API_KEY  = (opcional) chave enviada no cabeçalho X-Api-Key, se o serviço preferir assim
#   STEAM_PROXY  = proxy http (http://usuario:senha@host:porta) por onde as leituras da Steam passam (proxy rotativo)
INV_API_URL = env("INV_API_URL", "")
INV_API_KEY = env("INV_API_KEY", "")
STEAM_PROXY = env("STEAM_PROXY", "")
TR_STAT = {"ok": 0, "privado": 0, "bloqueado": 0, "falha": 0, "ultimo": "", "via": "", "em": 0, "tentativas": {}}   # tentativas: por caminho, o último status e um trecho da resposta (diagnóstico)


def steam_http_get(url, via=""):
    hdr = {"User-Agent": "Mozilla/5.0 (compatible; SalamitoSkins/1.0)", "Accept": "application/json", "Cache-Control": "no-cache", "Pragma": "no-cache"}
    if via == "api" and INV_API_KEY:
        hdr["X-Api-Key"] = INV_API_KEY
    req = urllib.request.Request(url, headers=hdr)
    try:
        if via == "proxy" and STEAM_PROXY:
            op = urllib.request.build_opener(urllib.request.ProxyHandler({"http": STEAM_PROXY, "https": STEAM_PROXY}))
            r = op.open(req, timeout=25)
        else:
            r = urllib.request.urlopen(req, timeout=25 if via == "api" else 12)
        with r:
            return getattr(r, "status", 200), r.read(16000000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            TR_STAT["tentativas"][via or "direto"] = [e.code, re.sub(r"(api_?key|key|token)=[^&\s\"']+", r"\1=***", e.read(200).decode("utf-8", "replace"))[:160]]
        except Exception:  # noqa
            TR_STAT["tentativas"][via or "direto"] = [e.code, ""]
        return e.code, ""
    except (urllib.error.URLError, OSError, ValueError) as e:
        TR_STAT["tentativas"][via or "direto"] = [0, re.sub(r"(api_?key|key|token)=[^&\s\"']+", r"\1=***", str(e))[:160]]
        return 0, ""


def steam_inv_page(steam, start, now):
    """uma página do inventário: tenta o serviço/proxy configurado e, se a Steam recusar (429/falha), a leitura direta. Devolve (status, texto, caminho)"""
    tail = "&start_assetid=" + start if start else ""
    direct = "https://steamcommunity.com/inventory/%s/730/2?l=english&count=1000%s&_=%d" % (steam, tail, int(now))   # carimbo de hora: sem ele a Steam/CDN pode devolver um inventário velho
    tries = []
    if INV_API_URL:
        tries.append(("api", INV_API_URL.replace("{steam}", steam).replace("{start}", start or "").replace("{count}", "1000").replace("{ts}", str(int(now)))))
    if STEAM_PROXY:
        tries.append(("proxy", direct))
    tries.append(("direto", direct))
    st, txt, via, priv = 0, "", "direto", False
    for via, url in tries:
        st, txt = steam_http_get(url, via)
        if st == 200 and txt.strip() not in ("", "null"):
            TR_STAT["tentativas"][via] = [200, ""]
            return st, txt, via
        if st == 403 or (st == 200 and txt.strip() in ("", "null")):
            priv = True                                 # privado: sem adiantar tentar outro caminho
            if via != "api":
                return st, txt, via
        log("inventário do cliente: %s respondeu %s" % (via, st))
    return (403, "", via) if priv else (st, txt, via)


_INSP_RE = re.compile(r"steam://(?:rungame/730/\d{5,25}/|run/730//)\+csgo_econ_action_preview%20[A-Za-z0-9]{10,400}")

# ---------------------------------------------------------------- foto real do item (serviço externo de screenshots do CS2)
SHOT_KEY = env("STEAMWEBAPI_KEY", "")                     # sem a chave o botão "Foto real" nem aparece
SHOT_URL = env("SHOT_URL", "https://www.steamwebapi.com/steam/api/screenshot")
SHOT_DAILY = int(env("SHOT_DAILY", "150"))                # fotos novas por dia, somando todos os visitantes (cada consulta ao serviço conta)
SHOT_MAX_IMG = int(env("SHOT_CACHE_MAX", "80"))           # fotos guardadas em memória
SHOT_TTL = float(env("SHOT_TTL", "21600"))                # a foto de um item não muda: 6 h em memória
ALLOWED_INSP = {}                                         # link de inspeção -> hora em que o site o mostrou a um cliente
SHOT_IMG = collections.OrderedDict()                       # link -> (hora, bytes, tipo)
SHOT_JOBS = {}                                            # link -> {"estado": "gerando"|"falha", "ate": hora}
SHOT_LOCK = threading.Lock()
SHOT_USE = {"day": "", "n": 0}
SHOT_SLOTS = threading.Semaphore(3)                       # no máximo 3 fotos sendo geradas ao mesmo tempo


def note_insp(link):
    if isinstance(link, str) and _INSP_RE.fullmatch(link):
        if len(ALLOWED_INSP) > 20000:
            cut = time.time() - 6 * 3600
            for k in [k for k, t in ALLOWED_INSP.items() if t < cut]:
                ALLOWED_INSP.pop(k, None)
        ALLOWED_INSP[link] = time.time()


def shot_spend():
    d = time.strftime("%Y-%m-%d", time.gmtime())
    with SHOT_LOCK:
        if SHOT_USE["day"] != d:
            SHOT_USE.update(day=d, n=0)
        if SHOT_USE["n"] >= SHOT_DAILY:
            return False
        SHOT_USE["n"] += 1
        return True


def shot_http(params, headers):
    req = urllib.request.Request(SHOT_URL + "?" + urllib.parse.urlencode(params), headers=dict(headers, **{"User-Agent": "SalamitoSkins/1.0"}))
    try:
        with urllib.request.urlopen(req, timeout=40) as r:
            return r.status, dict(r.headers), r.read(4000000)
    except urllib.error.HTTPError as e:
        try:
            return e.code, dict(e.headers), e.read(100000)
        except OSError:
            return e.code, {}, b""
    except (urllib.error.URLError, OSError, ValueError):
        return 0, {}, b""


def shot_worker(link):
    """gera a foto no serviço externo (que pode devolver 202 com um job e pedir para esperar) e guarda em memória"""
    ok = False
    try:
        hdr = {"X-Api-Key": SHOT_KEY, "Idempotency-Key": hashlib.sha256(link.encode()).hexdigest()[:40]}
        params = {"url": link}
        t0 = time.time()
        while time.time() - t0 < 100:
            if not shot_spend():
                log("foto: limite diário SHOT_DAILY atingido")
                break
            st, h, body = shot_http(params, hdr)
            ct = (h.get("Content-Type") or h.get("content-type") or "").split(";")[0].strip().lower()
            if st == 200 and ct.startswith("image/") and 500 < len(body) <= 4000000:
                with SHOT_LOCK:
                    SHOT_IMG[link] = (time.time(), body, ct)
                    while len(SHOT_IMG) > SHOT_MAX_IMG:
                        SHOT_IMG.popitem(last=False)
                ok = True
                break
            if st == 200 and ct == "application/json":                         # format=base64 ou aviso de job
                try:
                    j = json.loads(body.decode("utf-8", "replace"))
                except ValueError:
                    break
                im = j.get("image") if isinstance(j, dict) else None
                m = re.match(r"data:(image/[a-z0-9.+-]+);base64,([A-Za-z0-9+/=]+)$", im or "")
                if m:
                    raw = base64.b64decode(m.group(2))
                    with SHOT_LOCK:
                        SHOT_IMG[link] = (time.time(), raw, m.group(1))
                        while len(SHOT_IMG) > SHOT_MAX_IMG:
                            SHOT_IMG.popitem(last=False)
                    ok = True
                break
            if st == 202:
                try:
                    j = json.loads(body.decode("utf-8", "replace"))
                    jid = str(j.get("job_id") or "")
                except (ValueError, AttributeError):
                    jid = ""
                if not re.fullmatch(r"[A-Za-z0-9_-]{4,80}", jid):
                    break
                params = {"job_id": jid}
                try:
                    wait = min(10.0, max(1.0, float(h.get("Retry-After") or h.get("retry-after") or 3)))
                except ValueError:
                    wait = 3.0
                time.sleep(wait)
                continue
            log("foto: serviço respondeu %s" % st)
            break
    except Exception as e:  # noqa
        log("foto:", type(e).__name__)
    finally:
        with SHOT_LOCK:
            SHOT_JOBS[link] = {"estado": "ok" if ok else "falha", "ate": time.time() + (SHOT_TTL if ok else 600)}
        SHOT_SLOTS.release()


def shot_status(link):
    """'ok' | 'gerando' | 'falha' | 'cheio' (muitas gerações ao mesmo tempo) | 'limite' | 'off'"""
    if not SHOT_KEY:
        return "off"
    now = time.time()
    with SHOT_LOCK:
        im = SHOT_IMG.get(link)
        if im and now - im[0] < SHOT_TTL:
            SHOT_IMG.move_to_end(link)
            return "ok"
        j = SHOT_JOBS.get(link)
        if j and j["ate"] > now:
            if j["estado"] == "ok":
                SHOT_JOBS.pop(link, None)                    # saiu da memória: gera de novo
            else:
                return j["estado"]
        if len(SHOT_JOBS) > 2000:
            for k in [k for k, v in SHOT_JOBS.items() if v["ate"] < now]:
                SHOT_JOBS.pop(k, None)
        if SHOT_USE["day"] == time.strftime("%Y-%m-%d", time.gmtime()) and SHOT_USE["n"] >= SHOT_DAILY:
            return "limite"
    if not SHOT_SLOTS.acquire(blocking=False):
        return "cheio"
    with SHOT_LOCK:
        SHOT_JOBS[link] = {"estado": "gerando", "ate": now + 130}
    threading.Thread(target=shot_worker, args=(link,), daemon=True).start()
    return "gerando"


def steam_http_post(url, fields):
    req = urllib.request.Request(url, data=urllib.parse.urlencode(fields).encode("utf-8"),
                                 headers={"User-Agent": "SalamitoSkins/1.0", "Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(req, timeout=12) as r:
            return r.read(20000).decode("utf-8", "replace")
    except (urllib.error.URLError, OSError, ValueError):
        return ""


def cookie_str(name, val, max_age):
    return "%s=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Lax%s" % (name, val, max_age, "; Secure" if PUBLIC_URL.startswith("https") else "")


def cookie_get(header, name):
    for part in (header or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == name:
            return v[:200]
    return ""


def sess_make(steam):
    body = steam + "." + base36(int(time.time()) + 43200)
    return body + "." + hmac.new(SESSION_KEY, body.encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def sess_read(header):
    m = re.fullmatch(r"(\d{17})\.([0-9a-z]{1,8})\.([0-9a-f]{32})", cookie_get(header, "sk_sid"))
    if not m:
        return None
    body = m.group(1) + "." + m.group(2)
    if not hmac.compare_digest(hmac.new(SESSION_KEY, body.encode("utf-8"), hashlib.sha256).hexdigest()[:32], m.group(3)):
        return None
    return m.group(1) if int(m.group(2), 36) > time.time() else None


def steam_login_url(state):
    q = {"openid.ns": "http://specs.openid.net/auth/2.0", "openid.mode": "checkid_setup",
         "openid.return_to": PUBLIC_URL + "/auth/steam/retorno?s=" + state, "openid.realm": PUBLIC_URL,
         "openid.identity": "http://specs.openid.net/auth/2.0/identifier_select", "openid.claimed_id": "http://specs.openid.net/auth/2.0/identifier_select"}
    return "https://steamcommunity.com/openid/login?" + urllib.parse.urlencode(q)


def steam_verify(q, state):
    """confere com a própria Steam que o login é verdadeiro; devolve o SteamID64 ou None"""
    p = {k: v[0] for k, v in q.items() if k.startswith("openid.") and v}
    if p.get("openid.mode") != "id_res" or p.get("openid.op_endpoint") != "https://steamcommunity.com/openid/login":
        return None
    if p.get("openid.return_to") != PUBLIC_URL + "/auth/steam/retorno?s=" + state:
        return None
    m = re.fullmatch(r"https://steamcommunity\.com/openid/id/(\d{17})", p.get("openid.claimed_id", ""))
    if not m or p.get("openid.identity") != p.get("openid.claimed_id"):
        return None
    if not {"claimed_id", "identity", "return_to", "response_nonce", "op_endpoint"} <= set((p.get("openid.signed") or "").split(",")):
        return None
    nonce = p.get("openid.response_nonce", "")
    mt = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)", nonce)
    if not mt:
        return None
    try:
        t = datetime.strptime(mt.group(1), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None
    now = time.time()
    if abs(now - t) > 300:
        return None
    with LOCK:
        for k in [k for k, v in OID_SEEN.items() if now - v > 900]:
            OID_SEEN.pop(k, None)
        if nonce in OID_SEEN:
            return None
        OID_SEEN[nonce] = now
    body = dict(p)
    body["openid.mode"] = "check_authentication"
    return m.group(1) if "is_valid:true" in steam_http_post("https://steamcommunity.com/openid/login", body) else None


_MANUAL_RE = re.compile(r"\| (Doppler|Gamma Doppler|Fade|Case Hardened|Marble Fade|Tiger Tooth|Crimson Web|Slaughter)\b")


def _sticker_valuable(names):
    """True se algum adesivo vale mais que TRADE_STICKER_MIN (preço UU); adesivo sem preço conhecido conta como valioso (por segurança)"""
    cnybrl = RATES.get("CNYBRL")
    for sn in names:
        p = NAMES["by_name"].get("Sticker | " + sn)
        if not p or not p.get("usd") or not cnybrl:
            return True
        if p["usd"] * UU_CNY_PER_USD * cnybrl > TRADE_STICKER_MIN:
            return True
    return False


LOWLIQ = "skin de baixa liquidez, consultar valor no privado"
_WEAR_RE = re.compile(r" \((Factory New|Minimal Wear|Field-Tested|Well-Worn|Battle-Scarred)\)$")
_FNMW_ONLY_RE = re.compile(r"\| (Doppler|Gamma Doppler|Fade|Marble Fade|Tiger Tooth)\b")


def low_liquidity(name):
    """Facas: fica "consultar valor no privado" quando é
    faca StatTrak, faca Well-Worn, ou faca Minimal Wear de modelo que só existe em Factory New / Minimal Wear (Doppler, Gamma Doppler, Fade, Marble Fade, Tiger Tooth...).
    Faca Factory New normal conta normalmente.
    Skins comuns e luvas contam normalmente, exceto StatTrak + Well-Worn (juntos), que também ficam para combinar"""
    if not name.startswith("\u2605") or "Gloves" in name or "Wraps" in name:
        # skin comum (e luva): só a combinação StatTrak + Well-Worn fica para combinar
        mm = _WEAR_RE.search(name)
        return bool(mm and mm.group(1) == "Well-Worn" and "StatTrak\u2122" in name)
    if name.startswith("\u2605 StatTrak\u2122 "):
        return True
    m = _WEAR_RE.search(name)
    if not m or " | " not in name:
        return False
    wear = m.group(1)
    if wear == "Well-Worn":
        return True
    if wear != "Minimal Wear":
        return False
    base = name[:m.start()]
    return bool(_FNMW_ONLY_RE.search(name)) or not any((base + " (%s)" % w) in NAMES["by_name"] for w in ("Field-Tested", "Well-Worn", "Battle-Scarred"))


def ref_cents(name):
    p = NAMES["by_name"].get(name)
    cnybrl = RATES.get("CNYBRL")
    if not p or not p.get("usd") or not cnybrl:
        return 0
    return int(round(p["usd"] * UU_CNY_PER_USD * cnybrl * (1 - TRADE_DISCOUNT) * 100))


def troca_value(name, stickers=False):
    """(crédito em centavos por unidade, nota) — o crédito é sempre a estimativa pelo menor preço anunciado do mesmo item (com o desconto);
    a nota avisa o que pode mudar o valor (adesivo, float, fase...). (None, motivo) só quando não há preço de referência"""
    if low_liquidity(name):
        return None, LOWLIQ
    p = NAMES["by_name"].get(name)
    if not p or not p.get("usd"):
        return None, "sem preço de referência"
    cnybrl = RATES.get("CNYBRL")
    if not cnybrl or time.time() - RATES["at"] > RATE_MAX_AGE:
        return None, "cotação indisponível agora"
    if p["usd"] <= TRADE_FLOOR_USD:
        return int(round(TRADE_FLOOR_CREDIT * 100)), "skin de centavos: crédito mínimo fixo"
    if p["usd"] * UU_CNY_PER_USD * cnybrl < TRADE_MIN_SKIN:
        return None, "valor abaixo do mínimo de R$ %s" % ("%.2f" % TRADE_MIN_SKIN).replace(".", ",")
    unit = int(round(p["usd"] * UU_CNY_PER_USD * cnybrl * (1 - TRADE_DISCOUNT) * 100))
    notas = []
    if name.startswith("\u2605"):
        notas.append("faca ou luva: float e padrão mudam o valor")
    if p.get("phases") or _MANUAL_RE.search(name):
        notas.append("padrão ou fase muda o valor")
    if stickers:
        notas.append("tem adesivo valioso (acima de R$ %d): pode valer mais" % TRADE_STICKER_MIN)
    if unit / 100.0 >= TRADE_REVIEW_BRL:
        notas.append("valor alto: float e pattern precisam de conferência")
    if not notas:
        return unit, None
    return unit, "; ".join(notas)


def _parse_hold(s):
    try:
        return int(datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
    except (TypeError, ValueError):
        return None


def troca_inventory(steam, fresh=False):
    """lê o inventário público de CS2 da conta (Steam pode recusar: privado, bloqueio ou falha) e já calcula o crédito de cada skin"""
    now = time.time()
    e = TR_INV.get(steam)
    # leitura boa vale 120 s (ou 15 s quando o cliente pede "Atualizar"); falha vale só 10 s, para não prender o cliente num erro
    if e and now - e[0] < (10 if e[1].get("erro") else (15 if fresh else 120)):
        return e[1]
    res, start, assets, descs, props, pages, more = None, None, [], {}, {}, 0, False
    via = ""
    t0 = time.time()
    for _ in range(40):                                 # até 40 páginas (o serviço pode devolver páginas menores que 1000); passou de 45 s, para e avisa que ficou parcial
        if pages and time.time() - t0 > 45:
            more = True
            break
        st, txt, via = steam_inv_page(steam, start or "", now)
        if st == 403 or (st == 200 and txt.strip() in ("", "null")):
            res = {"erro": "privado"}
            break
        if st == 429:
            res = {"erro": "bloqueado"}
            break
        if st != 200:
            res = {"erro": "falha"}
            break
        try:
            d = json.loads(txt)
        except (ValueError, RecursionError):
            res = {"erro": "falha"}
            break
        if not isinstance(d, dict) or not d.get("assets"):
            if isinstance(d, dict) and d.get("success") in (1, True) and not assets:
                res = {"ok": True, "items": [], "total": 0}
            elif not assets:
                res = {"erro": "falha"}
            break
        assets += d["assets"]
        pages += 1
        for x in d.get("descriptions", []):
            descs[(x.get("classid"), x.get("instanceid"))] = x
        for ap in d.get("asset_properties") or []:
            if isinstance(ap, dict):
                props[str(ap.get("assetid"))] = ap.get("asset_properties") or []
        if d.get("more_items") and re.fullmatch(r"\d{1,20}", str(d.get("last_assetid") or "")):
            start = str(d["last_assetid"])
            more = True
            continue
        more = False
        break
    if res is None:
        rows, stk, skipped, skipn = {}, set(), 0, []
        for a in assets:
            x = descs.get((a.get("classid"), a.get("instanceid")))
            if not x or not x.get("market_hash_name"):
                skipped += 1
                if len(skipn) < 20:
                    skipn.append(str((x or {}).get("name") or ("classid " + str(a.get("classid"))))[:80])
                continue
            nm = x["market_hash_name"]
            tradable = bool(x.get("tradable"))
            hold = _parse_hold(x.get("cache_expiration")) if not tradable else None
            if not tradable and hold and hold <= now:
                tradable, hold = True, None                 # a Steam às vezes demora a virar o flag; se o prazo do Trade Protect já passou, a skin está liberada
            sticks = []
            snames = []
            for dd in (x.get("descriptions") or []):
                if isinstance(dd, dict) and "sticker_info" in str(dd.get("value", "")):
                    txt = re.sub(r"<[^>]*>", "\n", str(dd.get("value", "")))
                    mm = re.search(r"(?:Sticker|Adesivo)s?:\s*([^\n]+)", txt)
                    if mm:
                        snames += [t.strip() for t in mm.group(1).split(",") if t.strip()]
                    for u in re.findall(r'src="(https://[^"\s]{1,300})"', str(dd.get("value", ""))):
                        m = re.match(r"https://(?:steamcdn-a\.akamaihd\.net|[a-z0-9.-]+\.steamstatic\.com)(/[A-Za-z0-9_./-]+\.png)$", u)
                        if m and ".." not in m.group(1) and len(sticks) < 6:
                            sticks.append("https://cdn.cloudflare.steamstatic.com" + m.group(1))
                    if not sticks:
                        sticks.append("")                         # tem adesivo mas sem imagem legível
            sticks = tuple(sticks)
            insp = ""
            for ac in (x.get("actions") or []):
                if isinstance(ac, dict) and "csgo_econ_action_preview" in str(ac.get("link", "")):
                    cand = str(ac["link"]).replace("%owner_steamid%", str(steam)).replace("%assetid%", str(a.get("assetid", "")))
                    if _INSP_RE.fullmatch(cand):
                        insp = cand
                    break
            flt = seed = None
            for pr in props.get(str(a.get("assetid")), []):
                try:
                    if pr.get("propertyid") == 2:
                        flt = float(pr.get("float_value"))
                    elif pr.get("propertyid") == 1:
                        seed = int(pr.get("int_value"))
                    elif pr.get("propertyid") == 6 and not insp:
                        cert = str(pr.get("string_value") or "")
                        if re.fullmatch(r"[0-9A-Fa-f]{20,400}", cert):
                            insp = "steam://run/730//+csgo_econ_action_preview%20" + cert
                except (TypeError, ValueError, AttributeError):
                    pass
            if flt is not None and not 0 <= flt <= 1:
                flt = None
            wear_skin = bool(re.search(r" \([A-Za-z -]+\)$", nm)) and " | " in nm and not nm.startswith("Sticker")
            aid = str(a.get("assetid", "")) if (wear_skin and re.fullmatch(r"\d{1,20}", str(a.get("assetid", "")))) else ""
            valu = bool(sticks) and (_sticker_valuable(snames) if snames else True)
            if valu:
                stk.add(nm)
            key = (nm, tradable, hold, sticks, valu, aid)
            r = rows.get(key)
            try:
                amt = max(1, int(a.get("amount", 1)))
            except (TypeError, ValueError):
                amt = 1
            if r:
                r["count"] += amt
            else:
                ic = x.get("icon_url") or ""
                rows[key] = {"name": nm, "count": amt, "tradable": tradable, "hold": hold, "icon": ic if re.fullmatch(r"[A-Za-z0-9_-]{1,400}", ic) else "", "stk": [u for u in sticks if u]}
                rows[key]["_has_stk"] = valu
                if aid:
                    rows[key]["aid"] = aid
                    if flt is not None:
                        rows[key]["fl"] = round(flt, 8)
                        if seed is not None:
                            rows[key]["seed"] = seed
                    if insp:
                        rows[key]["insp"] = insp
        items = []
        for r in sorted(rows.values(), key=lambda r: r["name"]):
            unit, why = troca_value(r["name"], r.pop("_has_stk", False))
            r.update(unit_cents=unit, motivo=why)
            items.append(r)
        items.sort(key=lambda r: (not r["tradable"], r["unit_cents"] is None and r["motivo"] != LOWLIQ, -(r["unit_cents"] or ref_cents(r["name"])), r["name"]))   # do mais caro para o mais barato; sem preço no fim
        res = {"ok": True, "items": items[:1000], "total": len(assets), "lido_em": int(now), "sem_descricao": skipped, "paginas": pages, "truncado": bool(more)}
        if skipped or more:
            log("troca_inventory: steam=%s assets=%d sem_descricao=%d truncado=%s" % (steam, len(assets), skipped, more))
        TR_STK[steam] = (now, stk)
        TR_SKIP[steam] = skipn
    TR_STAT["ok" if res.get("ok") else (res.get("erro") if res.get("erro") in TR_STAT else "falha")] += 1
    TR_STAT.update(ultimo=("ok" if res.get("ok") else str(res.get("erro"))), via=via, em=int(now))
    TR_INV[steam] = (now, res)
    if len(TR_INV) > 500:
        for k in [k for k, v in TR_INV.items() if now - v[0] > 600]:
            TR_INV.pop(k, None)
    return res


def inv_probe(steam, term):
    """diagnóstico de frescor: lê a 1ª página do inventário por vários caminhos/variações de endereço e diz quantos itens cada um enxerga e se acha o termo"""
    now = time.time()
    out = []
    def one(nome, via, url):
        st, txt = steam_http_get(url, via)
        rec = {"variante": nome, "status": st}
        try:
            d = json.loads(txt) if txt else {}
            rec["total_inventory_count"] = d.get("total_inventory_count")
            rec["assets_na_pagina"] = len(d.get("assets") or [])
            rec["mais_paginas"] = bool(d.get("more_items"))
            if term:
                rec["achou_termo"] = sum(1 for x in (d.get("descriptions") or []) if term in str(x.get("market_hash_name", "")).lower())
        except (ValueError, RecursionError, AttributeError):
            rec["resposta"] = (txt or "")[:80]
        out.append(rec)
    if INV_API_URL:
        base = INV_API_URL.replace("{steam}", steam).replace("{start}", "")
        one("api_como_configurado", "api", base.replace("{count}", "1000").replace("{ts}", str(int(now))))
        sep = "&" if "?" in base else "?"
        one("api_count_variado_e_cb", "api", base.replace("{count}", str(900 + int(now) % 97)).replace("{ts}", str(int(now))) + sep + "cb=%d" % int(now * 1000))
    one("steam_direto", "proxy" if STEAM_PROXY else "direto", "https://steamcommunity.com/inventory/%s/730/2?l=english&count=1000&_=%d" % (steam, int(now)))
    return out


def parse_alvo(txt):
    """aceita o Trade Link do cliente (partner=...), o SteamID64, o link /profiles/<id> ou só o número partner; devolve o SteamID64 (texto) ou None"""
    t = str(txt or "").strip()[:400]
    m = re.search(r"[?&]partner=(\d{1,12})", t) or re.search(r"/profiles/(\d{17})", t) or re.fullmatch(r"(\d{1,20})", t)
    if not m:
        return None
    n = int(m.group(1))
    sid = n if n >= STEAM_BASE else STEAM_BASE + n
    return str(sid) if sid < STEAM_BASE + 2 ** 32 else None


def full_cents(name):
    """valor cheio de referência (menor preço anunciado, sem desconto), em centavos de real; None sem preço ou cotação"""
    p = NAMES["by_name"].get(name)
    cnybrl = RATES.get("CNYBRL")
    if not p or not p.get("usd") or not cnybrl:
        return None
    return int(round(p["usd"] * UU_CNY_PER_USD * cnybrl * 100))


def troca_quote(troca, steam):
    if not isinstance(troca, dict) or not isinstance(troca.get("items"), list) or not 1 <= len(troca["items"]) <= 30:
        raise TrocaErro("Escolha pelo menos uma skin sua para a troca.")
    partner = str(troca.get("partner", ""))
    if not re.fullmatch(r"\d{1,12}", partner) or int(partner) != int(steam) - STEAM_BASE:
        raise TrocaErro("O Trade Link precisa ser da mesma conta Steam que entrou no site.")
    stk = TR_STK.get(steam, (0, set()))[1]
    merged = {}
    for it in troca["items"]:
        if not isinstance(it, dict) or not isinstance(it.get("name"), str) or len(it["name"]) > 220:
            raise TrocaErro("Skin inválida na troca.")
        try:
            qty = int(it.get("qty", 1))
        except (TypeError, ValueError):
            raise TrocaErro("Quantidade inválida na troca.")
        if not 1 <= qty <= 99 or it["name"] not in NAMES["by_name"]:
            raise TrocaErro("Skin inválida na troca: " + it["name"][:60])
        merged[it["name"]] = min(99, merged.get(it["name"], 0) + qty)
    out, lines, credit, manual, cheap = [], [], 0, 0, 0
    for nm, qty in merged.items():
        unit, why = troca_value(nm, nm in stk)
        out.append({"name": nm, "qty": qty, "unit_cents": unit, "motivo": why})
        if unit is not None and unit < TRADE_CHEAP_BRL * 100:
            cheap += unit * qty
        if unit is None:
            manual += 1
            lines.append("%dx %s - %s (%s)" % (qty, nm, "NÃO ACEITA" if why.startswith("valor abaixo") else "VALOR A COMBINAR", why))
        else:
            credit += unit * qty
            lines.append("%dx %s - crédito estimado %s%s%s" % (qty, nm, money_txt(unit), " cada" if qty > 1 else "", " (" + why + "; valor final combinado no privado)" if why else ""))
    head = ["", "--- SKINS QUE EU ENTREGO (do meu inventário) ---"]
    cap_c = int(round(TRADE_CHEAP_CAP * 100))
    cut = max(0, cheap - cap_c)
    credit -= cut
    tail = []
    if cut:
        tail.append("Skins baratas (abaixo de %s cada): o crédito delas é limitado a %s por pedido (-%s)" % (money_txt(int(TRADE_CHEAP_BRL * 100)), money_txt(cap_c), money_txt(cut)))
    tail.append("Crédito estimado das minhas skins (menor preço anunciado, já com desconto de %g%%): %s" % (round(TRADE_DISCOUNT * 100, 2), money_txt(credit)))
    if manual:
        tail.append("Skins sem preço de referência (não entram no crédito): %d" % manual)
    tail += ["Conta Steam: " + steam, "Trade Link confere com a conta Steam: sim"]
    return {"items": out, "lines": head + lines + tail, "credit_cents": credit, "manual": manual}


def pix_for(cents, ts36, sig):
    """Pix copia e cola + QR com o valor (chave Pix da loja); None se não houver valor a pagar ou chave"""
    if not PIX_KEY or cents <= 0:
        return None
    txid = ("SK" + ts36 + sig[:10])[:25]
    payload = pix_payload(PIX_KEY, PIX_NAME, PIX_CITY, cents, txid)
    m = qr_matrix(payload)
    if m is None:
        return None
    return {"payload": payload, "cents": cents, "ref": txid, "matrix": ["".join(map(str, r)) for r in m]}


# ---------------------------------------------------------------- orçamento assinado
# O texto do pedido (itens, preços e total) é montado AQUI, nunca no navegador, e recebe um código assinado.
# Quem recebe o pedido confere o código em /verificar.html: se alguém mexer em uma letra do pedido, a conferência acusa.
_QUOTE_KEY = hashlib.sha256((os.environ.get("UUSKINS_PRIVATE_KEY", "") + "|orcamento").encode("utf-8")).digest()
BLOCK_START, BLOCK_END = "=== PEDIDO ===", "=== FIM ==="


def money_txt(cents):
    n = "{:,.2f}".format(cents / 100.0).replace(",", "X").replace(".", ",").replace("X", ".")
    return "R$ " + n


def _find_listing(model, lid):
    """acha o anúncio no que é recente. V2 de agora manda; faixas/adesivos antigos só valem se o V2 de agora não mostra que o anúncio sumiu"""
    now = time.time()
    with LOCK:
        vts, vitems = V2.get(model, (0, []))
        vfresh = vts > 0 and now - vts <= V2_MAXAGE
        if vfresh:
            for i in vitems:
                if i.get("id") == lid and i.get("model") == model:
                    return i
        maxage = CART_STALE if vfresh else BAND_MAXAGE
        pools = [v for k, (t, v) in BANDS.items() if k[0] == model and now - t <= maxage] + \
                [(v or []) for k, (t, v) in STK_CACHE.items() if k[0] == model and now - t <= (CART_STALE if vfresh else STK_TTL)]
        if now - KNIVES["at"] <= V2_MAXAGE:
            pools.append(KNIVES["items"])
        for pool in pools:
            for i in pool:
                if i.get("id") == lid and i.get("model") == model:
                    if vfresh and (len(vitems) < V2_ITEMS["n"] or i["usd"] <= vitems[-1]["usd"]):
                        return None             # estaria entre os mais baratos de agora e não está: foi vendido ou saiu
                    return i
    return None


def _listing_label(i):
    bits = []
    if i.get("float") is not None:
        bits.append("float %.6f" % i["float"])
    if i.get("seed") is not None:
        bits.append("pattern %s" % i["seed"])
    if i.get("phase"):
        bits.append(str(i["phase"]))
    return i["model"] + (" (" + ", ".join(bits) + ")" if bits else "")


def sign_block(ts36, block):
    return hmac.new(_QUOTE_KEY, (ts36 + "\n" + block).encode("utf-8"), hashlib.sha256).hexdigest()[:20]


def build_quote(items, troca=None, steam=None):
    """items: [{"k": "N:<nome>" | "L:<id>", "name": <modelo>, "qty": n}] -> bloco de texto assinado, ou None se a entrada for inválida"""
    if not isinstance(items, list) or not (1 <= len(items) <= 40):
        return None
    lines, total, lst, seen, ups = [], 0, [], set(), []
    v2_fresh([(x.get("name") if str(x.get("k", ""))[:2] in ("L:",) else str(x.get("k", ""))[2:].partition("~")[0]) for x in items if isinstance(x, dict) and isinstance(x.get("k"), str) and isinstance(x.get("name"), str)])    # preço do pedido = preço de agora
    for it in items:
        if not isinstance(it, dict):
            return None
        k, name = it.get("k"), it.get("name")
        if not isinstance(k, str) or not isinstance(name, str) or len(k) > 220 or len(name) > 220 or k in seen:
            return None
        seen.add(k)
        try:
            qty = int(it.get("qty", 1))
        except (TypeError, ValueError):
            return None
        if not 1 <= qty <= 99:
            return None
        unit = label = up = None
        if k.startswith("N:"):
            p = NAMES["by_name"].get(k[2:])
            _lv = live_usd(k[2:]) if p else None
            _u = _lv if _lv is not None else (p.get("usd") if p else None)
            if p and p["wear"] == NOWEAR and _u and brl_price(_u) is not None:
                unit, label = int(round(brl_price(_u) * 100)), p["name"]
                up = brl_price(_u, fixed=UPGRADE_FIXED)
        elif k.startswith("W:"):                 # skin no desgaste (e phase) pelo anúncio mais barato do site (kits e botão "adicionar o mais barato")
            _nm, _, _ph = k[2:].partition("~")
            p = NAMES["by_name"].get(_nm)
            if p and p["wear"] != NOWEAR and p["cat"] not in EXCLUDED_CATS and p["cat"] != "Outros":
                _usd = p.get("usd")
                if _ph:
                    _d = (p.get("doppler") or {}).get(_ph)
                    _usd = _d.get("usd") if isinstance(_d, dict) else None
                _lv = live_usd(_nm, _ph)
                if _lv is not None:               # anúncio mais barato de AGORA (V2 renovado ao montar o pedido), não o da lista de 10 min
                    _usd = _lv
                if _usd and brl_price(_usd) is not None:
                    qty = 1
                    unit = int(round(brl_price(_usd) * 100))
                    label = p["name"] + ((" · " + _ph) if _ph else "") + " [anúncio mais barato do site]"
                    up = brl_price(_usd, fixed=UPGRADE_FIXED)
        elif k.startswith("L:") and re.fullmatch(r"[0-9a-f]{16}", k[2:]) and NAMES["by_name"].get(name) is not None:
            i = _find_listing(name, k[2:])
            if i and brl_price(i["usd"]) is not None:
                unit, label, qty = int(round(brl_price(i["usd"]) * 100)), _listing_label(i), 1
                up = brl_price(i["usd"], fixed=UPGRADE_FIXED)
        elif k.startswith("I:") and re.fullmatch(r"[0-9a-f]{16}", k[2:]):
            i = inv_find(k[2:])
            if i and i["brl"] is not None:
                qty = min(qty, i["count"])
                unit, label = int(round(i["brl"] * 100)), _listing_label(i) + (" [TRADE PROTECT: libera em %s]" % hold_txt(i["hold_until"]) if i["hold_until"] else "")
                if i["float"] is not None:
                    qty = 1
        else:
            return None
        if unit is None:
            lst.append({"k": k, "gone": True})
            continue
        total += unit * qty
        if up is not None and unit >= UPGRADE_ITEM_MIN * 100 and int(round(up * 100)) < unit:
            ups.append((unit - int(round(up * 100))) * qty)            # quanto esse item baratearia no preço de upgrade
        lines.append("%dx %s - %s%s" % (qty, label, money_txt(unit), " cada" if qty > 1 else ""))
        lst.append({"k": k, "gone": False, "unit_cents": unit})
    if not lines:
        return {"lines": lst, "block": "", "total_cents": 0, "code": ""}
    extra, tq, diff, pay, disc, need, potential = [], None, None, total, 0, 0, sum(ups)
    if troca is not None:
        tq = troca_quote(troca, steam)
        need = max(int(round(UPGRADE_MIN_BRL * 100)), int(math.ceil(UPGRADE_MIN_PCT * total)))
        extra = list(tq["lines"])
        if potential and tq["credit_cents"] >= need:
            disc = potential
            extra += ["Desconto de upgrade (preço de troca nos itens do site): -" + money_txt(disc),
                      "Total com desconto de upgrade: " + money_txt(total - disc)]
        diff = total - disc - tq["credit_cents"]
        if diff > 0:
            extra = extra + ["Diferença a pagar no Pix: " + money_txt(diff)]
            pay = diff
        elif diff == 0:
            extra = extra + ["Sem diferença a pagar."]
            pay = 0
        else:
            extra = extra + ["Crédito excedente: %s. %s" % (money_txt(-diff), TRADE_EXCESS_MSG)]
            pay = 0
    if troca is not None:
        block = "\n".join([BLOCK_START, "--- ITENS QUE EU QUERO (da loja) ---"] + lines + ["Total dos itens da loja: " + money_txt(total)] + extra + [BLOCK_END])
    else:
        block = "\n".join([BLOCK_START] + lines + ["Total: " + money_txt(total)] + extra + [BLOCK_END])
    ts36 = base36(int(time.time()))
    sig = sign_block(ts36, block)
    out = {"lines": lst, "block": block, "total_cents": total, "code": ts36 + "-" + sig, "pix": pix_for(pay, ts36, sig)}
    if tq:
        out["troca"] = {"items": tq["items"], "credit_cents": tq["credit_cents"], "diff_cents": diff, "manual": tq["manual"], "steam": steam,
                        "upgrade_cents": disc, "up_potential_cents": potential, "up_need_cents": max(0, need - tq["credit_cents"]) if potential and not disc else 0}
    return out


def base36(n):
    d = "0123456789abcdefghijklmnopqrstuvwxyz"
    out = ""
    while n:
        n, r = divmod(n, 36)
        out = d[r] + out
    return out or "0"


def verify_message(text):
    m = re.search(re.escape(BLOCK_START) + r".*?" + re.escape(BLOCK_END), text, re.S)
    c = re.search(r"C[óo]digo:\s*([0-9a-z]{4,10})-([0-9a-f]{20})", text)
    if not m or not c:
        return {"ok": False, "motivo": "Não achei o bloco do pedido ou o código na mensagem."}
    block = m.group(0).replace("\r\n", "\n")
    if not hmac.compare_digest(sign_block(c.group(1), block), c.group(2)):
        return {"ok": False, "motivo": "O pedido foi alterado ou o código não é deste site. NÃO confie nos valores."}
    age = int((time.time() - int(c.group(1), 36)) / 60)
    return {"ok": True, "idade_min": age, "pedido": block}

HOUR_MSG = "Muitas buscas especiais nesta hora. Tente de novo em alguns minutos ou chame no WhatsApp."
LIMIT_MSG = "As buscas especiais (adesivo e fade) estão indisponíveis no momento. Tente de novo mais tarde ou chame no WhatsApp."
SAMPLE = {"at": 0.0, "data": None}


RESP_CACHE = {}
RESP_LOCK = threading.Lock()
RESP_BUILD = threading.Lock()


def resp_clear(*keys):
    with RESP_LOCK:
        for k in (keys or list(RESP_CACHE)):
            RESP_CACHE.pop(k, None)


STATIC_GZ = {}


def cached_body(key, ttl, fn):
    """respostas públicas pesadas (catálogo, inventário) são montadas e comprimidas uma vez a cada poucos segundos, não a cada visita"""
    now = time.time()
    with RESP_LOCK:
        e = RESP_CACHE.get(key)
        if e and now - e[0] < ttl:
            return e[1], e[2]
    with RESP_BUILD:
        with RESP_LOCK:
            e = RESP_CACHE.get(key)
            if e and time.time() - e[0] < ttl:
                return e[1], e[2]
        body = json.dumps(fn(), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        gz = None
        if len(body) > 2048:
            import gzip
            gz = gzip.compress(body, 5)
        with RESP_LOCK:
            RESP_CACHE[key] = (time.time(), body, gz)
        return body, gz


class Handler(BaseHTTPRequestHandler):
    server_version = "web"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 15

    def log_message(self, *a):
        pass

    def send_error(self, code, message=None, explain=None):     # sem a página de erro padrão do Python (não revela a tecnologia)
        body = b'{"error":"requisicao invalida"}'
        try:
            self.send_response(405 if code == 501 else (code if code in (400, 408, 414, 431, 505) else 400), "x")
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except OSError:
            pass
        self.close_connection = True

    def end_headers(self):
        for k, v in SEC_HEADERS:
            self.send_header(k, v)
        self.send_header("Content-Security-Policy", getattr(self, "csp", CSP_API))
        BaseHTTPRequestHandler.end_headers(self)

    def _no(self):
        self.close_connection = True
        self.send_response(405)
        self.send_header("Allow", "GET, HEAD")
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_CONNECT = do_TRACE = _no

    def do_POST(self):
        self.csp = CSP_API
        try:
            path = urllib.parse.urlparse(self.path).path
            if path not in ("/api/orcamento", "/api/verificar", "/api/inv/reservar", "/api/inv/importar", "/api/inv/preco"):
                return self._no()
            if not self.origin_ok():
                self.close_connection = True
                return self.send_json({"error": "não encontrado"}, 404)
            ip = self.client_ip()
            if not rl_allow(ip, "post", 30) or not rl_allow(ip, "all", 240):
                self.close_connection = True
                return self.send_json({"error": "muitas requisições"}, 429)
            if path in ("/api/inv/importar", "/api/inv/preco") and not self.admin_gate({}, ip):   # confere a senha ANTES de ler um corpo grande
                self.close_connection = True
                return self.send_json({"error": "não encontrado"}, 404)
            try:
                n = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                n = -1
            if not 0 < n <= {"/api/verificar": 20000, "/api/inv/importar": 3000000, "/api/inv/preco": 400000, "/api/orcamento": 24000}.get(path, 8000) or "json" not in (self.headers.get("Content-Type") or "") \
                    or self.headers.get("Transfer-Encoding"):
                self.close_connection = True
                return self.send_json({"error": "consulta inválida"}, 400)
            try:
                data = json.loads(self.rfile.read(n).decode("utf-8"))
            except (ValueError, UnicodeDecodeError, RecursionError):
                return self.send_json({"error": "consulta inválida"}, 400)
            if path == "/api/orcamento":
                troca = data.get("troca") if isinstance(data, dict) else None
                steam = self.steam_id() if troca is not None else None
                if troca is not None and not (TROCA_ON and steam):
                    return self.send_json({"error": "login", "msg": "Entre com a Steam para usar a troca."}, 401)
                try:
                    q = build_quote(data.get("items") if isinstance(data, dict) else None, troca, steam)
                except TrocaErro as e:
                    return self.send_json({"error": "troca", "msg": str(e)}, 400)
                return self.send_json(q, 200) if q else self.send_json({"error": "consulta inválida"}, 400)
            if not self.admin_gate({}, ip):
                return self.send_json({"error": "não encontrado"}, 404)
            if path == "/api/inv/reservar":
                return self.send_json(inv_reserve(data))
            if path == "/api/inv/importar":
                return self.send_json(inv_import(data))
            if path == "/api/inv/preco":
                return self.send_json(inv_set_prices(data))
            return self.send_json(verify_message(str(data.get("texto", ""))[:20000]) if isinstance(data, dict) else {"ok": False, "motivo": "entrada inválida"})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            log("erro interno:", type(e).__name__)
            self.close_connection = True
            try:
                self.send_json({"error": "erro interno"}, 500)
            except Exception:
                pass

    def steam_id(self):
        return sess_read(self.headers.get("Cookie"))

    def redirect(self, loc, cookies=()):
        self.send_response(302)
        self.send_header("Location", loc)
        self.send_header("Cache-Control", "no-store")
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def client_ip(self):
        """IP real do visitante. O proxy da hospedagem (Render) anota o IP de quem conectou no FIM de X-Forwarded-For; o que vem antes foi escrito por quem fez a requisição e não vale.
        Se quem conectou ao Render é um servidor do Cloudflare, o IP do visitante é o item anterior (anotado pelo Cloudflare). Acesso direto ao endereço da hospedagem não consegue forjar isso."""
        parts = [p.strip() for p in (self.headers.get("X-Forwarded-For") or "").split(",") if p.strip()]
        if not parts:
            return self.client_address[0][:64]
        last = parse_ip(parts[-1])
        if last is None:
            return self.client_address[0][:64]
        if len(parts) >= 2 and in_cloudflare(last):
            prev = parse_ip(parts[-2])
            if prev is not None:
                return str(prev)[:64]
        return str(last)[:64]

    def admin_gate(self, q, ip):
        """senha de administrador: só as TENTATIVAS ERRADAS contam no limite (20 por minuto por IP, 120 no total); uso normal do painel não é limitado"""
        if self.is_admin(q):                                          # senha certa sempre entra: ninguém trava o dono errando a senha de propósito
            return rl_allow(ip, "adminok", 600)
        now = time.time()
        with RL_LOCK:
            n1 = sum(1 for t in RL.get((ip, "adminfail"), ()) if now - t < 60)
            n2 = sum(1 for t in RL.get(("global", "adminfail"), ()) if now - t < 60)
        if n1 >= 20 or n2 >= 120:
            return False
        rl_allow(ip, "adminfail", 10 ** 6)
        rl_allow("global", "adminfail", 10 ** 6)
        return False

    def is_admin(self, q):
        if len(ADMIN_KEY) < 16:
            return False
        k = self.headers.get("X-Admin-Key") or (q.get("k") or [""])[0]
        return hmac.compare_digest(k.encode("utf-8"), ADMIN_KEY.encode("utf-8"))

    def send_json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        if len(body) > 2048 and "gzip" in (self.headers.get("Accept-Encoding") or ""):
            import gzip
            body = gzip.compress(body, 5)
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_cached(self, key, ttl, fn):
        body, gz = cached_body(key, ttl, fn)
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "public, max-age=10, stale-while-revalidate=60" if key in ("catalog", "config") else ("public, max-age=60" if key == "fb" else "no-store"))
        if gz and "gzip" in (self.headers.get("Accept-Encoding") or ""):
            body = gz
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self):                      # monitores (UptimeRobot) usam HEAD: responde 200 sem corpo
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        self.csp = CSP_API                     # a política da página não vaza para as próximas requisições da mesma conexão
        try:
            self.handle_get()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            log("erro interno:", type(e).__name__)
            try:
                self.send_json({"error": "erro interno"}, 500)
            except Exception:
                pass

    def origin_ok(self):
        return len(ORIGIN_SECRET) < 16 or hmac.compare_digest((self.headers.get("X-Origin-Secret") or "").encode("utf-8"), ORIGIN_SECRET.encode("utf-8"))

    def handle_get(self):
        if len(self.path) > 1500:
            return self.send_json({"error": "consulta inválida"}, 414)
        if self.path == "/healthz":                                    # para o health check da hospedagem (não passa pelo Cloudflare)
            return self.send_json({"ok": True})
        if not self.origin_ok():
            self.close_connection = True
            return self.send_json({"error": "não encontrado"}, 404)
        u = urllib.parse.urlparse(self.path)
        try:
            q = urllib.parse.parse_qs(u.query, max_num_fields=20)
        except ValueError:
            return self.send_json({"error": "consulta inválida"}, 400)
        ip = self.client_ip()
        peer = (self.headers.get("X-Forwarded-For") or self.client_address[0]).split(",")[-1].strip()[:64]
        if not rl_allow(peer, "flood", 3000):                          # rede de segurança caso alguém invente o IP de origem
            return self.send_json({"error": "muitas requisições"}, 429)
        if not rl_allow(ip, "all", 240):
            return self.send_json({"error": "muitas requisições"}, 429)
        if u.path in ("/api/health", "/api/review", "/api/amostra", "/api/taxa", "/api/calc", "/api/semfoto", "/api/inv/admin", "/api/inv/faixa", "/api/troca/diag", "/api/avaliar"):
            if not self.admin_gate(q, ip):
                return self.send_json({"error": "não encontrado"}, 404)
        if u.path == "/api/config":
            return self.send_cached("config", 15, config_view)
        if u.path == "/api/catalog":
            return self.send_cached("catalog", 15, catalog_view)
        if u.path == "/api/feedbacks":
            return self.send_cached("fb", 300, fb_build)
        if u.path == "/api/eu":
            sid = self.steam_id() if TROCA_ON else None
            return self.send_json({"on": TROCA_ON, "steam": sid, "acct": (int(sid) - STEAM_BASE) if sid else None,
                                   "desconto": round(TRADE_DISCOUNT * 100, 2), "pix": bool(PIX_KEY), "excedente": TRADE_EXCESS_MSG})
        if u.path == "/auth/steam" and TROCA_ON:
            if not rl_allow(ip, "auth", 20):
                return self.send_json({"error": "muitas requisições"}, 429)
            st = os.urandom(12).hex()
            ck = [cookie_str("sk_ls", st, 600)]
            if (q.get("r") or [""])[0] == "upgrade":
                ck.append(cookie_str("sk_rt", "up", 600))
            return self.redirect(steam_login_url(st), ck)
        if u.path == "/auth/steam/retorno" and TROCA_ON:
            if not rl_allow(ip, "auth", 20):
                return self.send_json({"error": "muitas requisições"}, 429)
            st = (q.get("s") or [""])[0]
            sid = steam_verify(q, st) if re.fullmatch(r"[0-9a-f]{24}", st) and hmac.compare_digest(cookie_get(self.headers.get("Cookie"), "sk_ls"), st) else None
            back = "/upgrade" if cookie_get(self.headers.get("Cookie"), "sk_rt") == "up" else "/carrinho"
            if not sid:
                return self.redirect(back + "?login=erro", [cookie_str("sk_ls", "", 0), cookie_str("sk_rt", "", 0)])
            return self.redirect(back, [cookie_str("sk_sid", sess_make(sid), 43200), cookie_str("sk_ls", "", 0), cookie_str("sk_rt", "", 0)])
        if u.path == "/auth/sair":
            return self.redirect("/upgrade" if (q.get("r") or [""])[0] == "upgrade" else "/carrinho", [cookie_str("sk_sid", "", 0)])
        if u.path == "/api/troca/inventario":
            sid = self.steam_id() if TROCA_ON else None
            if not sid:
                return self.send_json({"error": "login"}, 401)
            if not rl_allow(sid, "trinv", 8):
                return self.send_json({"error": "muitas requisições"}, 429)
            return self.send_json(troca_inventory(sid, (q.get("fresh") or [""])[0] == "1"))
        if u.path == "/api/foto":
            link = (q.get("u") or [""])[0]
            if not _INSP_RE.fullmatch(link) or link not in ALLOWED_INSP:
                return self.send_json({"error": "não encontrado"}, 404)
            if not rl_allow(ip, "foto", 20):
                return self.send_json({"error": "muitas requisições"}, 429)
            if (q.get("s") or [""])[0] == "1":                               # só o estado (o navegador consulta de tempos em tempos)
                return self.send_json({"estado": shot_status(link)})
            if shot_status(link) != "ok":
                return self.send_json({"error": "foto indisponível"}, 404)
            with SHOT_LOCK:
                _, data, ctype = SHOT_IMG[link]
            self.send_response(200)
            self.send_header("Content-Type", ctype if ctype in ("image/avif", "image/png", "image/jpeg", "image/webp") else "image/png")
            self.send_header("Cache-Control", "public, max-age=3600")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if u.path == "/api/avaliar" and (q.get("nome") or [""])[0]:
            nm = (q.get("nome") or [""])[0].strip()[:160]
            return self.send_json({"ok": True, "nome": nm, "cheio_cents": full_cents(nm), "desconto": round(TRADE_DISCOUNT * 100, 2)})
        if u.path == "/api/avaliar":
            # painel do dono: lê o inventário público do cliente pelo Trade Link e devolve cada skin com o valor cheio (o desconto você escolhe na tela)
            sid = parse_alvo((q.get("alvo") or [""])[0])
            if not sid:
                return self.send_json({"erro": "Cole o Trade Link do cliente (ou o SteamID64 dele)."}, 400)
            r = troca_inventory(sid, True)
            if not r.get("ok"):
                return self.send_json({"steam": sid, "erro": r.get("erro") or "falha"})
            its = []
            for i in r["items"]:
                pr = NAMES["by_name"].get(i["name"]) or {}
                its.append({"nome": i["name"], "qtd": i["count"], "liberada": i["tradable"], "libera_em": i["hold"], "cheio_cents": full_cents(i["name"]),
                            "piso": bool(pr.get("usd") and pr["usd"] <= TRADE_FLOOR_USD), "nota": i["motivo"], "icon": i.get("icon", ""), "stk": i.get("stk", []),
                            "fl": i.get("fl"), "seed": i.get("seed"), "insp": i.get("insp", "")})
            return self.send_json({"ok": True, "steam": sid, "total": r.get("total"), "lido_em": r.get("lido_em"), "truncado": r.get("truncado"), "sem_descricao": r.get("sem_descricao"), "sem_nomes": TR_SKIP.get(sid, []), "paginas": r.get("paginas"),
                                   "desconto": round(TRADE_DISCOUNT * 100, 2), "itens": its})
        if u.path == "/api/troca/diag":
            # diagnóstico do dono: lê o inventário público de qualquer conta (SteamID64, ou o número "partner" do Trade Link) e mostra o que o site enxerga
            ident = ((q.get("steam") or [""])[0]).strip()
            if not re.fullmatch(r"\d{1,20}", ident):
                return self.send_json({"error": "use steam=<SteamID64 ou partner do trade link>"}, 400)
            sid = ident if int(ident) >= STEAM_BASE else str(STEAM_BASE + int(ident))
            term = ((q.get("q") or [""])[0]).strip().lower()[:60]
            if (q.get("cmp") or [""])[0] == "1":
                return self.send_json({"steam": sid, "busca": term, "comparacao": inv_probe(sid, term)})
            r = troca_inventory(sid, True)
            if not r.get("ok"):
                return self.send_json({"steam": sid, "resultado": r})
            its = [{"nome": i["name"], "qtd": i["count"], "tradable": i["tradable"], "trade_protect_ate": i["hold"], "credito_cents": i["unit_cents"], "nota": i["motivo"]} for i in r["items"]]
            if term:
                its = [i for i in its if term in i["nome"].lower()]
            return self.send_json({"steam": sid, "total_assets": r.get("total"), "paginas": r.get("paginas"), "truncado": r.get("truncado"), "sem_descricao": r.get("sem_descricao"),
                                   "sem_descricao_nomes": TR_SKIP.get(sid, []), "itens_distintos": len(r["items"]), "busca": term, "itens": its[:200]})
        if u.path == "/api/health":
            return self.send_json(health_view())
        if u.path == "/api/inventario":
            return self.send_cached("inv", 3, inv_view)
        if u.path == "/api/inv/faixa":
            return self.send_json(inv_band_ref(((q.get("id") or [""])[0])[:20]))
        if u.path == "/api/inv/admin":
            with INV_LOCK:
                meta = {"lido_em": INV["ok_at"], "erro": INV["err"], "falhas": INV["fails"], "importado_em": INV_SNAP["at"], "modo": INV_MODE["modo"], "min_brl": INV_MIN_BRL, "persistencia": ("externa ok" if REMOTE["ok"] else ("externa com erro (" + REMOTE["err"] + ")" if REMOTE_ON else "so no Render (some a cada deploy)")), "fonte": "steam" if (INV["ok_at"] and time.time() - INV["ok_at"] < INV_REFRESH * 4) else "importacao"}
            return self.send_json(dict(meta, items=inv_rows(True)))
        if u.path == "/api/review":                      # só para conferir o que entrou em cada categoria
            cat = (q.get("cat") or [""])[0]
            names = sorted(n for n, p in list(NAMES["by_name"].items()) if p["wear"] == NOWEAR and other_cat(n) == cat)
            return self.send_json({"cat": cat, "total": len(names), "nomes": names[:300]})
        if u.path == "/api/amostra":                     # campos brutos da API (para achar um campo com o preço em yuan); guarda 10 min
            now = time.time()
            if now - SAMPLE["at"] > 600:
                try:
                    lst = call(EP_NAMES, {"pageIndex": 1, "pageSize": 2})
                    v2 = call(EP_V2, {"marketHashNameList": ["AK-47 | Redline (Field-Tested)"], "marketHashNamePageIndex": 1,
                                      "marketHashNamePageSize": 1, "itemSize": 1})
                    for g in v2.get("items", []):
                        g["skus"] = (g.get("skus") or [])[:1]
                    SAMPLE.update(at=now, data={"lista": (lst.get("items") or [])[:2], "campos_lista": sorted((lst.get("items") or [{}])[0].keys()),
                                                "anuncios": v2.get("items", [])[:1]})
                except ApiError as e:
                    return self.send_json({"erro": str(e)})
            return self.send_json(SAMPLE["data"])
        if u.path == "/api/taxa":                        # /api/taxa?nome=<market_hash_name>&cny=<yuan do app>: confere se a taxa da UUSKINS mudou
            nome = (q.get("nome") or [""])[0]
            try:
                cny = float((q.get("cny") or ["0"])[0])
            except ValueError:
                cny = 0.0
            p0 = NAMES["by_name"].get(nome)
            if not p0 or not p0.get("usd") or cny <= 0:
                return self.send_json({"erro": "item não encontrado ou yuan inválido", "dica": "use o nome completo, ex.: AWP | Dragon Lore (Field-Tested)"})
            taxa = cny / p0["usd"]
            dif = (taxa / UU_CNY_PER_USD - 1) * 100
            return self.send_json({"item": nome, "dolar_da_API": p0["usd"], "yuan_no_app": cny, "taxa_medida": round(taxa, 4),
                                   "taxa_configurada": UU_CNY_PER_USD, "diferenca_%": round(dif, 2),
                                   "veredito": "OK" if abs(dif) < 0.3 else ("ATENÇÃO: troque UU_CNY_PER_USD para " + str(round(taxa, 4)) if p0["usd"] >= 100 else "diferença pequena, mas o item é barato (arredondamento): confira com um item acima de US$ 100")})
        if u.path == "/api/calc":                        # conferência de preço: /api/calc?cny=11688
            try:
                cny = float((q.get("cny") or ["0"])[0])
            except ValueError:
                cny = 0.0
            cb, ub, uc = RATES.get("CNYBRL"), RATES.get("USDBRL"), RATES.get("USDCNY")
            if not (cb and ub and uc):
                return self.send_json({"erro": "cotação Wise indisponível"})
            usd_eq = cny / UU_CNY_PER_USD
            return self.send_json({"yuan": cny, "wise_CNYBRL": cb, "wise_USDBRL": ub, "wise_USDCNY": uc,
                                   "regra_por_yuan_R$": round(cny * (cb * (1 + MARGIN_PCT) + MARGIN_FIXED), 2),
                                   "taxa_UUSKINS_yuan_por_dolar": UU_CNY_PER_USD, "dolar_da_API_equivalente": round(usd_eq, 2),
                                   "preco_que_o_site_mostra_R$": brl_price(usd_eq)})
        if u.path == "/api/semfoto":                     # itens do catálogo que ficaram sem foto
            miss = {}
            for g in catalog_view(False)["items"]:
                if not g["image"]:
                    miss.setdefault(g["cat"], []).append(g["base"])
            return self.send_json({c: {"total": len(v), "nomes": sorted(v)[:60]} for c, v in miss.items()})
        if u.path == "/api/knives":
            return self.send_json({"updated_at": KNIVES["at"], "items": [priced(i) for i in KNIVES["items"]] if time.time() - KNIVES["at"] <= max(600.0, V2_MAXAGE) else []})
        if u.path == "/api/listings":
            try:
                g = lambda k: (q.get(k, [None])[0] or None) if k not in ("model", "phase") else (q.get(k, [None])[0] or "")[:200]
                if not rl_allow(ip, "list", 60):
                    return self.send_json({"error": "muitas requisições"}, 429)
                if g("fade"):
                    if not rl_allow(ip, "stk", 8):
                        return self.send_json({"error": "muitas requisições", "msg": "Muitas buscas seguidas. Espere um minuto."}, 429)
                    v = view_fade(g("model") or "", g("phase") or "", g("fmin"), g("fmax"), g("fade")[:8])
                    if v and v.get("error") == "limite":
                        return self.send_json({"error": "limite", "msg": (HOUR_MSG if v.get("detalhe") == "hora" else LIMIT_MSG)}, 503)
                    if v and v.get("error"):
                        return self.send_json({"error": "ocupado", "msg": "Não consegui buscar agora. Tente de novo em instantes."}, 503)
                    return self.send_json(v, 200) if v else self.send_json({"error": "consulta inválida"}, 400)
                if g("stk"):
                    if not rl_allow(ip, "stk", 8):
                        return self.send_json({"error": "muitas requisições", "msg": "Muitas buscas seguidas. Espere um minuto."}, 429)
                    v = view_sticker(g("model") or "", g("phase") or "", g("fmin"), g("fmax"), g("stk")[:80], int(g("smin") or 1))
                    if v and v.get("error") == "escolha":
                        return self.send_json(v, 200)
                    if v and v.get("error") == "limite":
                        return self.send_json({"error": "limite", "msg": (HOUR_MSG if v.get("detalhe") == "hora" else LIMIT_MSG)}, 503)
                    if v and v.get("error"):
                        return self.send_json({"error": "ocupado", "msg": "Não consegui buscar agora. Tente de novo em instantes."}, 503)
                    return self.send_json(v, 200) if v else self.send_json({"error": "consulta inválida"}, 400)
                v = view_listings(g("model") or "", g("phase") or "", g("fmin"), g("fmax"), ip)
            except (ValueError, TypeError):
                v = None
            return self.send_json(v, 200) if v else self.send_json({"error": "consulta inválida"}, 400)
        spa = u.path.rstrip("/") in ("/catalogo", "/salamito-store", "/carrinho", "/upgrade", "/facas", "/inicio", "/como-funciona", "/kits") or u.path.startswith("/item/")
        rel = "index.html" if (spa or u.path in ("/", "")) else u.path.lstrip("/")
        f = (HERE / "static" / rel).resolve()
        if (HERE / "static").resolve() not in f.parents or not f.is_file():
            return self.send_json({"error": "não encontrado"}, 404)
        if f.name.startswith("."):
            return self.send_json({"error": "não encontrado"}, 404)
        types = {".html": "text/html; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp", ".css": "text/css", ".js": "text/javascript"}
        body = f.read_bytes()
        is_html = f.suffix == ".html"
        if is_html:
            self.csp = csp_for_html(f, body)
        gz_ok = f.suffix in (".html", ".svg", ".css", ".js") and len(body) > 1024 and "gzip" in (self.headers.get("Accept-Encoding") or "")
        if gz_ok:
            k = (str(f), len(body), hash(body))
            gzb = STATIC_GZ.get(k)
            if gzb is None:
                import gzip
                gzb = gzip.compress(body, 9)
                if len(STATIC_GZ) > 20:
                    STATIC_GZ.clear()
                STATIC_GZ[k] = gzb
            body = gzb
        self.send_response(200)
        self.send_header("Content-Type", types.get(f.suffix, "application/octet-stream"))
        self.send_header("Cache-Control", "public, max-age=60, stale-while-revalidate=600" if is_html else "public, max-age=86400")
        if gz_ok:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    if not APP_KEY.isdecimal():
        raise SystemExit("UUSKINS_APP_KEY ausente ou inválida")
    try:
        saved = json.loads(STATE.read_text())
        if saved.get("day") == _today():
            BUDGET.update(saved)
    except (OSError, ValueError):
        pass
    for fn in (ig_worker, rate_worker, load_stickers, load_images, load_extra_images, names_worker, v2_worker, band_worker, color_worker, inv_worker):
        threading.Thread(target=fn, daemon=True).start()
    port = int(env("PORT", "8080"))
    log("Servidor em http://0.0.0.0:%d" % port)
    class Srv(ThreadingHTTPServer):
        daemon_threads = True
        request_queue_size = 128
        _slots = threading.BoundedSemaphore(int(env("MAX_CONN", "200")))

        def process_request(self, request, client_address):
            if not self._slots.acquire(blocking=False):             # lotado: derruba a conexão em vez de criar mais threads
                self.shutdown_request(request)
                return
            super().process_request(request, client_address)

        def process_request_thread(self, request, client_address):
            try:
                super().process_request_thread(request, client_address)
            finally:
                self._slots.release()
    Srv(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
