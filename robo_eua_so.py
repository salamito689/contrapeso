"""Contrapeso: atualiza so as empresas dos EUA (SEC) dentro de dados.json."""
import json
import robo_eua

d = json.load(open("dados.json"))
velho = d.get("us") or {}
r = robo_eua.ler(velho)
if len(r) >= 0.5 * max(1, len(velho)):
    d["us"] = r
    json.dump(d, open("dados.json", "w"), ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    print("ok", len(r))
else:
    print("poucas empresas lidas; mantive as anteriores")
