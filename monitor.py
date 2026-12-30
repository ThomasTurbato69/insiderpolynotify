#!/usr/bin/env python3
"""Monitor Polymarket: mercati sensibili (guerre, attacchi, geopolitica) e scommesse sospette.

Avvisa sul telefono tramite ntfy. Solo libreria standard, nessuna chiave API, sola lettura.
  python monitor.py            un controllo (GitHub Actions)
  python monitor.py --loop 60  controllo continuo ogni 60 secondi (PC, VPS, Termux)
  python monitor.py --dry-run  stampa gli avvisi invece di inviarli
"""
import argparse, gzip, json, os, re, sys, time
import urllib.error, urllib.parse, urllib.request
from datetime import datetime

# ---------------- IMPOSTAZIONI ----------------
TAG_SEMPRE = ["geopolitics", "military-action", "military-strikes"]
TAG_CON_PAROLE = ["politics", "world"]  # qui solo i titoli che contengono PAROLE
PAROLE = re.compile(
    r"\b(war|invad\w*|invasion|strikes?|airstrikes?|attack\w*|military|troops|missiles?|nuclear|"
    r"ceasefire|coup|regime|captur\w*|assassinat\w*|blockade|nato|out by|"
    r"cuba|venezuela|iran|israel|gaza|lebanon|russia|ukraine|taiwan|china|north korea|syria|yemen|houthi)\b", re.I)
MIN_OPERAZIONE = 100      # $ ignora le singole operazioni piu piccole
MIN_AVVISO = 1000         # $ puntati in totale da un wallet per un avviso
BALENA = 50000            # $ avvisa comunque, anche se il conto e vecchio
SOGLIA_PUNTI = 5          # piu alto = meno avvisi
GRUPPO_CONTI = 5          # conti nuovi sullo stesso esito improbabile
GRUPPO_MIN_USD = 200      # $ minimi perche un conto conti nel gruppo
VOLUME_MIN = 100000       # $ di volume 24h
VOLUME_MULTIPLO = 3       # quante volte rispetto a ~24h prima
MAX_NOTIFICHE = 8         # per controllo
MAX_PROFILI = 200         # profili wallet letti per controllo
# ----------------------------------------------

GAMMA = os.getenv("GAMMA_URL", "https://gamma-api.polymarket.com")
DATA = os.getenv("DATA_URL", "https://data-api.polymarket.com")
NTFY = os.getenv("NTFY_SERVER") or "https://ntfy.sh"
TOPIC = (os.getenv("NTFY_TOPIC") or "").strip()
STATO = os.getenv("STATE_FILE", "state.json")
ORA, GIORNO = 3600, 86400
FINESTRA = 3 * GIORNO     # le puntate di un wallet si sommano su 3 giorni


def richiesta(req, tentativi=4):
    for n in range(tentativi):
        attesa = 2 ** n
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                corpo = r.read()
                if r.headers.get("Content-Encoding") == "gzip" or corpo[:2] == b"\x1f\x8b":
                    corpo = gzip.decompress(corpo)
                return json.loads(corpo)
        except urllib.error.HTTPError as e:
            if e.code != 429 and e.code < 500:
                print("Risposta del server:", e.read(300), file=sys.stderr)
                raise
            try:
                attesa = min(60, float(e.headers.get("Retry-After") or attesa))
            except ValueError:
                pass
            errore = e
        except (OSError, EOFError, ValueError) as e:
            errore = e
        if n + 1 < tentativi:
            time.sleep(attesa)
    raise errore


def get(url, **parametri):
    q = urllib.parse.urlencode(parametri)
    return richiesta(urllib.request.Request(
        f"{url}?{q}", headers={"User-Agent": "polymarket-monitor/1.0", "Accept": "application/json",
                           "Accept-Encoding": "gzip"}))  # obbligatorio per Polymarket oltre 50 eventi


def notifica(titolo, testo, link=None, priorita=3, dry=False):
    if dry:
        print(f"\n[{priorita}] {titolo}\n{testo}\n{link or ''}")
        return True
    corpo = {"topic": TOPIC, "title": titolo, "message": testo, "priority": priorita}
    if link:
        corpo["click"] = link
    intestazioni = {"Content-Type": "application/json"}
    if os.getenv("NTFY_TOKEN"):  # facoltativo: account ntfy
        intestazioni["Authorization"] = "Bearer " + os.environ["NTFY_TOKEN"].strip()
    try:
        richiesta(urllib.request.Request(NTFY, json.dumps(corpo).encode(),
                                         intestazioni))
        return True
    except Exception as e:
        print("Invio notifica fallito:", type(e).__name__, getattr(e, "code", ""), file=sys.stderr)
        return False


def epoch(s):
    try:
        return int(datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp())
    except (AttributeError, ValueError):
        return 0


def link_evento(slug):
    return "https://polymarket.com/event/" + urllib.parse.quote(slug or "")


def leggi_eventi():
    eventi, errori = {}, 0
    tag_tutti = TAG_SEMPRE + TAG_CON_PAROLE
    for tag in tag_tutti:
        cursore = None
        try:
            for _ in range(30):
                p = dict(closed="false", limit=100, tag_slug=tag)
                if cursore:
                    p["after_cursor"] = cursore
                r = get(f"{GAMMA}/events/keyset", **p)
                for e in r.get("events") or []:
                    if tag in TAG_SEMPRE or PAROLE.search(e.get("title") or ""):
                        eventi[str(e["id"])] = dict(
                            slug=e.get("slug") or "", titolo=e.get("title") or "",
                            vol=float(e.get("volume24hr") or 0), creato=epoch(e.get("createdAt")))
                cursore = r.get("next_cursor")
                if not cursore:
                    break
        except Exception as ex:
            errori += 1
            print(f"Tag {tag} non letto: {ex}", file=sys.stderr)
    if errori == len(tag_tutti):
        raise RuntimeError("Polymarket non raggiungibile: nessun mercato letto")
    return eventi


def leggi_operazioni(ids, da):
    cursore = None
    while True:
        p = dict(cursor=cursore) if cursore else dict(limit=1000)
        p.update(event_id=",".join(ids), side="BUY", filter_type="CASH", filter_amount=MIN_OPERAZIONE)
        r = get(f"{DATA}/v2/trades", **p)
        righe = r.get("data") or []
        for t in righe:
            if t["timestamp"] >= da:
                yield t
        pag = r.get("pagination") or {}
        cursore = pag.get("next_cursor")
        # il feed va dal piu recente al piu vecchio
        if not righe or righe[-1]["timestamp"] < da or not cursore:
            return


def profilo(st, wallet, ora, contatore):
    c = st["profili"].get(wallet)
    if c and ora - c["letto"] < 6 * ORA:
        return c
    if contatore[0] >= MAX_PROFILI:
        return None
    contatore[0] += 1
    try:
        d = get(f"{DATA}/v2/user-stats", user=wallet).get("data")
    except Exception as e:
        print("Profilo non letto:", e, file=sys.stderr)
        return None
    c = dict(letto=ora, noto=d is not None, mercati=(d or {}).get("trades"),
             iscritto=(d or {}).get("join_date"))
    st["profili"][wallet] = c
    return c


def punteggio(usd, prezzo, prof, primo):
    """Punti e motivi. L'eta del conto e calcolata al momento della prima puntata."""
    punti, motivi, nuovo = 0, [], False
    if prof["iscritto"]:
        g = max(0, (primo - prof["iscritto"]) / GIORNO)
        if g <= 14:
            punti, nuovo = punti + 2, True
        elif g <= 30:
            punti += 1
        motivi.append("conto creato meno di 1 giorno prima" if g < 1 else f"conto di {g:.0f} giorni")
    elif not prof["noto"]:
        punti, nuovo = punti + 3, True
        motivi.append("conto senza profilo, forse appena creato")
    m = prof["mercati"]
    if m is not None:
        punti += 2 if m <= 5 else 1 if m <= 15 else 0
        motivi.append(f"mercati giocati: {m}")
    punti += 2 if prezzo <= .20 else 1 if prezzo <= .35 else 0
    punti += 3 if usd >= 50000 else 2 if usd >= 20000 else 1 if usd >= 5000 else 0
    return punti, motivi, nuovo


def controlla(st, dry=False):
    ora = int(time.time())
    primo_avvio = not st.get("avviato")
    for k in ("eventi", "visti", "posizioni", "profili", "gruppi"):
        st.setdefault(k, {})
    eventi = leggi_eventi()
    avvisi = []  # (ordine, titolo, testo, link, priorita, azione dopo l'invio)

    # 1. mercati nuovi e volumi anomali
    nuovi = []
    for i, e in eventi.items():
        s = st["eventi"].get(i)
        if s is None:
            s = st["eventi"][i] = dict(fino=ora - (6 * ORA if primo_avvio else GIORNO),
                                       vol=[], annunciato=primo_avvio or ora - e["creato"] > 2 * GIORNO)
        s["presente"] = ora
        if not s["annunciato"]:
            nuovi.append((s, e))
        if not s["vol"] or ora - s["vol"][-1][0] >= ORA:
            s["vol"].append([ora, round(e["vol"])])
        s["vol"] = [v for v in s["vol"] if ora - v[0] <= 26 * ORA]
        t0, v0 = s["vol"][0]
        if (ora - t0 >= 20 * ORA and e["vol"] >= VOLUME_MIN and e["vol"] >= VOLUME_MULTIPLO * max(v0, 1)
                and ora - s.get("avviso_vol", 0) > GIORNO):
            avvisi.append((4, "📈 Volume anomalo", f"{e['titolo']}\nUltime 24h: ${e['vol']:,.0f} (prima ${v0:,.0f})",
                           link_evento(e["slug"]), 4, lambda s=s: s.update(avviso_vol=ora)))
    if nuovi:
        testo = "\n".join("• " + e["titolo"] for _, e in nuovi[:10])
        if len(nuovi) > 10:
            testo += f"\n…e altri {len(nuovi) - 10}"
        avvisi.append((1, f"🆕 Nuovi mercati sensibili: {len(nuovi)}", testo, link_evento(nuovi[0][1]["slug"]), 2,
                       lambda: [s.update(annunciato=True) for s, _ in nuovi]))

    # 2. operazioni, a gruppi di 20 eventi (limite dell'API)
    ids = sorted(eventi, key=lambda i: st["eventi"][i]["fino"])
    falliti = 0
    blocchi = [ids[n:n + 20] for n in range(0, len(ids), 20)]
    for blocco in blocchi:
        da = max(ora - 2 * GIORNO, min(st["eventi"][i]["fino"] for i in blocco) - 300)
        try:
            righe = list(leggi_operazioni(blocco, da))
        except Exception as e:
            falliti += 1
            print("Operazioni non lette, riprovo al prossimo giro:", e, file=sys.stderr)
            continue
        for t in righe:
            k = "|".join(str(t[c]) for c in ("transaction_hash", "proxy_wallet", "token_id", "size", "price"))
            if k in st["visti"]:
                continue
            st["visti"][k] = t["timestamp"]
            pk = f"{t['proxy_wallet']}|{t['token_id']}"
            p = st["posizioni"].setdefault(pk, dict(usd=0, quote=0, primo=t["timestamp"], ultimo=0, avvisato=0))
            p["usd"] += t["size"] * t["price"]
            p["quote"] += t["size"]
            p["primo"] = min(p["primo"], t["timestamp"])
            p["ultimo"] = max(p["ultimo"], t["timestamp"])
            p.update(titolo=t.get("title") or t.get("slug") or "?", esito=t.get("outcome") or "?",
                     slug=t.get("event_slug") or "", da_valutare=True)
        for i in blocco:
            st["eventi"][i]["fino"] = ora
    if blocchi and falliti == len(blocchi):
        raise RuntimeError("Nessuna operazione leggibile da Polymarket")

    # 3. valutazione dei wallet, prima i piu grossi
    contatore = [0]
    for pk, p in sorted(st["posizioni"].items(), key=lambda x: -x[1]["usd"]):
        if not p.get("da_valutare"):
            continue
        prezzo = p["usd"] / p["quote"] if p["quote"] else 1
        grande = p["usd"] >= MIN_AVVISO and prezzo < .90
        if not grande and not (p["usd"] >= GRUPPO_MIN_USD and prezzo <= .35):
            p["da_valutare"] = False
            continue
        wallet = pk.split("|")[0]
        prof = profilo(st, wallet, ora, contatore)
        if prof is None:
            continue  # resta da valutare al prossimo giro
        p["da_valutare"] = False
        punti, motivi, nuovo = punteggio(p["usd"], prezzo, prof, p["primo"])
        p["nuovo"] = nuovo and prezzo <= .35 and p["usd"] >= GRUPPO_MIN_USD
        sospetto = punti >= SOGLIA_PUNTI
        if grande and (sospetto or p["usd"] >= BALENA) and p["usd"] >= 2 * p["avvisato"]:
            testo = (f"{p['titolo']}\n➡️ {p['esito']} a {prezzo * 100:.0f}¢, puntati ${p['usd']:,.0f} "
                     f"(se vince incassa ${p['quote']:,.0f})\n{', '.join(motivi)}\n"
                     f"Ultima puntata {max(0, ora - p['ultimo']) // 60} min fa · indizi {punti}/9\n"
                     f"Wallet {wallet}")
            p["da_valutare"] = True  # tolto solo se la notifica parte
            avvisi.append((10 + punti, "🚨 Scommessa sospetta" if sospetto else "🐋 Scommessa enorme", testo,
                           link_evento(p["slug"]), 5 if sospetto else 4,
                           lambda p=p: p.update(avvisato=p["usd"], da_valutare=False)))

    # 4. tanti conti nuovi sullo stesso esito improbabile
    gruppi = {}
    for pk, p in st["posizioni"].items():
        if p.get("nuovo") and ora - p["ultimo"] <= FINESTRA:
            gruppi.setdefault(pk.split("|")[1], {})[pk.split("|")[0]] = p
    for token, g in gruppi.items():
        gia = st["gruppi"].get(token, {}).get("n", 0)
        if len(g) >= GRUPPO_CONTI and len(g) >= 2 * gia:
            p = max(g.values(), key=lambda x: x["ultimo"])
            tot = sum(x["usd"] for x in g.values())
            avvisi.append((20, f"🚨 {len(g)} conti nuovi sullo stesso esito",
                           f"{p['titolo']}\n➡️ {p['esito']}, in totale ${tot:,.0f} negli ultimi 3 giorni",
                           link_evento(p["slug"]), 5,
                           lambda token=token, n=len(g): st["gruppi"].update({token: dict(n=n, quando=ora)})))

    # 5. invio
    if primo_avvio and notifica("✅ Monitor Polymarket attivo", f"Seguo {len(eventi)} mercati sensibili.", None, 3, dry):
        st["avviato"] = ora
    avvisi.sort(key=lambda a: -a[0])
    inviati = 0
    for _, titolo, testo, link, pr, fatto in avvisi[:MAX_NOTIFICHE]:
        if notifica(titolo, testo, link, pr, dry):
            fatto()
            inviati += 1
    # quelli oltre il limite partono al prossimo controllo

    # 6. pulizia
    st["eventi"] = {i: s for i, s in st["eventi"].items() if ora - s["presente"] < 7 * GIORNO}
    st["visti"] = {k: t for k, t in st["visti"].items() if ora - t < 2 * GIORNO + ORA}
    st["posizioni"] = {k: p for k, p in st["posizioni"].items() if ora - p["ultimo"] < FINESTRA}
    st["profili"] = {k: p for k, p in st["profili"].items() if ora - p["letto"] < 6 * ORA}
    st["gruppi"] = {k: g for k, g in st["gruppi"].items() if ora - g["quando"] < FINESTRA}
    print(f"{time.strftime('%F %T')} mercati {len(eventi)}, avvisi {len(avvisi)}, inviati {inviati}, "
          f"blocchi falliti {falliti}", flush=True)
    return inviati == min(len(avvisi), MAX_NOTIFICHE) and bool(st.get("avviato"))


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--loop", type=int, metavar="SECONDI")
    a.add_argument("--dry-run", action="store_true")
    a = a.parse_args()
    if not a.dry_run and not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", TOPIC):
        sys.exit("NTFY_TOPIC manca o non e valido (solo lettere, numeri, - e _).")
    while True:
        try:
            with open(STATO, encoding="utf-8") as f:
                st = json.load(f)
        except (FileNotFoundError, ValueError):
            st = {}
        ok = False
        try:
            ok = controlla(st, a.dry_run)
        except Exception as e:
            print("ERRORE:", type(e).__name__, e, file=sys.stderr, flush=True)
        if not a.dry_run:
            with open(STATO + ".tmp", "w", encoding="utf-8") as f:
                json.dump(st, f)
            os.replace(STATO + ".tmp", STATO)
        if not a.loop:
            sys.exit(0 if ok else 1)
        time.sleep(max(20, a.loop))


if __name__ == "__main__":
    main()
