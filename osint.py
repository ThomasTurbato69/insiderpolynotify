#!/usr/bin/env python3
"""OSINT geopolitica: notizie, post di Trump, spazi aerei, voli militari, navi, disturbi GPS, internet, sismi.

Avvisa sul telefono tramite ntfy. Solo libreria standard, nessuna chiave API, solo fonti pubbliche.
  python osint.py             un controllo
  python osint.py --loop 900  un controllo ogni 15 minuti (PC, VPS, Termux)
  python osint.py --dry-run   stampa gli avvisi invece di inviarli
"""
import argparse, gzip, html, json, math, os, re, statistics, sys, time, unicodedata
import urllib.error, urllib.parse, urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

# ---------------- IMPOSTAZIONI ----------------
FONTI = {
    "Al Jazeera": "https://www.aljazeera.com/xml/rss/all.xml",
    "ANSA": "https://www.ansa.it/sito/notizie/mondo/mondo_rss.xml",
    "NPR": "https://feeds.npr.org/1004/rss.xml",
    "CBS": "https://www.cbsnews.com/latest/rss/world",
    "Sky News": "https://feeds.skynews.com/feeds/rss/world.xml",
    "Kyiv Independent": "https://kyivindependent.com/news-archive/rss/",
    "Focus Taiwan": "https://feeds.feedburner.com/rsscna/engnews",
    "South China Morning Post": "https://www.scmp.com/rss/4/feed",
    "Casa Bianca": "https://www.whitehouse.gov/news/feed/",
    "OPSGROUP": "https://ops.group/blog/feed/",
    "gCaptain": "https://gcaptain.com/feed/",       # navi e traffico marittimo
    "USNI News": "https://news.usni.org/feed",      # marina militare USA
}
FONTE_TRUMP = "https://trumpstruth.org/feed"   # archivio pubblico dei post di Truth Social
SOGLIA_NOTIZIA = 3        # 2 = piu avvisi, 4 = solo le notizie piu grosse
MAX_NOTIFICHE = 6         # per controllo
TRADUCI = True            # titoli in italiano (servizio gratuito MyMemory)
ORE_NOTIZIA = 6           # ignora notizie piu vecchie

# zone per lo spazio aereo: centro, poi riquadro lat min, lat max, lon min, lon max
ZONE = {
    "Taiwan": (23.7, 121.0, 21.5, 25.8, 119.3, 122.8),
    "Cuba": (21.8, -79.5, 19.6, 23.4, -84.5, -75.0),
    "Polonia est / confine ucraino": (51.0, 22.0, 49.2, 53.0, 19.5, 24.0),
    "Baltico / confine russo": (59.0, 25.0, 56.5, 60.8, 21.0, 28.5),
    "Golfo Persico / Hormuz": (26.5, 53.5, 24.0, 28.5, 49.5, 57.5),
}
# aree piu larghe per i voli militari
ZONE_MIL = {
    "Taiwan e Mar Cinese": (18, 28, 115, 127),
    "Cuba e Caraibi nord": (18, 26, -87, -72),
    "Mar Nero e Ucraina": (41, 53, 21, 42),
    "Baltico": (53, 61, 13, 30),
    "Golfo Persico": (22, 31, 46, 61),
}
# passaggi marittimi seguiti da IMF PortWatch (dati con circa 4 giorni di ritardo)
STRETTI = {"chokepoint11": ("Stretto di Taiwan", "TAIWAN"), "chokepoint14": ("Stretto di Luzon", "TAIWAN"),
           "chokepoint6": ("Stretto di Hormuz", "GOLFO"), "chokepoint4": ("Bab el-Mandeb", "GOLFO"),
           "chokepoint1": ("Canale di Suez", "GOLFO"), "chokepoint3": ("Bosforo", "UCRAINA/RUSSIA"),
           "chokepoint28": ("Stretto di Kerch", "UCRAINA/RUSSIA"), "chokepoint10": ("Oresund", "BALTICO"),
           "chokepoint23": ("Canale Sopravento", "CUBA"), "chokepoint22": ("Canale dello Yucatan", "CUBA")}
INTERNET = {"CU": ("Cuba", "CUBA"), "TW": ("Taiwan", "TAIWAN"), "CN": ("Cina", "TAIWAN"), "UA": ("Ucraina", "UCRAINA/RUSSIA"),
            "RU": ("Russia", "UCRAINA/RUSSIA"), "IR": ("Iran", "GOLFO"), "VE": ("Venezuela", "CUBA")}
SITI_NUCLEARI = {"Punggye-ri (Corea del Nord)": (41.28, 129.08), "Lop Nur (Cina)": (41.6, 88.7),
                 "Novaja Zemlja (Russia)": (73.4, 54.9), "Nevada (USA)": (37.1, -116.1)}
# aree usate per capire se piu segnali diversi convergono
AREA_ZONA = {"Taiwan": "TAIWAN", "Cuba": "CUBA", "Polonia est / confine ucraino": "UCRAINA/RUSSIA",
             "Baltico / confine russo": "BALTICO", "Golfo Persico / Hormuz": "GOLFO", "Taiwan e Mar Cinese": "TAIWAN",
             "Cuba e Caraibi nord": "CUBA", "Mar Nero e Ucraina": "UCRAINA/RUSSIA", "Baltico": "BALTICO", "Golfo Persico": "GOLFO"}
AREA_LUOGO = {"CUBA": "CUBA", "TAIWAN": "TAIWAN", "UCRAINA": "UCRAINA/RUSSIA", "RUSSIA": "UCRAINA/RUSSIA",
              "IRAN": "GOLFO", "GOLFO/MAR ROSSO": "GOLFO", "BALTICO": "BALTICO", "MAR NERO": "UCRAINA/RUSSIA"}
SEGNALI_CONVERGENZA = 3   # tipi di segnale diversi nella stessa area in 24 ore

TIPI_SPECIALI = {"B52": "bombardiere B-52", "B1": "bombardiere B-1", "B2": "bombardiere B-2",
                 "T95": "bombardiere Tu-95", "T160": "bombardiere Tu-160",
                 "E6": "comando nucleare E-6", "R135": "spia RC-135", "U2": "spia U-2"}

# argomenti e fatti: ogni parola inglese/italiana diventa lo stesso concetto
LUOGHI = {
    "CUBA": r"cuba\w*|havana|l'avana|avana|castro|diaz-canel",
    "USA": r"u\.?s\.?a?|united states|stati uniti|america|american|americani|pentagon\w*|white house|casa bianca|washington|trump\w*|rubio|hegseth|vance",
    "CINA": r"china\w*|chinese|cina|cinesi?|beijing|pechino|xi jinping|xi",
    "TAIWAN": r"taiwan\w*|taipei",
    "RUSSIA": r"russia\w*|russi|russo|moscow|mosca|kremlin|cremlino|putin",
    "UCRAINA": r"ukrain\w*|ucrain\w*|kyiv|kiev|zelensky\w*|crimea|kharkiv|odesa|odessa",
    "IRAN": r"iran\w*|tehran|teheran|hormuz",
    "NATO": r"nato",
    "NORDCOREA": r"north korea\w*|corea del nord|pyongyang|kim jong un",
    "VENEZUELA": r"venezuel\w*|caracas",
    "GOLFO/MAR ROSSO": r"red sea|mar rosso|bab el[- ]mandeb|houthis?|persian gulf|golfo persico|gulf of (oman|aden)|golfo di (oman|aden)|uae|emirati|suez",
    "MAR NERO": r"black sea|mar nero|bosp[ho]\w+us|bosforo|kerch",
    "BALTICO": r"baltic|baltico|gulf of finland|golfo di finlandia",
    "MAR CINESE": r"south china sea|mar cinese\w*|scarborough|second thomas|luzon",
}
FATTI = {  # concetto: (punti, espressione)
    "GUERRA": (3, r"declares? war|dichiara\w* guerra|invades?|invaded|invasion|invadono|invade|invasione|martial law|legge marziale|coup|golpe|colpo di stato"),
    "CATTURA": (3, r"captur\w+|cattura\w*|arrestat\w+ (il )?presidente|president (is )?(arrested|detained|ousted)|ousted|deposto|destituito"),
    "UCCISO": (3, r"assassinat\w+|assassinio|(president|leader|minister|commander|general|chief) (is |was )?(killed|shot|dead|dies)|(kills?|killed) .{0,30}(president|leader|minister|commander|general)|ucciso .{0,20}(presidente|leader|ministro|comandante|generale)"),
    "NUCLEARE": (3, r"nuclear (test|strike|attack|weapon used|blast)|test nucleare|attacco nucleare"),
    "BLOCCO": (3, r"(naval )?blockade[sd]?|blocco navale|quarantine zone"),
    "SPAZIOAEREO": (3, r"(clos\w+|shut\w*|restrict\w+) .{0,40}airspace|airspace .{0,30}(clos\w+|shut\w*|restrict\w+)|(chiu\w+|chiusura) .{0,30}spazio aereo|spazio aereo .{0,20}chius\w+|no-fly zone|flights? (grounded|suspended)|airports? (closed|shut)"),
    "NAZIONE": (3, r"address(es)? (to )?the nation|discorso alla nazione|state of emergency|stato di emergenza|state of the union"),
    "NAVI": (3, r"(tankers?|ships?|vessels?|cargo|carrier|freighter|seafarers?|petrolier\w+|nav[ei]|mercantil\w+|cavi?|cables?) .{0,40}(seized|hijack\w*|boarded|sunk|sinks|sequestrat\w+|affondat\w+|severed|sabotag\w+)|(cables?|cavi?) .{0,40}(cut|damaged|tagliat\w+|danneggiat\w+)|(cuts?|damag\w+) .{0,20}cables?|(seiz\w+|hijack\w*|board\w*|sequestra\w*|sabotag\w+|severs?) .{0,40}(tankers?|ships?|vessels?|cargo|carrier|freighter|seafarers?|petrolier\w+|nav[ei]|mercantil\w+|cavi?|cables?)|strait .{0,25}(clos\w+|shut\w*)|(clos\w+|shut\w*|chiu\w+) .{0,25}(strait|stretto|hormuz)"),
    "ATTACCO": (2, r"(f-\d+s?|jets|bombers?|forces|drones?|warships?) (strike|hit)s?|(air|missile|drone|precision|new|military|u\.?s\.?|deadly)[ -]?strikes?|airstrikes?|strikes? (on|in|hit|against|kill\w*)|(launch\w*|order\w*) .{0,25}strikes?|attack\w*|attacc\w+|raid\w*|bomb\w*|missil\w*|shell\w+|explosions?|esplosion\w+|shot down|shoots down|abbatt\w+|sinks?|sunk|affondat\w+|(hit|struck|urtat\w+) (naval |sea )?min[ae]s?|colpit\w+ da (un )?(missil|dron)\w*"),
    "TREGUA": (2, r"ceasefire|cease-fire|truce|cessate il fuoco|tregua|peace (deal|agreement|plan)|accordo di pace|surrender\w*|resa"),
    "TRUPPE": (2, r"(deploy\w*|mobiliz\w*|send\w*) .{0,30}(troops?|forces|carriers?|warships?|bombers?)|troops (enter|cross|land)\w*|mobilitazione|portaerei|warships? (enter|cross|near)|incursions?|crossed into"),
    "ORDINE": (2, r"trump (orders?|announces?|declares?|signs?|vows?|threatens?|ordina|annuncia|dichiara|firma|minaccia)|ultimatum|state of war"),
    "DIPLOMAZIA": (1, r"summit|vertice|talks|colloqui|negotiat\w+|negoziat\w+|deal|accordo|treaty|trattato|sanction\w*|sanzion\w+|tariffs?|dazi|warn\w*|avverte|threat\w*|minacc\w*|speech|discorso|swap|scambio|expel\w*|espuls\w+|considering"),
}
SCARTA = re.compile(r"\b(opinion|analysis|analisi|explain\w*|what to know|what they are saying|how|why|perche|photos?|foto|podcast|"
                    r"quiz|review|recap|moments? that|year in|evening news|historian|movie|film|stocks?|"
                    r"heart attack|shark attack|cyber ?attacks?|anniversar\w+|years? ago)\b|\?$|^\d+/\d+:", re.I)
VUOTE = set("""the a an of to in on at for and or as is are was were be been by with from after before over amid into its it
that this says say said new more than has have had will not no his her their about against during near he she they un una il
lo la i gli le di del della dei delle degli da dal dalla in nel nella con su sul sulla per tra fra e ed o che non piu dopo
prima contro al alla ai agli alle si ha hanno sono live breaking update day days hours first last""".split())
# ----------------------------------------------

NTFY = os.getenv("NTFY_SERVER") or "https://ntfy.sh"
TOPIC = (os.getenv("NTFY_TOPIC") or "").strip()
STATO = os.getenv("OSINT_STATE_FILE", "osint_state.json")
ADSB = "https://api.adsb.lol/v2"
EASA = "https://www.easa.europa.eu/en/domains/air-operations/czibs"
FAA = "https://www.faa.gov/air_traffic/publications/us_restrictions"
ORA, GIORNO = 3600, 86400


def compila(r):
    return re.compile(rf"(?<![\w])(?:{r})(?![\w])", re.I)


LUOGHI_RE = {k: compila(v) for k, v in LUOGHI.items()}
FATTI_RE = {k: (p, compila(v)) for k, (p, v) in FATTI.items()}


def scarica(url, dati=None, intestazioni=None, tentativi=2):
    h = {"User-Agent": "Mozilla/5.0 (compatible; osint-personale/1.0)", "Accept-Encoding": "gzip"}
    h.update(intestazioni or {})
    for n in range(tentativi):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, dati, h), timeout=25) as r:
                b = r.read(12_000_000)
            return gzip.decompress(b) if b[:2] == b"\x1f\x8b" else b
        except urllib.error.HTTPError as e:
            if e.code < 500 or n + 1 == tentativi:
                raise
        except (OSError, EOFError):
            if n + 1 == tentativi:
                raise
        time.sleep(2)


def notifica(a, dry):
    if dry:
        print(f"\n[{a['pr']}] {a['titolo']}\n{a['testo']}\n{a.get('link') or ''}")
        return True
    corpo = {"topic": TOPIC, "title": a["titolo"], "message": a["testo"][:3500], "priority": a["pr"]}
    if (a.get("link") or "").startswith(("http://", "https://")):
        corpo["click"] = a["link"]
    h = {"Content-Type": "application/json"}
    if os.getenv("NTFY_TOKEN"):
        h["Authorization"] = "Bearer " + os.environ["NTFY_TOKEN"].strip()
    try:
        scarica(NTFY, json.dumps(corpo).encode(), h)
        return True
    except Exception as e:
        print("Invio notifica fallito:", type(e).__name__, getattr(e, "code", ""), file=sys.stderr)
        return False


def traduci(testo):
    if not TRADUCI:
        return testo
    try:
        r = json.loads(scarica("https://api.mymemory.translated.net/get?" + urllib.parse.urlencode(
            dict(q=testo[:450], langpair="en|it")), tentativi=1))
        t = html.unescape(r["responseData"]["translatedText"] or "")
        if str(r.get("responseStatus")) == "200" and t and "MYMEMORY" not in t.upper():
            return t
    except Exception as e:
        print("Traduzione non riuscita:", type(e).__name__, file=sys.stderr)
    return testo


def aree(luoghi):
    return sorted({AREA_LUOGO[x] for x in luoghi if x in AREA_LUOGO})


# ---------------- notizie ----------------
def pulisci(s):
    s = html.unescape(re.sub(r"<[^>]+>", " ", html.unescape(s or "")))
    return re.sub(r"\s+", " ", s.replace("’", "'").replace("‘", "'")).strip()


def semplice(s):
    return "".join(c for c in unicodedata.normalize("NFKD", s) if not unicodedata.combining(c)).lower()


def leggi_rss(url):
    radice = ET.fromstring(scarica(url).lstrip())
    for it in radice.iter():
        if it.tag.split("}")[-1] not in ("item", "entry"):
            continue
        c = {}
        for x in it:
            k = x.tag.split("}")[-1]
            if k == "link" and not (x.text or "").strip():
                c.setdefault(k, x.get("href") or "")
            else:
                c.setdefault(k, x.text or "")
        quando = c.get("pubDate") or c.get("published") or c.get("updated") or c.get("date")
        try:
            try:
                d = parsedate_to_datetime(quando)
            except (TypeError, ValueError):
                d = datetime.fromisoformat((quando or "").replace("Z", "+00:00"))
            if d.tzinfo is None:
                d = d.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        yield dict(titolo=pulisci(c.get("title")), testo=pulisci(c.get("description") or c.get("encoded")),
                   link=(c.get("link") or "").strip(), quando=int(d.timestamp()))


def analizza(titolo):
    """Restituisce punti, luoghi, fatti e parole chiave di un titolo."""
    s = semplice(titolo)
    luoghi = {k for k, r in LUOGHI_RE.items() if r.search(s)}
    fatti = {k: p for k, (p, r) in FATTI_RE.items() if r.search(s)}
    resto = s
    for r in list(LUOGHI_RE.values()) + [r for _, r in FATTI_RE.values()]:
        resto = r.sub(" ", resto)
    parole = {w[:6] for w in re.findall(r"[a-z0-9]{3,}", resto) if w not in VUOTE}
    punti = max(fatti.values(), default=0) if luoghi and not SCARTA.search(s) else 0
    return punti, luoghi, set(fatti), parole


def stessa_storia(a, b):
    la, fa, pa = a
    lb, fb, pb = b
    luoghi, fatti, parole = la & lb, fa & fb, pa & pb
    if not luoghi:
        return False
    # USA da solo e troppo generico
    precisi = luoghi - {"USA"}
    if fatti and precisi and (la - {"USA"}) == (lb - {"USA"}):
        return True
    return bool(fatti) and len(parole) >= 2 or len(parole) >= 3


def notizie(st, ora, avvisi):
    lette = 0
    for fonte, url in FONTI.items():
        try:
            voci = list(leggi_rss(url))
            lette += 1
        except Exception as e:
            print(f"Fonte {fonte} non letta: {type(e).__name__} {e}", file=sys.stderr)
            continue
        for v in voci:
            chiave = v["link"] or v["titolo"]
            if not v["titolo"] or ora - v["quando"] > (48 if "USNI" in fonte and "Tracker" in v["titolo"] else ORE_NOTIZIA) * ORA or chiave in st["visti"]:
                continue
            st["visti"][chiave] = ora
            p, luoghi, fatti, parole = analizza(v["titolo"])
            if fonte == "USNI News" and "fleet and marine tracker" in v["titolo"].lower():
                avvisi.append(dict(ordine=5, pr=3, titolo="⚓ Dove sono le portaerei USA", testo=v["titolo"],
                                   coda="Mappa settimanale delle navi militari USA", link=v["link"], fatto=lambda: None))
                continue
            if fonte == "OPSGROUP" and "SPAZIOAEREO" not in fatti:
                continue
            if not p:
                continue
            nuovo = (luoghi, fatti, parole)
            for g in st["storie"]:
                if any(stessa_storia(nuovo, (set(m["l"]), set(m["f"]), set(m["p"]))) for m in g["voci"]):
                    break
            else:
                g = dict(voci=[], inviati=0)
                st["storie"].append(g)
            g["voci"].append(dict(fonte=fonte, titolo=v["titolo"], link=v["link"], quando=min(v["quando"], ora),
                                  punti=p, l=sorted(luoghi), f=sorted(fatti), p=sorted(parole)))
    st["storie"] = [g for g in st["storie"] if ora - max(v["quando"] for v in g["voci"]) < 12 * ORA]
    for g in st["storie"]:
        # dopo un avviso contano solo le notizie uscite dopo: ne parte un altro se la storia
        # diventa piu grave, se c'e un nuovo fatto gravissimo, o se passano 3 ore e continua
        ultimo = g.get("avviso", 0)
        voci = [v for v in g["voci"] if v["quando"] > ultimo]
        if not voci:
            continue
        fonti = {v["fonte"] for v in voci}
        base = max(v["punti"] for v in voci)
        gravi = {f for v in voci for f in v["f"] if FATTI[f][0] == 3}
        if base + min(2, len(fonti) - 1) < SOGLIA_NOTIZIA:
            continue
        if ultimo and base <= g["inviati"] and not gravi - set(g.get("gravi", [])) and ora - ultimo < 3 * ORA:
            continue
        v = max(voci, key=lambda v: (v["punti"], v["quando"]))
        if ora - v["quando"] > ORE_NOTIZIA * ORA:
            continue
        icona = "🚨" if base == 3 else "📰"
        conferma = f"Confermata da {len(fonti)} fonti" if len(fonti) > 1 else "Una sola fonte, da confermare"
        avvisi.append(dict(ordine=10 * base + len(fonti), pr=5 if base == 3 and len(fonti) > 1 else 4,
                           titolo=icona + (" Aggiornamento: " if g["inviati"] else " ") + " / ".join(v["l"]),
                           originale=None if v["fonte"] == "ANSA" else v["titolo"], testo=v["titolo"],
                           tipo="notizie", aree=aree(v["l"]),
                           coda=f"{conferma}: {', '.join(sorted(fonti))}\n{max(0, ora - v['quando']) // 60} min fa",
                           link=v["link"], fatto=lambda g=g, b=base, x=gravi: g.update(
                               inviati=max(b, g["inviati"]), avviso=ora, gravi=sorted(x | set(g.get("gravi", []))))))
    return lette


def trump(st, ora, avvisi):
    for v in leggi_rss(FONTE_TRUMP):
        chiave = "T" + (v["link"] or v["titolo"])
        if chiave in st["visti"] or ora - v["quando"] > ORE_NOTIZIA * ORA:
            continue
        testo = v["testo"] or v["titolo"]
        s = semplice(testo)
        luoghi = {k for k, r in LUOGHI_RE.items() if r.search(s)} - {"USA"}
        p = max((p for p, r in FATTI_RE.values() if r.search(s)), default=0)
        if re.match(r"rt\b", s) or not luoghi or p < 1:
            st["visti"][chiave] = ora
            continue
        breve = testo[:420] + ("…" if len(testo) > 420 else "")
        avvisi.append(dict(ordine=22 + p, pr=5 if p == 3 else 4, titolo="🗣️ Trump scrive su " + " / ".join(sorted(luoghi)),
                           testo=breve, originale=breve, coda=f"{max(0, ora - v['quando']) // 60} min fa · archivio Truth Social",
                           link=v["link"], tipo="notizie", aree=aree(luoghi), fatto=lambda c=chiave: st["visti"].update({c: ora})))


# ---------------- spazio aereo ----------------
def divieti(st, avvisi):
    """Confronta gli elenchi ufficiali con quelli del controllo precedente."""
    problemi = 0
    for nome, url, espr in (("EASA (Europa)", EASA, r'href="[^"]*/czibs/([a-z0-9-]*\d{4}-\d{2}[a-z0-9-]*)"'),
                            ("FAA (USA)", FAA, r"(?<![A-Za-z0-9])(A\d{4}[/_-]\d{2})(?!\d)")):
        try:
            pagina = scarica(url).decode("utf-8", "replace")
            trovati = {}
            for m in re.finditer(espr, pagina):
                intorno = pulisci(re.sub(r"^[^<]*>", "", pagina[max(0, m.start() - 250):m.end() + 250]))
                codice = m.group(1).upper()
                if nome.startswith("FAA"):
                    codice = codice[:5] + "/" + codice[-2:]
                trovati.setdefault(codice, intorno[:200])
            if len(trovati) < 5:
                raise ValueError("pagina cambiata o incompleta")
        except Exception as e:
            problemi += 1
            print(f"{nome} non letta: {type(e).__name__} {e}", file=sys.stderr)
            continue
        prima = st["divieti"].get(nome)
        if prima is None:
            st["divieti"][nome] = sorted(trovati)
            continue
        nuovi = sorted(set(trovati) - set(prima))
        if nuovi:
            righe = "\n".join(f"• {k}: {trovati[k]}" for k in nuovi[:4])
            avvisi.append(dict(ordine=28, pr=4, titolo=f"✈️ Nuovo avviso di sorvolo {nome}", testo=righe,
                               coda="Può essere un divieto nuovo o la revisione di uno esistente", link=url, tipo="divieto di sorvolo",
                               aree=aree({k for k, r in LUOGHI_RE.items() if r.search(semplice(righe))}),
                               fatto=lambda n=nome, x=sorted(set(prima) | set(trovati)): st["divieti"].update({n: x[-400:]})))
    return problemi


def aerei(url, st, ora):
    """adsb.lol concede 500 richieste al giorno: qui ci si ferma a 450."""
    st["richieste"] = [t for t in st["richieste"] if ora - t < GIORNO]
    if len(st["richieste"]) >= 450:
        raise RuntimeError("limite giornaliero raggiunto")
    st["richieste"].append(ora)
    r = json.loads(scarica(url, tentativi=1))
    return [a for a in r.get("ac") or [] if isinstance(a.get("lat"), (int, float)) and isinstance(a.get("lon"), (int, float))
            and a.get("alt_baro") not in (None, "ground") and (a.get("seen_pos") or 0) < 120]


def base(storia, ora):
    """Valore normale: mediana alla stessa ora nei giorni prima."""
    v = [n for t, n in storia if ora - t > 20 * ORA and min((ora - t) % GIORNO, -(ora - t) % GIORNO) <= 1.5 * ORA]
    giorni = {(ora - t + 43200) // GIORNO for t, n in storia if ora - t > 20 * ORA}
    return statistics.median(v) if len(v) >= 3 and len(giorni) >= 2 else None


def disturbo_gps(z, tutti, s, ora, avvisi):
    """Quota di aerei con posizione GPS poco precisa (nac_p basso): se sale molto, qualcuno disturba il segnale."""
    v = [x["nac_p"] for x in tutti if isinstance(x.get("nac_p"), int)]
    s.setdefault("gps", [])
    if len(v) < 15:
        return
    q = 100 * sum(1 for x in v if x < 7) / len(v)
    norm = base(s["gps"], ora)
    s["gps"] = [x for x in s["gps"] if ora - x[0] < 8 * GIORNO] + [[ora, round(q, 1)]]
    if norm is not None and q >= max(20, 2.5 * norm) and ora - s.get("avviso_gps", 0) > GIORNO:
        avvisi.append(dict(ordine=24, pr=4, titolo=f"📡 GPS disturbato: {z}",
                           testo=f"Aerei con GPS impreciso: {q:.0f}%, di solito {norm:.0f}%.",
                           coda="Tipico di guerra elettronica o esercitazioni", link="https://gpsjam.org/", tipo="GPS disturbato",
                           aree=[AREA_ZONA[z]], fatto=lambda s=s: s.update(avviso_gps=ora)))


def voli(st, ora, avvisi):
    problemi = 0
    # 1. spazi aerei che si svuotano: ogni volta le 3 zone controllate da piu tempo
    for z in sorted(ZONE, key=lambda z: st["zone"].get(z, {}).get("quando", 0))[:3]:
        la, lo, a, b, c, d = ZONE[z]
        s = st["zone"].setdefault(z, dict(storia=[], bassi=0, quando=0, avviso=0))
        s["quando"] = ora
        try:
            tutti = aerei(f"{ADSB}/point/{la}/{lo}/250", st, ora)
            n = sum(1 for x in tutti if a <= x["lat"] <= b and c <= x["lon"] <= d and not (x.get("dbFlags") or 0) & 1)
        except Exception as e:
            problemi += 1
            print(f"Voli {z} non letti: {type(e).__name__} {e}", file=sys.stderr)
            continue
        disturbo_gps(z, tutti, s, ora, avvisi)
        norm = base(s["storia"], ora)
        s["storia"] = [x for x in s["storia"] if ora - x[0] < 8 * GIORNO] + [[ora, n]]
        s["bassi"] = s["bassi"] + 1 if norm and norm >= 8 and n <= norm * .25 else 0
        if s["bassi"] >= 2 and ora - s["avviso"] > 12 * ORA:
            avvisi.append(dict(ordine=35, pr=5, titolo=f"✈️ Spazio aereo quasi vuoto: {z}",
                               testo=f"Aerei civili in volo: {n}, di solito a quest'ora circa {norm:.0f}.",
                               coda="Possibile chiusura, ma anche un guasto dei ricevitori: verifica su Flightradar24",
                               link=f"https://www.flightradar24.com/{la},{lo}/6", tipo="spazio aereo vuoto", aree=[AREA_ZONA[z]],
                               fatto=lambda s=s: s.update(avviso=ora)))
    # 2. voli militari
    try:
        mil = aerei(f"{ADSB}/mil", st, ora)
    except Exception as e:
        print(f"Voli militari non letti: {type(e).__name__} {e}", file=sys.stderr)
        return problemi + 1
    for z, (a, b, c, d) in ZONE_MIL.items():
        s = st["mil"].setdefault(z, dict(storia=[], avviso=0, speciali={}))
        qui = [x for x in mil if a <= x["lat"] <= b and c <= x["lon"] <= d]
        n, norm = len(qui), base(s["storia"], ora)
        s["storia"] = [x for x in s["storia"] if ora - x[0] < 8 * GIORNO] + [[ora, n]]
        link = f"https://www.flightradar24.com/{(a + b) / 2},{(c + d) / 2}/5"
        s["speciali"] = {k: t for k, t in s["speciali"].items() if ora - t < GIORNO}
        spec = [x for x in qui if x.get("t") in TIPI_SPECIALI and x["t"] not in s["speciali"]]
        if spec:
            nomi = sorted({f"{TIPI_SPECIALI[x['t']]} ({(x.get('flight') or x.get('hex') or '?').strip()})" for x in spec})
            bomb = any("bombardiere" in y or "nucleare" in y for y in nomi)
            avvisi.append(dict(ordine=26 if bomb else 15, pr=4 if bomb else 3, titolo=f"🛩️ Velivolo militare: {z}",
                               testo="\n".join("• " + y for y in nomi), coda="Spesso sono voli di routine o esercitazioni", link=link, tipo="voli militari", aree=[AREA_ZONA[z]],
                               fatto=lambda s=s, t=[x["t"] for x in spec]: s["speciali"].update({k: ora for k in t})))
        if norm is not None and n >= max(8, 2.5 * norm) and ora - s["avviso"] > 12 * ORA:
            tipi = {}
            for x in qui:
                tipi[x.get("t") or "?"] = tipi.get(x.get("t") or "?", 0) + 1
            elenco = ", ".join(f"{k} x{v}" for k, v in sorted(tipi.items(), key=lambda y: -y[1])[:8])
            avvisi.append(dict(ordine=27, pr=4, titolo=f"🛩️ Attività militare insolita: {z}",
                               testo=f"{n} velivoli militari, di solito circa {norm:.0f}.\n{elenco}",
                               coda="Contano solo gli aerei con il transponder acceso", link=link, tipo="voli militari", aree=[AREA_ZONA[z]],
                               fatto=lambda s=s: s.update(avviso=ora)))
    return problemi


# ---------------- mare, internet, sismi ----------------
def ogni(st, nome, ore, ora):
    """Vero se e passato abbastanza tempo dall'ultima lettura riuscita di una fonte lenta."""
    return ora - st["letture"].get(nome, 0) >= ore * ORA


def stretti(st, ora, avvisi):
    if not ogni(st, "stretti", 6, ora):
        return
    url = ("https://services9.arcgis.com/weJ1QsnbMYJlCHdG/arcgis/rest/services/Daily_Chokepoints_Data/FeatureServer/0/query?"
           + urllib.parse.urlencode(dict(where="portid IN (" + ",".join(f"'{k}'" for k in STRETTI) + ")",
                                         outFields="date,portid,n_total,n_tanker", orderByFields="date DESC",
                                         resultRecordCount=35 * len(STRETTI), returnGeometry="false", f="json")))
    righe = {}
    for x in json.loads(scarica(url))["features"]:
        x = x["attributes"]
        righe.setdefault(x["portid"], []).append((str(x["date"]), x["n_total"] or 0))
    if not righe:
        raise ValueError("nessun dato")
    for k, v in righe.items():
        v.sort(reverse=True)
        if k not in STRETTI or len(v) < 20:
            continue
        nome, area = STRETTI[k]
        ora3, norm = sum(n for _, n in v[:3]) / 3, statistics.median(n for _, n in v[3:31])
        verso = "calo" if ora3 <= .55 * norm else "aumento" if ora3 >= 1.8 * norm else None
        cod = f"{k}{verso}"
        if norm < 10 or not verso or ora - st["mare"].get(cod, 0) < 7 * GIORNO:
            continue
        avvisi.append(dict(ordine=25, pr=4, titolo=f"🚢 Traffico navale in {verso}: {nome}",
                           testo=f"Navi al giorno: {ora3:.0f}, di solito {norm:.0f}.",
                           coda=f"Media di 3 giorni fino al {v[0][0]} (dati satellitari in ritardo di alcuni giorni)",
                           link="https://portwatch.imf.org/", tipo="traffico navale", aree=[area],
                           fatto=lambda c=cod: st["mare"].update({c: ora})))
    st["letture"]["stretti"] = ora


def navi_finlandia(st, ora, avvisi):
    """Navi in movimento, in diretta, nel Golfo di Finlandia: la rotta delle petroliere russe."""
    r = json.loads(scarica("https://meri.digitraffic.fi/api/ais/v1/locations", None, {"Digitraffic-User": "osint-personale"}))
    n = 0
    for f in r["features"]:
        lo, la = f["geometry"]["coordinates"][:2]
        p = f["properties"]
        if 59 <= la <= 60.8 and 22 <= lo <= 30 and (p.get("sog") or 0) > 1 and ora - p.get("timestampExternal", 0) / 1000 < 1800:
            n += 1
    s = st["zone"].setdefault("navi_finlandia", dict(storia=[], bassi=0, avviso=0))
    norm = base(s["storia"], ora)
    s["storia"] = [x for x in s["storia"] if ora - x[0] < 8 * GIORNO] + [[ora, n]]
    s["bassi"] = s["bassi"] + 1 if norm and norm >= 10 and n <= .35 * norm else 0
    if s["bassi"] >= 2 and ora - s["avviso"] > GIORNO:
        avvisi.append(dict(ordine=23, pr=4, titolo="🚢 Poche navi nel Golfo di Finlandia",
                           testo=f"Navi in movimento: {n}, di solito circa {norm:.0f}.",
                           coda="Possibile blocco, maltempo o guasto dei ricevitori",
                           link="https://www.marinetraffic.com/en/ais/home/centerx:26/centery:60/zoom:7", tipo="traffico navale",
                           aree=["BALTICO"], fatto=lambda: s.update(avviso=ora)))


def internet(st, ora, avvisi):
    if not ogni(st, "internet", .4, ora):
        return
    r = json.loads(scarica("https://api.ioda.inetintel.cc.gatech.edu/v2/outages/summary?" + urllib.parse.urlencode(
        {"entityType": "country", "from": ora - 3 * ORA, "until": ora, "limit": 300})))
    for x in r["data"]:
        c = x["entity"]["code"]
        metodi = [m for m in x["scores"] if m != "overall"]
        # servono almeno due misure indipendenti: una sola da troppi falsi allarmi
        if c not in INTERNET or len({m.split(".")[0] for m in metodi}) < 2 or ora - st["rete"].get(c, 0) < GIORNO:
            continue
        nome, area = INTERNET[c]
        avvisi.append(dict(ordine=26, pr=4, titolo=f"🌐 Internet in calo: {nome}",
                           testo=f"Problemi di connessione visti da {len(metodi)} misure indipendenti nelle ultime 3 ore.",
                           coda="Può essere un blackout, un blocco voluto o un guasto", link=f"https://ioda.inetintel.cc.gatech.edu/country/{c}",
                           tipo="internet", aree=[area], fatto=lambda c=c: st["rete"].update({c: ora})))
    st["letture"]["internet"] = ora


def sismi(st, ora, avvisi):
    for f in json.loads(scarica("https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/2.5_day.geojson"))["features"]:
        p, (lo, la, prof) = f["properties"], f["geometry"]["coordinates"][:3]
        chiave = "S" + f["id"]
        if chiave in st["visti"]:
            continue
        for sito, (a, b) in SITI_NUCLEARI.items():
            km = 111 * math.hypot(la - a, (lo - b) * math.cos(math.radians(a)))
            if km <= 80 and (p.get("mag") or 0) >= 4 and (prof or 0) <= 12 or p.get("type") == "nuclear explosion":
                avvisi.append(dict(ordine=40, pr=5, titolo="☢️ Scossa vicino a un sito di test nucleari",
                                   testo=f"Magnitudo {p['mag']}, profondità {prof:.0f} km, a {km:.0f} km da {sito}.",
                                   coda="Può essere un terremoto naturale: attendi conferme", link=p.get("url"),
                                   tipo="sisma", aree=[], fatto=lambda c=chiave: st["visti"].update({c: ora})))
                break


def convergenza(st, ora, avvisi):
    """Come fanno le dashboard OSINT: segnali di tipo diverso nella stessa area entro 24 ore."""
    st["segnali"] = [x for x in st["segnali"] if ora - x[0] < GIORNO]
    correnti = st["segnali"] + [[ora, ar, a["tipo"], a["titolo"]] for a in avvisi for ar in a.get("aree", [])]
    for ar in sorted({x[1] for x in correnti}):
        tipi = {x[2]: x[3] for x in correnti if x[1] == ar}
        prima = st["conv"].get(ar, [0, 0])
        if len(tipi) < SEGNALI_CONVERGENZA or (ora - prima[0] < GIORNO and len(tipi) <= prima[1]):
            continue
        avvisi.append(dict(ordine=50, pr=5, titolo=f"🔴 {len(tipi)} segnali diversi insieme: {ar}",
                           testo="Nelle ultime 24 ore:\n" + "\n".join("• " + t for t in tipi.values()),
                           coda="Più segnali insieme contano più di uno solo, ma non sono una prova", link="https://www.worldmonitor.app/",
                           fatto=lambda ar=ar, n=len(tipi): st["conv"].update({ar: [ora, n]})))


def controlla(st, dry=False):
    ora = int(time.time())
    for k, v in dict(visti={}, storie=[], divieti={}, zone={}, mil={}, richieste=[], letture={}, mare={}, rete={}, segnali=[], conv={}).items():
        st.setdefault(k, v)
    avvisi = []
    lette = notizie(st, ora, avvisi)
    try:
        trump(st, ora, avvisi)
    except Exception as e:
        print(f"Post di Trump non letti: {type(e).__name__} {e}", file=sys.stderr)
    p1, p2 = divieti(st, avvisi), voli(st, ora, avvisi)
    altre = 0
    for nome, f in (("Stretti marittimi", stretti), ("Navi in diretta", navi_finlandia), ("Internet", internet), ("Sismi", sismi)):
        try:
            f(st, ora, avvisi)
            altre += 1
        except Exception as e:
            print(f"{nome}: non letto, {type(e).__name__} {e}", file=sys.stderr)
    convergenza(st, ora, avvisi)
    ok = True
    if not st.get("avviato"):
        a = dict(titolo="✅ OSINT geopolitica attivo", pr=3,
                 testo=f"Fonti di notizie lette: {lette} su {len(FONTI)}. Elenchi sorvoli: {2 - p1} su 2. "
                       f"Dati sui voli: {'ok' if not p2 else 'parziali'}. Navi, internet e sismi: {altre} su 4.\n"
                       "I confronti su voli, GPS e navi in diretta partono dopo 2-3 giorni di confronto.")
        if notifica(a, dry):
            st["avviato"] = ora
        else:
            ok = False
    avvisi.sort(key=lambda a: -a["ordine"])
    inviati = 0
    for a in avvisi[:MAX_NOTIFICHE]:
        if a.get("originale"):
            t = traduci(a["originale"])
            a["testo"] = t if t == a["originale"] else f"{t}\n\nOriginale: {a['originale']}"
        a["testo"] += "\n\n" + a["coda"]
        if notifica(a, dry):
            a["fatto"]()
            st["segnali"] += [[ora, ar, a["tipo"], a["titolo"]] for ar in a.get("aree", [])]
            inviati += 1
        else:
            ok = False
    st["visti"] = {k: t for k, t in st["visti"].items() if ora - t < 2 * GIORNO}
    print(f"{time.strftime('%F %T')} fonti {lette}/{len(FONTI)}, storie {len(st['storie'])}, avvisi {len(avvisi)}, inviati {inviati}",
          flush=True)
    return ok and lette > 0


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
        time.sleep(max(300, a.loop))


if __name__ == "__main__":
    main()
