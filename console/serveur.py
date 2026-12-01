#!/usr/bin/env python3
"""
Console web du TP 4 : http://localhost:8000

Une page pour tout faire sans ligne de commande : état du lab, tests, attaques,
montée en charge, dépannage, automatisation, configuration et rapports.
Chaque bouton lance une commande labctl PRÉVUE À L'AVANCE (liste blanche) :
la console n'exécute jamais une commande saisie par l'utilisateur.

Sécurité : la console pilote Docker (socket monté), elle a donc les droits root
sur l'hôte. Elle n'écoute que sur 127.0.0.1 (docker-compose.yml), refuse les
requêtes dont l'en-tête Host n'est pas localhost, et exige un en-tête
X-TP4-Console sur toute action (une page web tierce ne peut pas l'ajouter).
"""
import json
import os
import re
import signal
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

PREFIX = os.environ.get("TP4_PREFIX", "tp4")
LABCTL = os.environ.get("LABCTL", "/opt/labctl/labctl.sh")
LAB = Path(os.environ.get("LAB_DIR", "/lab"))
RAPPORT = Path(os.environ.get("RAPPORT_DIR", "/rapport"))
IDS = Path(os.environ.get("IDS_DIR", "/ids"))
PAGE = Path(__file__).with_name("page.html")
PORT = int(os.environ.get("PORT", "8000"))


def docker(*args, timeout=10):
    try:
        r = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)
        return r.stdout if r.returncode == 0 else ""
    except (subprocess.TimeoutExpired, OSError):
        return ""


class Cache:
    """Mémorise un résultat quelques secondes (évite de solliciter Docker à chaque requête)."""

    def __init__(self):
        self.v = {}
        self.lock = threading.Lock()

    def get(self, cle, ttl, fn):
        with self.lock:
            t, val = self.v.get(cle, (0, None))
            if time.time() - t < ttl:
                return val
        val = fn()
        with self.lock:
            self.v[cle] = (time.time(), val)
        return val


cache = Cache()

# --------------------------------------------------------------------------
# Actions autorisées (liste blanche) : action -> arguments de labctl
# --------------------------------------------------------------------------
CHOIX = {
    "attaque": ["scan", "web", "bastion", "bdd", "lateral", "tout"],
    "scenario": ["permissif", "routage", "visibilite", "stateless", "tous"],
    "panne": ["api", "bastion", "bdd", "site", "nat", "ips"],
}
SIMPLES = ["test", "diagnostic", "reparer", "reset", "parcours", "pods", "status", "bans", "debannir"]
TITRES = {
    "test": "Tests des flux", "diagnostic": "Diagnostic du lab", "reparer": "Réparation",
    "reset": "Réapplication de la configuration", "parcours": "Parcours complet", "pods": "Pods web",
    "status": "État du lab", "bans": "Bannissements", "debannir": "Levée des bannissements",
    "attaque": "Attaque", "scenario": "Scénario", "panne": "Panne", "charge": "Montée en charge",
    "flowlogs": "Flow Logs",
}


def arguments(action, arg, params):
    if action in SIMPLES:
        return [action]
    if action in CHOIX and arg in CHOIX[action]:
        return [action, arg]
    if action == "charge":
        rps = min(max(int(params.get("rps", 120)), 10), 400)
        duree = min(max(int(params.get("duree", 60)), 10), 300)
        return ["charge", str(rps), str(duree)]
    if action == "flowlogs":
        n = min(max(int(params.get("n", 40)), 1), 500)
        filtre = str(params.get("filtre", ""))
        if not re.fullmatch(r"[A-Za-z0-9.:_* -]{0,40}", filtre):
            raise ValueError("filtre refusé")
        return ["flowlogs", str(n)] + ([filtre] if filtre else [])
    raise ValueError("action inconnue")


# --------------------------------------------------------------------------
# Tâche en cours (une seule à la fois : les tests modifient le lab)
# --------------------------------------------------------------------------
class Tache:
    def __init__(self):
        self.lock = threading.Lock()
        self.id = 0
        self.proc = None
        self.lignes = []
        self.titre = ""
        self.commande = ""
        self.debut = self.fin = 0
        self.code = None
        self.origine = ""
        self.apres = None

    def en_cours(self):
        return self.proc is not None and self.code is None

    def lancer(self, args, titre, origine="console", apres=None):
        with self.lock:
            if self.en_cours():
                return False
            self.id += 1
            self.lignes = []
            self.titre, self.origine, self.apres = titre, origine, apres
            self.commande = "labctl " + " ".join(args)
            self.debut, self.fin, self.code = time.time(), 0, None
            env = dict(os.environ, LABCTL_COULEUR="1")
            self.proc = subprocess.Popen(["bash", LABCTL, *args], stdout=subprocess.PIPE,
                                         stderr=subprocess.STDOUT, env=env, start_new_session=True)
            threading.Thread(target=self._lire, args=(self.proc, self.id), daemon=True).start()
            return True

    def _lire(self, proc, ident):
        for brut in proc.stdout:
            self.lignes.append(brut.decode("utf-8", "replace").rstrip("\n"))
            if len(self.lignes) > 5000:
                del self.lignes[:1000]
        code = proc.wait()
        with self.lock:
            if ident == self.id:
                self.code, self.fin = code, time.time()
        if self.apres:
            try:
                self.apres(self)
            except Exception as e:      # noqa: BLE001 (la console ne doit jamais tomber)
                print("après-tâche :", e, flush=True)

    def arreter(self):
        with self.lock:
            if self.en_cours():
                try:
                    os.killpg(self.proc.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                return True
        return False

    def etat(self, depuis=0):
        return {"id": self.id, "titre": self.titre, "commande": self.commande, "origine": self.origine,
                "en_cours": self.en_cours(), "code": self.code, "debut": self.debut, "fin": self.fin,
                "total": len(self.lignes), "lignes": self.lignes[depuis:]}


tache = Tache()

# --------------------------------------------------------------------------
# État du lab
# --------------------------------------------------------------------------
def conteneurs():
    out = docker("ps", "-a", "--filter", f"name=^{PREFIX}-", "--format",
                 '{{.Names}}\t{{.State}}\t{{.Status}}\t{{.Label "tp4.pod.num"}}\t{{.Label "tp4.role"}}')
    res = []
    for l in out.splitlines():
        p = l.split("\t")
        if len(p) >= 5:
            res.append({"nom": p[0][len(PREFIX) + 1:], "etat": p[1], "statut": p[2], "pod": p[3], "role": p[4]})
    return res


def mode_ids():
    r = docker("exec", f"{PREFIX}-router", "iptables", "-t", "mangle", "-S", "TP4-IPS")
    running = docker("inspect", "-f", "{{.State.Running}}", f"{PREFIX}-ips").strip() == "true"
    if not running:
        return "off"
    return "ips" if "NFQUEUE" in r else "ids" if "NFLOG" in r else "off"


def bannies():
    ips = set()
    for j in ("tp4-ips-grave", "tp4-ips"):
        out = docker("exec", f"{PREFIX}-fail2ban", "fail2ban-client", "status", j)
        m = re.search(r"Banned IP list:\s*(.*)", out)
        if m:
            ips.update(x for x in m.group(1).split() if x)
    return sorted(ips)


def lb_stats():
    """Statistiques du répartiteur : (frontend, [serveurs])."""
    csv = docker("exec", f"{PREFIX}-lb", "wget", "-qO-", "http://127.0.0.1:8404/stats;csv", timeout=6)
    lignes = csv.splitlines()
    if not lignes:
        return None, []
    tete = [h.lstrip("# ") for h in lignes[0].split(",")]
    front, serveurs = None, []
    for l in lignes[1:]:
        d = dict(zip(tete, l.split(",")))
        if d.get("pxname") == "web" and d.get("svname") == "FRONTEND":
            front = d
        elif d.get("pxname") == "pods_web" and d.get("svname") not in ("BACKEND", "FRONTEND") and d.get("addr"):
            serveurs.append({"ip": d["addr"].split(":")[0], "etat": d.get("status", ""), "servies": int(d.get("stot") or 0)})
    return front, serveurs


def pods():
    ids = docker("ps", "-aq", "--filter", "label=tp4.pod=web", "--filter", "label=tp4.role=web").split()
    if not ids:
        return []
    out = docker("inspect", "-f", '{{.Name}}\t{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}\t'
                 '{{.State.Status}}\t{{.State.StartedAt}}\t{{index .Config.Labels "tp4.pod.num"}}', *ids)
    _, serveurs = cache.get("lb", 1.5, lb_stats)
    par_ip = {s["ip"]: s for s in serveurs}
    res = []
    for l in out.splitlines():
        p = l.split("\t")
        if len(p) < 5:
            continue
        s = par_ip.get(p[1], {})
        res.append({"nom": p[0].lstrip("/"), "ip": p[1], "etat": p[2], "depuis": p[3][:19], "num": int(p[4] or 0),
                    "lb": s.get("etat", "inconnu"), "servies": s.get("servies", 0)})
    return sorted(res, key=lambda x: x["num"])


def conf_asg():
    conf = {"MIN": 1, "MAX": 5, "CIBLE": 30, "INTERVALLE": 5, "DELAI_REDUCTION": 20}
    try:
        for l in (LAB / "config/autoscaling.conf").read_text(encoding="utf-8").splitlines():
            m = re.match(r"\s*(MIN|MAX|CIBLE|INTERVALLE|DELAI_REDUCTION)\s*=\s*(\d+)", l)
            if m:
                conf[m.group(1)] = int(m.group(2))
    except OSError:
        pass
    return conf


def dernier_score():
    f = RAPPORT / "resultats-tests.md"
    try:
        m = re.search(r"\*\*(\d+) / (\d+) tests conformes\*\*", f.read_text(encoding="utf-8"))
        if m:
            return {"ok": int(m.group(1)), "total": int(m.group(2)),
                    "date": time.strftime("%d/%m %H:%M", time.localtime(f.stat().st_mtime))}
    except OSError:
        pass
    return None


def panne_en_cours():
    try:
        return (RAPPORT / ".panne").read_text().strip()
    except OSError:
        return ""


def etat():
    return {
        "conteneurs": cache.get("ctn", 2, conteneurs),
        "ids": cache.get("ids", 5, mode_ids),
        "bannies": cache.get("ban", 5, bannies),
        "pods": cache.get("pods", 2, pods),
        "asg": conf_asg(),
        "panne": panne_en_cours(),
        "score": dernier_score(),
        "tache": {k: v for k, v in tache.etat(10**9).items() if k != "lignes"},
        "surveillance": surveillance.resume(),
    }


# --------------------------------------------------------------------------
# Métriques de charge (échantillonnées toutes les 2 s quand quelqu'un regarde)
# --------------------------------------------------------------------------
class Metriques:
    def __init__(self):
        self.points = []
        self.demande = 0
        self.prec = None
        threading.Thread(target=self._boucle, daemon=True).start()

    def _boucle(self):
        while True:
            time.sleep(2)
            actif = time.time() - self.demande < 60 or (tache.en_cours() and tache.commande.startswith("labctl charge"))
            if not actif:
                self.prec = None
                continue
            front, serveurs = lb_stats()
            n = sum(1 for c in conteneurs() if c["role"] == "web" and c["etat"] == "running")
            maintenant = time.time()
            if front is None:
                continue
            tot, err = int(front.get("req_tot") or 0), int(front.get("hrsp_5xx") or 0)
            if self.prec and tot >= self.prec[1]:
                dt = maintenant - self.prec[0]
                self.points.append({"t": round(maintenant, 1), "rps": round((tot - self.prec[1]) / dt, 1),
                                    "err": round((err - self.prec[2]) / dt, 1), "pods": n,
                                    "up": sum(1 for s in serveurs if s["etat"].startswith("UP"))})
                self.points = self.points[-150:]
            self.prec = (maintenant, tot, err)


metriques = Metriques()

# --------------------------------------------------------------------------
# Surveillance périodique (automatisation)
# --------------------------------------------------------------------------
class Surveillance:
    FICHIER = RAPPORT / "surveillance.json"

    def __init__(self):
        self.active, self.intervalle, self.type, self.prochaine = False, 15, "test", 0
        self.historique = []
        try:
            d = json.loads(self.FICHIER.read_text(encoding="utf-8"))
            self.active, self.intervalle = d.get("active", False), d.get("intervalle", 15)
            self.type, self.historique = d.get("type", "test"), d.get("historique", [])
            self.prochaine = time.time() + 60 if self.active else 0
        except (OSError, ValueError):
            pass
        threading.Thread(target=self._boucle, daemon=True).start()

    def sauver(self):
        try:
            self.FICHIER.write_text(json.dumps({"active": self.active, "intervalle": self.intervalle, "type": self.type,
                                                "historique": self.historique[-200:]}, ensure_ascii=False, indent=1),
                                    encoding="utf-8")
        except OSError:
            pass

    def regler(self, active, intervalle, type_):
        self.active = bool(active)
        self.intervalle = intervalle if intervalle in (5, 15, 30, 60) else 15
        self.type = type_ if type_ in ("test", "diagnostic") else "test"
        self.prochaine = time.time() + 5 if self.active else 0
        self.sauver()

    def resume(self):
        return {"active": self.active, "intervalle": self.intervalle, "type": self.type,
                "prochaine": self.prochaine, "historique": self.historique[-50:]}

    def _fin(self, t):
        entree = {"date": time.strftime("%d/%m/%Y %H:%M", time.localtime(t.debut)), "type": self.type,
                  "duree": int(t.fin - t.debut), "code": t.code, "mode_ids": cache.get("ids", 5, mode_ids)}
        if self.type == "test":
            s = dernier_score() or {}
            entree["resultat"] = f"{s.get('ok', '?')} / {s.get('total', '?')}"
            entree["ok"] = bool(s) and s.get("ok") == s.get("total")
        else:
            txt = "\n".join(t.lignes)
            m = re.search(r"(\d+) problème\(s\) détecté", txt)
            entree["resultat"] = f"{m.group(1)} problème(s)" if m else "aucun problème"
            entree["ok"] = not m
        self.historique.append(entree)
        self.sauver()

    def _boucle(self):
        while True:
            time.sleep(5)
            if self.active and time.time() >= self.prochaine and not tache.en_cours():
                if tache.lancer([self.type], f"Surveillance : {TITRES[self.type].lower()}", "surveillance", self._fin):
                    self.prochaine = time.time() + self.intervalle * 60


surveillance = Surveillance()

# --------------------------------------------------------------------------
# Alertes de l'IDS/IPS (fast.log) et réactions de Fail2ban
# --------------------------------------------------------------------------
RE_ALERTE = re.compile(r"^[0-9/]+-([0-9:]+)\.\d+\s+(?:\[(\w+)\]\s+)?\[\*\*\] \[\d+:(\d+):\d+\] (.*?) \[\*\*\].*"
                       r"\[Priority: (\d)\] \{([\w-]+)\} ([0-9.]+)(?::\d+)? -> ([0-9.]+)(:\d+)?")


def alertes(depuis):
    f = IDS / "fast.log"
    try:
        taille = f.stat().st_size
    except OSError:
        return {"offset": 0, "alertes": []}
    if depuis < 0 or depuis > taille:
        depuis = max(taille - 6000, 0)
    with f.open("rb") as fh:
        fh.seek(depuis)
        brut = fh.read(200000)
    fin = brut.rfind(b"\n") + 1
    res = []
    for l in brut[:fin].decode("utf-8", "replace").splitlines():
        m = RE_ALERTE.match(l)
        if m:
            res.append({"heure": m.group(1), "action": m.group(2) or "", "sid": m.group(3), "msg": m.group(4),
                        "prio": m.group(5), "src": m.group(7), "dst": m.group(8) + (m.group(9) or "")})
    return {"offset": depuis + fin, "alertes": res[-60:]}


def evenements_f2b():
    out = docker("logs", "--since", "15m", f"{PREFIX}-fail2ban", timeout=6)
    res = []
    for l in (out or "").splitlines():
        m = re.search(r"(\d\d:\d\d:\d\d),\d+ .*\[([\w-]+)\] (Ban|Unban|Restore Ban) ([0-9.]+)", l)
        if m:
            res.append({"heure": m.group(1), "prison": m.group(2), "action": m.group(3), "ip": m.group(4)})
    return res[-20:]


# --------------------------------------------------------------------------
# Fichiers de configuration consultables (lecture seule) et rapports
# --------------------------------------------------------------------------
FICHIERS = [
    ("Réseau", "config/zones.conf", "Zones du VPC (sous-réseaux), IP du routeur, table de routage, sortie Internet"),
    ("Réseau", "config/eip.conf", "IP publiques : Internet Gateway (NAT 1:1 vers les IP privées)"),
    ("Réseau", "config/nacl.rules", "Network ACL des zones, STATELESS, appliquées par le routeur"),
    ("Réseau", "config/sg.rules", "Security Groups de chaque machine, STATEFUL, appliqués par les sidecars sg-*"),
    ("Détection", "config/ids/tp4.rules", "Règles Suricata du TP : ce que l'IDS/IPS détecte et bloque"),
    ("Détection", "config/ids/suricata-tp4.yaml", "Réglages de Suricata : réseau protégé, mode IPS (NFQUEUE), journaux"),
    ("Détection", "config/fail2ban/jail.local", "Fail2ban : seuils et durée de bannissement, IP jamais bannies"),
    ("Détection", "config/fail2ban/filter-tp4-ips.conf", "Fail2ban : comment lire une alerte de Suricata"),
    ("Détection", "config/fail2ban/action-tp4-ban.conf", "Fail2ban : comment bannir (règle DROP sur le routeur)"),
    ("Autoscaling", "config/autoscaling.conf", "Autoscaler : nombre de pods min/max, cible par pod, délais"),
    ("Autoscaling", "images/lb/haproxy.cfg", "Répartiteur de charge (HAProxy) : découverte des pods, contrôles de santé"),
    ("Autoscaling", "images/web/nginx.conf", "Serveur web d'un pod : capacité de 40 requêtes/s, proxy vers l'API"),
    ("Autoscaling", "autoscaler/asg.sh", "Autoscaler : mesure de la charge, création et suppression des pods"),
    ("Conteneurs", "docker-compose.yml", "LE fichier central : chaque conteneur, son image, ses réseaux, ses IP, ses droits"),
    ("Conteneurs", "images/web/Dockerfile", "Image du serveur web (nginx)"),
    ("Conteneurs", "images/api/Dockerfile", "Image de l'API (Python, utilisateur app)"),
    ("Conteneurs", "images/db/Dockerfile", "Image de la base de données (PostgreSQL)"),
    ("Conteneurs", "images/bastion/Dockerfile", "Image du bastion SSH"),
    ("Conteneurs", "images/client/Dockerfile", "Image des postes Internet (admin, attaquant, visiteurs)"),
    ("Conteneurs", "netctl/Dockerfile", "Image du routeur et des Security Groups"),
    ("Conteneurs", "images/ips/Dockerfile", "Image de Suricata (et téléchargement des règles ET Open)"),
    ("Conteneurs", "images/fail2ban/Dockerfile", "Image de Fail2ban"),
    ("Conteneurs", "autoscaler/Dockerfile", "Image de l'autoscaler"),
    ("Conteneurs", "console/Dockerfile", "Image de cette console"),
    ("Scripts", "netctl/router.sh", "Routeur : routage, NAT, NACL, Flow Logs, branchement de l'IPS"),
    ("Scripts", "netctl/sg.sh", "Security Group d'une machine"),
    ("Scripts", "labctl/labctl.sh", "labctl : tests, attaques, scénarios, charge, pannes (ce que lancent les boutons)"),
]


def lire_fichier(chemin):
    if chemin not in {f[1] for f in FICHIERS}:
        return None
    try:
        return (LAB / chemin).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return "(fichier introuvable)"


def rapports():
    res = []
    for f in sorted(RAPPORT.glob("*.md"), key=lambda p: p.stat().st_mtime, reverse=True):
        res.append({"nom": f.name, "date": time.strftime("%d/%m %H:%M", time.localtime(f.stat().st_mtime))})
    return res


# --------------------------------------------------------------------------
# Serveur HTTP
# --------------------------------------------------------------------------
class Gestion(BaseHTTPRequestHandler):
    server_version = "tp4-console"

    def log_message(self, *a):
        pass

    def _hote_ok(self):
        hote = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
        return hote in ("localhost", "127.0.0.1", "::1")

    def _json(self, obj, code=200):
        data = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not self._hote_ok():
            return self._json({"erreur": "hôte refusé"}, 403)
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path in ("/", "/index.html"):
            data = PAGE.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            return self.wfile.write(data)
        if u.path == "/api/etat":
            return self._json(etat())
        if u.path == "/api/tache":
            return self._json(tache.etat(int(q.get("depuis", 0) or 0)))
        if u.path == "/api/metriques":
            metriques.demande = time.time()
            return self._json({"points": metriques.points, "pods": cache.get("pods", 2, pods), "asg": conf_asg(),
                               "journal": cache.get("asglog", 3, lambda: docker(
                                   "logs", "--tail", "12", f"{PREFIX}-autoscaler", timeout=5).splitlines())})
        if u.path == "/api/alertes":
            r = alertes(int(q.get("depuis", -1) or -1))
            r["f2b"] = cache.get("f2b", 3, evenements_f2b)
            r["bannies"] = cache.get("ban", 5, bannies)
            return self._json(r)
        if u.path == "/api/fichiers":
            return self._json([{"groupe": g, "chemin": c, "role": r} for g, c, r in FICHIERS])
        if u.path == "/api/fichier":
            txt = lire_fichier(q.get("chemin", ""))
            return self._json({"contenu": txt} if txt is not None else {"erreur": "fichier non autorisé"},
                              200 if txt is not None else 404)
        if u.path == "/api/rapports":
            return self._json(rapports())
        if u.path == "/api/rapport":
            nom = q.get("nom", "")
            if not re.fullmatch(r"[\w.-]+\.md", nom) or not (RAPPORT / nom).is_file():
                return self._json({"erreur": "rapport introuvable"}, 404)
            return self._json({"contenu": (RAPPORT / nom).read_text(encoding="utf-8", errors="replace")})
        self._json({"erreur": "introuvable"}, 404)

    def do_POST(self):
        if not self._hote_ok() or self.headers.get("X-TP4-Console") != "1":
            return self._json({"erreur": "requête refusée"}, 403)
        try:
            n = int(self.headers.get("Content-Length") or 0)
            corps = json.loads(self.rfile.read(min(n, 10000)) or b"{}")
        except ValueError:
            return self._json({"erreur": "requête invalide"}, 400)
        u = urlparse(self.path)
        if u.path == "/api/lancer":
            try:
                args = arguments(corps.get("action", ""), corps.get("arg", ""), corps.get("params", {}) or {})
            except (ValueError, TypeError):
                return self._json({"erreur": "action non autorisée"}, 400)
            titre = TITRES.get(args[0], args[0]) + (f" : {args[1]}" if len(args) > 1 and args[0] != "charge" else "")
            if args[0] == "charge":
                titre += f" ({args[1]} req/s, {args[2]} s)"
            if not tache.lancer(args, titre):
                return self._json({"erreur": f"une tâche est déjà en cours : {tache.titre}"}, 409)
            return self._json({"ok": True, "id": tache.id})
        if u.path == "/api/arreter":
            return self._json({"ok": tache.arreter()})
        if u.path == "/api/surveillance":
            surveillance.regler(corps.get("active"), int(corps.get("intervalle", 15) or 15), corps.get("type", "test"))
            return self._json(surveillance.resume())
        self._json({"erreur": "introuvable"}, 404)


if __name__ == "__main__":
    print(f"Console du TP 4 : http://localhost:{PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Gestion).serve_forever()
