#!/usr/bin/env python3
"""
Générateur de charge du TP 4 : simule des visiteurs légitimes sur le site.

  charge --rps 120 --duree 60      120 requêtes par seconde pendant 60 secondes

Les requêtes passent par l'IP publique 203.0.113.10 (Internet Gateway, IDS/IPS,
répartiteur) comme un vrai trafic Internet. Connexions persistantes (keep-alive) :
on ne rouvre pas une connexion TCP par requête, ce qui ressemblerait à un scan.
Toutes les 2 secondes : requêtes envoyées, réussies, refusées pour saturation
(503 : le pod a dépassé sa capacité de 40 requêtes/s) et pods qui ont répondu.
"""
import argparse
import asyncio
import collections
import sys
import time


class Stats:
    def __init__(self):
        self.envoyees = self.ok = self.sature = self.autres = self.echecs = 0
        self.latence = 0.0
        self.pods = collections.Counter()

    def ajouter(self, autre):
        for k in ("envoyees", "ok", "sature", "autres", "echecs"):
            setattr(self, k, getattr(self, k) + getattr(autre, k))
        self.latence += autre.latence
        self.pods.update(autre.pods)


async def requete(conn, hote, chemin):
    """Envoie un GET sur une connexion persistante ; renvoie (code, pod, garder)."""
    reader, writer = conn
    writer.write(f"GET {chemin} HTTP/1.1\r\nHost: {hote}\r\nUser-Agent: tp4-charge\r\n"
                 f"Connection: keep-alive\r\n\r\n".encode())
    await writer.drain()
    entete = await reader.readuntil(b"\r\n\r\n")
    lignes = entete.decode("latin-1").split("\r\n")
    code = int(lignes[0].split()[1])
    taille, pod, garder = 0, "?", True
    for ligne in lignes[1:]:
        nom, _, valeur = ligne.partition(":")
        nom, valeur = nom.strip().lower(), valeur.strip()
        if nom == "content-length":
            taille = int(valeur)
        elif nom == "x-serveur":
            pod = valeur
        elif nom == "connection" and valeur.lower() == "close":
            garder = False
    if taille:
        await reader.readexactly(taille)
    return code, pod, garder


async def visiteur(args, horloge, courant, fin):
    conn = None
    while True:
        # Créneau suivant : les requêtes sont espacées régulièrement (args.rps par seconde)
        t = horloge["prochaine"]
        maintenant = time.monotonic()
        if maintenant - t > 1:           # serveur trop lent : on n'accumule pas de retard
            t = maintenant
        horloge["prochaine"] = t + 1 / args.rps
        if t >= fin:
            break
        if t > maintenant:
            await asyncio.sleep(t - maintenant)
        courant[0].envoyees += 1
        debut = time.monotonic()
        try:
            if conn is None:
                conn = await asyncio.wait_for(asyncio.open_connection(args.hote, args.port), 3)
            code, pod, garder = await asyncio.wait_for(requete(conn, args.hote, args.chemin), 5)
            st = courant[0]         # (relu après l'attente : la mesure a pu changer d'intervalle)
            st.latence += time.monotonic() - debut
            if code < 400:
                st.ok += 1
                st.pods[pod] += 1
            elif code == 503:
                st.sature += 1
            else:
                st.autres += 1
            if not garder:
                conn[1].close()
                conn = None
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, ValueError, IndexError):
            courant[0].echecs += 1
            if conn is not None:
                conn[1].close()
            conn = None
            await asyncio.sleep(0.2)
    if conn is not None:
        conn[1].close()


def ligne(t, st, duree_mesure):
    rps = st.envoyees / duree_mesure if duree_mesure else 0
    lat = f"{1000 * st.latence / max(st.ok + st.sature + st.autres, 1):.0f} ms"
    pods = ", ".join(f"{p} {n}" for p, n in sorted(st.pods.items(), key=lambda x: (len(x[0]), x[0])))
    return (f"{t:4.0f} s | {rps:4.0f} req/s | réussies {st.ok:5d} | saturées (503) {st.sature:4d} | "
            f"échecs {st.echecs + st.autres:3d} | latence {lat:>6} | pods : {pods or '-'}")


async def principal(args):
    debut = time.monotonic()
    fin = debut + args.duree
    horloge = {"prochaine": debut}
    courant = [Stats()]
    total = Stats()
    print(f"Charge : {args.rps} requêtes/s pendant {args.duree} s vers http://{args.hote}{args.chemin} "
          f"({args.connexions} connexions persistantes)", flush=True)
    taches = [asyncio.create_task(visiteur(args, horloge, courant, fin)) for _ in range(args.connexions)]
    t_mesure = debut
    while time.monotonic() < fin:
        await asyncio.sleep(min(args.intervalle, fin - time.monotonic()))
        maintenant = time.monotonic()
        st, courant[0] = courant[0], Stats()
        total.ajouter(st)
        print(ligne(maintenant - debut, st, maintenant - t_mesure), flush=True)
        t_mesure = maintenant
    # Dernières réponses attendues au plus 6 s, puis on coupe
    await asyncio.wait(taches, timeout=6)
    for t in taches:
        t.cancel()
    total.ajouter(courant[0])
    n = max(total.envoyees, 1)
    print(f"BILAN : {total.envoyees} requêtes, réussies {100 * total.ok / n:.1f} %, "
          f"saturées {100 * total.sature / n:.1f} %, échecs {100 * (total.echecs + total.autres) / n:.1f} %, "
          f"pods qui ont répondu : {len(total.pods)}", flush=True)


def main():
    p = argparse.ArgumentParser(description="Générateur de charge du TP 4")
    p.add_argument("--rps", type=int, default=120, help="requêtes par seconde (1 à 400)")
    p.add_argument("--duree", type=int, default=60, help="durée en secondes (5 à 600)")
    p.add_argument("--hote", default="203.0.113.10")
    p.add_argument("--port", type=int, default=80)
    p.add_argument("--chemin", default="/")
    p.add_argument("--connexions", type=int, default=0, help="connexions persistantes (défaut : selon le débit)")
    p.add_argument("--intervalle", type=float, default=2.0)
    args = p.parse_args()
    args.rps = min(max(args.rps, 1), 400)
    args.duree = min(max(args.duree, 5), 600)
    if args.connexions <= 0:
        args.connexions = min(20, max(4, args.rps // 4))
    try:
        asyncio.run(principal(args))
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    main()
