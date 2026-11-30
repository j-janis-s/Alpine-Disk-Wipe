#!/usr/bin/env python3
"""Moteur d'effacement - Disk Wipe Station 1.9.9-SATA-MULTI.

V1.8 :
- conserve les protections système dynamiques/persistantes ;
- accepte tout type de support identifié (HDD/SSD/NVMe exposé comme disque bloc) ;
- affiche une progression dynamique pendant nwipe ;
- archive séparément le rapport disque et le rapport système de nwipe ;
- produit un bilan factuel effacement + SMART.

Le moniteur de progression est uniquement informatif : seul le résultat de nwipe
(code retour + journal + rapports) décide du succès de l'opération.
"""
import argparse, json, fcntl, os, re, shutil, subprocess, sys, time, select, multiprocessing
from collections import deque
from datetime import datetime
from pathlib import Path
from common import *
from sanitize_engine import choose_plan, execute_native, simple_pdf, media_family
from archive_backend import publish_operation

NW_REQUIRED = ("--autonuke","--nogui","--method","--verify",
               "--noblank","--logfile","--PDFreportpath")


def load_valid_config():
    if not CONFIG_FILE.exists():
        raise RuntimeError("Station non configurée.")
    c = read_config()
    if c.get("config_version") != 10:
        raise RuntimeError("Configuration ancienne/incompatible. Lancez setup_machine.py pour la migrer.")
    if c.get("station", {}).get("machine_id") != machine_id():
        raise RuntimeError("machine-id différent : configuration d'une autre station.")
    return c


def configuration_help():
    print("\nAucune configuration valide n'a été trouvée pour cette station.")
    print("Pour créer la configuration initiale, lancez :")
    print("    python3 setup_machine.py")
    print("Si une ancienne configuration existe, lancez :")
    print("    python3 setup_machine.py --reconfigure")


def environment_check(verbose=True):
    rows = [("root", os.geteuid() == 0)]
    for cmd in ("lsblk", "smartctl", "nwipe", "umount", "hdparm", "sgdisk"):
        rows.append((cmd, shutil.which(cmd) is not None))
    nw_ok = shutil.which("nwipe") is not None
    if nw_ok:
        r = subprocess.run(["nwipe", "--help"], text=True, capture_output=True)
        helptext = (r.stdout or "") + (r.stderr or "")
        nw_ok = all(opt in helptext for opt in NW_REQUIRED)
    rows.append(("options nwipe", nw_ok))
    config_error = None
    try:
        load_valid_config(); rows.append(("configuration", True))
    except Exception as e:
        config_error = str(e); rows.append(("configuration", False))
    if verbose:
        print("=== VÉRIFICATION DE L'ENVIRONNEMENT ===")
        for name, ok in rows:
            print("[OK]" if ok else "[ERREUR]", name)
        if config_error:
            print("Détail configuration :", config_error)
            configuration_help()
    return all(ok for _, ok in rows)


def protected_by_config(d, cfg):
    return any(same(d, p) for p in cfg.get("protected_disks", []))


def allowed(d, cfg):
    """Politique V1.8 : identité stable obligatoire, type de support indifférent."""
    if not key(d):
        return False, "aucun SERIAL/WWN stable"
    if protected_by_config(d, cfg):
        return False, "disque protégé par machine.json"
    if any(same(d, p) for p in protected_dynamic()):
        return False, "disque actuellement utilisé par le système"
    return True, "OK"


def is_qemu_without_stable_id(d):
    return "QEMU" in (d.get("model") or "").upper() and not key(d)


def virtual_test_confirmation(d):
    print("\n[MODE TEST VIRTUEL]")
    print("Ce disque semble être un disque QEMU sans SERIAL/WWN stable.")
    print("En fonctionnement normal, il serait REFUSÉ.")
    print("--dry-run est actif : AUCUNE commande d'effacement ne sera exécutée.")
    print('Pour simuler la suite du traitement, tapez exactement : TEST-QEMU')
    return input("Confirmation : ").strip() == "TEST-QEMU"


def acquire_lock(d):
    ident = key(d) or d.get("_test_id")
    if not ident:
        return None
    p = LOCK_DIR / (safe(ident) + ".lock")
    f = open(p, "a+")
    try:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        f.close(); return None
    f.seek(0); f.truncate(); f.write(f"pid={os.getpid()} device={d['path']}\n"); f.flush()
    return f


def current_by_path(path):
    return next((d for d in disks() if d["path"] == path), None)


def wait_for_new_disk(cfg, dry_run=False):
    seen_paths = {d["path"] for d in disks()}
    print("En attente du branchement d'un nouveau disque...")
    while True:
        current = disks(); current_paths = {d["path"] for d in current}
        seen_paths.intersection_update(current_paths)
        for d in current:
            path = d["path"]
            if path in seen_paths:
                continue
            seen_paths.add(path)
            print(f"[NOUVEAU DISQUE] {path} | {d['model']} | {size(d['size_bytes'])}")
            print(f"  Série : {d['serial'] or '(absente)'}")
            print(f"  WWN   : {d['wwn'] or '(absent)'}")
            ok, reason = allowed(d, cfg)
            if not ok and dry_run and is_qemu_without_stable_id(d):
                if d["name"] in {x[0]["name"] for x in protected_dynamic_with_reasons()}:
                    print(f"[REFUS] {path} - disque actuellement utilisé par le système")
                    print("En attente d'un autre nouveau disque..."); continue
                if virtual_test_confirmation(d):
                    d["_test_virtual"] = True
                    d["_test_id"] = f"TEST-QEMU-{d['name']}-{d['size_bytes']}"
                    ok = True
                    print("[TEST] Candidat QEMU accepté uniquement pour la simulation.")
                else:
                    print("[REFUS] Simulation QEMU non confirmée.")
                    print("En attente d'un autre nouveau disque..."); continue
            if not ok:
                print(f"[REFUS] {path} - {reason}")
                print("Ce disque ne sera pas effacé.")
                print("En attente d'un autre nouveau disque..."); continue
            lock = acquire_lock(d)
            if lock is None:
                print(f"[IGNORÉ] {path} - disque déjà réservé par une autre instance")
                print("En attente d'un autre nouveau disque..."); continue
            fresh = current_by_path(path)
            if fresh:
                if d.get("_test_virtual"):
                    if is_qemu_without_stable_id(fresh) and fresh.get("size_bytes") == d.get("size_bytes"):
                        fresh["_test_virtual"] = True; fresh["_test_id"] = d["_test_id"]
                        return fresh, lock
                elif same(d, fresh):
                    return fresh, lock
            lock.close()
            print(f"[REFUS] {path} - le disque a disparu ou son identité a changé")
            print("En attente d'un autre nouveau disque...")
        time.sleep(2)



def reserve_present_disks(cfg, dry_run=False, multi=False):
    """Réserve des supports déjà présents au lancement, sans jamais inclure un support protégé."""
    current = disks()
    candidates = []
    print("\n=== SUPPORTS DÉJÀ PRÉSENTS ===")
    for d in current:
        ok, reason = allowed(d, cfg)
        ident = d.get("serial") or d.get("wwn") or "(identifiant absent)"
        if not ok:
            print(f"[PROTÉGÉ/REFUSÉ] {d['path']} | {d['model']} | {size(d['size_bytes'])} | {reason}")
            continue
        candidates.append(d)
        print(f"[{len(candidates)}] {d['path']} | {d['model']} | {ident} | {size(d['size_bytes'])}")

    if not candidates:
        raise RuntimeError("Aucun support déjà présent n'est éligible à l'effacement.")

    if multi:
        selected = candidates
        print(f"\nLot --present --multi : {len(selected)} support(s) éligible(s).")
        print("Tous les supports ci-dessus seront réservés ; les supports PROTÉGÉS/REFUSÉS sont exclus.")
    else:
        if len(candidates) == 1:
            selected = [candidates[0]]
        else:
            while True:
                raw = input(f"Choisissez le support à réserver [1-{len(candidates)}] (0=annuler) : ").strip()
                if raw == "0":
                    raise RuntimeError("Sélection annulée.")
                try:
                    n = int(raw)
                    if 1 <= n <= len(candidates):
                        selected = [candidates[n-1]]
                        break
                except ValueError:
                    pass
                print("Choix invalide.")

    reserved = []
    try:
        for d in selected:
            lock = acquire_lock(d)
            if lock is None:
                raise RuntimeError(f"{d['path']} est déjà réservé par une autre instance.")
            fresh = current_by_path(d["path"])
            if not fresh or not same(d, fresh):
                lock.close()
                raise RuntimeError(f"{d['path']} a disparu ou son identité a changé pendant la réservation.")
            ok, reason = allowed(fresh, cfg)
            if not ok:
                lock.close()
                raise RuntimeError(f"{fresh['path']} n'est plus éligible : {reason}")
            reserved.append((fresh, lock))
            print(f"[RÉSERVÉ] {fresh['path']} | {fresh['model']} | {fresh.get('serial') or fresh.get('wwn')}")
        return reserved
    except Exception:
        for _, lock in reserved:
            try: lock.close()
            except Exception: pass
        raise

def revalidate(d, cfg):
    if d.get("_test_virtual"):
        raise RuntimeError("GARDE-FOU : une identité TEST-QEMU ne peut jamais atteindre l'effacement réel.")
    fresh = current_by_path(d["path"])
    if not fresh or not same(d, fresh):
        raise RuntimeError("Le disque a disparu ou son identité a changé.")
    ok, reason = allowed(fresh, cfg)
    if not ok:
        raise RuntimeError("Effacement refusé : " + reason)


def write_info(d, dry, plan=None):
    stamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    sid = safe(d.get("serial") or d.get("wwn") or d.get("_test_id") or "INCONNU")
    p = INFO_DIR / f"Infos_{sid}_{stamp}.txt"
    media = "HDD" if d.get("rotational") is True else "SSD/FLASH" if d.get("rotational") is False else "INCONNU"
    p.write_text(
        "DISK WIPE STATION 1.9.9\n"
        f"Date: {datetime.now().isoformat()}\nStation: {hostname()}\n"
        f"Device: {d['path']}\nModel: {d['model']}\nSerial: {d['serial']}\nWWN: {d['wwn']}\n"
        f"Size: {size(d['size_bytes'])}\nMedia detected: {media}\n"
        f"Mode: {'DRY-RUN' if dry else 'REAL WIPE'}\n"
        f"Virtual test identity: {d.get('_test_id','')}\n"
        f"Sanitization family: {(plan or {}).get('family', media)}\n"
        f"Selected engine: {(plan or {}).get('engine', 'nwipe')}\n"
        f"Selected method: {(plan or {}).get('method', 'nwipe dodshort / rounds=1 / noblank / verify=last')}\n"
        f"Sanitization level: {(plan or {}).get('assurance', 'CLEAR')}\n"
        f"Warning: {(plan or {}).get('warning', '')}\n",
        encoding="utf-8")
    return p


def unique_path(prefix, sid, day, suffix):
    base = CERT_DIR / f"{prefix}_{safe(sid)}_{day}{suffix}"
    if not base.exists():
        return base
    i = 2
    while (CERT_DIR / f"{prefix}_{safe(sid)}_{day}_{i}{suffix}").exists():
        i += 1
    return CERT_DIR / f"{prefix}_{safe(sid)}_{day}_{i}{suffix}"


def proc_io(pid):
    vals = {}
    try:
        for line in Path(f"/proc/{pid}/io").read_text().splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                vals[k.strip()] = int(v.strip())
    except (FileNotFoundError, ProcessLookupError, PermissionError, ValueError):
        pass
    return vals


def read_log(log):
    try:
        return log.read_text(errors="replace")
    except FileNotFoundError:
        return ""


def phase_from_log(text):
    # Le journal nwipe est la source d'autorité pour la phase affichée.
    if re.search(r"Verified pass 3 of 3|Finished final round", text):
        return "FINALISATION", 3
    if re.search(r"Verifying pass 3|Starting verification", text, re.I):
        # Certains builds ne formulent pas le début de vérification de la même façon.
        # La branche I/O ci-dessous corrigera l'affichage si nécessaire.
        return "VÉRIFICATION", 3
    matches = re.findall(r"Starting pass\s+([123])/3", text)
    if matches:
        return "EFFACEMENT", int(matches[-1])
    return "INITIALISATION", 0


def fmt_time(seconds):
    if seconds is None or seconds < 0:
        return "calcul..."
    seconds = int(seconds)
    h, rem = divmod(seconds, 3600); m, s = divmod(rem, 60)
    return f"{h:02d}:{m:02d}:{s:02d}"


def bar(pct, width=32):
    pct = max(0.0, min(100.0, pct))
    n = int(round(width * pct / 100.0))
    return "[" + "#" * n + "-" * (width - n) + f"] {pct:5.1f}%"


def monitor_nwipe(proc, d, log):
    """Affichage dynamique. N'influence jamais le résultat de nwipe."""
    start = time.monotonic()
    first_io = proc_io(proc.pid)
    base_w = first_io.get("write_bytes", 0)
    base_r = first_io.get("read_bytes", 0)
    samples = deque(maxlen=10)
    last_phase = None
    phase_io_start = None

    while proc.poll() is None:
        now = time.monotonic(); io = proc_io(proc.pid); text = read_log(log)
        phase, pass_no = phase_from_log(text)
        w = max(0, io.get("write_bytes", base_w) - base_w)
        r = max(0, io.get("read_bytes", base_r) - base_r)

        # Si trois capacités ont été écrites et que les lectures progressent,
        # la vérification est détectable même si le wording du log diffère.
        if d["size_bytes"] > 0 and w >= d["size_bytes"] * 2.95 and r > 1024 * 1024:
            phase, pass_no = "VÉRIFICATION", 3

        phase_key = (phase, pass_no)
        metric = r if phase == "VÉRIFICATION" else w
        if phase_key != last_phase:
            phase_io_start = metric
            samples.clear(); last_phase = phase_key
        samples.append((now, metric))

        speed = 0.0
        if len(samples) >= 2:
            dt = samples[-1][0] - samples[0][0]
            if dt > 0:
                speed = max(0.0, (samples[-1][1] - samples[0][1]) / dt)

        sz = max(1, d["size_bytes"])
        if phase == "EFFACEMENT" and pass_no:
            # Progression de passe basée sur le volume cumulé attendu.
            phase_done = max(0, w - (pass_no - 1) * sz)
            pct = min(100.0, phase_done * 100.0 / sz)
            global_pct = min(75.0, ((pass_no - 1) + pct / 100.0) * 25.0)
            label = f"Passe {pass_no} / 3"
            done = phase_done
        elif phase == "VÉRIFICATION":
            done = r
            pct = min(100.0, done * 100.0 / sz)
            global_pct = 75.0 + pct * 0.25
            label = "Vérification finale"
        elif phase == "FINALISATION":
            done = sz; pct = 100.0; global_pct = 100.0; label = "Finalisation"
        else:
            done = 0; pct = 0.0; global_pct = 0.0; label = "Initialisation nwipe"

        remaining = (max(0, sz - done) / speed) if speed > 0 else None
        # Compteurs d'erreurs connus dans le journal, si déjà présents.
        err_values = re.findall(r"(?:Pass Errors|Verification Errors|Fdatasync I/O Errors)\s*[:=]\s*(\d+)", text, re.I)
        err_count = sum(int(x) for x in err_values) if err_values else 0

        # ANSI : rafraîchit la même zone du terminal.
        sys.stdout.write("\033[2J\033[H")
        print("=" * 62)
        print(" DISK WIPE STATION 1.9.9 - EFFACEMENT EN COURS")
        print("=" * 62)
        print(f"Support      : {d['path']}")
        print(f"Modèle       : {d['model'] or 'INCONNU'}")
        print(f"Série        : {d['serial'] or d['wwn'] or 'INCONNU'}")
        print(f"Taille       : {size(d['size_bytes'])}")
        print("Méthode      : DoD Short (3 passes) + vérification finale")
        print()
        print(f"Phase        : {label}")
        print(f"Phase        : {bar(pct)}")
        print(f"Global       : {bar(global_pct)}")
        print(f"Traité phase : {size(min(done, sz))} / {size(sz)}")
        print(f"Débit        : {size(speed)}/s" if speed > 0 else "Débit        : calcul...")
        print(f"Temps écoulé : {fmt_time(now - start)}")
        print(f"ETA phase    : {fmt_time(remaining)}")
        print(f"Erreurs vues : {err_count}")
        print(f"nwipe PID    : {proc.pid} - ACTIF")
        print()
        print("*** NE PAS DÉBRANCHER LE SUPPORT ***")
        print(f"Journal : {log}")
        sys.stdout.flush()
        time.sleep(2)

    return proc.returncode


def parse_nwipe_result(log):
    """Extrait le résultat nwipe depuis le journal réel.

    nwipe imprime ses totaux sous forme de tableaux, pas forcément sous forme
    "clé: valeur". On accepte donc les deux formes.
    """
    text = read_log(log)

    def grab(patterns, default="INDISPONIBLE"):
        if isinstance(patterns, str):
            patterns = [patterns]
        for pattern in patterns:
            m = re.search(pattern, text, re.I | re.M)
            if m:
                return m.group(1).strip()
        return default

    pass_errors = grab([
        r"Pass Errors\s*[:=]\s*([0-9]+)",
        r"^\s*!?\s*\w+\s*\|\s*([0-9]+)\s*\|\s*[0-9]+\s*\|\s*[0-9]+\s*$",
    ])
    verification_errors = grab([
        r"Verification(?:s)? Errors\s*[:=]\s*([0-9]+)",
        r"^\s*!?\s*\w+\s*\|\s*[0-9]+\s*\|\s*([0-9]+)\s*\|\s*[0-9]+\s*$",
    ])
    fdatasync_errors = grab([
        r"Fdatasync I/O Errors\s*[:=]\s*([0-9]+)",
        r"^\s*!?\s*\w+\s*\|\s*[0-9]+\s*\|\s*[0-9]+\s*\|\s*([0-9]+)\s*$",
    ])
    bytes_erased = grab([
        r"Bytes Erased\s*[:=]\s*([0-9]+)",
        r"^\s*!?\s*\w+\s*\|\s*([0-9]+)\s*\|\s*[0-9]+\s*\|\s*100\.00%",
    ])
    bytes_total = grab([
        r"Bytes Total\s*[:=]\s*([0-9]+)",
        r"^\s*!?\s*\w+\s*\|\s*[0-9]+\s*\|\s*([0-9]+)\s*\|\s*[0-9.]+%",
    ])
    status = grab([
        r"Status\s*[:=]\s*([^\r\n]+)",
        r"^\s*!?\s*\w+\s*\|\s*([A-Za-z_-]+)\s*\|\s*[0-9.]+\s*[KMG]?B/s",
    ])

    explicit_success = "Nwipe successfully completed" in text
    return {
        "success": explicit_success,
        "bytes_erased": bytes_erased,
        "bytes_total": bytes_total,
        "pass_errors": pass_errors,
        "verification_errors": verification_errors,
        "fdatasync_errors": fdatasync_errors,
        "status": status,
    }


def smart_summary(device):
    # -x fournit davantage d'informations quand le support/transport le permet.
    r = subprocess.run(["smartctl", "-x", device], text=True, capture_output=True)
    text = (r.stdout or "") + "\n" + (r.stderr or "")
    low = text.lower()
    available = not ("smart support is: unavailable" in low or
                     "smart support is: ambiguous" in low) and bool(text.strip())

    def first(patterns):
        for pat in patterns:
            m = re.search(pat, text, re.I | re.M)
            if m:
                return m.group(1).strip()
        return "INDISPONIBLE"

    global_health = first([
        r"SMART overall-health self-assessment test result:\s*(.+)$",
        r"SMART Health Status:\s*(.+)$",
    ])
    realloc = first([
        r"^\s*5\s+Reallocated_Sector_Ct\s+.*?\s(\d+)\s*$",
        r"Reallocated Sector Count:\s*(\d+)"
    ])
    pending = first([
        r"^\s*197\s+Current_Pending_Sector\s+.*?\s(\d+)\s*$",
        r"Current Pending Sector Count:\s*(\d+)"
    ])
    offline = first([
        r"^\s*198\s+Offline_Uncorrectable\s+.*?\s(\d+)\s*$",
        r"Reported Uncorrectable Errors\s+.*?\s(\d+)\s*$"
    ])
    media_errors = first([r"Media and Data Integrity Errors:\s*([0-9,]+)"])
    read_errors = first([
        r"read:\s+.*?\s(\d+)\s*$",
        r"Unc_Read_Error_Rate\s+.*?\s(\d+)\s*$",
        r"Error Information Log Entries:\s*([0-9,]+)"
    ])
    write_errors = first([
        r"write:\s+.*?\s(\d+)\s*$",
        r"Program_Fail_Count(?:_Chip)?\s+.*?\s(\d+)\s*$"
    ])
    capacity = first([
        r"User Capacity:\s*([0-9,]+ bytes)",
        r"Total NVM Capacity:\s*([0-9,]+(?: bytes)?)"
    ])
    if capacity == "INDISPONIBLE":
        cur = current_by_path(device)
        capacity = size(cur.get("size_bytes", 0)) if cur else "INDISPONIBLE"

    return {
        "available": "OUI" if available else "NON",
        "global": global_health if available else "INDISPONIBLE",
        "reallocated": realloc,
        "pending": pending,
        "uncorrectable": offline,
        "media_errors": media_errors,
        "read_errors": read_errors,
        "write_errors": write_errors,
        "capacity": capacity,
        "raw": text,
    }


def operation_dir(base, sid, stamp):
    """Crée un dossier persistant unique pour UNE opération."""
    root = base / f"{safe(sid)}_{stamp}"
    if not root.exists():
        root.mkdir(parents=True)
        return root
    i = 2
    while (base / f"{safe(sid)}_{stamp}_{i}").exists():
        i += 1
    root = base / f"{safe(sid)}_{stamp}_{i}"
    root.mkdir(parents=True)
    return root


def locate_nwipe_pdfs(pdfdir, device_name):
    """Identifie explicitement les deux rapports produits par nwipe."""
    pdfs = [p for p in pdfdir.glob("*.pdf")
            if p.is_file() and p.stat().st_size > 0]
    disk_reports = [p for p in pdfs
                    if p.name.startswith("nwipe_report_")
                    and not p.name.startswith("nwipe_system_report_")]
    system_reports = [p for p in pdfs
                      if p.name.startswith("nwipe_system_report_")]

    if len(disk_reports) != 1:
        raise RuntimeError(
            f"Rapport disque nwipe ambigu/absent : {len(disk_reports)} candidat(s)")
    if len(system_reports) != 1:
        raise RuntimeError(
            f"Rapport système nwipe ambigu/absent : {len(system_reports)} candidat(s)")
    if f"device_{safe(device_name)}" not in disk_reports[0].name:
        raise RuntimeError(
            "Le rapport disque nwipe ne correspond pas au périphérique traité.")
    return disk_reports[0], system_reports[0]


def checked_move(src, dst):
    """Déplace puis vérifie présence et taille. En cas d'échec, ne masque rien."""
    original_size = src.stat().st_size
    shutil.move(str(src), str(dst))
    if not dst.is_file() or dst.stat().st_size <= 0:
        raise RuntimeError(f"Archivage incomplet : {dst}")
    if dst.stat().st_size != original_size:
        raise RuntimeError(f"Taille modifiée pendant l'archivage : {dst}")
    return dst


def checked_copy(src, dst):
    shutil.copy2(str(src), str(dst))
    if not dst.is_file() or dst.stat().st_size <= 0:
        raise RuntimeError(f"Copie d'archive incomplète : {dst}")
    return dst


def archive_operation(pdfdir, d, log, smart, nw, success, stamp):
    """Centralise TOUS les éléments utiles hors de /run.

    Succès -> certificats/<SERIE>_<HORODATAGE>/
    Échec  -> echecs/<SERIE>_<HORODATAGE>/

    /run/disk-wipe/tmp reste un espace de travail, jamais l'emplacement final.
    """
    sid = d["serial"] or d["wwn"]
    root = operation_dir(CERT_DIR if success else FAILED_DIR, sid, stamp)
    day = stamp[:10]

    # Le SMART brut est conservé quel que soit le résultat.
    smart_raw = root / f"SMART_{safe(sid)}_{stamp}.txt"
    smart_raw.write_text(smart["raw"], encoding="utf-8")

    # Le log est déjà persistant dans logs/, mais on en met aussi une copie
    # dans le dossier de l'opération pour que l'utilisateur ait tout au même endroit.
    archived_log = root / f"nwipe_{safe(sid)}_{stamp}.log"
    if log.exists() and log.stat().st_size > 0:
        checked_copy(log, archived_log)
    else:
        archived_log.write_text("Journal nwipe absent ou vide.\n", encoding="utf-8")

    disk_pdf = system_pdf = None
    try:
        src_disk, src_system = locate_nwipe_pdfs(pdfdir, d["name"])
        if success:
            disk_pdf = root / f"Certif_{safe(sid)}_{day}.pdf"
            system_pdf = root / f"Rapport_station_{safe(sid)}_{day}.pdf"
        else:
            disk_pdf = root / f"Rapport_echec_{safe(sid)}_{day}.pdf"
            system_pdf = root / f"Rapport_station_{safe(sid)}_{day}.pdf"
        checked_move(src_disk, disk_pdf)
        checked_move(src_system, system_pdf)
    except Exception as pdf_error:
        # Ne jamais perdre les PDF restants si la classification/renommage échoue.
        rescue = root / "pdf_nwipe_bruts"
        rescue.mkdir(exist_ok=True)
        for candidate in pdfdir.glob("*.pdf"):
            if candidate.is_file() and candidate.stat().st_size > 0:
                checked_move(candidate, rescue / candidate.name)
        (root / "ERREUR_ARCHIVAGE_PDF.txt").write_text(
            str(pdf_error) + "\n", encoding="utf-8")
        raise

    # Vérification finale : les deux PDF attendus doivent exister et être non vides.
    for required in (disk_pdf, system_pdf):
        if not required or not required.is_file() or required.stat().st_size <= 0:
            raise RuntimeError(f"Rapport final absent ou vide : {required}")

    return root, disk_pdf, system_pdf, smart_raw, archived_log


def write_final_report(d, nw, smart, root, disk_pdf, system_pdf, log, success, stamp):
    sid = d["serial"] or d["wwn"]
    p = root / f"Bilan_{safe(sid)}_{stamp}.txt"
    result = "RÉUSSI" if success else "ÉCHEC"
    verification = ("RÉUSSIE" if success and nw["verification_errors"] == "0"
                    else "NON VALIDÉE")

    p.write_text(
        "DISK WIPE STATION 1.9.9 - BILAN FACTUEL\n"
        f"Date: {datetime.now().isoformat()}\nStation: {hostname()}\n"
        f"Support: {d['path']}\nModèle: {d['model']}\n"
        f"Série: {d['serial']}\nWWN: {d['wwn']}\n\n"
        "EFFACEMENT\n"
        "Niveau             : CLEAR\n"
        "Type de méthode    : Écrasement logiciel vérifié\n"
        "Méthode            : DoD Short / 3 passes / verify=last\n"
        f"Résultat            : {result}\n"
        f"Données traitées    : {nw['bytes_erased']} octets\n"
        f"Capacité annoncée   : {nw['bytes_total']} octets\n"
        f"Erreurs écriture    : {nw['pass_errors']}\n"
        f"Erreurs vérification: {nw['verification_errors']}\n"
        f"Erreurs fdatasync   : {nw['fdatasync_errors']}\n"
        f"Vérification        : {verification}\n\n"
        "ÉTAT DU SUPPORT\n"
        f"SMART disponible    : {smart['available']}\n"
        f"SMART global        : {smart['global']}\n"
        f"Secteurs réalloués  : {smart['reallocated']}\n"
        f"Secteurs instables  : {smart['pending']}\n"
        f"Secteurs incorrig.  : {smart['uncorrectable']}\n"
        f"Erreurs média/NVMe  : {smart['media_errors']}\n"
        f"Erreurs lecture     : {smart['read_errors']}\n"
        f"Erreurs écriture    : {smart['write_errors']}\n"
        f"Capacité accessible : {smart['capacity']}\n\n"
        "ARCHIVE\n"
        f"Dossier             : {root}\n"
        f"Rapport support     : {disk_pdf}\n"
        f"Rapport station     : {system_pdf}\n"
        f"Journal nwipe       : {log}\n",
        encoding="utf-8")
    return p


def execute_nwipe(d):
    if d.get("_test_virtual") or str(d.get("_test_id", "")).startswith("TEST-QEMU-"):
        raise RuntimeError("GARDE-FOU : nwipe interdit pour une identité TEST-QEMU.")

    sid = d["serial"] or d["wwn"]
    stamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    log = LOG_DIR / f"nwipe_{safe(sid)}_{stamp}.log"
    pdfdir = TMP_DIR / f"pdf_{safe(sid)}_{os.getpid()}"
    pdfdir.mkdir(parents=True, exist_ok=False)

    cmd = ["nwipe", "--autonuke", "--nogui", "--method=dodshort", "--rounds=1",
           "--noblank", "--verify=last", f"--logfile={log}",
           f"--PDFreportpath={pdfdir}", d["path"]]

    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    rc = monitor_nwipe(proc, d, log)
    print("\n[nwipe] Processus terminé, analyse du résultat...")

    # IMPORTANT V1.8 : on collecte d'abord les preuves, même si nwipe échoue.
    nw = parse_nwipe_result(log)
    smart = smart_summary(d["path"])

    success = (
        rc == 0
        and nw["success"]
        and nw["pass_errors"] in ("0", "INDISPONIBLE")
        and nw["verification_errors"] in ("0", "INDISPONIBLE")
        and nw["fdatasync_errors"] in ("0", "INDISPONIBLE")
    )

    try:
        root, disk_pdf, system_pdf, smart_raw, archived_log = archive_operation(
            pdfdir, d, log, smart, nw, success, stamp)
    except Exception as archive_error:
        # Le dossier temporaire est volontairement conservé pour récupération.
        raise RuntimeError(
            f"Archivage des rapports impossible : {archive_error}. "
            f"PDF temporaires conservés dans {pdfdir}") from archive_error

    bilan = write_final_report(
        d, nw, smart, root, disk_pdf, system_pdf, archived_log,
        success, stamp)

    print("\n[ARCHIVAGE] Rapports centralisés et vérifiés.")
    print("[ARCHIVAGE] Dossier :", root)
    print("[ARCHIVAGE] Rapport support :", disk_pdf)
    print("[ARCHIVAGE] Rapport station :", system_pdf)
    print("[ARCHIVAGE] Bilan :", bilan)
    print("[ARCHIVAGE] SMART :", smart_raw)
    print("[ARCHIVAGE] Journal :", archived_log)

    # Le dossier temporaire ne sert plus une fois les deux PDF vérifiés.
    try:
        if pdfdir.exists() and not any(pdfdir.iterdir()):
            pdfdir.rmdir()
    except OSError:
        pass

    if not success:
        raise RuntimeError(
            f"Effacement NON CERTIFIÉ : nwipe rc={rc}, "
            f"pass_errors={nw['pass_errors']}, "
            f"verification_errors={nw['verification_errors']}, "
            f"fdatasync_errors={nw['fdatasync_errors']}. "
            f"Rapports conservés dans {root}")

    return root, disk_pdf, system_pdf, bilan, smart_raw, archived_log



def execute_native_and_archive(d, plan):
    """Exécute un moteur natif et produit certificat synthétique + rapport d'audit détaillé."""
    if d.get("_test_virtual"):
        raise RuntimeError("GARDE-FOU : sanitisation native interdite pour TEST-QEMU.")
    sid = d["serial"] or d["wwn"]
    stamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    day = stamp[:10]
    rawlog = LOG_DIR / f"sanitize_{safe(sid)}_{stamp}.log"

    # Etat reçu : conservé avant toute commande destructive.
    smart_before = smart_summary(d["path"])
    result = execute_native(plan, d, rawlog)
    smart_after = smart_summary(d["path"])
    success = bool(result["success"])

    root = operation_dir(CERT_DIR if success else FAILED_DIR, sid, stamp)
    archived_log = root / rawlog.name
    checked_copy(rawlog, archived_log)
    smart_before_raw = root / f"SMART_AVANT_{safe(sid)}_{stamp}.txt"
    smart_after_raw = root / f"SMART_APRES_{safe(sid)}_{stamp}.txt"
    smart_before_raw.write_text(smart_before["raw"], encoding="utf-8")
    smart_after_raw.write_text(smart_after["raw"], encoding="utf-8")

    cert_name = (f"Certif_{safe(sid)}_{day}.pdf" if success
                 else f"Rapport_echec_{safe(sid)}_{day}.pdf")
    cert = root / cert_name
    station = root / f"Rapport_station_{safe(sid)}_{day}.pdf"
    warning = plan.get("warning", "")
    c = plan.get("classification", {})
    caps = plan.get("caps", {})
    connection = c.get("connection", "INCONNUE")
    native_if = c.get("native_interface", "INCONNUE")
    topology = f"{connection} -> {native_if}" if connection not in ("", "INCONNUE") else native_if
    method_type = "Commande native du support"
    final_proof = result.get("final_evidence", "NON DISPONIBLE")

    # Certificat : volontairement synthétique et directement exploitable.
    cert_lines = [
        f"Date debut : {result.get('started_at','')}",
        f"Date fin : {result.get('ended_at','')}",
        f"Station : {hostname()}",
        f"Support : {d['path']}", f"Modele : {d['model']}",
        f"Serie : {d['serial']}", f"WWN : {d['wwn']}",
        f"Capacite : {size(d['size_bytes'])}",
        f"Niveau de sanitisation : {plan['assurance']}",
        f"Type de methode : {method_type}",
        f"Methode : {plan['method']}",
        f"Resultat : {'REUSSI' if success else 'ECHEC'}",
        f"Duree : {fmt_time(result['elapsed_seconds'])}",
        f"Preuve finale : {final_proof}",
    ]
    if warning:
        cert_lines.append("Limitation : " + warning)
    simple_pdf(cert, "DISK WIPE STATION 1.9.9 - CERTIFICAT DE SANITISATION", cert_lines)

    # Rapport station : justification technique et éléments d'audit.
    evidence = c.get("evidence", []) or []
    station_lines = [
        f"Station : {hostname()}", f"Machine ID : {machine_id()}",
        f"Application : {APP_VERSION}", f"Support traite : {d['path']}",
        f"Identifiant : {sid}", f"Famille : {plan['family']}",
        f"Technologie : {c.get('technology','INCONNUE')}",
        f"Interface native : {native_if}", f"Connexion : {connection}",
        f"Topologie : {topology}", f"Confiance classification : {c.get('confidence','INCONNUE')}",
        f"Niveau de sanitisation : {plan['assurance']}",
        f"Type de methode : {method_type}", f"Methode selectionnee : {plan['method']}",
        f"Moteur : {plan['engine']}", f"Code retour : {result['rc']}",
        f"Debut : {result.get('started_at','')}", f"Fin : {result.get('ended_at','')}",
        f"Duree : {fmt_time(result['elapsed_seconds'])}",
        f"Preuve finale controleur : {final_proof}",
        f"SMART avant : {smart_before['global']}", f"SMART apres : {smart_after['global']}",
    ]
    for ev in evidence:
        station_lines.append("Preuve classification : " + ev)
    if plan['engine'] == 'ata':
        station_lines += [
            f"ATA SANITIZE annonce : {'OUI' if caps.get('advertised') else 'NON'}",
            f"hdparm compatible : {'OUI' if caps.get('tooling') else 'NON'}",
            f"Sonde sanitize-status : {'OK' if caps.get('status_probe') else 'ECHEC/N.D.'}",
            "Action executee : BLOCK_ERASE_EXT",
        ]
    elif plan['engine'] == 'ata_security':
        sec = plan.get("security_caps", {})
        station_lines += [
            f"ATA Security annonce : {'OUI' if sec.get('advertised') else 'NON'}",
            f"Enhanced Erase annonce : {'OUI' if sec.get('enhanced') else 'NON'}",
            f"Liaison ATA/SATA directe : {'OUI' if sec.get('direct_connection') else 'NON'}",
            f"Etat frozen avant : {'OUI' if sec.get('frozen') else 'NON'}",
            f"Action executee : {'ENHANCED SECURITY ERASE' if plan.get('action') == 'enhanced' else 'SECURITY ERASE'}",
        ]
    elif plan['engine'] == 'nvme':
        station_lines += [
            f"NVMe Block Erase : {'OUI' if caps.get('block') else 'NON'}",
            f"NVMe Overwrite : {'OUI' if caps.get('overwrite') else 'NON'}",
            f"NVMe Crypto Erase : {'OUI' if caps.get('crypto') else 'NON'}",
        ]
    if warning:
        station_lines.append("Limitation : " + warning)
    station_lines += [
        f"Journal brut : {archived_log}",
        f"SMART avant brut : {smart_before_raw}",
        f"SMART apres brut : {smart_after_raw}",
    ]
    simple_pdf(station, "DISK WIPE STATION 1.9.9 - RAPPORT STATION", station_lines)

    for pdf in (cert, station):
        if not pdf.is_file() or pdf.stat().st_size <= 0:
            raise RuntimeError(f"PDF natif absent ou vide : {pdf}")

    bilan = root / f"Bilan_{safe(sid)}_{stamp}.txt"
    bilan.write_text(
        "DISK WIPE STATION 1.9.9 - BILAN FACTUEL\n"
        f"Date debut: {result.get('started_at','')}\nDate fin: {result.get('ended_at','')}\nStation: {hostname()}\n"
        f"Support: {d['path']}\nModele: {d['model']}\nSerie: {d['serial']}\nWWN: {d['wwn']}\n"
        f"Technologie: {c.get('technology','INCONNUE')}\nInterface native: {native_if}\nConnexion: {connection}\nTopologie: {topology}\n\n"
        "SANITISATION\n"
        f"Famille             : {plan['family']}\nNiveau              : {plan['assurance']}\n"
        f"Type de methode     : {method_type}\nMoteur              : {plan['engine']}\n"
        f"Methode             : {plan['method']}\nResultat            : {'REUSSI' if success else 'ECHEC'}\n"
        f"Code retour         : {result['rc']}\nDuree               : {fmt_time(result['elapsed_seconds'])}\n"
        f"Preuve finale       : {final_proof}\n"
        f"Limitation          : {warning or 'Aucune limitation specifique signalee'}\n\n"
        "ETAT DU SUPPORT - AVANT\n"
        f"SMART disponible    : {smart_before['available']}\nSMART global        : {smart_before['global']}\n"
        f"Secteurs realloues  : {smart_before['reallocated']}\nSecteurs instables  : {smart_before['pending']}\n"
        f"Erreurs lecture     : {smart_before['read_errors']}\nErreurs ecriture    : {smart_before['write_errors']}\n\n"
        "ETAT DU SUPPORT - APRES\n"
        f"SMART disponible    : {smart_after['available']}\nSMART global        : {smart_after['global']}\n"
        f"Secteurs realloues  : {smart_after['reallocated']}\nSecteurs instables  : {smart_after['pending']}\n"
        f"Secteurs incorrig.  : {smart_after['uncorrectable']}\nErreurs media/NVMe  : {smart_after['media_errors']}\n"
        f"Erreurs lecture     : {smart_after['read_errors']}\nErreurs ecriture    : {smart_after['write_errors']}\n"
        f"Capacite accessible : {smart_after['capacity']}\n\n"
        "ARCHIVE\n"
        f"Dossier             : {root}\nCertificat          : {cert}\nRapport station     : {station}\n"
        f"Journal sanitisation: {archived_log}\nSMART avant brut    : {smart_before_raw}\nSMART apres brut    : {smart_after_raw}\n",
        encoding="utf-8")
    print("\n[ARCHIVAGE] Rapports de sanitisation centralisés et vérifiés.")
    print("[ARCHIVAGE] Dossier :", root)
    print("[ARCHIVAGE] Certificat :", cert)
    print("[ARCHIVAGE] Rapport station :", station)
    print("[ARCHIVAGE] Bilan :", bilan)
    print("[ARCHIVAGE] SMART avant :", smart_before_raw)
    print("[ARCHIVAGE] SMART après :", smart_after_raw)
    print("[ARCHIVAGE] Journal :", archived_log)
    if not success:
        raise RuntimeError(f"Sanitisation NON CERTIFIÉE : moteur={plan['engine']} rc={result['rc']}; preuves={root}")
    return root, cert, station, bilan, smart_after_raw, archived_log


def post_sanitize_partition_cleanup(d, cfg, root, bilan):
    """
    V1.9.8 : supprime les métadonnées GPT/MBR résiduelles après une
    sanitisation déjà certifiée réussie.

    Garde-fous :
    - jamais appelé avant le succès du moteur principal ;
    - nouvelle revalidation complète du périphérique et de son identité ;
    - refus des identités TEST-QEMU ;
    - sgdisk --zap-all uniquement sur le périphérique déjà traité ;
    - vérification finale : aucune partition enfant ne doit rester visible.
    """
    if d.get("_test_virtual") or str(d.get("_test_id", "")).startswith("TEST-QEMU-"):
        raise RuntimeError("GARDE-FOU : nettoyage de partition interdit pour TEST-QEMU.")

    # Critique : l'identité et les protections système sont revérifiées
    # immédiatement avant la seconde action destructive.
    revalidate(d, cfg)

    if not shutil.which("sgdisk"):
        raise RuntimeError("sgdisk absent : nettoyage final de la table de partitions impossible.")

    print("\n[NETTOYAGE] Sanitisation réussie.")
    print("[NETTOYAGE] Revalidation du support : OK")
    print("[NETTOYAGE] Suppression des métadonnées de partitionnement GPT/MBR...")

    r = subprocess.run(
        ["sgdisk", "--zap-all", d["path"]],
        text=True, capture_output=True
    )
    cleanup_log = root / f"partition_cleanup_{safe(d['serial'] or d['wwn'])}.log"
    cleanup_log.write_text(
        "Commande : sgdisk --zap-all " + d["path"] + "\n"
        f"Code retour : {r.returncode}\n\nSTDOUT:\n{r.stdout or ''}\nSTDERR:\n{r.stderr or ''}\n",
        encoding="utf-8"
    )
    if r.returncode != 0:
        raise RuntimeError(
            f"Sanitisation réussie, mais nettoyage de partition ÉCHOUÉ "
            f"(sgdisk rc={r.returncode}). Preuve : {cleanup_log}"
        )

    # Demande au noyau de relire la table si blockdev est disponible.
    if shutil.which("blockdev"):
        subprocess.run(["blockdev", "--rereadpt", d["path"]],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # Vérification indépendante via l'inventaire minimal déjà utilisé
    # par la station. On refuse de déclarer l'étape réussie si des
    # partitions restent visibles.
    verify = subprocess.run(
        ["lsblk", "-J", "-o", "NAME,TYPE", d["path"]],
        text=True, capture_output=True
    )
    if verify.returncode != 0:
        raise RuntimeError(
            f"Nettoyage exécuté mais vérification lsblk impossible. Preuve : {cleanup_log}"
        )

    try:
        tree = json.loads(verify.stdout).get("blockdevices", [])
        children = []
        for node in tree:
            children.extend(node.get("children") or [])
        remaining_parts = [x.get("name", "?") for x in children if x.get("type") == "part"]
    except Exception as exc:
        raise RuntimeError(
            f"Nettoyage exécuté mais sortie lsblk de contrôle invalide. Preuve : {cleanup_log}"
        ) from exc

    if remaining_parts:
        raise RuntimeError(
            "Sanitisation réussie, mais des partitions restent visibles après zap : "
            + ", ".join(remaining_parts)
            + f". Preuve : {cleanup_log}"
        )

    with open(bilan, "a", encoding="utf-8") as f:
        f.write(
            "\nNETTOYAGE POST-SANITISATION\n"
            "Table de partitions : SUPPRIMEE\n"
            "Outil               : sgdisk --zap-all\n"
            "Revalidation cible  : REUSSIE\n"
            "Verification lsblk  : AUCUNE PARTITION VISIBLE\n"
            f"Journal nettoyage  : {cleanup_log}\n"
        )

    print("[NETTOYAGE] Table de partitions supprimée.")
    print("[NETTOYAGE] Vérification lsblk : aucune partition visible.")
    print("[NETTOYAGE] Journal :", cleanup_log)
    return cleanup_log


def failure_trace(d, error):
    """Trace les erreurs survenues hors du dossier d'opération lui-même."""
    p = FAILED_DIR / (
        f"ECHEC_{safe(d.get('serial') or d.get('wwn') or d.get('_test_id') or 'INCONNU')}_"
        f"{datetime.now().strftime('%Y-%m-%d_%H-%M-%S')}.txt")
    p.write_text(
        f"FAILED\nDate: {datetime.now().isoformat()}\n"
        f"Device: {d.get('path')}\nSerial: {d.get('serial')}\n"
        f"WWN: {d.get('wwn')}\nErreur: {error}\n",
        encoding="utf-8")
    return p

def print_plan(d, plan, version="1.9.8"):
    ident = d.get("serial") or d.get("wwn") or d.get("_test_id")
    print(f"\nDisque réservé : {d['path']} | {d['model']} | identifiant={ident} | {size(d['size_bytes'])}")
    print(f"\n=== PLAN DE SANITISATION V{version} ===")
    print("Famille    :", plan.get("family"))
    print("Moteur     :", plan.get("engine"))
    print("Méthode    :", plan.get("method"))
    print("Niveau     :", plan.get("assurance"))
    cl = plan.get("classification", {})
    print("Technologie:", cl.get("technology", "INCONNUE"))
    print("Interface  :", cl.get("native_interface", "INCONNUE"))
    print("Connexion  :", cl.get("connection", "INCONNUE"))
    print("Confiance  :", cl.get("confidence", "INCONNUE"))
    for ev in cl.get("evidence", []):
        print("  Preuve   :", ev)
    if d.get("rotational") is True and cl.get("family") in ("SATA_SSD", "NVME_SSD"):
        print("  Note     : Linux ROTA=1 ignoré car contredit par l'identification matérielle.")
    caps = plan.get("caps", {})
    if plan.get("family") == "SATA_SSD":
        sec = plan.get("security_caps", {})
        print("ATA SANITIZE annoncé  :", "OUI" if caps.get("advertised") else "NON")
        print("  Block Erase         :", "OUI" if caps.get("block") else "NON/N.V.")
        print("  Crypto Scramble     :", "OUI" if caps.get("crypto") else "NON/N.V.")
        print("  Overwrite           :", "OUI" if caps.get("overwrite") else "NON/N.V.")
        print("Sonde sanitize-status :", "OK" if caps.get("status_probe") else "ÉCHEC/N.D.")
        print("ATA Security annoncé  :", "OUI" if sec.get("advertised") else "NON")
        print("  Enhanced Erase      :", "OUI" if sec.get("enhanced") else "NON")
        print("  Frozen              :", "OUI" if sec.get("frozen") else "NON")
        print("  Liaison directe     :", "OUI" if sec.get("direct_connection") else "NON")
        print("  Security viable     :", "OUI" if sec.get("viable") else "NON")
        print("Chaîne de sélection   :")
        for step in plan.get("selection_chain", []):
            print("  -", step)
    if plan.get("warning"):
        print("[ATTENTION]", plan["warning"])


def wait_for_multi_disks(cfg, dry_run=False):
    """Réserve les supports branchés après le lancement. Entrée termine la collecte."""
    seen_paths = {d["path"] for d in disks()}
    reserved = []
    print("\n=== MODE MULTI-DISQUES ===")
    print("Branchez les supports un par un.")
    print("Quand tous les supports sont réservés, appuyez sur ENTRÉE.")
    print("En attente du premier nouveau disque...")
    while True:
        # Entrée n'est prise en compte qu'après au moins une réservation.
        if reserved and sys.stdin.isatty():
            ready, _, _ = select.select([sys.stdin], [], [], 0)
            if ready:
                sys.stdin.readline()
                return reserved
        current = disks(); current_paths = {d["path"] for d in current}
        seen_paths.intersection_update(current_paths)
        for d in current:
            path = d["path"]
            if path in seen_paths:
                continue
            seen_paths.add(path)
            print(f"\n[NOUVEAU DISQUE] {path} | {d['model']} | {size(d['size_bytes'])}")
            print(f"  Série : {d['serial'] or '(absente)'}")
            print(f"  WWN   : {d['wwn'] or '(absent)'}")
            ok, reason = allowed(d, cfg)
            if not ok and dry_run and is_qemu_without_stable_id(d):
                if d["name"] in {x[0]["name"] for x in protected_dynamic_with_reasons()}:
                    print(f"[REFUS] {path} - disque actuellement utilisé par le système")
                    continue
                if virtual_test_confirmation(d):
                    d["_test_virtual"] = True
                    d["_test_id"] = f"TEST-QEMU-{d['name']}-{d['size_bytes']}"
                    ok = True
                    print("[TEST] Candidat QEMU accepté uniquement pour la simulation.")
                else:
                    print("[REFUS] Simulation QEMU non confirmée.")
                    continue
            if not ok:
                print(f"[REFUS] {path} - {reason}")
                continue
            lock = acquire_lock(d)
            if lock is None:
                print(f"[IGNORÉ] {path} - disque déjà réservé par une autre instance")
                continue
            fresh = current_by_path(path)
            valid = False
            if fresh:
                if d.get("_test_virtual"):
                    if is_qemu_without_stable_id(fresh) and fresh.get("size_bytes") == d.get("size_bytes"):
                        fresh["_test_virtual"] = True; fresh["_test_id"] = d["_test_id"]
                        d = fresh; valid = True
                elif same(d, fresh):
                    d = fresh; valid = True
            if not valid:
                lock.close()
                print(f"[REFUS] {path} - le disque a disparu ou son identité a changé")
                continue
            reserved.append((d, lock))
            print(f"[{len(reserved)}] Support réservé : {d['path']} | {d['model']} | {d.get('serial') or d.get('wwn') or d.get('_test_id')}")
            print("Branchez le suivant, ou appuyez sur ENTRÉE pour terminer la réservation.")
        time.sleep(1)


def _multi_worker(index, d, plan, cfg, q, worker_log, info_file):
    """Worker destructif isolé. Sa sortie est journalisée pour éviter de mélanger les écrans."""
    sid = safe(d.get("serial") or d.get("wwn") or "INCONNU")
    worker_started = time.monotonic()
    worker_log = Path(worker_log)
    try:
        with open(worker_log, "w", encoding="utf-8", buffering=1) as out:
            old_out, old_err = sys.stdout, sys.stderr
            sys.stdout = sys.stderr = out
            try:
                revalidate(d, cfg)
                if plan.get("engine") == "refuse":
                    raise RuntimeError("Aucune méthode de sanitisation suffisamment sûre n'est accessible : " + plan.get("warning", "raison inconnue"))
                if plan.get("engine") == "nwipe":
                    root, cert, system, bilan, smart_raw, log = execute_nwipe(d)
                else:
                    root, cert, system, bilan, smart_raw, log = execute_native_and_archive(d, plan)
                cleanup_log = post_sanitize_partition_cleanup(d, cfg, root, bilan)
                # L'information de réservation rejoint le dossier de preuves.
                info_path = Path(info_file)
                if info_path.exists():
                    checked_copy(info_path, root / info_path.name)
                    try: info_path.unlink()
                    except OSError: pass
                archive_destination, remote_ok = publish_operation(root, cfg)
            finally:
                sys.stdout, sys.stderr = old_out, old_err
        q.put({"index": index, "ok": True, "serial": d.get("serial") or d.get("wwn"),
               "method": plan.get("method"), "assurance": plan.get("assurance"),
               "root": archive_destination, "remote_ok": remote_ok,
               "elapsed_seconds": time.monotonic() - worker_started,
               "worker_log": str(worker_log), "cleanup": str(cleanup_log)})
    except Exception as e:
        trace = failure_trace(d, e)
        q.put({"index": index, "ok": False, "serial": d.get("serial") or d.get("wwn"),
               "method": plan.get("method"), "assurance": plan.get("assurance"),
               "error": str(e), "trace": str(trace),
               "elapsed_seconds": time.monotonic() - worker_started,
               "worker_log": str(worker_log)})



def _latest_field(text, label):
    vals = re.findall(rf"^{re.escape(label)}\s*:\s*(.+)$", text, re.M)
    return vals[-1].strip() if vals else None


def _multi_live_details(worker_log, plan):
    """Extrait uniquement des informations d'affichage du journal worker.
    Ces données n'ont aucune influence sur le verdict de sanitisation.
    """
    text = read_log(Path(worker_log))
    if not text:
        return ["Initialisation du worker..."]
    if plan.get("engine") == "nwipe":
        labels = ("Phase", "Global", "Traité phase", "Débit", "Temps écoulé",
                  "ETA phase", "Erreurs vues", "nwipe PID")
        out = []
        # "Phase" apparaît deux fois dans chaque snapshot : libellé puis barre.
        phases = re.findall(r"^Phase\s*:\s*(.+)$", text, re.M)
        if phases:
            if len(phases) >= 2:
                out += [f"Phase        : {phases[-2]}", f"Progression  : {phases[-1]}"]
            else:
                out += [f"Phase        : {phases[-1]}"]
        for lab in labels[1:]:
            v = _latest_field(text, lab)
            if v:
                out.append(f"{lab:<13}: {v}")
        return out or ["nwipe en cours..."]

    # Les méthodes ATA peuvent être très rapides. On restitue le dernier état
    # contrôleur visible sans inventer de pourcentage si le périphérique n'en donne pas.
    status = re.findall(r"(?:Sanitize status:.*|Last Sanitize Operation.*|SANITIZE_STATUS.*)", text, re.I)
    out = [f"Phase        : {plan.get('method', 'Sanitisation native')}"]
    if status:
        out.append("Contrôleur   : " + status[-1].strip()[:150])
    else:
        out.append("Contrôleur   : opération native en cours...")
    return out


def _render_multi_dashboard(entries, procs, results, worker_logs, started):
    total = len(entries)
    ok = sum(1 for r in results.values() if r.get("ok"))
    failed = sum(1 for r in results.values() if not r.get("ok"))
    active = total - len(results)
    sys.stdout.write("\033[2J\033[H")
    print("=" * 78)
    print(f" DISK WIPE STATION 1.9.9 - MODE MULTI - {active} ACTIF(S) / {total}")
    print("=" * 78)
    print(f"Lot : {total} support(s) | Actifs : {active} | Réussis : {ok} | Échecs : {failed}")
    print()
    for i, d, _, plan, _ in entries:
        ident = d.get("serial") or d.get("wwn") or d.get("_test_id") or "INCONNU"
        if i in results:
            r = results[i]
            if r.get("ok"):
                elapsed = fmt_time(r.get("elapsed_seconds", time.monotonic() - started.get(i, time.monotonic())))
                print(f"[OK] [{i}] {d.get('model') or 'INCONNU'} | {ident} | RÉUSSI | {r.get('method')} | {elapsed} | PEUT ÊTRE DÉBRANCHÉ")
                if r.get("root"):
                    print(f"         Rapports : {r['root']}")
            else:
                elapsed = fmt_time(r.get("elapsed_seconds", 0))
                print(f"[!!] [{i}] {d.get('model') or 'INCONNU'} | {ident} | ÉCHEC | {r.get('method')} | {elapsed} | À CONTRÔLER")
                if r.get("error"):
                    print(f"         Erreur : {r['error']}")
                if r.get("trace"):
                    print(f"         Trace  : {r['trace']}")
            print()
            continue

        p = procs.get(i)
        print(f"[{i}] {d.get('model') or 'INCONNU'} | {ident} | {d['path']} | {size(d['size_bytes'])}")
        print(f"    Méthode : {plan.get('method')} | {plan.get('assurance')} | État : EN COURS")
        for line in _multi_live_details(worker_logs[i], plan):
            print("    " + line)
        print(f"    Worker PID   : {p.pid if p else '?'} - {'ACTIF' if p and p.is_alive() else 'FINALISATION'}")
        print()
    print("=" * 78)
    if active:
        print(" *** NE PAS DÉBRANCHER LES SUPPORTS ENCORE ACTIFS ***")
    else:
        print(" TRAITEMENT DU LOT TERMINÉ")
    sys.stdout.flush()


def run_multi(cfg, dry_run, present=False):
    reserved = reserve_present_disks(cfg, dry_run, multi=True) if present else wait_for_multi_disks(cfg, dry_run)
    try:
        entries = []
        print("\n" + "=" * 72)
        print(f"SUPPORTS RÉSERVÉS : {len(reserved)}")
        print("=" * 72)
        for i, (d, lock) in enumerate(reserved, 1):
            plan = choose_plan(d)
            inf = write_info(d, dry_run, plan)
            entries.append((i, d, lock, plan, inf))
            ident = d.get("serial") or d.get("wwn") or d.get("_test_id")
            print(f"[{i}] {d['path']} | {d['model']} | {ident} | {size(d['size_bytes'])}")
            print(f"    -> {plan.get('method')} | {plan.get('assurance')} | moteur={plan.get('engine')}")
            if plan.get("warning"):
                print("       Attention :", plan.get("warning"))

        if any(plan.get("engine") == "refuse" for _, _, _, plan, _ in entries):
            print("\n[REFUS] Au moins un support n'a aucune méthode sûre/utilisable.")
            print("Aucune opération du lot ne sera lancée.")
            return 1

        print("\nATTENTION :", len(entries), "SUPPORT(S) SONT PRÊTS POUR LE TRAITEMENT.")
        if dry_run:
            print("[DRY-RUN] Aucune commande destructive ne sera exécutée.")
        if input('Tapez exactement "CONFIRMER" pour lancer le lot : ').strip() != "CONFIRMER":
            print("Annulé. Aucun traitement lancé.")
            return 1

        # Revalidation globale juste avant le départ : tout le lot est annulé si une cible a changé.
        if not dry_run:
            for _, d, _, _, _ in entries:
                revalidate(d, cfg)

        if dry_run:
            print("\n=== SIMULATION MULTI-DISQUES ===")
            for i, d, _, plan, _ in entries:
                print(f"[{i}] {d.get('serial') or d.get('wwn') or d.get('_test_id')} : {plan.get('method')} -> SIMULÉ, AUCUNE DONNÉE EFFACÉE")
            print("\n[DRY-RUN] Simulation du lot terminée.")
            return 0

        print("\n=== LANCEMENT PARALLÈLE DES OPÉRATIONS ===")
        q = multiprocessing.Queue()
        procs, worker_logs, started = {}, {}, {}
        batch_stamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        for i, d, _, plan, _ in entries:
            sid = safe(d.get("serial") or d.get("wwn") or f"DISQUE_{i}")
            worker_log = LOG_DIR / f"multi_worker_{i}_{sid}_{batch_stamp}.log"
            worker_logs[i] = worker_log
            proc = multiprocessing.Process(target=_multi_worker, args=(i, d, plan, cfg, q, str(worker_log), str(entries[i-1][4])), name=f"wipe-{i}")
            proc.start(); procs[i] = proc; started[i] = time.monotonic()

        results = {}
        while len(results) < len(entries):
            # Vider la queue sans bloquer afin que le tableau de bord reste fluide.
            while True:
                try:
                    r = q.get_nowait()
                    results[r["index"]] = r
                except Exception:
                    break

            # Si un worker meurt avant d'écrire dans la queue, ne pas attendre indéfiniment.
            for i, p in procs.items():
                if i not in results and not p.is_alive() and p.exitcode not in (None, 0):
                    d = entries[i-1][1]; plan = entries[i-1][3]
                    results[i] = {"index": i, "ok": False, "serial": d.get("serial") or d.get("wwn"),
                                  "method": plan.get("method"), "assurance": plan.get("assurance"),
                                  "error": f"worker terminé avec code {p.exitcode}", "worker_log": str(worker_logs[i])}

            _render_multi_dashboard(entries, procs, results, worker_logs, started)
            if len(results) < len(entries):
                time.sleep(2)

        for p in procs.values(): p.join()
        _render_multi_dashboard(entries, procs, results, worker_logs, started)

        print("\n\n" + "=" * 72)
        print("BILAN MODE MULTI")
        print("=" * 72)
        ok_count = 0
        for i in range(1, len(entries)+1):
            r = results[i]; ok_count += int(r["ok"])
            print(f"[{i}] {r['serial']} | {'RÉUSSI' if r['ok'] else 'ÉCHEC'} | {r.get('assurance')} | {r.get('method')}")
            if r.get("root"): print("    Rapports :", r["root"])
            if r.get("trace"): print("    Trace    :", r["trace"])
            if r.get("worker_log"): print("    Journal worker :", r["worker_log"])
        print(f"\nTotal : {len(entries)} | Réussis : {ok_count} | Échecs : {len(entries)-ok_count}")
        return 0 if ok_count == len(entries) else 1
    finally:
        for _, lock in reserved:
            try: lock.close()
            except Exception: pass


def run_single(cfg, dry_run, present=False):
    if present:
        reserved = reserve_present_disks(cfg, dry_run, multi=False)
        d, lock = reserved[0]
    else:
        d, lock = wait_for_new_disk(cfg, dry_run)
    try:
        plan = choose_plan(d)
        print_plan(d, plan)
        inf = write_info(d, dry_run, plan); print("[OK] Informations :", inf)
        if dry_run:
            print("[DRY-RUN] AUCUNE DONNÉE EFFACÉE.")
            print("[DRY-RUN] Plan qui aurait été exécuté :", plan.get("method"))
            if d.get("_test_virtual"):
                print("[DRY-RUN] Simulation QEMU terminée ; aucun moteur destructif n'a été appelé.")
            return 0
        if plan.get("engine") == "refuse":
            raise RuntimeError("Aucune méthode de purge totale suffisamment sûre n'est accessible : " + plan.get("warning", "raison inconnue"))
        expected = d["serial"] or d["wwn"]
        if input(f"Recopiez exactement [{expected}] : ").strip() != expected:
            print("Annulé."); return 1
        revalidate(d, cfg)
        if plan.get("engine") == "nwipe":
            root, cert, system, bilan, smart_raw, log = execute_nwipe(d)
        else:
            root, cert, system, bilan, smart_raw, log = execute_native_and_archive(d, plan)
        cleanup_log = post_sanitize_partition_cleanup(d, cfg, root, bilan)
        if inf.exists():
            checked_copy(inf, root / inf.name)
            try: inf.unlink()
            except OSError: pass
        archive_destination, remote_ok = publish_operation(root, cfg)
        print("\n" + "=" * 62)
        print("EFFACEMENT TERMINÉ - RÉUSSI")
        print("=" * 62)
        print("Rapports disponibles dans :"); print(archive_destination)
        print("Archivage :", "NEXTCLOUD - VÉRIFIÉ" if remote_ok else "LOCAL EN ATTENTE - NEXTCLOUD INDISPONIBLE")
        print("\nCertificat       :", cert.name)
        print("Rapport station  :", system.name)
        print("Bilan factuel    :", bilan.name)
        print("SMART brut       :", smart_raw.name)
        print("Journal opération :", log.name)
        print("Nettoyage partitions:", cleanup_log.name)
        print("\nLe support est sanitise et sans table de partitions ; il peut maintenant être débranché.")
        return 0
    except Exception as e:
        trace = failure_trace(d, e)
        print("[ÉCHEC]", e); print("Trace :", trace); return 1
    finally:
        lock.close()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--check", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--multi", action="store_true", help="réserver plusieurs supports puis les traiter en parallèle")
    p.add_argument("--present", action="store_true", help="utiliser les supports éligibles déjà présents au lancement")
    a = p.parse_args()
    require_root(); ensure_dirs()
    if a.check:
        return 0 if environment_check() else 1
    if not environment_check(False):
        print("[REFUS] Environnement non prêt. Lancez : python3 disk_wipe.py --check")
        try: load_valid_config()
        except Exception: configuration_help()
        return 1
    cfg = load_valid_config()
    if a.multi:
        return run_multi(cfg, a.dry_run, present=a.present)
    return run_single(cfg, a.dry_run, present=a.present)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (PermissionError, RuntimeError, FileNotFoundError) as e:
        print("[ERREUR]", e); sys.exit(1)
    except KeyboardInterrupt:
        print("\nInterruption."); sys.exit(130)
