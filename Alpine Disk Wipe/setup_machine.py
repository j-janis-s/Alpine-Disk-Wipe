#!/usr/bin/env python3
"""Administration centrale - Disk Wipe Station 1.9.9."""
import argparse, getpass, json, secrets, sys
from pathlib import Path
from datetime import datetime, timezone
from common import *
from archive_backend import test_nextcloud, retry_pending

def ensure_mid():
    p=Path("/etc/machine-id")
    if p.exists() and p.read_text().strip():
        return p.read_text().strip()
    print("[CONFIGURATION] /etc/machine-id est absent.")
    if input("Créer un identifiant unique pour cette station ? [o/N] : ").strip().lower() not in ("o","oui"):
        raise RuntimeError("machine-id obligatoire ; configuration annulée.")
    value=secrets.token_hex(16); p.write_text(value+"\n",encoding="ascii"); p.chmod(0o444)
    print("[OK] machine-id créé :", value); return value

def default_archive():
    return {
        "nextcloud_enabled": False,
        "webdav_url": "",
        "username": "",
        "remote_dir": "Disk-Wipe",
        "fallback_dir": str(PENDING_DIR),
        "delete_local_after_verified_upload": True,
    }

def configure_protection(existing=None):
    mid=ensure_mid(); all_disks=disks(); detected=protected_dynamic_with_reasons()
    auto_names={d["name"] for d,_ in detected}; reason_map={d["name"]:r for d,r in detected}
    if not all_disks: raise RuntimeError("Aucun disque physique détecté.")
    print(f"\n=== SÉCURISATION MACHINE - DISK WIPE STATION {APP_VERSION} ===")
    print("Machine :",hostname()); print("Machine ID :",mid)
    for i,d in enumerate(all_disks,1):
        print(f"\n[{i}] {d['path']} | {d['model'] or '(modèle inconnu)'} | {size(d['size_bytes'])}")
        print("    Série :",d["serial"] or "(absente)"); print("    WWN :",d["wwn"] or "(absent)")
        if d["name"] in auto_names:
            print("    État : PROTECTION AUTO OBLIGATOIRE")
            for x in reason_map[d["name"]]: print("      -",x)
        else: print("    État : aucune utilisation noyau détectée")
    persistent=[d for d in all_disks if d["name"] in auto_names and key(d)]
    print("\nNuméros supplémentaires de disques permanents à protéger")
    ans=input("(virgules, Entrée si aucun) : ").strip()
    if ans:
        try: idx={int(x.strip()) for x in ans.split(",") if x.strip()}
        except ValueError: raise RuntimeError("Saisie invalide.")
        if any(i<1 or i>len(all_disks) for i in idx): raise RuntimeError("Numéro inexistant.")
        for i in sorted(idx):
            d=all_disks[i-1]
            if not key(d) and d["name"] not in auto_names:
                raise RuntimeError(f"{d['path']} sans SERIAL/WWN : protection persistante impossible.")
            if key(d) and not any(same(d,x) for x in persistent): persistent.append(d)
    print("\nProtections persistantes :")
    for d in persistent: print(" -",d["model"],"|",d["serial"] or d["wwn"])
    if input('\nTapez exactement "CONFIRMER" : ').strip()!="CONFIRMER":
        raise RuntimeError("Configuration annulée.")
    snapshot=[]
    for d,reasons in detected:
        x=dict(d); x["reasons"]=reasons; snapshot.append(x)
    old=existing or {}
    return {
        "config_version":10, "application_version":APP_VERSION,
        "created_at":old.get("created_at") or datetime.now(timezone.utc).isoformat(),
        "updated_at":datetime.now(timezone.utc).isoformat(),
        "station":{"hostname":hostname(),"machine_id":mid},
        "protection_policy":{
            "dynamic_kernel_usage_required":True,
            "stable_id_required_for_wipe_target":True,
            "stable_id_required_for_unmounted_persistent_protection":True,
        },
        "protected_disks":persistent,
        "auto_protection_snapshot":snapshot,
        "archive":old.get("archive") or default_archive(),
        "operations":old.get("operations") or {
            "multi_parallel":True,
            "post_sanitize_partition_cleanup":True,
            "selection_policy":"automatic_best_available",
        },
    }

def save(cfg):
    write_config(cfg); CONFIG_FILE.chmod(0o600)
    print("[OK] Configuration enregistrée :",CONFIG_FILE)

def configure_nextcloud(cfg):
    a=dict(cfg.get("archive") or default_archive())
    print("\n=== ARCHIVAGE NEXTCLOUD ===")
    print("Utilisez l'URL WebDAV du compte, par exemple :")
    print("https://cloud.exemple.tld/remote.php/dav/files/UTILISATEUR")
    enabled=input(f"Activer Nextcloud ? [o/N] ({'actif' if a.get('nextcloud_enabled') else 'inactif'}) : ").strip().lower()
    if enabled in ("o","oui"):
        a["nextcloud_enabled"]=True
        url=input(f"URL WebDAV [{a.get('webdav_url','')}] : ").strip()
        if url: a["webdav_url"]=url.rstrip("/")
        user=input(f"Utilisateur [{a.get('username','')}] : ").strip()
        if user: a["username"]=user
        rd=input(f"Dossier distant [{a.get('remote_dir','Disk-Wipe')}] : ").strip()
        if rd: a["remote_dir"]=rd.strip("/")
        secret=getpass.getpass("Mot de passe d'application Nextcloud (Entrée = conserver l'actuel) : ")
        if secret:
            NEXTCLOUD_SECRET_FILE.write_text(secret+"\n",encoding="utf-8")
            NEXTCLOUD_SECRET_FILE.chmod(0o600)
    elif enabled in ("n","non"):
        a["nextcloud_enabled"]=False
    a["fallback_dir"]=str(PENDING_DIR)
    a["delete_local_after_verified_upload"]=True
    cfg["archive"]=a; save(cfg)
    ok,msg=test_nextcloud(cfg)
    print("[OK] Connexion Nextcloud" if ok else "[ATTENTION] Connexion Nextcloud non validée")
    if msg and not ok: print("Détail :",msg)

def menu(cfg):
    while True:
        a=cfg.get("archive") or default_archive()
        print(f"\n=== ADMINISTRATION DISK WIPE STATION {APP_VERSION} ===")
        print("1. Afficher la configuration")
        print("2. Reconfigurer les protections machine")
        print("3. Configurer Nextcloud / archivage")
        print("4. Tester la connexion Nextcloud")
        print("5. Renvoyer les archives locales en attente")
        print("0. Quitter")
        print(f"\nArchivage : {'NEXTCLOUD' if a.get('nextcloud_enabled') else 'LOCAL EN ATTENTE'}")
        print("Distant   :",a.get("remote_dir","Disk-Wipe"))
        print("Fallback  :",PENDING_DIR)
        c=input("\nChoix : ").strip()
        if c=="0": return
        if c=="1": print(json.dumps(cfg,indent=2,ensure_ascii=False))
        elif c=="2":
            cfg=configure_protection(cfg); save(cfg)
        elif c=="3": configure_nextcloud(cfg)
        elif c=="4":
            ok,msg=test_nextcloud(cfg); print("[OK]" if ok else "[ÉCHEC]",msg)
        elif c=="5":
            rows=retry_pending(cfg)
            if not rows: print("Aucune archive en attente.")
            for name,ok,dest in rows: print("[OK]" if ok else "[ÉCHEC]",name,"->",dest)

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--show",action="store_true")
    p.add_argument("--reconfigure",action="store_true")
    a=p.parse_args(); require_root(); ensure_dirs()
    if CONFIG_FILE.exists():
        cfg=read_config()
        # Migration contrôlée 9 -> 10 : aucune protection n'est supprimée.
        if cfg.get("config_version")==9:
            cfg["config_version"]=10; cfg["application_version"]=APP_VERSION
            cfg.setdefault("archive",default_archive())
            cfg.setdefault("operations",{"multi_parallel":True,"post_sanitize_partition_cleanup":True,
                                         "selection_policy":"automatic_best_available"})
            save(cfg)
        if a.show: print(json.dumps(cfg,indent=2,ensure_ascii=False)); return 0
        if a.reconfigure: cfg=configure_protection(cfg); save(cfg)
        menu(cfg); return 0
    cfg=configure_protection(); save(cfg); menu(cfg); return 0

if __name__=="__main__":
    try: sys.exit(main())
    except (PermissionError,RuntimeError,FileNotFoundError) as e:
        print("[ERREUR]",e); sys.exit(1)
    except KeyboardInterrupt:
        print("\nAnnulé."); sys.exit(130)
