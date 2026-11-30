#!/usr/bin/env python3
"""Archivage distant Disk Wipe Station 1.9.9.

Nextcloud est prioritaire. Les documents sont créés localement le temps de
l'opération, puis envoyés par WebDAV. Une copie locale n'est conservée
durablement que si la publication distante échoue.
"""
import os, shutil, subprocess
from pathlib import Path
from urllib.parse import quote
from common import PENDING_DIR, NEXTCLOUD_SECRET_FILE, safe

def archive_cfg(cfg):
    return cfg.get("archive", {}) if isinstance(cfg, dict) else {}

def remote_enabled(cfg):
    a = archive_cfg(cfg)
    return bool(a.get("nextcloud_enabled") and a.get("webdav_url") and a.get("username"))

def _secret():
    if not NEXTCLOUD_SECRET_FILE.exists():
        return ""
    return NEXTCLOUD_SECRET_FILE.read_text(encoding="utf-8").strip()

def _curl(cfg, args):
    a = archive_cfg(cfg)
    password = _secret()
    if not password:
        raise RuntimeError("Secret Nextcloud absent : " + str(NEXTCLOUD_SECRET_FILE))
    cmd = ["curl", "--silent", "--show-error", "--fail", "--connect-timeout", "10",
           "--max-time", "120", "--user", f"{a['username']}:{password}"] + list(args)
    return subprocess.run(cmd, text=True, capture_output=True)

def _base(cfg):
    return archive_cfg(cfg)["webdav_url"].rstrip("/")

def _remote_dir(cfg):
    return archive_cfg(cfg).get("remote_dir", "Disk-Wipe").strip("/")

def _url(cfg, relative):
    parts = [quote(x, safe="") for x in relative.split("/") if x]
    return _base(cfg) + "/" + "/".join(parts)

def test_nextcloud(cfg):
    if not remote_enabled(cfg):
        return False, "Nextcloud non configuré"
    if not shutil.which("curl"):
        return False, "curl absent"
    try:
        r = _curl(cfg, ["--request", "PROPFIND", "--header", "Depth: 0", _base(cfg) + "/"])
        return (r.returncode == 0, (r.stderr or r.stdout or "OK").strip())
    except Exception as e:
        return False, str(e)

def _mkcol(cfg, relative):
    current = ""
    for part in [x for x in relative.split("/") if x]:
        current = f"{current}/{part}".strip("/")
        # 405 signifie généralement "existe déjà". curl --fail le traite en
        # erreur, donc on accepte explicitement ce cas via le code HTTP.
        a = archive_cfg(cfg)
        password = _secret()
        cmd = ["curl", "--silent", "--show-error", "--connect-timeout", "10",
               "--max-time", "60", "--user", f"{a['username']}:{password}",
               "--request", "MKCOL", "--output", "/dev/null",
               "--write-out", "%{http_code}", _url(cfg, current)]
        r = subprocess.run(cmd, text=True, capture_output=True)
        code = (r.stdout or "").strip()
        if r.returncode != 0 or code not in ("201", "405"):
            raise RuntimeError(f"MKCOL Nextcloud {current}: HTTP {code or '?'} {r.stderr.strip()}")

def publish_operation(root, cfg):
    """Publie un dossier d'opération.

    Retourne (destination_affichable, remote_ok).
    Si Nextcloud échoue, le dossier est déplacé dans en_attente/.
    """
    root = Path(root)
    if not root.is_dir():
        raise RuntimeError(f"Dossier d'archive introuvable : {root}")

    if remote_enabled(cfg):
        if not shutil.which("curl"):
            error = "curl absent"
        else:
            try:
                remote_parent = _remote_dir(cfg)
                remote_rel = f"{remote_parent}/{root.name}".strip("/")
                _mkcol(cfg, remote_rel)
                for f in sorted(root.rglob("*")):
                    if f.is_dir():
                        rel = f.relative_to(root).as_posix()
                        _mkcol(cfg, f"{remote_rel}/{rel}")
                        continue
                    rel = f.relative_to(root).as_posix()
                    target = _url(cfg, f"{remote_rel}/{rel}")
                    r = _curl(cfg, ["--upload-file", str(f), target])
                    if r.returncode != 0:
                        raise RuntimeError(f"PUT {rel}: {(r.stderr or r.stdout).strip()}")
                    # Vérification indépendante de présence distante.
                    h = _curl(cfg, ["--head", target])
                    if h.returncode != 0:
                        raise RuntimeError(f"HEAD {rel}: {(h.stderr or h.stdout).strip()}")
                shutil.rmtree(root)
                return f"NEXTCLOUD:{remote_rel}", True
            except Exception as e:
                error = str(e)
    else:
        error = "Nextcloud désactivé/non configuré"

    PENDING_DIR.mkdir(parents=True, exist_ok=True)
    dest = PENDING_DIR / root.name
    i = 2
    while dest.exists():
        dest = PENDING_DIR / f"{root.name}_{i}"
        i += 1
    shutil.move(str(root), str(dest))
    (dest / "NEXTCLOUD_EN_ATTENTE.txt").write_text(
        "Publication Nextcloud impossible.\n"
        f"Raison : {error}\n"
        "Les preuves sont conservées localement et doivent être retransmises.\n",
        encoding="utf-8")
    return str(dest), False

def retry_pending(cfg):
    PENDING_DIR.mkdir(parents=True, exist_ok=True)
    results = []
    for root in sorted(p for p in PENDING_DIR.iterdir() if p.is_dir()):
        marker = root / "NEXTCLOUD_EN_ATTENTE.txt"
        try:
            destination, ok = publish_operation(root, cfg)
            results.append((root.name, ok, destination))
        except Exception as e:
            results.append((root.name, False, str(e)))
    return results
