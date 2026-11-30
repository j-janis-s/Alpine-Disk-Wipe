#!/usr/bin/env python3
"""
common.py - Disk Wipe Station 1.9

Principes de sécurité :
- lsblk sert uniquement à l'inventaire/topologie avec des colonnes minimales
  validées sur Alpine : NAME,TYPE,SIZE.
- /proc/self/mountinfo et /proc/swaps déterminent l'utilisation réelle.
- sysfs remonte une partition/LVM/RAID vers son disque parent.
- smartctl complète l'identité matérielle (modèle/série/WWN).
- En cas de doute, le disque n'est jamais déclaré effaçable.
"""
import json, os, re, socket, subprocess
from pathlib import Path

APP_VERSION = "1.9.9"

CONFIG_DIR = Path("/etc/disk-wipe")
CONFIG_FILE = CONFIG_DIR / "machine.json"

DATA_DIR = Path("/var/lib/disk-wipe")
CERT_DIR = DATA_DIR / "certificats"
INFO_DIR = DATA_DIR / "informations"
LOG_DIR = DATA_DIR / "logs"
FAILED_DIR = DATA_DIR / "echecs"
PENDING_DIR = DATA_DIR / "en_attente"
NEXTCLOUD_SECRET_FILE = CONFIG_DIR / "nextcloud.secret"

RUN_DIR = Path("/run/disk-wipe")
LOCK_DIR = RUN_DIR / "locks"
TMP_DIR = RUN_DIR / "tmp"

def run(cmd):
    return subprocess.run(cmd, text=True, capture_output=True)

def ensure_dirs():
    for p in (CONFIG_DIR, DATA_DIR, CERT_DIR, INFO_DIR, LOG_DIR,
              FAILED_DIR, PENDING_DIR, RUN_DIR, LOCK_DIR, TMP_DIR):
        p.mkdir(parents=True, exist_ok=True)

def require_root():
    if os.geteuid() != 0:
        raise PermissionError("Exécutez ce programme en root.")

def hostname():
    return socket.gethostname()

def machine_id():
    p = Path("/etc/machine-id")
    if not p.exists() or not p.read_text().strip():
        raise RuntimeError("/etc/machine-id est absent ou vide.")
    return p.read_text().strip()

def norm(v):
    return str(v or "").strip()

def size(n):
    v = float(n or 0)
    for u in ("B","KiB","MiB","GiB","TiB","PiB"):
        if v < 1024 or u == "PiB":
            return f"{v:.2f} {u}"
        v /= 1024

def safe(s):
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in str(s)).strip("._") or "INCONNU"

# ---------------------------------------------------------------------------
# Inventaire/topologie : lsblk MINIMAL
# ---------------------------------------------------------------------------

def lsblk_tree():
    """
    N'utilise volontairement que NAME,TYPE,SIZE.
    Ces colonnes ont été validées sur l'Alpine de test.
    """
    r = run(["lsblk", "-J", "-b", "-o", "NAME,TYPE,SIZE"])
    if r.returncode != 0:
        raise RuntimeError("lsblk minimal a échoué : " + (r.stderr or "").strip())
    try:
        return json.loads(r.stdout)["blockdevices"]
    except Exception as e:
        raise RuntimeError("Sortie JSON lsblk invalide.") from e

def physical_disk_nodes():
    return [x for x in lsblk_tree() if x.get("type") == "disk"]

# ---------------------------------------------------------------------------
# Topologie sysfs
# ---------------------------------------------------------------------------

def roots_from_sysfs(block_name, seen=None):
    """
    Remonte sda3 -> sda.
    Gère également les 'slaves' de device-mapper/LVM/RAID.
    """
    seen = seen or set()
    if block_name in seen:
        return set()
    seen.add(block_name)

    p = Path("/sys/class/block") / block_name
    if not p.exists():
        return set()

    slaves = p / "slaves"
    slave_list = list(slaves.iterdir()) if slaves.exists() else []
    if slave_list:
        result = set()
        for slave in slave_list:
            result |= roots_from_sysfs(slave.name, seen)
        return result

    try:
        parts = p.resolve().parts
        i = parts.index("block")
        return {parts[i + 1]}
    except Exception:
        return {block_name}

# ---------------------------------------------------------------------------
# Détection d'utilisation depuis le noyau
# ---------------------------------------------------------------------------

def kernel_usage_reasons():
    """
    Retourne :
        {"sda": {"racine système / via sda3", ...}}
    """
    result = {}

    mountinfo = Path("/proc/self/mountinfo")
    if mountinfo.exists():
        for line in mountinfo.read_text(errors="replace").splitlines():
            fields = line.split()
            if len(fields) < 5:
                continue

            major_minor = fields[2]
            mountpoint = fields[4]
            link = Path("/sys/dev/block") / major_minor
            if not link.exists():
                continue

            try:
                block = link.resolve().name
            except OSError:
                continue

            for root in roots_from_sysfs(block):
                if mountpoint == "/":
                    reason = f"racine système / via {block}"
                elif mountpoint == "/boot" or mountpoint.startswith("/boot/"):
                    reason = f"{mountpoint} via {block}"
                else:
                    reason = f"filesystem monté sur {mountpoint} via {block}"
                result.setdefault(root, set()).add(reason)

    swaps = Path("/proc/swaps")
    if swaps.exists():
        for line in swaps.read_text(errors="replace").splitlines()[1:]:
            fields = line.split()
            if not fields or not fields[0].startswith("/dev/"):
                continue
            try:
                block = Path(fields[0]).resolve().name
            except OSError:
                block = Path(fields[0]).name
            for root in roots_from_sysfs(block):
                result.setdefault(root, set()).add(f"swap actif via {block}")

    return result

# ---------------------------------------------------------------------------
# Identité matérielle
# ---------------------------------------------------------------------------

def read_first(paths):
    for p in paths:
        try:
            v = Path(p).read_text(errors="replace").strip()
            if v:
                return v
        except (OSError, FileNotFoundError):
            pass
    return ""

def smart_identity(device):
    """
    Parse smartctl -i sans exiger SMART.
    QEMU peut fournir Vendor/Product mais aucun numéro de série.
    """
    r = run(["smartctl", "-i", device])
    text = (r.stdout or "") + "\n" + (r.stderr or "")

    values = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        values[k.strip().lower()] = v.strip()

    model = (
        values.get("device model")
        or values.get("model number")
        or values.get("product")
        or ""
    )
    vendor = values.get("vendor", "")
    if vendor and model and not model.upper().startswith(vendor.upper()):
        model = f"{vendor} {model}".strip()

    serial = values.get("serial number", "")
    wwn = (
        values.get("lu wwn device id")
        or values.get("wwn device id")
        or values.get("world wide name")
        or ""
    )
    return model, serial, wwn

def disk_identity(node):
    name = norm(node.get("name"))
    device = "/dev/" + name
    model, serial, wwn = smart_identity(device)

    # Fallback sysfs. L'absence d'un fichier n'est pas une erreur.
    if not model:
        vendor = read_first([f"/sys/class/block/{name}/device/vendor"])
        product = read_first([f"/sys/class/block/{name}/device/model"])
        model = " ".join(x for x in (vendor, product) if x).strip()

    if not serial:
        serial = read_first([
            f"/sys/class/block/{name}/device/serial",
            f"/sys/block/{name}/device/serial",
        ])

    if not wwn:
        wwn = read_first([
            f"/sys/class/block/{name}/wwid",
            f"/sys/block/{name}/wwid",
        ])

    rotational = None
    rota = read_first([f"/sys/class/block/{name}/queue/rotational"])
    if rota in ("0", "1"):
        rotational = (rota == "1")

    return {
        "name": name,
        "path": device,
        "model": model,
        "serial": serial,
        "wwn": wwn,
        "size_bytes": int(node.get("size") or 0),
        "rotational": rotational,
    }

def disks():
    return [disk_identity(x) for x in physical_disk_nodes()]

def key(d):
    if norm(d.get("serial")):
        return "serial:" + norm(d["serial"])
    if norm(d.get("wwn")):
        return "wwn:" + norm(d["wwn"])
    return ""

def same(a, b):
    sa, sb = norm(a.get("serial")), norm(b.get("serial"))
    if sa and sb and sa == sb:
        return True
    wa, wb = norm(a.get("wwn")), norm(b.get("wwn"))
    return bool(wa and wb and wa == wb)

def protected_dynamic_with_reasons():
    usage = kernel_usage_reasons()
    result = []
    for d in disks():
        reasons = sorted(usage.get(d["name"], set()))
        if reasons:
            result.append((d, reasons))
    return result

def protected_dynamic():
    return [d for d, _ in protected_dynamic_with_reasons()]

def read_config():
    return json.loads(CONFIG_FILE.read_text(encoding="utf-8"))

def write_config(data):
    tmp = CONFIG_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n",
                   encoding="utf-8")
    os.replace(tmp, CONFIG_FILE)
