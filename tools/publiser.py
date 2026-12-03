"""Validerer data.json og krypterer den til data.enc.json.

Bruk:  DASH_KEY=<nøkkel> python3 tools/publiser.py /tmp/data.json data.enc.json
data.json skal aldri ligge i repoet (det er offentlig). Bare den krypterte fila committes.
"""
import base64, json, os, re, sys

ICONS = set("""alert-triangle barbell book briefcase cake calendar-event car check cloud cloud-fog cloud-rain
cloud-snow cloud-storm device-gamepad-2 flame gift glass-full heart home info-circle moon moon-stars piano plane
plug rocket run scissors shopping-cart snowflake stethoscope sun tools-kitchen-2 train umbrella umbrella-off users
walk""".split())
CATS = {"jobb", "trening", "mat", "fokus", "annet"}
HHMM = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
STAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$")


def validate(d):
    err = []
    for k in ("version", "generated", "place", "lat", "lon", "alerts", "days"):
        if k not in d:
            err.append(f"mangler toppnivåfelt {k}")
    if "generated" in d and not STAMP.match(str(d["generated"])):
        err.append("generated må være YYYY-MM-DDTHH:MM")
    for a in d.get("alerts", []):
        if a.get("level") not in ("info", "warn", "bad"):
            err.append(f"alert level: {a}")
        if a.get("icon") not in ICONS:
            err.append(f"alert icon: {a.get('icon')}")
        if not a.get("text"):
            err.append("alert uten text")
    if not d.get("days"):
        err.append("days er tom")
    for day in d.get("days", []):
        ds = day.get("date", "?")
        if not DATE.match(str(ds)):
            err.append(f"dato: {ds}")
        if not isinstance(day.get("events"), list):
            err.append(f"{ds}: events mangler")
            continue
        din = day.get("dinner")
        if din is not None and not (isinstance(din, dict) and din.get("name") and din.get("short")):
            err.append(f"{ds}: dinner må ha name og short")
        for e in day["events"]:
            t = e.get("title", "?")
            for k in ("start", "end"):
                if not HHMM.match(str(e.get(k, ""))):
                    err.append(f"{ds} {t}: {k}={e.get(k)}")
            if e.get("cat") not in CATS:
                err.append(f"{ds} {t}: cat={e.get('cat')}")
            if e.get("icon") not in ICONS:
                err.append(f"{ds} {t}: icon={e.get('icon')}")
            if not e.get("short"):
                err.append(f"{ds} {t}: short mangler")
            if e.get("cat") == "trening" and e.get("type") not in ("run", "strength"):
                err.append(f"{ds} {t}: trening uten type run/strength")
    return err


def main():
    src, dst = sys.argv[1], sys.argv[2]
    data = json.load(open(src, encoding="utf-8"))
    problems = validate(data)
    if problems:
        print("FEIL, ingenting kryptert:")
        for p in problems:
            print(" -", p)
        sys.exit(1)
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        os.system(f"{sys.executable} -m pip install -q cryptography --break-system-packages")
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    k = os.environ["DASH_KEY"].strip()
    key = base64.urlsafe_b64decode(k + "=" * (-len(k) % 4))
    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    iv = os.urandom(12)
    ct = AESGCM(key).encrypt(iv, raw, None)
    b = lambda x: base64.urlsafe_b64encode(x).decode().rstrip("=")
    with open(dst, "w") as f:
        json.dump({"v": 1, "iv": b(iv), "ct": b(ct)}, f)
    # kontroll: dekrypter igjen
    back = json.loads(AESGCM(key).decrypt(iv, ct, None))
    assert back == data
    print(f"OK: {len(data['days'])} dager, {sum(len(x['events']) for x in data['days'])} hendelser, "
          f"{len(data['alerts'])} varsler -> {dst}")


if __name__ == "__main__":
    main()
