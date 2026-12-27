"""Administrative settings. No paths, commands or credentials in the wire format."""
from datetime import datetime
import http.client
import json
from pathlib import Path
import ssl

FIELDS = json.loads(Path(__file__).with_suffix(".schema.json").read_bytes())["$defs"]["values"]["properties"]
DEFAULTS = {k: v["default"] for k, v in FIELDS.items()}


def download(host, ca, token, address=None):
    # Connect to the generation IP from the host, retaining the DNS name for SNI and verification.
    conn = http.client.HTTPSConnection(host, context=ssl.create_default_context(cafile=ca), timeout=5)
    if address:
        connect = conn._create_connection
        conn._create_connection = lambda dest, *args: connect((address, dest[1]), *args)
    try:
        conn.request("GET", "/internal/certificate-settings/v1", headers={"Authorization": "Bearer " + token()})
        response = conn.getresponse()
        if response.status != 200:
            raise OSError("Impostazioni indisponibili")
        data = response.read(65537)
        if len(data) > 65536:
            raise OSError("Impostazioni indisponibili")
        return json.loads(data)
    finally:
        conn.close()


def check(ok, field):
    if not ok:
        raise ValueError("Impostazione fuori limite o incoerente: " + field)


def options(overrides):
    check(isinstance(overrides, dict) and overrides.keys() <= FIELDS.keys(), "campi")
    for k, v in overrides.items():
        field = FIELDS[k]
        values = [v]
        if field["type"] == "array":
            check(isinstance(v, list) and field["minItems"] <= len(v) <= field["maxItems"], k)
            values, field = v, field["items"]
        check(all(type(n) is int and field["minimum"] <= n <= field["maximum"] for n in values)
              and sorted(set(values)) == values, k)
    return overrides


def resolve(rows, obj):
    common, specific = {}, {}
    if obj is not None:
        check(isinstance(obj, dict) and set(obj) == {"schema", "author", "date", "defaults", "rows"}
              and obj["schema"] == "ouf.certificate-settings.v1", "versione")
        check(isinstance(obj["author"], str) and 0 < len(obj["author"].strip()) <= 128, "autore")
        check(isinstance(obj["date"], str) and datetime.fromisoformat(obj["date"].replace("Z", "+00:00")).tzinfo,
              "data con fuso orario")
        common, specific = options(obj["defaults"]), obj["rows"]
        check(isinstance(specific, dict) and specific.keys() <= rows.keys(), "riga sconosciuta")
    result = {}
    for key, row in rows.items():
        local = options(specific.get(key, {}))
        values = DEFAULTS | common | local
        if row["adapter"] == "watch" or key == "storage-ca":
            check(not {"days", "advance"}.intersection(local), key+" durata fissata dal custode")
            values.update(days=row["days"], advance=row["advance"])
        elif row["adapter"] == "storage":
            for k in ("days", "advance"):
                values[k] = local.get(k, common.get(k, row[k]))
            check(14 <= values["days"] <= 90 and values["days"] < rows["storage-ca"]["advance"], "durata rispetto alla CA deposito")
        if values["days"]:
            check(7 <= values["advance"] < values["days"], key+" anticipo inferiore alla durata e almeno 7 giorni")
        check(values["frequencyMinutes"] % 15 == 0, "frequenza multipla di 15 minuti")
        check(values["alerts"][-1] >= 7, "avvisi almeno 7 giorni prima")
        result[key] = values
    for first, second in (("r3-provider", "r3-southbound"), ("storage", "storage-ca")):
        if first in result:
            for field in ("hourUTC", "frequencyMinutes", "windowStartUTC", "windowHours", "retryMinutes",
                          *(("days", "advance") if first.startswith("r3") else ())):
                check(result[first][field] == result[second][field], first+" e "+second+" condividono "+field)
    return result


def read(rows, path, previous, fetch=None, publish=None):
    if previous is not None:
        # A retired role no longer participates in validation or scheduling.
        previous = previous | {"rows": {k: v for k, v in previous["rows"].items() if k in rows}}
    fallback = resolve(rows, previous)
    try:
        if fetch:
            obj = fetch()
        else:
            if path.is_symlink() or path.stat().st_size > 65536:
                raise ValueError("File impostazioni non valido")
            obj = json.loads(path.read_bytes())
        check(obj is not None, "file vuoto")
        current = resolve(rows, obj)
        if previous is not None and previous != obj:
            check(datetime.fromisoformat(obj["date"].replace("Z", "+00:00")) >
                  datetime.fromisoformat(previous["date"].replace("Z", "+00:00")), "data non successiva")
        if publish:
            publish(obj)
        return current, obj
    except FileNotFoundError:
        pass
    except (ValueError, TypeError, OSError, http.client.HTTPException, RecursionError, OverflowError) as exc:
        print(str(exc) if not fetch and type(exc) is ValueError else "Impostazioni indisponibili o non valide", flush=True)
    return fallback, previous


def slot(now, cfg):
    return (int(now)//60 - cfg["hourUTC"]*60) // cfg["frequencyMinutes"]


def allowed(now, cfg):
    return (int(now)//3600 - cfg["windowStartUTC"]) % 24 < cfg["windowHours"]
