"""Sonde sintetiche in memoria. Nessuna dipendenza dal laboratorio o da Docker."""
import base64
import csv
import gzip
import hashlib
import html
import io
import json
import re
import unicodedata
import urllib.parse
import zipfile
from uuid import UUID, uuid4, uuid5
from xml.sax.saxutils import escape


def marker():
    return "Ouf" + uuid4().hex[:24]


class Fixture:
    """Una chiave mancante o una coppia in conflitto, oltre a una data illeggibile."""
    def __init__(self, fmt, *, single=False, seed=None):
        if fmt not in ("csv", "xlsx"):
            raise ValueError("Formato sconosciuto")
        # Reconstruct probes on resume without recording private cell contents.
        counter = iter(range(1000))
        def probe():
            return marker() if seed is None else "Ouf"+uuid5(UUID(seed),str(next(counter))).hex[:24]

        self.markers = m = {k: probe() for k in sorted(ALL - {"foglio"})}
        # Digits in another format would keep the date column as text, by design.
        m["cella"] = m["cella"].translate(str.maketrans("0123456789", "ghijklmnop"))
        self.name = "prova-" + (uuid4().hex if seed is None else uuid5(UUID(seed),"slug").hex)  # slug pubblico indipendente dal file
        self.filename = m["file"] + "." + fmt
        self.header = ["codice_lotto", "indirizzo", "comune", "data_inizio", "cap", m["intestazione"]]
        self.rows = [[probe(), probe(), city, f"{i+1:02}/03/2025", probe(), probe()]
                     for i, city in enumerate(["001272", "015146", "032006", "058091", "037006", "048017"]*4
                                              + ["001272", "015146"])]
        self.rows[0] = [m["chiave"], m["aperto"], "001272", m["cella"], m["colonna"], m["esclusa"]]
        self.held = 1 if single else 2
        self.rows[-1][:2] = ["" if single else self.rows[-2][0], m["quarantena"]]
        if fmt == "csv":
            stream = io.StringIO(newline="")
            csv.writer(stream).writerows([self.header, *self.rows])
            self.raw = stream.getvalue().encode()
            self.mime = "text/csv"
        else:
            m["foglio"] = probe()
            self.raw = workbook(self.header, self.rows, m["foglio"])
            self.mime = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        self.digest = "sha256:"+hashlib.sha256(self.raw).hexdigest()
        self.hidden = [m["intestazione"], m["cella"], *[r[1] for r in self.rows[-self.held:]],
                       *(r[i] for r in self.rows for i in (0, 4, 5) if r[i])]


def workbook(header, rows, sheet):
    return xlsx([(sheet, [header, *rows])])


def xlsx(tables, formats=()):
    """Testo o coppie (numero, indice di stile). Metadati ZIP riproducibili."""
    main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    package = "http://schemas.openxmlformats.org/package/2006"
    mime = "application/vnd.openxmlformats-officedocument.spreadsheetml"

    def links(kind, targets):
        refs = "".join(f'<Relationship Id="rId{i}" Type="{rel}/{kind}" Target="{target}"/>'
                       for i,target in enumerate(targets,1))
        return f'<Relationships xmlns="{package}/relationships">{refs}</Relationships>'

    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        def put(name, text):
            z.writestr(zipfile.ZipInfo(name), text)
        files = [f"worksheets/sheet{i+1}.xml" for i in range(len(tables))]
        overrides = "".join(f'<Override PartName="/xl/{name}" ContentType="{mime}.worksheet+xml"/>'
                            for name in files)
        relations = links("worksheet", files)
        if formats:
            overrides += f'<Override PartName="/xl/styles.xml" ContentType="{mime}.styles+xml"/>'
            relations = relations.replace("</Relationships>",
                f'<Relationship Id="rIdStyles" Type="{rel}/styles" Target="styles.xml"/></Relationships>')
            masks = "".join(f'<numFmt numFmtId="{i}" formatCode="{html.escape(mask)}"/>'
                            for i, mask in enumerate(formats,164))
            styles = "".join(f'<xf numFmtId="{i}" fontId="0" fillId="0" borderId="0" applyNumberFormat="1"/>'
                             for i in (0,*range(164,164+len(formats))))
            put("xl/styles.xml", f'<styleSheet xmlns="{main}"><numFmts count="{len(formats)}">{masks}</numFmts>'
                '<fonts count="1"><font/></fonts><fills count="1"><fill><patternFill patternType="none"/></fill></fills>'
                '<borders count="1"><border/></borders>'
                '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
                f'<cellXfs count="{len(formats)+1}">{styles}</cellXfs>'
                '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>')
        put("[Content_Types].xml", f'<Types xmlns="{package}/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            f'<Override PartName="/xl/workbook.xml" ContentType="{mime}.sheet.main+xml"/>{overrides}</Types>')
        put("_rels/.rels", links("officeDocument", ["xl/workbook.xml"]))
        put("xl/_rels/workbook.xml.rels", relations)
        sheets = "".join(f'<sheet name="{html.escape(name)}" sheetId="{i}" r:id="rId{i}"/>'
                         for i,(name,_) in enumerate(tables,1))
        put("xl/workbook.xml", f'<workbook xmlns="{main}" xmlns:r="{rel}"><sheets>{sheets}</sheets></workbook>')
        for file, (_, rows) in zip(files, tables, strict=True):
            lines = []
            for n, row in enumerate(rows, 1):
                cells = "".join(f'<c r="{chr(65+i)}{n}" t="n" s="{s[1]}"><v>{s[0]}</v></c>'
                                if isinstance(s,tuple) else
                                f'<c r="{chr(65+i)}{n}" t="inlineStr"><is><t>{escape(s)}</t></is></c>'
                                for i, s in enumerate(row))
                lines.append(f'<row r="{n}">{cells}</row>')
            put("xl/"+file, f'<worksheet xmlns="{main}"><sheetData>' + "".join(lines) + "</sheetData></worksheet>")
    return data.getvalue()


ESCAPE = re.compile(r'\\(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|x([0-9a-fA-F]{2})|u\{([0-9a-fA-F]{1,6})\}|["\\/bfnrt])')


def decoded(raw):
    """Mantiene anche il testo originale, inclusi i caratteri percentuali letterali."""
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", "replace")
    if not isinstance(raw, str):
        raise ValueError("Lettura incompleta")
    for _ in range(5):
        yield unicodedata.normalize("NFC", raw)
        if not any(ch in raw for ch in ("\\", "%", "&")):
            break
        text = html.unescape(urllib.parse.unquote(raw)) if "%" in raw or "&" in raw else raw
        if "\\" in text:
            def replace(match):
                if len(match[0]) == 2:
                    return json.loads('"'+match[0]+'"')
                n = int(next(g for g in match.groups() if g), 16)
                return chr(n) if n <= 0x10ffff else match[0]
            text = ESCAPE.sub(replace, text)
            if re.search("[\ud800-\udbff][\udc00-\udfff]", text):
                text = text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")
        if text == raw:
            break
        raw = text


def variants(value):
    """Anche base64 di un'intera riga, con i tre possibili allineamenti."""
    for s in {value, value.upper(), value.lower(), unicodedata.normalize("NFD", value)}:
        data = s.encode()
        digest = hashlib.sha256(data).digest()
        yield digest.hex()
        yield data.hex()  # bytea PostgreSQL
        for encode in (base64.b64encode, base64.urlsafe_b64encode):
            yield encode(digest).decode().rstrip("=")
            for offset in range(3):
                code = encode(b" " * offset + data).decode()
                # Discard only the two boundary sextets which may share bits
                # with neighbouring bytes outside the marker.
                yield code[(offset*8+5)//6:(len(data)+offset)*8//6]


class Finder:
    def __init__(self, markers, fmt=None):
        self.plain = {}
        self.encoded = {}
        for kind, value in markers.items():
            if len(value) < 12 or value.casefold() in self.plain:
                raise ValueError("Sentinella corta o ripetuta")
            self.plain[value.casefold()] = kind
            for form in variants(value):
                self.encoded[form.casefold()] = kind
            if kind == "file" and fmt:
                for form in variants(value+"."+fmt):
                    self.encoded[form.casefold()] = kind
        if not self.plain:
            raise ValueError("Mancano le sentinelle")

    def find(self, data, depth=0):
        found = set()
        if isinstance(data, bytes) and data.startswith((b"PK\x03\x04", b"\x1f\x8b")):
            if depth >= 2:
                raise ValueError("Archivio annidato")
            limit = 16 << 20
            if data.startswith(b"PK"):
                with zipfile.ZipFile(io.BytesIO(data)) as archive:
                    members = archive.infolist()
                    if len(members) > 256 or sum(m.file_size for m in members) > limit:
                        raise ValueError("Archivio incompleto")
                    for member in members:
                        found.update(self.find(member.filename, depth+1))
                        found.update(self.find(archive.read(member), depth+1))
            else:
                with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
                    raw = stream.read(limit+1)
                if len(raw) > limit:
                    raise ValueError("Oggetto incompleto")
                found.update(self.find(raw, depth+1))
        for text in decoded(data):
            folded = text.casefold()
            found.update(k for s, k in self.plain.items() if s in folded)
            if "\n" in folded or "\r" in folded:
                folded = folded.replace("\r", "").replace("\n", "")
            found.update(k for s, k in self.encoded.items() if s in folded)
        return found

    def literal(self, data):
        text = data.decode("utf-8-sig") if isinstance(data, bytes) else data
        return {k for s, k in self.plain.items() if s in text.casefold()}


# D-152, D-197, D-202, D-240. Solo i nomi fanno parte dello schema MCP.
# L'originale privato e le due viste di lavoro del titolare servono a scegliere
# il file e a classificarlo. La proiezione THS dei dati è invece già filtrata:
# il titolare vi riconosce il proprio file dal nome, ma trova solo valori aperti.
NAMES = {"intestazione", "foglio", "file"}
ALL = NAMES | {"colonna", "cella", "quarantena", "aperto", "chiave", "esclusa"}
ALLOW = {
    "originale_riservato": ALL,
    "ths_selettore": ALL,
    "ths_scheda": ALL,
    "ths_valori": ALL,
    "mcp": NAMES,
    "errore_mcp": set(),
    "intestazioni_http": set(),
    "lettori": set(),
    "ths_dati": {"file"},
    "ths_righe": {"aperto", "file"},
    "anteprima": {"aperto"},
    "log": set(), "etichette": set(), "metriche": set(), "tabelle": set(),
    "deposito": set(), "http": set(), "percorso": set(),
    **{"tabelle_"+name: set() for name in ("semantic", "onboarding", "udp", "ingestion", "mcp", "iam")},
}
STAGES = ("caricamento", "domande", "errore", "conferma", "pubblicazione",
          "ripresa", "opendata", "lettori", "ritiro")
SURFACES = {"mcp", "http", "log", "etichette", "metriche", "tabelle", "deposito"}


class Audit:
    """Un risultato negativo o incompleto resta tale per tutta la corsa."""
    def __init__(self, fmt, markers, *, restricted=False):
        self.restricted = restricted
        if fmt not in ("csv", "xlsx") or not set(markers) <= ALL:
            raise ValueError("Tipi sconosciuti")
        self.fmt = fmt
        self.finder = Finder(markers, fmt)
        self.stage = STAGES[0]
        self.issues = set()
        self.seen = set()
        self.positive = set()

    def issue(self, where, kind="lettura", result="NON VERIFICABILE"):
        if where not in ALLOW or kind not in ALL | {"lettura", "stato"} or self.stage not in STAGES:
            raise ValueError("Posizione sconosciuta")
        if result not in ("NON VERIFICABILE", "FUGA", "ASSENTE", "INATTESO"):
            raise ValueError("Esito sconosciuto")
        self.issues.add((self.fmt, self.stage, where, kind, result))

    def inspect(self, where, data, *, require=(), public=False, error=False):
        allowed = ALLOW[where]
        if public and where in ("http", "deposito") and self.stage in ("opendata", "lettori"):
            allowed = {"aperto"}
        if self.restricted and where not in ("originale_riservato","ths_valori"):
            allowed = set()
        if error:
            allowed = set()
        try:
            if not data:
                raise ValueError
            for kind in self.finder.find(data) - allowed:
                self.issue(where, kind, "FUGA")
            if require:
                actual = self.finder.literal(data)
                self.positive.update((self.stage, where, k) for k in set(require) & actual)
                for kind in set(require) - actual:
                    self.issue(where, kind, "ASSENTE")
            self.seen.add((self.stage, where))
        except Exception:
            self.issue(where)

    def read(self, where, reader, **kwargs):
        try:
            self.inspect(where, reader(), **kwargs)
        except Exception:
            self.issue(where)

    def finish(self):
        current = self.stage
        self.stage = "caricamento"
        expected = ALL if self.fmt == "xlsx" else ALL - {"foglio"}
        if self.restricted:
            expected = ALL - NAMES
        for absent in expected - set(self.finder.plain.values()):
            self.issue("originale_riservato", absent, "ASSENTE")
        for stage in STAGES:
            self.stage = stage
            for where in ({"mcp","http","log","etichette"} if self.restricted else SURFACES):
                if (self.stage, where) not in self.seen:
                    self.issue(where)
        positives = (("caricamento", "ths_selettore", "intestazione"),
                     ("ripresa", "ths_righe", "aperto"),
                     ("opendata", "anteprima", "aperto"),
                     ("opendata", "http", "aperto"),
                     ("lettori", "http", "aperto"))
        if self.restricted:
            positives = [("domande","ths_valori",kind) for kind in sorted(expected)]
        for stage, where, kind in positives:
            self.stage = stage
            if (self.stage, where, kind) not in self.positive:
                self.issue(where, kind, "ASSENTE")
        if ("lettori", "lettori") not in self.seen:
            self.stage = "lettori"
            self.issue("lettori")
        self.stage = current
        return sorted(self.issues)
