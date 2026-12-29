"""Inventario offline delle annotazioni Spring MVC nel JAR già verificato.

Legge solo il constant pool e le annotazioni runtime della classe e dei metodi.
Una stringa in un filtro, in un log o nel corpo del metodo non prova una rotta.
"""
from io import BytesIO
from zipfile import ZipFile
from tools.row_model_profiles import require
from .evidence import PROFILES
from .first_features import check_reference_condition

MVC = "Lorg/springframework/web/bind/annotation/"


def annotations(raw):
    stream = BytesIO(raw)

    def number(n=2):
        data = stream.read(n)
        require(len(data) == n, "Classe troncata")
        return int.from_bytes(data, "big")

    def index():
        return pool[number()]

    def value():
        tag = chr(number(1))
        if tag == "[":
            return [value() for _ in range(number())]
        if tag == "@":
            return annotation()
        if tag == "e":
            number()
            return index()
        if tag in "sc":
            return index()
        require(tag in "BCDFIJSZ", "Annotazione JVM non supportata")
        number()

    def annotation():
        kind = index()
        return kind, {index(): value() for _ in range(number())}

    def attributes():
        result = {}
        for _ in range(number()):
            name, size = index(), number(4)
            end = stream.tell()+size
            if name == "RuntimeVisibleAnnotations":
                result.update(annotation() for _ in range(number()))
                require(stream.tell() == end, "Annotazioni JVM discordanti")
            stream.seek(end)
        return result

    require(number(4) == 0xcafebabe, "Classe JVM non valida")
    number(4)
    pool = {}
    widths = {3:4, 4:4, 5:8, 6:8, 7:2, 8:2, 9:4, 10:4, 11:4, 12:4, 15:3, 16:2, 17:4, 18:4, 19:2, 20:2}
    count = number()
    n = 1
    while n < count:
        tag = number(1)
        if tag == 1:
            pool[n] = stream.read(number()).decode("utf-8", "replace")
        else:
            stream.seek(widths[tag], 1)
        n += 2 if tag in (5, 6) else 1
    number(6)
    stream.seek(2*number(), 1)
    for _ in range(number()):
        number(6)
        attributes()
    methods = []
    for _ in range(number()):
        number(6)
        methods.append(attributes())
    return attributes(), methods


def paths(mapping):
    return mapping.get("value", mapping.get("path", [""]))


def inventory(module, content, mains):
    found = set()
    reader = next((p for p in PROFILES.values() if p.module == module), None)
    root = "BOOT-INF/classes/"
    with ZipFile(BytesIO(content)) as jar:
        if reader:
            entries = [s for s in jar.namelist() if s.startswith(root) and s.endswith("/"+reader.main+".class")]
            require(len(entries) == 1, "Distinta incompleta: "+reader.main)
            name, = entries
            require("org/springframework/boot/loader/launch/PropertiesLauncher.class" in jar.namelist()
                    and b"AcquisitionEvidenceApi;" in jar.read(name), "Avvio lettore "+module)
            if module == "udp":
                feeds = [s for s in jar.namelist()
                         if s.startswith(root) and s.endswith("/LotReferenceFeed.class")]
                require(len(feeds) == 1, "Distinta UDP: LotReferenceFeed assente o ambiguo")
                condition, _ = annotations(jar.read(feeds[0]))
                check_reference_condition(condition)
            if module == "ingestion":
                lots = [s for s in jar.namelist()
                        if s.startswith(root) and s.endswith("/AcquisitionLotEvidence.class")]
                require(len(lots) == 1 and jar.read(lots[0]).startswith(bytes.fromhex("cafebabe")),
                        "Distinta incompleta: AcquisitionLotEvidence")
            mains[module] = name[len(root):-6].replace("/", ".")
        for name in jar.namelist():
            if not name.startswith(root) or not name.endswith(".class"):
                continue
            raw = jar.read(name)
            if b"PostMapping;" not in raw and b"GetMapping;" not in raw:
                continue
            cls, methods = annotations(raw)
            if MVC+"RestController;" not in cls and "Lorg/springframework/stereotype/Controller;" not in cls:
                continue
            service = reader.role if reader and name.endswith("/AcquisitionEvidenceApi.class") else module
            for method in methods:
                for verb in ("Post", "Get"):
                    spec = method.get(MVC+verb+"Mapping;")
                    if spec is not None:
                        for base in paths(cls.get(MVC+"RequestMapping;", {})):
                            for suffix in paths(spec):
                                path = (base.rstrip("/")+"/"+suffix.lstrip("/")).rstrip("/")
                                found.add((service, verb.upper(), path))
    return found
