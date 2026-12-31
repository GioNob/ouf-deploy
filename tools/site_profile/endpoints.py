"""Inventario offline delle annotazioni Spring MVC nel JAR già verificato.

Per LotReferenceFeed verifica anche la guardia nel bytecode del modulo.
Una stringa in un filtro, in un log o nel corpo del metodo non prova una rotta.
"""
from io import BytesIO
from zipfile import ZipFile
from tools.row_model_profiles import require
from .evidence import PROFILES
from . import first_features
from .first_features import check_reference_condition, switches

MVC = "Lorg/springframework/web/bind/annotation/"


REFERENCE_CLASSES = ("ReferenceScheduler", "ReferenceDelivery", "ReferenceReview",
                     "ReferenceDiscovery", "ReferencePreparation", "ReferenceThsApi")


def reference_guard(pool, refs, owner, code):
    """Recognize javac's positive Boolean getProperty conjunct and early return."""
    if not {"<init>", "tick"} <= code.keys():
        return False
    key, = switches("references")

    def symbol(i):
        tag, *parts = refs[i]
        if tag in (7, 8):
            return pool[parts[0]]
        if tag == 12:
            return tuple(pool[n] for n in parts)
        return symbol(parts[0]), *symbol(parts[1])

    def operand(tag, value):
        index, = [i for i, row in refs.items() if row[0] == tag and symbol(i) == value]
        return index.to_bytes(2, "big")

    def ldc(tag, value):
        index = operand(tag, value)
        return b"\x12"+index[1:] if index[0] == 0 else b"\x13"+index

    boolean = "java/lang/Boolean"
    try:
        field = operand(9, (symbol(owner), "enabled", "Z"))
        get = operand(11, ("org/springframework/core/env/Environment", "getProperty",
                           "(Ljava/lang/String;Ljava/lang/Class;Ljava/lang/Object;)Ljava/lang/Object;"))
        box = operand(10, (boolean, "valueOf", "(Z)Ljava/lang/Boolean;"))
        unbox = operand(10, (boolean, "booleanValue", "()Z"))
        args = ldc(8, key)+ldc(7, boolean)
        deferred = ldc(8, "ouf.udp.deferred-visibility.enabled")+ldc(7, boolean)
        # Boolean.valueOf(default), Environment.getProperty, checkcast, booleanValue.
        read = b"\xb8"+box+b"\xb9"+get+b"\x04\x00\xc0"+operand(7, boolean)+b"\xb6"+unbox
    except (KeyError, ValueError):
        return False

    # ifeq false; iconst_1; goto store; false: iconst_0; store: putfield enabled
    store = bytes.fromhex("99000704a7000403b5")+field
    # aload_0; getfield enabled; ifne body; return
    # Environment is argument 3. Both ifeq must jump to the same iconst_0.
    second = b"\x2d"+args+b"\x04"+read
    first = b"\x2a\x2d"+deferred+b"\x03"+read+b"\x99"+(len(second)+10).to_bytes(2, "big")
    return (first+second+store in code["<init>"]
            and code["<init>"].count(b"\xb5"+field) == 1
            and code["tick"].startswith(b"\x2a\xb4"+field+bytes.fromhex("9a0004b1")))


CHANNEL_INTERFACE = "it/comune/trieste/ouf/onboarding/application/QuarantineChannel"


def annotations(raw, *, feed=False, adapters=None, producer=None):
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

    def attributes(method=None):
        result = {}
        for _ in range(number()):
            name, size = index(), number(4)
            end = stream.tell()+size
            if name == "RuntimeVisibleAnnotations":
                result.update(annotation() for _ in range(number()))
                require(stream.tell() == end, "Annotazioni JVM discordanti")
            elif name == "Code" and (producer or feed and method in ("<init>", "tick")):
                number(4)
                size = number(4)
                require(stream.tell()+size <= end and (producer or method not in code), "LotReferenceFeed o produttore: metodo ambiguo")
                code[method] = code.get(method, b"") + stream.read(size)
            stream.seek(end)
        return result

    require(number(4) == 0xcafebabe, "Classe JVM non valida")
    number(4)
    pool, refs, code = {}, {}, {}
    widths = {3:4, 4:4, 5:8, 6:8, 7:2, 8:2, 9:4, 10:4, 11:4, 12:4, 15:3, 16:2, 17:4, 18:4, 19:2, 20:2}
    count = number()
    n = 1
    while n < count:
        tag = number(1)
        if tag == 1:
            pool[n] = stream.read(number()).decode("utf-8", "replace")
        else:
            if ((feed or producer) and tag in (7, 8, 9, 10, 11, 12)) or (adapters is not None and tag == 7):
                refs[n] = (tag, *(number() for _ in range(widths[tag]//2)))
            else:
                stream.seek(widths[tag], 1)
        n += 2 if tag in (5, 6) else 1
    flags = number()
    owner = number()
    number()
    interfaces = [number() for _ in range(number())]
    for _ in range(number()):
        number(6)
        attributes()
    methods = []
    for _ in range(number()):
        number()
        method = number()
        number()
        methods.append(attributes(pool.get(method)))
    cls = attributes()
    if adapters is not None and not flags & 0x0400 and any(pool[refs[i][1]] == CHANNEL_INTERFACE for i in interfaces):
        from .csv_config import CHANNEL
        condition = cls.get("Lorg/springframework/boot/autoconfigure/condition/ConditionalOnProperty;", {})
        require(any("Lorg/springframework/stereotype/"+kind+";" in cls for kind in ("Service", "Component"))
                and condition == {"name": [CHANNEL], "havingValue": "true"},
                "QuarantineChannel: verificare componente e condizione di attivazione")
        adapters.append(pool[refs[owner][1]])
    if producer:
        condition = cls.get("Lorg/springframework/boot/autoconfigure/condition/ConditionalOnProperty;", {})
        expected = {first_features.REFERENCE_PRODUCER, "ouf.onboarding.row-model.enabled",
                    "ouf.onboarding.row-model.v2-enabled"}
        kind = "Component"
        if producer in ("ReferenceReview", "ReferencePreparation", "ReferenceThsApi"):
            kind = {"ReferenceReview":"Service", "ReferenceThsApi":"RestController"}.get(producer, kind)
            expected.add("ouf.authorization.ths.enabled")
        stereotype = MVC if producer == "ReferenceThsApi" else "Lorg/springframework/stereotype/"
        require(producer == "ReferenceDiscovery" or (stereotype+kind+";" in cls and condition.get("havingValue") == "true"
                and set(condition.get("name", [])) == expected), "Riferimenti: produttore senza condizione conforme")
        # Require the actual invokevirtual instruction, not a string or an unused class.
        calls = set()
        by_method = {name:set() for name in code}
        for i, row in refs.items():
            if row[0] != 10:
                continue
            target = pool[refs[row[1]][1]].rsplit("/", 1)[-1], pool[refs[row[2]][1]]
            for name, body in code.items():
                if any(bytes([op])+i.to_bytes(2, "big") in body for op in (0xb6, 0xb7, 0xb8)):
                    calls.add(target)
                    by_method[name].add(target)

        def invokes(method, *targets):
            # What the entry point reaches, not where its body keeps it: a private helper is still the producer.
            seen, found, queue = set(), set(), [method]
            while queue:
                name = queue.pop()
                if name not in seen:
                    seen.add(name)
                    found |= by_method.get(name, set())
                    queue += [m for owner, m in by_method.get(name, ()) if owner == producer]
            return set(targets) <= found

        def literal(method, value):
            return any(row[0] == 8 and pool[row[1]] == value and (
                (i < 256 and bytes([0x12,i]) in code.get(method,b""))
                or b"\x13"+i.to_bytes(2,"big") in code.get(method,b"")) for i,row in refs.items())

        if producer == "ReferenceScheduler":
            require({("ReferenceDelivery","drain"), ("ReferenceScheduler","index"),
                     ("ReferenceDiscovery","register")} <= calls and "tick" in code
                    and any("Lorg/springframework/scheduling/annotation/Scheduled;" in m for m in methods),
                    "Riferimenti: produttore senza esecuzione periodica")
        elif producer == "ReferenceReview":
            require(invokes("list", ("ReferenceDiscovery","find"), ("ReferenceOptions","offer"),
                            ("ReferenceOptions","page"))
                    and invokes("prepare", ("ReferencePreparation","prepare"))
                    and invokes("decide", ("ReferencePreparation","publish"))
                    and "preview" in code and ("ReferenceDiscovery","recheck") in calls
                    and any("insert into ouf_onboarding.csv_reference_delivery(" in text for text in pool.values()),
                    "Riferimenti: produttore senza anteprima o registrazione della regola")
        elif producer == "ReferenceDiscovery":
            require(literal("query","ReferenceKeysV1") and literal("candidates","ReferenceCandidatesV1")
                    and invokes("find", *((producer, op) for op in ("query","pages","match","verify")),
                                ("ReferenceOptions","validateOption"))
                    and invokes("verify", (producer,"query"), (producer,"pages"))
                    and invokes("candidates", (producer,"pages"))
                    and literal("pages","REFERENCE_PREVIEW") and literal("pages","REFERENCE_DEFINITION")
                    and invokes("pages", ("RowControlGateway","reference"))
                    and (producer, "candidates") in calls and ("CsvHumanDelegation","reference") in calls,
                    "Riferimenti: mancano ricerca, prova HUMAN o verifica delle chiavi UDP")
        elif producer == "ReferenceThsApi":
            require(all(invokes(op, ("ReferenceReview",op)) for op in ("list","prepare","preview","decide")),
                    "Riferimenti: pagina scollegata dal produttore")
        elif producer == "ReferencePreparation":
            require({"prepare","publish"} <= code.keys(), "Riferimenti: pubblicazione assente")
        else:
            require("drain" in code and {("RowControlGateway","reference"), ("CsvHumanDelegation","reference")} <= calls,
                    "Riferimenti: produttore senza consegna firmata")
    if feed:
        check_reference_condition(cls, reference_guard(pool, refs, owner, code))
    return cls, methods


def paths(mapping):
    return mapping.get("value", mapping.get("path", [""]))


def inventory(module, content, mains, *, quarantine=False, live=False):
    adapters = []
    found = set()
    reader = next((p for p in PROFILES.values() if p.module == module), None)
    root = "BOOT-INF/classes/"
    with ZipFile(BytesIO(content)) as jar:
        if module == "onboarding" and live:
            files = [s for s in jar.namelist() if s.startswith(root) and s.endswith("/MeaningMetadata.class")]
            require(len(files) == 1, "liveCatalog richiede MeaningMetadata in Onboarding")
            cls, _ = annotations(jar.read(files[0]))
            condition = cls.get("Lorg/springframework/boot/autoconfigure/condition/ConditionalOnProperty;", {})
            require("Lorg/springframework/stereotype/Service;" in cls and condition.get("havingValue") == "true"
                    and set(condition.get("name", [])) == {first_features.MEANING_METADATA,
                        "ouf.onboarding.row-model.enabled", "ouf.onboarding.row-model.v2-enabled"},
                    "liveCatalog richiede il produttore di metadati di Onboarding")
        if module == "onboarding" and first_features.enabled("references"):
            for component in REFERENCE_CLASSES:
                files = [s for s in jar.namelist() if s.startswith(root) and s.endswith("/"+component+".class")]
                require(len(files) == 1, "Riferimenti: produttore assente o ambiguo "+component)
                annotations(jar.read(files[0]), producer=component)
        if reader:
            entries = [s for s in jar.namelist() if s.startswith(root) and s.endswith("/"+reader.main+".class")]
            require(len(entries) == 1, "Distinta incompleta: "+reader.main)
            name, = entries
            require("org/springframework/boot/loader/launch/PropertiesLauncher.class" in jar.namelist()
                    and b"AcquisitionEvidenceApi;" in jar.read(name), "Avvio lettore "+module)
            if module == "udp":
                snapshots = [s for s in jar.namelist() if s.startswith(root) and s.endswith("/ServingSnapshot.class")]
                require(len(snapshots) == 1 and b"ServingSnapshot;" in jar.read(name),
                        "Avvio lettore UDP: ServingSnapshot")
                feeds = [s for s in jar.namelist()
                         if s.startswith(root) and s.endswith("/LotReferenceFeed.class")]
                require(len(feeds) == 1, "Distinta UDP: LotReferenceFeed assente o ambiguo")
                annotations(jar.read(feeds[0]), feed=True)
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
            if quarantine and CHANNEL_INTERFACE.encode() in raw:
                annotations(raw, adapters=adapters)
            if b"PostMapping;" not in raw and b"GetMapping;" not in raw and not name.endswith("/OpenDataPublic.class"):
                continue
            cls, methods = annotations(raw)
            if MVC+"RestController;" not in cls and "Lorg/springframework/stereotype/Controller;" not in cls:
                continue
            service = reader.role if reader and name.endswith("/AcquisitionEvidenceApi.class") else module
            for method in methods:
                if module == "udp" and name.endswith("/OpenDataPublic.class") and MVC+"RequestMapping;" in method:
                    for base in paths(cls.get(MVC+"RequestMapping;", {})):
                        for suffix in paths(method[MVC+"RequestMapping;"]):
                            found.add((module, "REQUEST", base.rstrip("/")+"/"+suffix.lstrip("/")))
                for verb in ("Post", "Get"):
                    spec = method.get(MVC+verb+"Mapping;")
                    if spec is not None:
                        for base in paths(cls.get(MVC+"RequestMapping;", {})):
                            for suffix in paths(spec):
                                path = (base.rstrip("/")+"/"+suffix.lstrip("/")).rstrip("/")
                                found.add((service, verb.upper(), path))
    if quarantine:
        require(len(adapters) == 1 and adapters[0].startswith("it/comune/trieste/ouf/onboarding/"),
                "QuarantineChannel: adattatore Onboarding assente o ambiguo")
    return found
