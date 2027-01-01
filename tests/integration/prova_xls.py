"""Piccolo XLS BIFF8 riproducibile, testo ASCII e numeri formattati, senza formule o macro."""
from struct import pack


def xls(tables, formats=()):
    def record(code, body=b""):
        if len(body) > 8224:
            raise ValueError("Record BIFF troppo grande")
        return pack("<HH", code, len(body)) + body

    def bof(kind):
        return record(0x809, pack("<4H2I", 0x600, kind, 0x0DBB, 1997, 0x41, 6))

    eof = record(0x0A)
    strings = {}
    sheets = []
    count = 0
    for _, rows in tables:
        dimensions = pack("<IIHHH", 0, len(rows), 0, max(map(len, rows)), 0)
        cells = bytearray()
        for r, row in enumerate(rows):
            for c, value in enumerate(row):
                if isinstance(value, tuple):
                    number, style = value
                    cells.extend(record(0x203, pack("<HHHd", r, c, style, number)))
                    continue
                index = strings.setdefault(value, len(strings))
                cells.extend(record(0xFD, pack("<HHHI", r, c, 0, index)))
                count += 1
        sheets.append(bof(0x10) + record(0x200, dimensions) + cells + record(0x23E, bytes(18)) + eof)

    # BOUNDSHEET offsets are absolute within the Workbook stream.
    def bounds(offset):
        result = bytearray()
        for (name, _), sheet in zip(tables, sheets, strict=True):
            result.extend(record(0x85, pack("<IHBB", offset, 0, len(name), 0) + name.encode("ascii")))
            offset += len(sheet)
        return result

    # The shared strings go on in CONTINUE records, always between two strings.
    parts = [pack("<II", count, len(strings))]
    for s in strings:
        text = pack("<HB", len(s), 0) + s.encode("ascii")
        if len(parts[-1]) + len(text) > 8224:
            parts.append(b"")
        parts[-1] += text
    tail = b"".join(record(0x3C if i else 0xFC, part) for i, part in enumerate(parts)) + eof
    start = bof(5) + record(0x42, pack("<H", 1200))
    for code, mask in enumerate(formats, 164):
        start += record(0x41E, pack("<HHB", code, len(mask), 1) + mask.encode("utf-16le"))
    for code in (0, *range(164, 164+len(formats))):
        start += record(0xE0, pack("<HH", 0, code) + bytes(16))
    stream = start + bounds(len(start)+len(bounds(0))+len(tail)) + tail + b"".join(sheets)
    return compound(stream)


def compound(stream):
    # OLE2 version 3. Sector 0 is the directory, 1 the only FAT, 2..n the
    # regular stream. Stay above the mini-stream threshold and within one FAT.
    free, end, fat = 0xffffffff, 0xfffffffe, 0xfffffffd
    size = max(len(stream), 4096)
    n = (size + 511)//512
    if n > 126:
        raise ValueError("Esempio XLS troppo grande")
    header = (bytes.fromhex("d0cf11e0a1b11ae1") + bytes(16)
              + pack("<5H6x9I", 62, 3, 0xfffe, 9, 6, 0, 1, 0, 0, 4096, end, 0, end, 0)
              + pack("<I", 1) + b"\xff"*432)

    def entry(name, kind, child, first, length):
        label = (name+"\0").encode("utf-16-le")
        return pack("<64sHBBIII36xIQ", label, len(label), kind, 1, free, free, child, first, length)

    directory = entry("Root Entry", 5, 1, end, 0) + entry("Workbook", 2, free, 2, size)
    chain = [end, fat, *range(3, n+2), end]
    return (header + directory.ljust(512, b"\0") + pack("<128I", *chain, *([free]*(126-n)))
            + stream.ljust(n*512, b"\0"))
