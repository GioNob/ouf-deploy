"""C02–C06. Same bytes and identities on both sides of the public route."""
import hashlib
import json
import unittest
from unittest.mock import Mock

from tools.site_profile import public_objects as objects


class Objects(unittest.TestCase):
    def setUp(self):
        self.base = "https://p.invalid/opendata"
        self.key = "00000000-0000-4000-8000-000000000010"
        self.url = self.base+"/gruppo-a/oggetti/"+self.key
        self.dataset = self.base+"/gruppo-b"
        self.header = ["id", "object_url", "etichetta"]
        self.row = [self.key, self.url, "Alfa"]
        self.raw = (",".join(self.header)+"\r\n"+",".join(self.row)+"\r\n").encode()
        self.body = dict(id=self.key, url=self.url, dataset=self.dataset,
                         fields=[dict(header="etichetta", value="Alfa")],
                         links=[dict(relation="https://v.invalid/r", url=self.base+"/gruppo-c/oggetti/"+self.key[:-1]+"1")])
        self.client = Mock()

    def response(self, raw, code=200):
        return Mock(status_code=code, content=raw, headers={"Content-Type":"application/json; charset=utf-8",
                    "Cache-Control":"no-store", "Access-Control-Allow-Origin":"*", "X-Content-Type-Options":"nosniff"})

    def test_bytes_and_anonymous_read(self):
        self.assertEqual(hashlib.sha256(self.raw).hexdigest(),
                         "079d425012310836cd00a8888436496a8feffe230788552ab97a0637abbdba6c")
        self.client.send.side_effect = [self.response(json.dumps(self.body).encode()), self.response(b"")]
        objects.check(self.client, self.dataset, self.header, self.row)
        self.assertEqual([call.args for call in self.client.send.call_args_list], [(self.url,"GET"),(self.url,"HEAD")])
        self.assertEqual(self.client.http.cookies.clear.call_count, 2)
        self.client.send.side_effect = [self.response(b"Pagina o file non trovato.",404), self.response(b"",404)]
        objects.check(self.client, self.dataset, self.header, self.row, withdrawn=True)

    def test_preview_and_download(self):
        from scripts.a5 import ingresso
        digest = "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
        item = dict(id=self.key, values=self.row[1:], signals=[], valueHash=digest)
        page = dict(contract="ouf.open-data.v1", draftHash=digest, header=self.header, items=[item],
                    partial=False, nextCursor=None)
        state = dict(status="ACTIVE", bundleRef="b", published=dict(url=self.dataset, rows=1, notIncluded=0))
        ingresso.verify_csv(state, page, "b", self.dataset, 1, 0, self.raw, objects=True)
        for change in (dict(contract="ouf.open-data.v0"),dict(draftHash=None),dict(partial=True),dict(extra=1),
                       dict(items=[item]*51),dict(header=self.header+["object_url"]),dict(items=[item,item]),
                       dict(items=[dict(item,valueHash="x")]),dict(items=[dict(item,values=[""])])):
            with self.assertRaises(ValueError):
                objects.preview(self.dataset, page | change)
        with self.assertRaises(ValueError):
            objects.preview(self.dataset, {k:v for k,v in page.items() if k != "nextCursor"})

    def test_reject_before_request(self):
        for url in (self.url+"?", self.url.upper(), self.url+"#x", self.url.replace("https", "http"),
                    self.url.replace("p.invalid", "other.invalid"), self.url[:-1]+"1",
                    *(self.url.replace("gruppo-a", s) for s in ("", "catalogo", "a"*81, "a--b", "a%2fb"))):
            with self.assertRaises(ValueError):
                objects.check(self.client, self.dataset, self.header, [self.key,url,"Alfa"])
        self.client.send.assert_not_called()

    def test_closed_document(self):
        for change in (dict(id=None), dict(id=1), dict(extra=True), dict(fields=[]), dict(dataset=self.url),
                       dict(links=None), dict(links=self.body["links"]*2), dict(links=[dict(relation="",url=self.url)]),
                       dict(links=[dict(relation="urn:t",url=self.url+"?q")]), dict(url=self.url+"x")):
            with self.assertRaises(ValueError):
                objects.document(json.dumps(self.body | change).encode(), self.dataset, self.header, self.row)
        for raw in (b"{}", b" "*((3<<20)+1), json.dumps(self.body).replace("{",'{"id":null,',1).encode()):
            with self.assertRaises(ValueError):
                objects.document(raw, self.dataset, self.header, self.row)

    def test_wait(self):
        for code in (408,425,429,500,503,599):
            self.client.send.return_value = self.response(b"",code)
            with self.assertRaises(TimeoutError):
                objects.check(self.client, self.dataset, self.header, self.row)
        self.client.send.side_effect = ValueError("TLS")
        with self.assertRaises(TimeoutError):
            objects.check(self.client, self.dataset, self.header, self.row)

    def test_refusal_indistinguishable_and_no_cache(self):
        for header in ("ETag", "Last-Modified", "Content-Range"):
            get = self.response(b"Pagina o file non trovato.",404)
            get.headers[header] = "marker"
            self.client.send.side_effect = [get,self.response(b"",404)]
            with self.assertRaises(ValueError):
                objects.check(self.client,self.dataset,self.header,self.row,withdrawn=True)
        self.client.send.side_effect = [self.response(b"Pagina o file non trovato.",404),self.response(b"",404)]
        self.assertIsNotNone(objects.check(self.client,self.dataset,self.header,self.row,withdrawn=True))

    def test_identity_across_versions(self):
        self.assertEqual(objects.changed([self.header,self.row], [self.header,[*self.row[:2],"Beta"]],
                                         "etichetta", "Alfa","Beta"), [*self.row[:2],"Beta"])
        for row in (self.row, [self.key,self.url+"x","Beta"], ["x",self.url,"Beta"]):
            with self.assertRaises(ValueError):
                objects.changed([self.header,self.row], [self.header,row], "etichetta","Alfa","Beta")
