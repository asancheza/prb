import unittest
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[1] / "docs"


class Document(HTMLParser):
    def __init__(self, path):
        super().__init__(convert_charrefs=True)
        self.ids = set()
        self.links = []
        self.language = None
        self.feed(path.read_text())

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "html":
            self.language = attrs.get("lang")
        if "id" in attrs:
            if attrs["id"] in self.ids:
                raise ValueError(f"Duplicate ID: {attrs['id']}")
            self.ids.add(attrs["id"])
        for key in ["href", "src"]:
            if key in attrs:
                self.links.append((tag, attrs[key]))


class SiteTests(unittest.TestCase):
    def test_english_pages_have_no_broken_local_links_or_external_dependencies(self):
        documents = {path.name: Document(path) for path in ROOT.glob("*.html")}
        self.assertEqual(set(documents), {"index.html", "guide.html"})
        for name, document in documents.items():
            self.assertEqual(document.language, "en")
            for tag, link in document.links:
                with self.subTest(page=name, link=link):
                    target = urlsplit(link)
                    if target.scheme:
                        self.assertEqual(tag, "a", "Assets must remain local for offline use")
                        self.assertEqual(target.scheme, "https")
                        continue
                    path = ROOT / unquote(target.path or name)
                    self.assertTrue(path.is_file())
                    if target.fragment:
                        self.assertIn(target.fragment, documents[path.name].ids)


if __name__ == "__main__":
    unittest.main()
