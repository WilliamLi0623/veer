#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""k612.py against a file:// mirror."""

import gzip
import hashlib
import http.client
import json
import pathlib
import sys
import tempfile
import unittest
import unittest.mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import k612  # noqa: E402


def stanza(version: str, data: bytes, flavour: str = "") -> str:
    name = f"linux-image-{version}+deb13{flavour}-amd64"
    return (f"Package: {name}\nVersion: {version}-1\nFilename: pool/{name}.deb\n"
            f"SHA256: {hashlib.sha256(data).hexdigest()}\n")


class K612(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        self.mirror, self.cache, self.pick = root / "mirror", root / "cache", root / "pick.json"
        self.addCleanup(setattr, k612, "BASE", k612.BASE)
        k612.BASE = self.mirror.as_uri() + "/"

    def publish(self, *versions: str) -> None:
        pool, index = self.mirror / "pool", self.mirror / k612.INDEX
        pool.mkdir(parents=True, exist_ok=True)
        index.parent.mkdir(parents=True, exist_ok=True)
        stanzas = [stanza("6.12.99", b"cloud", "-cloud")]
        for v in versions:
            (pool / f"linux-image-{v}+deb13-amd64.deb").write_bytes(v.encode())
            stanzas.append(stanza(v, v.encode()))
        index.write_bytes(gzip.compress("\n".join(stanzas).encode()))

    def run_once(self):
        k612.resolve(self.pick)
        deb, current = k612.fetch(self.pick, self.cache)
        return deb.read_bytes(), current

    def test_newest_by_number_and_cache_replaced(self):
        self.publish("6.12.9", "6.12.10")
        self.assertEqual(self.run_once(), (b"6.12.10", True))
        self.publish("6.12.11")
        self.assertEqual(self.run_once(), (b"6.12.11", True))
        self.assertEqual(len(list(self.cache.glob("*.deb"))), 1)

    def test_cached_file_is_checked(self):
        self.publish("6.12.10")
        self.run_once()
        deb = next(self.cache.glob("*.deb"))
        deb.write_bytes(b"tampered")
        self.assertEqual(self.run_once(), (b"6.12.10", True))
        deb.write_bytes(b"tampered")
        k612.BASE = (self.mirror / "gone").as_uri() + "/"
        with self.assertRaisesRegex(SystemExit, "none intact"):
            self.run_once()

    def test_unreachable_mirror_uses_the_cache(self):
        self.publish("6.12.10")
        self.run_once()
        k612.BASE = (self.mirror / "gone").as_uri() + "/"
        self.assertEqual(self.run_once(), (b"6.12.10", False))
        self.assertFalse(self.pick.exists())

    def test_download_failure_after_a_good_index(self):
        self.publish("6.12.10")
        self.run_once()
        self.publish("6.12.11")
        (self.mirror / "pool/linux-image-6.12.11+deb13-amd64.deb").unlink()
        self.assertEqual(self.run_once(), (b"6.12.10", False))

    def test_a_body_cut_off_by_the_mirror_uses_the_cache(self):
        self.publish("6.12.10")
        self.run_once()
        self.publish("6.12.11")
        whole = k612.download

        def cut_deb(path, timeout):
            if path.endswith(".deb"):
                raise http.client.IncompleteRead(b"6.1")
            return whole(path, timeout)

        cut_index = unittest.mock.Mock(side_effect=http.client.IncompleteRead(b""))
        for download in (cut_deb, cut_index, lambda path, timeout: whole(path, timeout)[:-9]):
            with unittest.mock.patch.object(k612, "download", download):
                if download is cut_deb or download is cut_index:
                    self.assertEqual(self.run_once(), (b"6.12.10", False))
                else:
                    k612.resolve(self.pick)
                    self.assertFalse(self.pick.exists())

    def test_wrong_download_and_empty_index_fail(self):
        self.publish("6.12.10")
        (self.mirror / "pool/linux-image-6.12.10+deb13-amd64.deb").write_bytes(b"other")
        with self.assertRaisesRegex(SystemExit, "SHA-256"):
            self.run_once()
        self.publish()
        with self.assertRaisesRegex(SystemExit, "has no"):
            self.run_once()


if __name__ == "__main__":
    unittest.main()
