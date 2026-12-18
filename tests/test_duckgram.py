#!/usr/bin/env python3
"""Unit tests for the Linux port (no network, no /etc/hosts access)."""

from __future__ import annotations

import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
LINUX = HERE.parent
MODULE_PATH = LINUX / "duckgram" / "duckgram.py"
LISTS = LINUX / "lists"


def load_module():
    spec = importlib.util.spec_from_file_location("duckgram", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class DuckgramTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="duckgram-test-")
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.data = root / "data"
        self.hosts = root / "hosts"
        self.hosts.write_text(
            "127.0.0.1 localhost\n"
            "# telegram-web-fix\n"
            "149.154.167.220 web.telegram.org\n"
            "10.0.0.1 example.com\n",
            encoding="utf-8",
        )
        os.environ["DUCKGRAM_DATA_DIR"] = str(self.data)
        os.environ["DUCKGRAM_HOSTS"] = str(self.hosts)
        os.environ["DUCKGRAM_LISTS_DIR"] = str(LISTS)
        self.dg = load_module()
        self.dg.ensure_data_layout()

    def tearDown(self):
        for key in ("DUCKGRAM_DATA_DIR", "DUCKGRAM_HOSTS", "DUCKGRAM_LISTS_DIR"):
            os.environ.pop(key, None)

    # -- hosts ------------------------------------------------------------
    def test_apply_creates_marker_and_rows(self):
        domains = self.dg.load_domains()
        self.dg.apply_hosts("203.0.113.7", domains)
        text = self.hosts.read_text(encoding="utf-8")
        normalized = [ln.strip() for ln in text.splitlines()]
        self.assertIn("# duckgram", normalized)
        self.assertIn("203.0.113.7 web.telegram.org", normalized)
        self.assertIn("10.0.0.1 example.com", normalized)
        self.assertNotIn("# telegram-web-fix", normalized)
        self.assertNotIn("149.154.167.220 web.telegram.org", normalized)
        for domain in domains:
            self.assertIn("203.0.113.7 " + domain, normalized)
        self.assertTrue(self.dg.hosts_has_fix(domains))
        good, problems = self.dg.verify_hosts("203.0.113.7")
        self.assertTrue(good, problems)

    def test_backup_is_created_only_once(self):
        domains = self.dg.load_domains()
        original = self.hosts.read_text(encoding="utf-8")
        self.dg.apply_hosts("203.0.113.7", domains)
        backup = self.dg.backup_path()
        self.assertTrue(backup.is_file())
        self.assertEqual(backup.read_text(encoding="utf-8"), original)
        self.dg.apply_hosts("203.0.113.8", domains)
        self.assertEqual(backup.read_text(encoding="utf-8"), original)

    def test_remove_cleans_everything_ours(self):
        domains = self.dg.load_domains()
        self.dg.apply_hosts("203.0.113.7", domains)
        removed = self.dg.remove_hosts(domains)
        self.assertGreater(removed, 0)
        text = self.hosts.read_text(encoding="utf-8")
        self.assertNotIn("# duckgram", text)
        self.assertNotIn("203.0.113.7", text)
        self.assertIn("127.0.0.1 localhost", text)
        self.assertIn("10.0.0.1 example.com", text)
        self.assertFalse(self.dg.hosts_has_fix(domains))
        self.assertEqual(self.dg.our_lines_left(self.dg.read_hosts_lines(), domains), 0)

    def test_foreign_hosts_lines_are_preserved(self):
        domains = self.dg.load_domains()
        self.dg.apply_hosts("203.0.113.7", domains)
        extra = "192.168.1.5 myrouter.local\n"
        with self.hosts.open("a", encoding="utf-8") as handle:
            handle.write(extra)
        self.dg.remove_hosts(domains)
        self.assertIn("192.168.1.5 myrouter.local", self.hosts.read_text(encoding="utf-8"))

    def test_domain_suffix_is_not_touched(self):
        domains = self.dg.load_domains()
        self.dg.apply_hosts("203.0.113.7", domains)
        self.dg.remove_hosts(domains)
        self.assertIn("10.0.0.1 example.com", self.hosts.read_text(encoding="utf-8"))

    # -- queue / CIDR -----------------------------------------------------
    def test_build_queue_order_and_dedup(self):
        file_ips = ["1.1.1.1", "2.2.2.2", "3.3.3.3", "2.2.2.2"]
        dns = {"2.2.2.2", "4.4.4.4"}
        queue = self.dg.build_queue(file_ips, dns)
        self.assertEqual(queue, ["1.1.1.1", "3.3.3.3", "2.2.2.2", "4.4.4.4"])

    def test_sample_network(self):
        net = self.dg.ipaddress.IPv4Network("203.0.113.0/24")
        samples = self.dg.sample_network(net)
        self.assertIn("203.0.113.1", samples)
        self.assertIn("203.0.113.10", samples)
        self.assertIn("203.0.113.254", samples)
        self.assertNotIn("203.0.113.0", samples)
        self.assertNotIn("203.0.113.255", samples)
        self.assertEqual(self.dg.sample_network(self.dg.ipaddress.IPv4Network("203.0.113.9/32")),
                         {"203.0.113.9"})

    def test_cidr_rows_ignore_ipv6_and_comments(self):
        text = "# comment\n91.108.56.0/22\n2001:67c:4e8::/48\n149.154.160.0/20\nbad\n"
        rows = self.dg.cidr_rows(text)
        self.assertEqual(rows, ["91.108.56.0/22", "149.154.160.0/20"])

    def test_rebuild_from_cidr_text(self):
        text = "91.108.56.0/22\n149.154.160.0/20\n"
        path, blocks, count = self.dg.rebuild_from_cidr_text(text, "official", "test", snapshot=True)
        self.assertEqual(blocks, 2)
        self.assertGreater(count, len(self.dg.SEED_IPS))
        self.assertTrue(path.is_file())
        self.assertGreaterEqual(len(self.dg.read_ip_list(path)), count)
        self.assertTrue(self.dg.cidr_snapshot_path().is_file())
        self.assertIn("core.telegram.org", path.read_text(encoding="utf-8"))

    def test_failed_cache_is_capped_and_sorted(self):
        ips = ["10.0.%d.%d" % (i // 250, i % 250 + 1) for i in range(600)]
        self.dg.write_failed(ips)
        values = self.dg.read_failed()
        self.assertEqual(len(values), self.dg.FAILED_MAX)
        self.assertIn("10.0.0.1", values)

    # -- config -----------------------------------------------------------
    def test_cfg_roundtrip(self):
        bundled = (LISTS.parent / "duckgram-ip.cfg").read_text(encoding="utf-8").strip()
        self.assertEqual(self.dg.read_cfg(), bundled)
        self.dg.write_cfg("198.51.100.42")
        self.assertEqual(self.dg.read_cfg(), "198.51.100.42")

    # -- DNS packet parser ------------------------------------------------
    def test_dns_parse_a(self):
        import socket as pysocket
        import struct

        def qname(name):
            return b"".join(bytes([len(p)]) + p.encode("ascii")
                            for p in name.split(".")) + b"\x00"

        header = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        question = qname("web.telegram.org") + struct.pack(">HH", 1, 1)
        answer = (b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4)
                  + pysocket.inet_aton("203.0.113.9"))
        packet = header + question + answer
        self.assertEqual(self.dg._dns_parse_a(packet, 0x1234), {"203.0.113.9"})
        self.assertEqual(self.dg._dns_parse_a(packet, 0x9999), set())
        bad = struct.pack(">HHHHHH", 0x1234, 0x8183, 0, 0, 0, 0)
        self.assertEqual(self.dg._dns_parse_a(bad, 0x1234), set())


if __name__ == "__main__":
    unittest.main(verbosity=2)
