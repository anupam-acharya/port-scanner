"""
Tests for port_scanner_v2.py  (uses only the standard library)
Run with:  py -m unittest -v
"""
import asyncio
import unittest

import port_scanner_v2 as ps


class TestParsing(unittest.TestCase):
    def test_single_list_range(self):
        self.assertEqual(ps.parse_ports("80"), [80])
        self.assertEqual(ps.parse_ports("22,80,443"), [22, 80, 443])
        self.assertEqual(ps.parse_ports("5-8"), [5, 6, 7, 8])

    def test_reversed_range_and_duplicates(self):
        self.assertEqual(ps.parse_ports("8-5,6"), [5, 6, 7, 8])

    def test_out_of_range(self):
        with self.assertRaises(ValueError):
            ps.parse_ports("0")
        with self.assertRaises(ValueError):
            ps.parse_ports("70000")

    def test_expand_targets(self):
        self.assertEqual(ps.expand_targets("127.0.0.1"), [("127.0.0.1", "127.0.0.1")])
        self.assertEqual(len(ps.expand_targets("192.168.1.0/24")), 254)
        with self.assertRaises(ValueError):
            ps.expand_targets("10.0.0.0/16")


class TestSafety(unittest.TestCase):
    def test_private_allowed_public_blocked(self):
        self.assertTrue(ps.is_authorised("127.0.0.1", "127.0.0.1", False))
        self.assertTrue(ps.is_authorised("192.168.1.5", "192.168.1.5", False))
        self.assertFalse(ps.is_authorised("8.8.8.8", "8.8.8.8", False))
        self.assertTrue(ps.is_authorised("8.8.8.8", "8.8.8.8", True))
        self.assertTrue(ps.is_authorised("scanme.nmap.org", "45.33.32.156", False))


class TestIdentify(unittest.TestCase):
    def test_ssh(self):
        self.assertEqual(ps.identify_service(2222, "SSH-2.0-OpenSSH_9.6\r\n"), ("ssh", "OpenSSH_9.6"))

    def test_http_on_odd_port(self):
        resp = "HTTP/1.0 200 OK\r\nServer: SimpleHTTP/0.6 Python/3.12\r\n\r\n"
        self.assertEqual(ps.identify_service(9999, resp), ("http", "SimpleHTTP/0.6 Python/3.12"))

    def test_fallback_to_port_name(self):
        self.assertEqual(ps.identify_service(5432, ""), ("postgresql", ""))

    def test_risk(self):
        self.assertEqual(ps.rate_risk(23)[0], "high")
        self.assertEqual(ps.rate_risk(54321)[0], "info")


class TestScanning(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        async def handler(reader, writer):
            writer.write(b"SSH-2.0-TestServer_1.0\r\n")
            await writer.drain()
            writer.close()

        self.server = await asyncio.start_server(handler, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        self.server.close()
        await self.server.wait_closed()

    async def test_finds_open_port_and_identifies_service(self):
        sem = asyncio.Semaphore(10)
        res = await ps.scan_port("127.0.0.1", self.port, 1.0, sem, True)
        self.assertIsNotNone(res)
        self.assertEqual(res["service"], "ssh")
        self.assertEqual(res["version"], "TestServer_1.0")

    async def test_closed_port_returns_none(self):
        sem = asyncio.Semaphore(10)
        res = await ps.scan_port("127.0.0.1", 1, 0.5, sem, False)
        self.assertIsNone(res)

    async def test_scan_host_collects_only_open(self):
        h = await ps.scan_host("127.0.0.1", "127.0.0.1", [1, self.port], 0.5, 10, True)
        self.assertEqual([p["port"] for p in h["open_ports"]], [self.port])


if __name__ == "__main__":
    unittest.main()
