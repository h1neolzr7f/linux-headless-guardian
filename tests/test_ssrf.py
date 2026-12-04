"""Adversarial SSRF evasion test suite for guardian.ssrf."""
import unittest
from guardian.ssrf import host_is_public, ip_is_forbidden
import ipaddress


class TestSSRFGuard(unittest.TestCase):
    def test_blocks_loopback_private_linklocal_cgnat(self) -> None:
        blocked = [
            "",
            "localhost",
            "localhost.",
            "sub.localhost",
            "router.local",
            "metadata.internal",
            "printer.lan",
            "box.home.arpa",
            "singlelabel",
            "127.0.0.1",
            "127.255.255.254",
            "0.0.0.0",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",  # AWS/GCP/Cloud metadata IMDS
            "100.64.0.1",       # CGNAT / Tailscale
            "100.64.42.10",     # RFC 6598 / Tailscale overlay IP
            "198.18.0.1",       # Raw Fake-IP literal must be blocked
            "224.0.0.1",        # Multicast
            "::1",
            "[::1]",
            "[::ffff:127.0.0.1]",
            "[::ffff:10.0.0.1]",
            "[::ffff:169.254.169.254]",
            "[fe80::1%eth0]",
            "[fc00::1]",
        ]
        for h in blocked:
            with self.subTest(host=h):
                self.assertFalse(host_is_public(h, resolve_dns=False), f"Expected BLOCKED: {h}")

    def test_blocks_obfuscated_integer_hex_octal_ipv4(self) -> None:
        evasions = [
            "2130706433",     # 127.0.0.1 as uint32
            "0x7f000001",     # 127.0.0.1 as hex
            "0x7f.1",         # 127.0.0.1 short hex
            "0177.0.0.1",     # 127.0.0.1 octal
            "017700000001",   # 127.0.0.1 full octal
            "2852039166",     # 169.254.169.254 as uint32
            "0xa9fea9fe",     # 169.254.169.254 as hex
            "3232235777",     # 192.168.1.1 as uint32
        ]
        for h in evasions:
            with self.subTest(evasion=h):
                self.assertFalse(host_is_public(h, resolve_dns=False), f"Expected BLOCKED evasion: {h}")

    def test_allows_public_ips_and_domains(self) -> None:
        allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "[2606:4700:4700::1111]",
            "api.github.com",
            "example.com",
        ]
        for h in allowed:
            with self.subTest(host=h):
                self.assertTrue(host_is_public(h, resolve_dns=False), f"Expected ALLOWED: {h}")

    def test_fake_ip_allowed_only_for_resolved_domains(self) -> None:
        fake = ipaddress.IPv4Address("198.18.0.42")
        self.assertTrue(ip_is_forbidden(fake, allow_fake_ip=False))
        self.assertFalse(ip_is_forbidden(fake, allow_fake_ip=True))


if __name__ == "__main__":
    unittest.main()
