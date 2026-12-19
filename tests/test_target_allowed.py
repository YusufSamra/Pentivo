"""The hard safety boundary: targets outside the lab network MUST be refused.

Tests the real allowlist logic (pentest_engine.target_guard.is_in_network),
using a fixed lab network so the result does not depend on the local .env.
This is the most important safety feature in the project, so it is tested
directly rather than assumed.
"""
import os
import sys
import ipaddress

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pentest_engine.target_guard import is_in_network

LAB = ipaddress.ip_network("192.168.56.0/24")


def test_ip_inside_lab_is_allowed():
    assert is_in_network("192.168.56.101", LAB) is True


def test_ip_outside_lab_is_blocked():
    assert is_in_network("10.0.0.5", LAB) is False


def test_public_internet_is_blocked():
    assert is_in_network("8.8.8.8", LAB) is False


def test_subnet_inside_lab_is_allowed():
    assert is_in_network("192.168.56.0/25", LAB) is True


def test_wider_subnet_containing_lab_is_blocked():
    # A /23 that merely contains the lab is NOT inside it.
    assert is_in_network("192.168.56.0/23", LAB) is False


def test_adjacent_subnet_is_blocked():
    assert is_in_network("192.168.57.0/24", LAB) is False


def test_invalid_target_is_blocked():
    assert is_in_network("not-an-ip", LAB) is False
    assert is_in_network("", LAB) is False
    assert is_in_network("999.999.0.1", LAB) is False


def test_ipv6_target_against_ipv4_lab_is_blocked():
    assert is_in_network("::1", LAB) is False


def test_accepts_cidr_string_as_network():
    assert is_in_network("192.168.56.50", "192.168.56.0/24") is True
    assert is_in_network("192.168.99.50", "192.168.56.0/24") is False