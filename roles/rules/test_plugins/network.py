"""Tests on addresses, with the Python standard library only: the controller needs no Ansible collection."""
import ipaddress


def contains_address(network, address):
    """True if the network (an address or a CIDR prefix) contains the address. IPv4 and IPv6 never contain each other."""
    return ipaddress.ip_address(address) in ipaddress.ip_network(network, strict=False)


class TestModule:
    def tests(self):
        return {"contains_address": contains_address}
