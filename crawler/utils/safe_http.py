# HTTP for crawling hostile hosts: connections may only go to public addresses.
#
# blocked_reason() in subcrawl.py checks a host before crawling, but the fetch
# resolves the name again, so a malicious DNS server could answer a public
# address to the check and a private one to the fetch (DNS rebinding). Here the
# check happens at connect time: the name is resolved once, every address is
# vetted, and the socket connects to that vetted address. TLS still uses the
# host name (SNI). Every redirect hop opens its own checked connection.
import http.cookiejar
import ipaddress
import socket

import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool


class BlockedAddress(OSError):
    """The host resolves to a loopback, private or other non-public address."""


def vetted_address(host, port):
    """Resolve host once; return an address to connect to, or raise if any is non-public."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise BlockedAddress("%s does not resolve" % host)
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if not ip.is_global or ip.is_multicast:
            raise BlockedAddress("%s resolves to non-public address %s" % (host, ip))
    return infos[0][4][0]


class _PublicOnly:
    def _new_conn(self):
        self._dns_host = vetted_address(self._dns_host, self.port)
        return super()._new_conn()


class PublicHTTPConnection(_PublicOnly, HTTPConnection):
    pass


class PublicHTTPSConnection(_PublicOnly, HTTPSConnection):
    pass


class PublicHTTPPool(HTTPConnectionPool):
    ConnectionCls = PublicHTTPConnection


class PublicHTTPSPool(HTTPSConnectionPool):
    ConnectionCls = PublicHTTPSConnection


class PublicOnlyAdapter(HTTPAdapter):
    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        self.poolmanager.pool_classes_by_scheme = {"http": PublicHTTPPool, "https": PublicHTTPSPool}


def crawl_session(allow_private=False):
    """A session for crawling: public addresses only (unless allowed), and no
    cookies carried from one host to the next."""
    session = requests.Session()
    session.cookies.set_policy(http.cookiejar.DefaultCookiePolicy(allowed_domains=[]))
    if not allow_private:
        adapter = PublicOnlyAdapter()
        session.mount("http://", adapter)
        session.mount("https://", adapter)
    return session
