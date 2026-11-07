import logging
import socket
import ssl
from urllib.parse import urlparse

import certifi

from utils.ssrf_guard import (DEFAULT_TIMEOUT, UnsafeURL, budget_from_deadline,
                              safe_get, validate_target)

logger = logging.getLogger(__name__)


class ConnectivityService:
    """Module 1: Website Connectivity Check.

    All fetching goes through utils/ssrf_guard: the target's address is
    validated as publicly routable before the socket opens, and every
    redirect hop is validated again on the same terms.

    The separate certificate check trusts the same CA bundle that fetched the
    page (certifi's), so the two halves of one handshake can never disagree
    about whether the chain was acceptable. See _ssl_details.
    """

    def check_connectivity(self, url, deadline=None):
        result = {
            "reachable": False,
            "requested_url": url,
            "http_status": None,
            "https_enabled": False,
            "ssl_valid": False,
            "ssl_issuer": None,
            "ssl_expires": None,
            "ssl_check": None,
            "redirect_count": 0,
            "redirect_chain": [],
            "final_url": None,
            "response_time": 0,
            "error_message": None,
            "blocked_reason": None,
            "ssrf_blocked": False,
        }

        attempt = safe_get(url, timeout=DEFAULT_TIMEOUT,
                           budget=budget_from_deadline(deadline))

        if attempt["blocked_reason"]:
            # Deliberately refused, not broken - keep the two apart so the UI
            # never reports an internal address as a dead site.
            result["blocked_reason"] = attempt["blocked_reason"]
            result["ssrf_blocked"] = True
            result["error_message"] = attempt["blocked_reason"]
            result["redirect_chain"] = attempt["history"]
            return result

        if attempt.get("ssl_rejected"):
            # The server is up; its chain is not trusted. Say that instead of
            # "no server answered", then let the certificate check establish
            # whether the chain was rejected or the check simply failed.
            result["reachable"] = True
            result["error_message"] = attempt["error"]
            if (attempt["final_url"] or url or "").startswith("https"):
                result["https_enabled"] = True
                result.update(self._ssl_details(url, deadline))
            return result

        response = attempt["response"]
        result["redirect_chain"] = attempt["history"]
        result["redirect_count"] = max(attempt["redirects"], 0)
        result["final_url"] = attempt["final_url"]

        if response is None:
            result["error_message"] = attempt["error"] or "Connection Failed."
            if "Timed out" in (attempt["error"] or "") or "timeout" in (attempt["error"] or "").lower():
                result["error_message"] = "Connection Timed Out."
            return result

        result["reachable"] = True
        result["http_status"] = response.status_code
        result["response_time"] = attempt.get("elapsed_ms", 0)

        if (attempt["final_url"] or "").startswith("https"):
            result["https_enabled"] = True

        if result["https_enabled"]:
            result.update(self._ssl_details(attempt["final_url"], deadline))

        return result

    def _ssl_details(self, url, deadline=None):
        """Read certificate validity for the already-validated host.

        Three outcomes are recorded, not two. A chain this check rejects is a
        property of the site; a check that never completed is a property of
        this scan, and reporting the second as the first is what previously
        charged valid sites 80 risk points.
        """
        details = {"ssl_valid": False, "ssl_issuer": None, "ssl_expires": None,
                   "ssl_check": "not_completed"}
        host = None
        try:
            parsed = urlparse(url)
            host = parsed.hostname
            port = parsed.port or 443
            # Re-validate before opening the TLS socket so this path can't be
            # used to reach an internal host that the HTTP hop happened to skip.
            validated = validate_target(url)

            # certifi's bundle, deliberately: the page reached this code over a
            # requests connection, which trusts the same store, so a scan can
            # never say "loaded over a connection we accepted" and "certificate
            # not trusted" about one handshake. It is also the reliable one -
            # ssl.create_default_context() loads the platform store, and a
            # partial Windows root set rejects valid hosts with "unable to get
            # local issuer certificate".
            ctx = ssl.create_default_context(cafile=certifi.where())
            with ctx.wrap_socket(socket.socket(), server_hostname=host) as s:
                s.settimeout(min(6, budget_from_deadline(deadline, 6)))
                s.connect((validated["addresses"][0], port))
                cert = s.getpeercert()
            details["ssl_valid"] = True
            details["ssl_check"] = "verified"
            # getpeercert() returns the issuer as a sequence of relative
            # distinguished names, each itself a sequence of (key, value)
            # pairs, so it needs two loops to read. One loop unpacks an RDN
            # into two items and raises ValueError on any host with more than
            # one - which silently cost the issuer and expiry on every scan.
            issuer = {}
            for rdn in cert.get("issuer", ()):
                for key, value in rdn:
                    issuer.setdefault(key, value)
            details["ssl_issuer"] = (issuer.get("organizationName")
                                     or issuer.get("commonName"))
            details["ssl_expires"] = cert.get("notAfter")
        except UnsafeURL as exc:
            details["blocked_reason"] = exc.reason
        except ssl.SSLCertVerificationError as exc:
            details["ssl_check"] = "rejected"
            details["ssl_check_error"] = getattr(exc, "verify_message", None) or str(exc)
            logger.info("[Connectivity] Certificate chain rejected for %s: %s", host, exc)
        except Exception as exc:
            # An unexplained failure here used to be swallowed whole, which
            # left "SSL certificate valid: No" with no reason behind it. The
            # exception text stays in the log; only the fact is reported.
            details["ssl_check_error"] = exc.__class__.__name__
            logger.info("[Connectivity] TLS certificate check did not complete for %s: %s",
                        host, exc)
        return details
