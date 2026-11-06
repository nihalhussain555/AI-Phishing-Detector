import socket
import ssl
from urllib.parse import urlparse

from utils.ssrf_guard import DEFAULT_TIMEOUT, UnsafeURL, safe_get, validate_target


class ConnectivityService:
    """Module 1: Website Connectivity Check.

    All fetching goes through utils/ssrf_guard: the target's address is
    validated as publicly routable before the socket opens, and every
    redirect hop is validated again on the same terms.
    """

    def check_connectivity(self, url):
        result = {
            "reachable": False,
            "requested_url": url,
            "http_status": None,
            "https_enabled": False,
            "ssl_valid": False,
            "ssl_issuer": None,
            "ssl_expires": None,
            "redirect_count": 0,
            "redirect_chain": [],
            "final_url": None,
            "response_time": 0,
            "error_message": None,
            "blocked_reason": None,
            "ssrf_blocked": False,
        }

        attempt = safe_get(url, timeout=DEFAULT_TIMEOUT)

        if attempt["blocked_reason"]:
            # Deliberately refused, not broken - keep the two apart so the UI
            # never reports an internal address as a dead site.
            result["blocked_reason"] = attempt["blocked_reason"]
            result["ssrf_blocked"] = True
            result["error_message"] = attempt["blocked_reason"]
            result["redirect_chain"] = attempt["history"]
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
            result.update(self._ssl_details(attempt["final_url"]))

        return result

    def _ssl_details(self, url):
        """Read certificate validity for the already-validated host."""
        details = {"ssl_valid": False, "ssl_issuer": None, "ssl_expires": None}
        try:
            host = urlparse(url).hostname
            port = urlparse(url).port or 443
            # Re-validate before opening the TLS socket so this path can't be
            # used to reach an internal host that the HTTP hop happened to skip.
            validated = validate_target(url)

            ctx = ssl.create_default_context()
            with ctx.wrap_socket(socket.socket(), server_hostname=host) as s:
                s.settimeout(6)
                s.connect((validated["addresses"][0], port))
                cert = s.getpeercert()
            details["ssl_valid"] = True
            for k, v in cert.get("issuer", ()):
                if k in ("organizationName", "commonName"):
                    details["ssl_issuer"] = v
                    break
            details["ssl_expires"] = cert.get("notAfter")
        except UnsafeURL as exc:
            details["blocked_reason"] = exc.reason
        except Exception:
            pass
        return details
