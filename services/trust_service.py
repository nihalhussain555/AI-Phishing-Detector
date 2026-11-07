from bs4 import BeautifulSoup
from urllib.parse import urlparse

from utils.ssrf_guard import DEFAULT_TIMEOUT, budget_from_deadline, safe_get

import logging

logger = logging.getLogger(__name__)

#: Response headers whose absence is a real hardening gap, read passively
#: from the reply already fetched. No page script is ever executed. Shared
#: with the website security analysis so the two can never disagree about
#: what counts as hardened.
SECURITY_HEADERS = {
    "Content-Security-Policy": "Limits which scripts/resources the page can load (mitigates XSS).",
    "X-Frame-Options": "Stops the page being framed - anti clickjacking.",
    "Strict-Transport-Security": "Forces browsers to stay on HTTPS.",
    "X-Content-Type-Options": "Prevents MIME-type confusion attacks.",
    "Referrer-Policy": "Controls how much referrer data leaks to other sites.",
}


def security_headers(headers):
    """Split a response's headers into the hardening set and the gaps."""
    present = {}
    for name, why in SECURITY_HEADERS.items():
        value = headers.get(name)
        if value:
            present[name] = {"value": value[:120], "purpose": why}
    missing = {n: w for n, w in SECURITY_HEADERS.items() if n not in present}
    return {
        "present": present,
        "missing": missing,
        # Version-bearing headers are reported as present-or-absent only.
        # Echoing "Server: X/1.2.3" into a stored report would hand a
        # caller an attack target for the site, and leaks our own logs
        # to nobody's benefit.
        "banner_headers_sent": bool(headers.get("Server") or headers.get("X-Powered-By")),
    }


class TrustService:
    """Module 2: Website Trust Analyzer"""
    
    def __init__(self):
        self.headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        }
        self.suspicious_keywords = ['login', 'verify', 'update', 'account', 'banking', 'secure', 'password']

        # Phrases that show up on registrar "domain for sale" pages, ad
        # parking pages, and default web-server placeholder pages. If a
        # domain resolves and responds with 200 OK but is actually just
        # one of these, it isn't a real website - it should never be
        # scored as "Safe".
        self.parked_page_phrases = [
            "domain is for sale", "buy this domain", "this domain may be for sale",
            "domain parking", "related searches", "future home of",
            "this web page is parked", "domain has expired", "domain has been registered",
            "godaddy.com", "sedo.com", "namecheap parking", "hugedomains",
            "welcome to nginx", "apache2 ubuntu default page", "iis windows server",
            "if you are the owner of this website",
        ]
        
    #: Kept as a class attribute so existing references still resolve; the
    #: authoritative copy is the module-level SECURITY_HEADERS above.
    SECURITY_HEADERS = SECURITY_HEADERS

    def _security_headers(self, headers):
        return security_headers(headers)

    def _offsite_form_action(self, forms, page_url):
        """Return the target host if a password form posts elsewhere, else None."""
        page_host = (urlparse(page_url).hostname or "").lower()
        page_root = self._registrable(page_host)
        for form in forms:
            inputs = form.find_all("input")
            if not any(inp.get("type") == "password" for inp in inputs):
                continue
            action = (form.get("action") or "").strip()
            if not action or action.startswith(("javascript:", "data:")):
                continue
            target = urlparse(action if "//" in action else "//" + action)
            host = (target.hostname or "").lower()
            # Empty action posts back to the same page; not suspicious.
            if host and self._registrable(host) != page_root:
                return host
        return None

    @staticmethod
    def _registrable(host):
        parts = host.split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else host

    def analyze(self, url, deadline=None):
        """Analyzes a website for trust factors."""
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url

        result = {
            "trust_score": 0,
            "explanation": [],
            "details": {}
        }

        try:
            attempt = safe_get(url, timeout=DEFAULT_TIMEOUT, headers=self.headers,
                               budget=budget_from_deadline(deadline))

            if attempt["blocked_reason"]:
                # Refused by the SSRF guard - not a website verdict.
                result["trust_score"] = 0
                result["details"]["ssrf_blocked"] = True
                result["details"]["blocked_reason"] = attempt["blocked_reason"]
                result["explanation"].append(f"- Not scannable: {attempt['blocked_reason']}")
                return result

            response = attempt["response"]
            if response is None:
                result["trust_score"] = 0
                result["details"]["fetch_error"] = attempt["error"]
                result["explanation"].append(f"- Could not load the page: {attempt['error']}")
                return result

            final_url = attempt["final_url"]  # after any redirects - what actually loaded
            soup = BeautifulSoup(response.content, 'lxml')
            result["details"]["security_headers"] = self._security_headers(response.headers)
            result["details"]["redirect_chain"] = attempt["history"]
            
            score = 50 # Base score

            # 0. Not-found / dead-page status codes. A 404/410/5xx response
            # means there's no real page here even though the server
            # answered - this should never be able to score as "Safe".
            status = response.status_code
            result["details"]["http_status"] = status
            if status in (404, 410) or status >= 500:
                result["trust_score"] = 0
                result["details"]["not_found"] = True
                result["explanation"].append(f"- Page returned HTTP {status} (page does not exist)")
                return result

            # Parked / placeholder domain detection - registrar "for sale"
            # pages, ad-parking pages, and default web-server pages all
            # respond with 200 OK but aren't a real website.
            page_text = soup.get_text(" ", strip=True).lower()
            visible_text_length = len(page_text)
            matched_parked_phrases = [p for p in self.parked_page_phrases if p in page_text]

            if matched_parked_phrases or visible_text_length < 40:
                result["trust_score"] = 5
                result["details"]["is_parked"] = True
                if matched_parked_phrases:
                    result["explanation"].append(
                        "- This looks like a parked/placeholder domain, not a real website "
                        f"(matched: {matched_parked_phrases[0]})"
                    )
                else:
                    result["explanation"].append(
                        "- Page has almost no content - likely not a real, active website"
                    )
                return result

            # 1. Title
            title = soup.title.string if soup.title else None
            result["details"]["title"] = title
            if title:
                score += 5
                result["explanation"].append("+ Has a title")
            else:
                score -= 10
                result["explanation"].append("- Missing title")
                
            # 2. HTTPS (check the URL that actually loaded, after redirects -
            # many sites are served over http:// initially but redirect to
            # https://, so checking the original request URL here would
            # incorrectly flag secure sites as insecure)
            is_https = final_url.startswith("https")
            if is_https:
                score += 15
                result["explanation"].append("+ HTTPS enabled")
            else:
                score -= 20
                result["explanation"].append("- No HTTPS (Insecure)")
                
            # 3. Links Analysis
            links = soup.find_all('a', href=True)
            external_links = 0
            internal_links = 0
            
            for link in links:
                href = link['href']
                if href.startswith('http') and final_url not in href:
                    external_links += 1
                else:
                    internal_links += 1
                    
            if external_links > 50:
                score -= 10
                result["explanation"].append("- Too many external links")
            result["details"]["external_links"] = external_links
                
            # 4. Forms (Login)
            forms = soup.find_all('form')
            login_form_found = False
            for form in forms:
                inputs = form.find_all('input')
                for inp in inputs:
                    if inp.get('type') == 'password':
                        login_form_found = True
                        break
                        
            if login_form_found:
                result["details"]["has_login_form"] = True
            if login_form_found and not is_https:
                result["details"]["login_insecure"] = True
                score -= 30
                result["explanation"].append("- Login form on insecure page (HIGH RISK)")
                
            # 5. Suspicious Keywords
            # Note: words like "login"/"account"/"secure" appear on most
            # legitimate sites too (banks, email providers, SaaS dashboards),
            # so this alone is a weak signal. We only apply a small penalty,
            # and only when several such words appear on a page that is
            # *also* not HTTPS - the combination is what's actually telling.
            text_content = soup.get_text().lower()
            found_keywords = [kw for kw in self.suspicious_keywords if kw in text_content]
            result["details"]["credential_keywords"] = found_keywords
            if len(found_keywords) >= 3 and not is_https:
                score -= min(len(found_keywords), 10)
                result["explanation"].append(
                    f"- Suspicious keywords on a non-HTTPS page: {', '.join(found_keywords)}"
                )
                
            # 6. Credential form posting to a foreign host. A login box whose
            # action targets a different registrable domain than the page it
            # sits on is a textbook phishing kit layout.
            offsite_action = self._offsite_form_action(forms, final_url)
            if offsite_action:
                score -= 25
                result["details"]["offsite_form_action"] = offsite_action
                result["explanation"].append(
                    f"- Password form submits to a different domain: {offsite_action}"
                )

            # 7. Passive response-header review. Reported as hardening
            # information in the website-analysis view, deliberately NOT
            # scored: plenty of legitimate minimal sites send none of these,
            # so charging for their absence would inflate phishing scores.
            headers_info = result["details"].get("security_headers") or {}
            missing_headers = headers_info.get("missing") or {}
            if missing_headers:
                result["explanation"].append(
                    "• Security headers not sent: " + ", ".join(sorted(missing_headers))
                )

            # Cap the score between 0 and 100
            result["trust_score"] = max(0, min(100, score))
            result["details"]["final_url"] = final_url
            
        except Exception as e:
            # The exception text goes to the log only. It used to be appended
            # to the explanation list, which both reached the visitor's screen
            # and was persisted into the stored report.
            logger.exception("[Trust] analysis failed for %s", url)
            result["trust_score"] = 0
            result["details"]["fetch_error"] = e.__class__.__name__
            result["explanation"].append("- The page could not be reviewed, so no content-based "
                                         "trust factors were observed")

        return result