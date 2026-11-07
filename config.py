import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    MONGO_URI = os.getenv("MONGO_URI")

    # Upload ceilings enforced at the framework level, so an oversized POST
    # is refused before it is ever read into memory.
    MAX_UPLOAD_BYTES = int(os.getenv("MAX_UPLOAD_BYTES", 5 * 1024 * 1024))
    QR_MAX_UPLOAD_BYTES = int(os.getenv("QR_MAX_UPLOAD_BYTES", 8 * 1024 * 1024))
    # Informational union of what the upload routes accept; each route passes
    # its own subset to validate_upload, and the settings page lists this.
    ALLOWED_UPLOAD_EXTENSIONS = {".eml", ".txt", ".png", ".jpg", ".jpeg", ".webp", ".bmp"}

    # The default budget covers every route that is not throttled on its own,
    # including /health. Render probes the health endpoint on a timer and
    # shares the anonymous key of the last request through the load balancer,
    # so a tight default here would let the platform's own probes exhaust the
    # bucket and serve 429s to real visitors.
    RATE_LIMIT_DEFAULT = os.getenv("RATE_LIMIT_DEFAULT", "600 per hour")
    RATE_LIMIT_SCAN = os.getenv("RATE_LIMIT_SCAN", "30 per hour")

    # Single explicit origin in production (the deployed frontend). Empty
    # means same-origin only, which is the safe default for this app.
    CORS_ORIGIN = os.getenv("CORS_ORIGIN", "").strip()

    # How long a browser session - and therefore a CSRF token minted from it
    # - stays valid. The app has no accounts, so this only bounds the window
    # in which a page left open can submit a state-changing form.
    SESSION_LIFETIME_SECONDS = int(os.getenv("SESSION_LIFETIME_SECONDS", 2 * 24 * 3600))
    
    TRUSTED_NEWS_SOURCES = [
        # Wire services / global agencies
        "wikipedia.org", "reuters.com", "apnews.com", "afp.com",
        # Major international outlets
        "bbc.com", "bbc.co.uk", "npr.org", "theguardian.com", "cnn.com",
        "nytimes.com", "washingtonpost.com", "wsj.com", "aljazeera.com",
        "dw.com", "france24.com", "cbsnews.com", "abcnews.go.com",
        "nbcnews.com", "economist.com", "time.com", "usatoday.com",
        # Dedicated fact-checkers
        "factcheck.org", "politifact.com", "snopes.com", "fullfact.org",
        "afpfactcheck.com",
        # Science / health / official bodies
        "who.int", "cdc.gov", "un.org", "nasa.gov", "nature.com",
        "science.org",
        # Indian outlets
        "thehindu.com", "timesofindia.indiatimes.com", "indianexpress.com",
        "ndtv.com", "pib.gov.in", "hindustantimes.com",
    ]