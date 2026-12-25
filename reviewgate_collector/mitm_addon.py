"""mitmproxy addon for ReviewGate collector.

Captures live HTTP/HTTPS flows and TLS handshake failures during cold-boot
pre-ATT simulator execution and tags hosts strictly against the curated
Known Tracking / Ad / Analytics domain list (Gate 2 precision).
"""

import json
import os
import re
import time
from urllib.parse import parse_qs, urlparse
from mitmproxy import ctx, http, tls

KNOWN_TRACKING_PATTERNS = [
    ("firebase_analytics", r"(?:^|\.)(app-measurement\.com|firebaseinstallations\.googleapis\.com|firebaselogging\.googleapis\.com|firebaselogging-pa\.googleapis\.com|crashlyticsreports-pa\.googleapis\.com)$"),
    ("google_ads_analytics", r"(?:^|\.)(google-analytics\.com|googletagmanager\.com|doubleclick\.net|googlesyndication\.com|googleadservices\.com|adservice\.google\.com|pagead2\.googlesyndication\.com)$"),
    ("meta_facebook", r"(?:^|\.)(graph\.facebook\.com|connect\.facebook\.net|an\.facebook\.com|pixel\.facebook\.com)$"),
    ("appsflyer", r"(?:^|\.)appsflyer\.com$"),
    ("adjust", r"(?:^|\.)(adjust\.com|adjust\.io|adjust\.net\.in)$"),
    ("branch", r"(?:^|\.)(branch\.io|app\.link)$"),
    ("mixpanel", r"(?:^|\.)mixpanel\.com$"),
    ("amplitude", r"(?:^|\.)amplitude\.com$"),
    ("onesignal", r"(?:^|\.)onesignal\.com$"),
    ("sentry", r"(?:^|\.)(sentry\.io|ingest\.sentry\.io)$"),
    ("segment", r"(?:^|\.)(segment\.io|segment\.com|api\.segment\.io)$"),
    ("posthog", r"(?:^|\.)posthog\.com$"),
    ("datadog", r"(?:^|\.)datadoghq\.(com|eu)$"),
    ("bugsnag", r"(?:^|\.)bugsnag\.com$"),
    ("braze", r"(?:^|\.)braze\.(com|eu)$"),
    ("flurry", r"(?:^|\.)flurry\.com$"),
    ("umeng", r"(?:^|\.)umeng\.com$"),
    ("bytedance_pangle", r"(?:^|\.)(pangle-global\.com|byteoversea\.com|pangolin-sdk-toutiao\.com)$"),
    ("tiktok_ads", r"(?:^|\.)(analytics\.tiktok\.com|business-api\.tiktok\.com)$"),
    ("snapchat_ads", r"(?:^|\.)tr\.snapchat\.com$"),
    ("kochava", r"(?:^|\.)kochava\.com$"),
    ("singular", r"(?:^|\.)singular\.net$"),
    ("applovin", r"(?:^|\.)applovin\.com$"),
    ("ironsource", r"(?:^|\.)(ironsrc\.com|supersonicads\.com)$"),
    ("unity_ads", r"(?:^|\.)unityads\.unity3d\.com$"),
    ("vungle", r"(?:^|\.)vungle\.com$"),
    ("chartboost", r"(?:^|\.)chartboost\.com$"),
    ("tapjoy", r"(?:^|\.)tapjoy\.com$"),
    ("clevertap", r"(?:^|\.)clevertap\.com$"),
    ("fullstory", r"(?:^|\.)fullstory\.com$"),
    ("heap", r"(?:^|\.)heapanalytics\.com$"),
    ("telemetrydeck", r"(?:^|\.)telemetrydeck\.com$"),
]

APPLE_SYSTEM_DOMAINS = (
    "apple.com",
    "icloud.com",
    "mzstatic.com",
    "aaplimg.com",
    "cdn-apple.com",
    "apple-dns.net",
)

TRACKING_IDENTIFIER_KEYS = (
    "idfa",
    "idfv",
    "advertising_id",
    "advertisingidentifier",
    "app_instance_id",
    "gmp_app_id",
)


def classify_host(host: str) -> dict:
    h = (host or "").lower().strip(".")
    is_apple = any(h == d or h.endswith("." + d) for d in APPLE_SYSTEM_DOMAINS)
    matched_trackers = [label for label, pat in KNOWN_TRACKING_PATTERNS if re.search(pat, h)]
    return {
        "is_apple_system": is_apple,
        "tracker_categories": matched_trackers,
    }


def detect_sensitive_signals(url: str, headers: dict, body_text: str) -> list:
    signals = []
    parsed = urlparse(url)
    qkeys = [k.lower() for k in parse_qs(parsed.query).keys()]
    for k in qkeys:
        for dk in TRACKING_IDENTIFIER_KEYS:
            if dk in k:
                signals.append(f"query_param:{k}")
    for hk in headers.keys():
        hkl = hk.lower()
        if hkl in ("x-firebase-gmpid", "x-idfa", "x-advertising-id"):
            signals.append(f"header:{hk}")
    if body_text:
        lower_sample = body_text[:4000].lower()
        for dk in TRACKING_IDENTIFIER_KEYS:
            if f'"{dk}"' in lower_sample or f"{dk}=" in lower_sample:
                signals.append(f"body_field:{dk}")
    return sorted(set(signals))


class ReviewGateCapture:
    def __init__(self):
        self.out_path = os.environ.get("REVIEWGATE_MITM_OUT", "/tmp/reviewgate_mitm.jsonl")
        self.ready_path = os.environ.get("REVIEWGATE_MITM_READY", "")
        self.run_id = os.environ.get("REVIEWGATE_MITM_RUN_ID", "")
        os.makedirs(os.path.dirname(self.out_path) or ".", exist_ok=True)
        with open(self.out_path, "w", encoding="utf-8") as f:
            f.write("")

    def running(self):
        """Called by mitmproxy after the proxy listener is active; writes per-run readiness proof."""
        if not self.ready_path:
            return
        try:
            os.makedirs(os.path.dirname(self.ready_path) or ".", exist_ok=True)
            listen_port = getattr(getattr(ctx, "options", None), "listen_port", None)
            payload = {
                "ready": True,
                "run_id": self.run_id,
                "port": listen_port,
                "pid": os.getpid(),
                "ts": round(time.time(), 3),
            }
            with open(self.ready_path, "w", encoding="utf-8") as f:
                json.dump(payload, f)
        except Exception as exc:
            ctx.log.warn(f"ReviewGateCapture ready marker write failed: {exc}")

    def _emit(self, record: dict):
        try:
            with open(self.out_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
        except Exception as exc:
            ctx.log.warn(f"ReviewGateCapture emit failed: {exc}")

    def response(self, flow: http.HTTPFlow):
        req = flow.request
        resp = flow.response
        host = req.pretty_host or req.host
        body_text = ""
        try:
            if req.raw_content and len(req.raw_content) <= 65536:
                body_text = req.get_text(strict=False) or ""
        except Exception:
            body_text = ""

        host_info = classify_host(host)
        signals = detect_sensitive_signals(req.pretty_url, dict(req.headers.items()), body_text)

        self._emit({
            "event": "http_flow",
            "ts": round(time.time(), 3),
            "method": req.method,
            "scheme": req.scheme,
            "host": host,
            "port": req.port,
            "path": req.path[:300],
            "url": req.pretty_url[:500],
            "status_code": resp.status_code if resp else None,
            "req_bytes": len(req.raw_content or b""),
            "resp_bytes": len(resp.raw_content or b"") if resp else 0,
            "content_type": resp.headers.get("content-type", "")[:100] if resp else "",
            "is_plaintext_http": req.scheme == "http",
            "is_apple_system": host_info["is_apple_system"],
            "tracker_categories": host_info["tracker_categories"],
            "sensitive_signals": signals,
        })

    def error(self, flow: http.HTTPFlow):
        req = flow.request
        host = req.pretty_host or req.host
        host_info = classify_host(host)
        self._emit({
            "event": "http_error",
            "ts": round(time.time(), 3),
            "method": req.method,
            "scheme": req.scheme,
            "host": host,
            "port": req.port,
            "url": req.pretty_url[:500],
            "error": str(flow.error),
            "is_apple_system": host_info["is_apple_system"],
            "tracker_categories": host_info["tracker_categories"],
        })

    def tls_failed_client(self, data: tls.TlsData):
        sni = data.context.client.sni or (data.context.server.address[0] if data.context.server.address else "unknown")
        host_info = classify_host(sni)
        self._emit({
            "event": "tls_failed_client",
            "ts": round(time.time(), 3),
            "host": sni,
            "note": "Client rejected MITM certificate (possible TLS pinning)",
            "is_apple_system": host_info["is_apple_system"],
            "tracker_categories": host_info["tracker_categories"],
        })


addons = [ReviewGateCapture()]
