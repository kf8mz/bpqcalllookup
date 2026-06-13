#!/usr/bin/env python3
"""
callsign_lookup.py  –  LinBPQ callsign lookup application
Runs as an inetd service; stdin/stdout are the user's packet session.

Primary source  : QRZ.com XML (requires XML subscription)
Fallback sources: callook.info (US), hamdb.org (US + some DX)

Usage from the node:  C LOOK
Then type a callsign at the prompt and press Enter.
Type Q or B to quit.
"""

import sys
import signal
import requests
import xml.etree.ElementTree as ET

# ──────────────────────────────────────────────
# CONFIGURATION  – fill in your QRZ credentials
QRZ_USERNAME    = "YOUR_QRZ_USERNAME"
QRZ_PASSWORD    = "YOUR_QRZ_PASSWORD"

QRZ_SESSION_URL = "https://xmldata.qrz.com/xml/current/"
CALLOOK_URL     = "https://callook.info/{}/json"
HAMDB_URL       = "https://api.hamdb.org/v1/{}/json/linbpq-lookup"
TIMEOUT_SEC     = 8
# ──────────────────────────────────────────────

_qrz_session_key = None   # cached for the lifetime of this process


def flush(text: str):
    """Write to stdout and flush immediately (required for inetd)."""
    sys.stdout.write(text)
    sys.stdout.flush()


# ── QRZ XML ───────────────────────────────────

def qrz_get_session() -> str:
    """Authenticate with QRZ and return a session key."""
    global _qrz_session_key
    if _qrz_session_key:
        return _qrz_session_key
    r = requests.get(
        QRZ_SESSION_URL,
        params={"username": QRZ_USERNAME, "password": QRZ_PASSWORD, "agent": "linbpq-lookup"},
        timeout=TIMEOUT_SEC,
    )
    root = ET.fromstring(r.text)
    ns = {"q": "http://xmldata.qrz.com"}
    session = root.find("q:Session", ns)
    if session is None:
        raise RuntimeError("No session element in QRZ response")
    err = session.findtext("q:Error", namespaces=ns)
    if err:
        raise RuntimeError(f"QRZ auth error: {err}")
    key = session.findtext("q:Key", namespaces=ns)
    if not key:
        raise RuntimeError("No session key returned by QRZ")
    _qrz_session_key = key
    return key


def lookup_qrz(call: str) -> str:
    """Look up a callsign via QRZ XML. Returns formatted string or None."""
    global _qrz_session_key
    try:
        key = qrz_get_session()
        r = requests.get(
            QRZ_SESSION_URL,
            params={"s": key, "callsign": call.upper()},
            timeout=TIMEOUT_SEC,
        )
        root = ET.fromstring(r.text)
        ns = {"q": "http://xmldata.qrz.com"}

        # Check for session errors (expired key, etc.)
        session = root.find("q:Session", ns)
        if session is not None:
            err = session.findtext("q:Error", namespaces=ns)
            if err and "Session Timeout" in err:
                # Re-authenticate once and retry
                _qrz_session_key = None
                key = qrz_get_session()
                r = requests.get(
                    QRZ_SESSION_URL,
                    params={"s": key, "callsign": call.upper()},
                    timeout=TIMEOUT_SEC,
                )
                root = ET.fromstring(r.text)

        c = root.find("q:Callsign", ns)
        if c is None:
            return None

        def g(tag):
            return c.findtext(f"q:{tag}", namespaces=ns) or ""

        call_out = g("call")
        fname    = g("fname")
        name     = g("name")
        addr1    = g("addr1")
        addr2    = g("addr2")
        state    = g("state")
        country  = g("country")
        cls_     = g("class")
        expires  = g("expdate")  # expiry date
        grid     = g("grid")
        lat      = g("lat")
        lon      = g("lon")
        email    = g("email")
        bio      = g("bio")      # non-empty if they have a bio page

        lines = [
            f"Callsign : {call_out}",
            f"Name     : {fname} {name}".strip(),
            f"Address  : {addr1}, {addr2}, {state}  {country}",
            f"Class    : {cls_}   Expires: {expires}",
            f"Grid     : {grid}   Lat/Lon: {lat},{lon}",
        ]
        if email:
            lines.append(f"Email    : {email}")
        if bio:
            lines.append(f"QRZ Bio  : https://www.qrz.com/db/{call_out}")
        lines.append("Source   : QRZ.com XML")

        return "\r\n".join(lines) + "\r\n"

    except Exception as e:
        return None


# ── Fallback sources ──────────────────────────

def lookup_callook(call: str) -> str:
    try:
        r = requests.get(CALLOOK_URL.format(call.upper()), timeout=TIMEOUT_SEC)
        data = r.json()
        if data.get("status") != "VALID":
            return None
        name    = data.get("name", "?")
        addr    = data.get("address", {})
        line1   = addr.get("line1", "")
        line2   = addr.get("line2", "")
        lic     = data.get("current", {})
        cls_    = lic.get("operClass", "?")
        expires = lic.get("expires", "?")
        grid    = data.get("location", {}).get("gridsquare", "?")
        lat     = data.get("location", {}).get("latitude", "?")
        lon     = data.get("location", {}).get("longitude", "?")
        return (
            f"Callsign : {call.upper()}\r\n"
            f"Name     : {name}\r\n"
            f"Address  : {line1}, {line2}\r\n"
            f"Class    : {cls_}   Expires: {expires}\r\n"
            f"Grid     : {grid}   Lat/Lon: {lat},{lon}\r\n"
            f"Source   : callook.info\r\n"
        )
    except Exception:
        return None


def lookup_hamdb(call: str) -> str:
    try:
        r = requests.get(HAMDB_URL.format(call.upper()), timeout=TIMEOUT_SEC)
        data = r.json()
        msgs = data.get("hamdb", {}).get("messages", {}).get("status", "")
        if msgs == "NOT_FOUND":
            return None
        c = data.get("hamdb", {}).get("callsign", {})
        if not c:
            return None
        fname = c.get("fname", "")
        name  = c.get("name", "")
        addr  = c.get("addr2", "")
        state = c.get("state", "")
        cntry = c.get("country", "")
        cls_  = c.get("class", "?")
        exp   = c.get("expires", "?")
        grid  = c.get("grid", "?")
        lat   = c.get("lat", "?")
        lon   = c.get("lon", "?")
        return (
            f"Callsign : {call.upper()}\r\n"
            f"Name     : {fname} {name}\r\n"
            f"Address  : {addr}, {state}  {cntry}\r\n"
            f"Class    : {cls_}   Expires: {exp}\r\n"
            f"Grid     : {grid}   Lat/Lon: {lat},{lon}\r\n"
            f"Source   : hamdb.org\r\n"
        )
    except Exception:
        return None


def do_lookup(call: str) -> str:
    """Try QRZ first, then callook, then hamdb."""
    result = lookup_qrz(call)
    if result:
        return result
    result = lookup_callook(call)
    if result:
        return result
    result = lookup_hamdb(call)
    if result:
        return result
    return f"No data found for {call.upper()}.\r\n"


def main():
    # LinBPQ sends the connecting user's callsign as the first line on stdin.
    # Read it but we don't strictly need it here.
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)

    try:
        user_call = sys.stdin.readline().strip()
    except Exception:
        user_call = "UNKNOWN"

    flush(
        f"\r\nCallsign Lookup  –  connected as {user_call}\r\n"
        "Enter a callsign to look up, or Q to quit.\r\n"
    )

    quit_cmds = {"q", "b", "bye", "quit", "exit"}

    while True:
        flush("Callsign> ")
        try:
            line = sys.stdin.readline()
        except Exception:
            break
        if not line:          # EOF / disconnected
            break

        query = line.strip().upper()

        if not query:
            continue

        if query.lower() in quit_cmds:
            flush("73 de Lookup!  Bye.\r\n")
            break

        # Basic sanity check – AX.25 callsigns are 3-7 chars, optional -N SSID
        base = query.split("-")[0]
        if not (2 <= len(base) <= 7 and base.isalnum()):
            flush("Invalid callsign format. Try again.\r\n")
            continue

        flush("Looking up...\r\n")
        result = do_lookup(query)
        flush(result + "\r\n")


if __name__ == "__main__":
    main()
