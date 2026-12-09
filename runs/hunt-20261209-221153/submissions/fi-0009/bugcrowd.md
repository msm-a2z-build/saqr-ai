<!-- Bugcrowd submission: VRT category, priority and the evidence blocks. -->

**Title**

Missing security headers on http://127.0.0.1:41381/

**VRT category**

missing security headers

**Priority**

P3 (medium, CVSS 4.3)

**CVSS 3.1 vector**

`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N`

**Target**

http://127.0.0.1:41381/

**Description**

absent: Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy

**Reproduction steps**

1. Send the request below to http://127.0.0.1:41381/.
2. Observe the response: HTTP 200.
3. The response contains the evidence quoted in this report: "Acme staging".

**Proof of concept**

```http
GET http://127.0.0.1:41381/ HTTP/1.1
```

```
<!doctype html><html><head><title>Acme staging</title></head><body>
<h1>Acme staging</h1><p>build 4171</p></body></html>
```

**Impact**

Anyone who can reach http://127.0.0.1:41381/ can rely on the browser's defaults alone.

**Remediation suggestion**

Send the missing headers from the web server or CDN.

