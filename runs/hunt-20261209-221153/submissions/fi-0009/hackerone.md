<!-- HackerOne submission. Paste each block into the matching field. -->

**Title**

Missing security headers on http://127.0.0.1:41381/

**Severity**

medium (4.3)

**CVSS 3.1 vector**

`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N`

**Weakness**

missing security headers

**Asset**

http://127.0.0.1:41381/

**Description**

absent: Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy

**Steps to reproduce**

1. Send the request below to http://127.0.0.1:41381/.
2. Observe the response: HTTP 200.
3. The response contains the evidence quoted in this report: "Acme staging".

**Request**

```http
GET http://127.0.0.1:41381/ HTTP/1.1
```

**Response**

```http
HTTP/1.1 200
```

```
<!doctype html><html><head><title>Acme staging</title></head><body>
<h1>Acme staging</h1><p>build 4171</p></body></html>
```

**Impact**

Anyone who can reach http://127.0.0.1:41381/ can rely on the browser's defaults alone.

**Remediation**

Send the missing headers from the web server or CDN.

**References**

- https://owasp.org/www-project-secure-headers/
