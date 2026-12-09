# Missing security headers on http://127.0.0.1:41381/

- Severity: medium (4.3) CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N
- Affected asset: http://127.0.0.1:41381/
- Category: missing security headers

## Summary

absent: Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy

## Steps to reproduce

1. Send the request below to http://127.0.0.1:41381/.
2. Observe the response: HTTP 200.
3. The response contains the evidence quoted in this report: "Acme staging".

## Request

```http
GET http://127.0.0.1:41381/ HTTP/1.1
```

## Response

```http
HTTP/1.1 200
```

```
<!doctype html><html><head><title>Acme staging</title></head><body>
<h1>Acme staging</h1><p>build 4171</p></body></html>
```

## Impact

Anyone who can reach http://127.0.0.1:41381/ can rely on the browser's defaults alone.

## Suggested fix

Send the missing headers from the web server or CDN.

## Evidence

- Request: `GET http://127.0.0.1:41381/`
  Response status: 200
  Quoted from the response: `Acme staging`
  Body sha256: `sha256:703cb76c45de9743e4261df272cf9c4017074e1c432260f34eaf45412d01ccaa`

## References

- https://owasp.org/www-project-secure-headers/
