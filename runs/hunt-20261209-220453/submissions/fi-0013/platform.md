# /.env is publicly readable on 127.0.0.1

- Severity: high (7.5) CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
- Affected asset: http://127.0.0.1:46755/
- Category: exposed secret file

## Summary

/.env returned 200 and the body contains APP_KEY=

## Steps to reproduce

1. Send the request below to http://127.0.0.1:46755/.env.
2. Observe the response: HTTP 200.
3. The response contains the evidence quoted in this report: "APP_KEY=base64:q2FkZWFkYmVlZg==
DB_PASSWORD=hunter2".

## Request

```http
GET http://127.0.0.1:46755/.env HTTP/1.1
```

## Response

```http
HTTP/1.1 200
```

```
APP_KEY=base64:q2FkZWFkYmVlZg==
DB_PASSWORD=hunter2
```

## Impact

Anyone who can reach http://127.0.0.1:46755/ can read a file that should be private.

## Suggested fix

Remove the file from the web root and rotate anything it exposed.

## Evidence

- Request: `GET http://127.0.0.1:46755/.env`
  Response status: 200
  Quoted from the response: `APP_KEY=base64:q2FkZWFkYmVlZg==
DB_PASSWORD=hunter2`
  Body sha256: `sha256:6d90e4452b39cbe25f5122ca40f842a0a1fba63006d20dee009bdce4d2b12f0e`

## References

- https://owasp.org/www-project-secure-headers/
