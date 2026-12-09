# /.git/config is publicly readable on 127.0.0.1

- Severity: high (7.5) CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
- Affected asset: http://127.0.0.1:46755/
- Category: exposed secret file

## Summary

/.git/config returned 200 and the body contains [core]

## Steps to reproduce

1. Send the request below to http://127.0.0.1:46755/.git/config.
2. Observe the response: HTTP 200.
3. The response contains the evidence quoted in this report: "[core]
	repositoryformatversion = 0
	filemode = true
[remote "origin"]
	url = https://github.com/acme/staging.git".

## Request

```http
GET http://127.0.0.1:46755/.git/config HTTP/1.1
```

## Response

```http
HTTP/1.1 200
```

```
[core]
	repositoryformatversion = 0
	filemode = true
[remote "origin"]
	url = https://github.com/acme/staging.git
```

## Impact

Anyone who can reach http://127.0.0.1:46755/ can read a file that should be private.

## Suggested fix

Remove the file from the web root and rotate anything it exposed.

## Evidence

- Request: `GET http://127.0.0.1:46755/.git/config`
  Response status: 200
  Quoted from the response: `[core]
	repositoryformatversion = 0
	filemode = true
[remote "origin"]
	url = https://github.com/acme/staging.git`
  Body sha256: `sha256:fa41cea020011bc02c03ad4a7a7b17204ff592f97f43efcde4e53e411f869290`

## References

- https://owasp.org/www-project-secure-headers/
