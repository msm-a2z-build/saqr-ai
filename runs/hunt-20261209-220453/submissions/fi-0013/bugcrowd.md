<!-- Bugcrowd submission: VRT category, priority and the evidence blocks. -->

**Title**

/.env is publicly readable on 127.0.0.1

**VRT category**

exposed secret file

**Priority**

P2 (high, CVSS 7.5)

**CVSS 3.1 vector**

`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`

**Target**

http://127.0.0.1:46755/

**Description**

/.env returned 200 and the body contains APP_KEY=

**Reproduction steps**

1. Send the request below to http://127.0.0.1:46755/.env.
2. Observe the response: HTTP 200.
3. The response contains the evidence quoted in this report: "APP_KEY=base64:q2FkZWFkYmVlZg==
DB_PASSWORD=hunter2".

**Proof of concept**

```http
GET http://127.0.0.1:46755/.env HTTP/1.1
```

```
APP_KEY=base64:q2FkZWFkYmVlZg==
DB_PASSWORD=hunter2
```

**Impact**

Anyone who can reach http://127.0.0.1:46755/ can read a file that should be private.

**Remediation suggestion**

Remove the file from the web root and rotate anything it exposed.

