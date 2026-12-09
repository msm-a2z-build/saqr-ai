<!-- Bugcrowd submission: VRT category, priority and the evidence blocks. -->

**Title**

/.git/config is publicly readable on 127.0.0.1

**VRT category**

exposed secret file

**Priority**

P2 (high, CVSS 7.5)

**CVSS 3.1 vector**

`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`

**Target**

http://127.0.0.1:46755/

**Description**

/.git/config returned 200 and the body contains [core]

**Reproduction steps**

1. Send the request below to http://127.0.0.1:46755/.git/config.
2. Observe the response: HTTP 200.
3. The response contains the evidence quoted in this report: "[core]
	repositoryformatversion = 0
	filemode = true
[remote "origin"]
	url = https://github.com/acme/staging.git".

**Proof of concept**

```http
GET http://127.0.0.1:46755/.git/config HTTP/1.1
```

```
[core]
	repositoryformatversion = 0
	filemode = true
[remote "origin"]
	url = https://github.com/acme/staging.git
```

**Impact**

Anyone who can reach http://127.0.0.1:46755/ can read a file that should be private.

**Remediation suggestion**

Remove the file from the web root and rotate anything it exposed.

