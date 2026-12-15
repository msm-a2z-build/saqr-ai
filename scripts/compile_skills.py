#!/usr/bin/env python3
"""The skill compiler: technique families in, runnable YAMLs out.

The catalog holds 2,006 imported prose skills, almost none of which declare tools, so the gate
refuses them. Hand-writing a procedure for every technique in the corpus one file at a time does
not scale, so this compiler is the third thing: a database of technique templates, each of which
expands to one runnable skill that the real loader lints and the real runner executes.

What it will not do:

  * it will not emit a skill whose rule kind is not one the runner evaluates;
  * it will not emit a skill that does not pass `lint()`, because a generated skill that cannot
    load is worse than no skill;
  * it will not count a template as a skill twice: names are checked against the directory and
    against each other, and a collision is a build failure, not a silent overwrite.

Every generated file carries a header comment saying what the procedure does and what it refuses
to claim. The report the compiler writes is the honest count of what loaded, not what was
attempted.
"""
from __future__ import annotations

import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
OUT = REPO / "skills" / "runnable"
sys.path.insert(0, str(REPO / "packages" / "core"))
from nawa_core.skills.runnable import load, discover, SkillRunError  # noqa: E402

CONTROL = "/saqr-not-here-9c1f"

EXISTS = {p.stem for p in OUT.glob("*.yaml")}
#: names the compiler itself wrote in an earlier run, from the last report. Overwriting those is
#: regeneration; overwriting a hand-written skill is a collision and the build stops.
OWN: set = set()
_REPORT_PATH = REPO / "skills" / "compiled_report.json"
if _REPORT_PATH.exists():
    try:
        OWN = set((_REPORT_PATH.read_text(encoding="utf-8") and
                   __import__("yaml").safe_load(_REPORT_PATH.read_text(encoding="utf-8")) or
                   {}).get("compiled_names") or [])
    except Exception:  # noqa: BLE001 - a corrupt report means nothing is owned
        OWN = set()


def dump(name: str, doc: dict, note: str) -> Path:
    """Write one skill file. Overwriting a hand-written skill is a hard failure."""
    if name in EXISTS and name not in OWN:
        raise SystemExit("name collision: " + name + " already exists and was not compiler-written")
    note_lines = "\n".join("# " + line for line in note.strip().splitlines())
    header = ("# A skill that runs: " + name + ", produced by the skill compiler.\n#\n"
              + note_lines + "\n")
    body = yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=100)
    path = OUT / (name + ".yaml")
    path.write_text(header + body, encoding="utf-8")
    load(path)  # the real loader and lint, before anything else sees the file
    EXISTS.add(name)
    return path


# ---------------------------------------------------------------------------
# builders


def target_input(help_text: str = "the site root, for example https://host") -> dict:
    return {"name": "target", "kind": "url", "required": True, "help": help_text}


def control_input() -> dict:
    return {"name": "control", "kind": "path", "required": False, "default": CONTROL,
            "help": "a path the server should not have, used as the comparison control"}


def path_input(default: str, help_text: str) -> dict:
    return {"name": "path", "kind": "path", "required": False, "default": default,
            "help": help_text}


def marker_skill(name: str, desc: str, paths: list, markers: list, severity: str,
                 note: str, statuses: list | None = None) -> Path:
    """Control first, then one GET per path; a marker on a 200 that the control does not carry."""
    steps = [{"id": "control", "tool": "http", "args": {"url": "{target}{control}"}}]
    for i, path in enumerate(paths):
        steps.append({"id": "p" + str(i), "tool": "http", "args": {"url": "{target}" + path}})
    rule = {"kind": "body_marker", "baseline": "control", "markers": list(markers),
            "check_id": "web-" + name, "severity": severity}
    if statuses:
        rule["statuses"] = statuses
    doc = {"name": name, "version": 1, "domain": "web", "description": desc,
           "inputs": [target_input(), control_input()], "steps": steps,
           "proof": {"kind": "records", "record_kind": "http", "min": 2},
           "allowed_tools": ["http"], "rule": rule, "notes": note}
    return dump(name, doc, note)


def bypass_skill(name: str, desc: str, variants: list, note: str, severity: str = "high") -> Path:
    """Baseline plus the shapes a proxy and a backend disagree about; below 400 wins over 400."""
    steps = [{"id": "baseline", "tool": "http", "args": {"url": "{target}{path}"}}]
    for v in variants:
        args: dict = {"url": "{target}{path}" + v.get("suffix", "")}
        if v.get("headers"):
            args["headers"] = v["headers"]
        if v.get("method"):
            args["method"] = v["method"]
        steps.append({"id": v["id"], "tool": "http", "args": args})
    doc = {"name": name, "version": 1, "domain": "web", "description": desc,
           "inputs": [target_input(), path_input("", "the path the server refuses, for example /admin")],
           "steps": steps, "proof": {"kind": "records", "record_kind": "http", "min": 2},
           "allowed_tools": ["http"],
           "rule": {"kind": "status_bypass", "baseline": "baseline", "check_id": "web-" + name,
                    "severity": severity},
           "notes": note}
    return dump(name, doc, note)


def reflect_skill(name: str, desc: str, kind: str, variant: dict, header: str, marker: str,
                  severity: str, note: str, title: str = "") -> Path:
    """One baseline, one variant that carries the probe, and the marker must come back."""
    args: dict = {"url": "{target}{path}" + variant.get("suffix", "")}
    if variant.get("headers"):
        args["headers"] = variant["headers"]
    rule: dict = {"kind": kind, "baseline": "baseline", "variant": "variant", "marker": marker,
                  "check_id": "web-" + name, "severity": severity}
    if header:
        rule["header"] = header
    if title:
        rule["title"] = title
    doc = {"name": name, "version": 1, "domain": "web", "description": desc,
           "inputs": [target_input(), path_input("", "the endpoint to probe, for example /go")],
           "steps": [{"id": "baseline", "tool": "http", "args": {"url": "{target}{path}"}},
                     {"id": "variant", "tool": "http", "args": args}],
           "proof": {"kind": "records", "record_kind": "http", "min": 2},
           "allowed_tools": ["http"], "rule": rule, "notes": note}
    return dump(name, doc, note)


def header_absent_skill(name: str, desc: str, header: str, severity: str, note: str,
                        schemes: list | None = None) -> Path:
    entry: dict = {"name": header}
    if schemes:
        entry["schemes"] = schemes
    doc = {"name": name, "version": 1, "domain": "web", "description": desc,
           "inputs": [target_input(), path_input("/", "the path to read, for example /")],
           "steps": [{"id": "baseline", "tool": "http", "args": {"url": "{target}{path}"}}],
           "proof": {"kind": "records", "record_kind": "http", "min": 1},
           "allowed_tools": ["http"],
           "rule": {"kind": "header_check", "step": "baseline", "mode": "absent",
                    "check_id": "web-" + name, "severity": severity, "headers": [entry]},
           "notes": note}
    return dump(name, doc, note)


def header_banner_skill(name: str, desc: str, header: str, severity: str, note: str) -> Path:
    doc = {"name": name, "version": 1, "domain": "web", "description": desc,
           "inputs": [target_input(), path_input("/", "the path to read, for example /")],
           "steps": [{"id": "baseline", "tool": "http", "args": {"url": "{target}{path}"}}],
           "proof": {"kind": "records", "record_kind": "http", "min": 1},
           "allowed_tools": ["http"],
           "rule": {"kind": "header_check", "step": "baseline", "mode": "banner",
                    "check_id": "web-" + name, "severity": severity, "headers": [{"name": header}]},
           "notes": note}
    return dump(name, doc, note)


def cookie_skill(name: str, desc: str, path: str, path_help: str, note: str) -> Path:
    doc = {"name": name, "version": 1, "domain": "web", "description": desc,
           "inputs": [target_input(), path_input(path, path_help)],
           "steps": [{"id": "baseline", "tool": "http", "args": {"url": "{target}{path}"}}],
           "proof": {"kind": "records", "record_kind": "http", "min": 1},
           "allowed_tools": ["http"],
           "rule": {"kind": "cookie_flags", "step": "baseline", "check_id": "web-" + name,
                    "severity": "low",
                    "flags": [{"name": "httponly", "severity": "low"},
                              {"name": "samesite", "severity": "low"},
                              {"name": "secure", "schemes": ["https"], "severity": "medium"}]},
           "notes": note}
    return dump(name, doc, note)


def plain_http_skill(name: str, desc: str, path: str, path_help: str, note: str) -> Path:
    doc = {"name": name, "version": 1, "domain": "web", "description": desc,
           "inputs": [target_input("the site root over http, for example http://host"),
                      path_input(path, path_help)],
           "steps": [{"id": "baseline", "tool": "http", "args": {"url": "{target}{path}"}}],
           "proof": {"kind": "records", "record_kind": "http", "min": 1},
           "allowed_tools": ["http"],
           "rule": {"kind": "plain_http", "step": "baseline", "check_id": "web-" + name,
                    "severity": "medium"},
           "notes": note}
    return dump(name, doc, note)


# ---------------------------------------------------------------------------
# the technique database

MARKER_DB = [
    # (name, description, paths, markers, severity, note)
    ("env-files",
     "Ask for the filenames a dotenv file hides under when a deployment copies it into the web "
     "root, and raise each one that answered with the shape of a real dotenv body.",
     ["/.env", "/.env.bak", "/.env.backup", "/.env.dev", "/.env.development", "/.env.local",
      "/.env.old", "/.env.prod", "/.env.production", "/.env.save", "/.env.sample", "/.env.stage",
      "/.env.staging", "/.env.test", "/.env.txt", "/.env.example", "/.env~"],
     ["APP_KEY=", "DB_PASSWORD=", "AWS_SECRET", "SECRET_KEY=", "DATABASE_URL=", "API_KEY=",
      "SMTP_PASSWORD=", "JWT_SECRET=", "STRIPE_KEY="],
     "high",
     "A dotenv body is configuration and often credentials, so the severity is high. The marker is "
     "a KEY=value line shape, not the word env, so an application page that happens to mention "
     "environment variables is not raised."),
    ("composer-files",
     "Ask for the PHP dependency files a deploy should never have copied, and raise each one that "
     "answered with a real composer document.",
     ["/composer.json", "/composer.lock", "/composer.phar"],
     ['"require"', '"autoload"', '"name":', '"packages":'],
     "medium",
     "composer.lock names every dependency and version the server runs, which is the map an "
     "attacker reads before choosing a published exploit. The marker is composer JSON structure, "
     "not a path word."),
    ("node-package-files",
     "Ask for the JavaScript dependency files a build should have left behind, and raise each one "
     "that answered with a real dependency tree.",
     ["/package.json", "/package-lock.json", "/yarn.lock", "/pnpm-lock.yaml"],
     ['"dependencies"', '"devDependencies"', '"version":', '"resolved":'],
     "medium",
     "A lock file lists exact versions, which turns a name into a known CVE. The markers are lock "
     "file structure, so a marketing page that says package is not raised."),
    ("docker-files",
     "Ask for the container files a deploy should never have copied, and raise each one that "
     "answered with a real Dockerfile or compose document.",
     ["/Dockerfile", "/Dockerfile.bak", "/docker-compose.yml", "/docker-compose.yaml",
      "/docker-compose.override.yml", "/.dockerignore"],
     ["FROM ", "services:", "image:", "build:", "ENTRYPOINT"],
     "medium",
     "A Dockerfile names the base image, the build steps and often the secrets passed as build "
     "args. The markers are instruction shapes, not the word docker."),
    ("cicd-files",
     "Ask for the pipeline definitions a repository should keep private, and raise each one that "
     "answered with a real pipeline document.",
     ["/.github/workflows", "/.gitlab-ci.yml", "/.travis.yml", "/Jenkinsfile",
      "/bitbucket-pipelines.yml", "/.circleci/config.yml", "/azure-pipelines.yml",
      "/.drone.yml", "/cloudbuild.yaml"],
     ["jobs:", "pipeline:", "steps:", "deploy", "runs-on:"],
     "medium",
     "A pipeline file names the deploy targets, the secrets' variable names and the branches that "
     "ship. The markers are pipeline structure, so an HTML page about CI is not raised."),
    ("kubernetes-manifests",
     "Ask for the manifest paths a kubectl apply leaves behind, and raise each one that answered "
     "with a real Kubernetes object document.",
     ["/deployment.yaml", "/k8s/", "/kubernetes/", "/kube/", "/manifests/", "/charts/"],
     ["kind: Deployment", "kind: Service", "apiVersion:", "containers:"],
     "medium",
     "A manifest names the images, the environment variables and often the secrets mounted into "
     "pods. The marker is object structure, not the word kubernetes."),
    ("ide-files",
     "Ask for the editor state a developer should not have committed to the web root, and raise "
     "each one that answered with editor content.",
     ["/.idea/workspace.xml", "/.idea/", "/.vscode/settings.json", "/.vscode/",
      "/.project", "/.classpath", "/.settings/", "/index.php.bak"],
     ["com.intellij", "IntelliJ", "vscode", "org.eclipse"],
     "low",
     "Editor state files hold local paths, open files and sometimes embedded credentials. The "
     "markers are editor namespaces, so a page that merely mentions an editor is not raised."),
    ("sql-dumps",
     "Ask for the database dumps a backup script should have written anywhere else, and raise each "
     "one that answered with SQL.",
     ["/dump.sql", "/db.sql", "/database.sql", "/backup.sql", "/data.sql", "/dbdump.sql",
      "/mysql.sql", "/database.zip", "/db.sqlite.sql", "/sql/dump.sql"],
     ["INSERT INTO", "CREATE TABLE", "-- MySQL dump", "-- PostgreSQL database dump"],
     "high",
     "A SQL dump is the database: users, password hashes, and everything else. The marker is SQL "
     "statement shape, so a page about databases is not raised."),
    ("log-files",
     "Ask for the log files a web root should never hold, and raise each one that answered with "
     "log lines.",
     ["/logs/", "/logs/access.log", "/logs/error.log", "/logs/app.log", "/access.log",
      "/error.log", "/debug.log", "/app.log", "/laravel.log", "/storage/logs/laravel.log",
      "/var/log/access.log"],
     ["GET ", "POST ", "ERROR", "Traceback", "Exception", "WARN"],
     "medium",
     "A request log hands out internal paths, parameter names and sometimes session ids. The "
     "markers are log line shapes, so a page about logging is not raised."),
    ("backup-archives",
     "Ask for the archives a backup job should not have left in the web root, and raise each one "
     "that answered with archive bytes.",
     ["/backup.zip", "/backup.tar.gz", "/backup.tar", "/site.zip", "/www.zip", "/web.zip",
      "/app.zip", "/backup.7z", "/backup.rar", "/dump.zip", "/site.tar.gz", "/www.tar.gz",
      "/backup.old.zip", "/archive.zip"],
     ["PK", "RAR", "7z\xbc\xaf", "\x1f\x8b"],
     "medium",
     "Archive bytes start with a fixed magic number, so the marker is the magic, not the filename "
     "word backup. A 200 that is an application page is not raised."),
    ("admin-panels",
     "Ask for the paths an administration panel usually lives at, and raise each one that answered "
     "with a login form.",
     ["/admin", "/administrator", "/admin/login", "/panel", "/dashboard", "/manager", "/console",
      "/cpanel", "/adminpanel", "/wp-admin", "/admin.php", "/backend"],
     ["<form", "login", "password", "sign in"],
     "low",
     "An administration panel that answers publicly is an observation, not a break: plenty are "
     "published on purpose behind a VPN or an allowlist that answers differently to a browser. "
     "The finding states which paths answered and stops, which is why the severity stays low."),
    ("php-configs",
     "Ask for the PHP configuration files a deploy should never have copied, and raise each one "
     "that answered with configuration content.",
     ["/php.ini", "/php.ini.bak", "/.user.ini", "/php-fpm.conf", "/php5.ini"],
     ["memory_limit", "upload_max_filesize", "[PHP]", "display_errors"],
     "medium",
     "php.ini names extension directories, error destinations and resource limits. The markers are "
     "directive names, so a page about PHP is not raised."),
    ("asp-configs",
     "Ask for the ASP.NET configuration files a deploy should never have copied, and raise each "
     "one that answered with configuration content.",
     ["/web.config", "/web.config.bak", "/web.config.old", "/web.config~", "/Web.config",
      "/global.asax", "/Global.asax"],
     ["<configuration", "<system.web", "connectionString", "<appSettings"],
     "high",
     "web.config carries connection strings, which are credentials. The markers are configuration "
     "element shapes, so an application error page is not raised."),
    ("java-configs",
     "Ask for the servlet configuration a packaged war should keep inside the archive, and raise "
     "each one that answered with configuration content.",
     ["/WEB-INF/web.xml", "/META-INF/MANIFEST.MF", "/META-INF/context.xml",
      "/WEB-INF/applicationContext.xml", "/WEB-INF/classes/", "/WEB-INF/"],
     ["<web-app", "web-app_", "Manifest-Version", "servlet", "<beans"],
     "high",
     "WEB-INF holds the deployment descriptor and the compiled classes. The marker is descriptor "
     "structure, so a page that mentions Java is not raised."),
    ("actuator-deep",
     "Ask for the Spring Boot actuator endpoints that carry the application's interior, and raise "
     "each one that answered with actuator content.",
     ["/actuator/env", "/actuator/heapdump", "/actuator/mappings", "/actuator/beans",
      "/actuator/configprops", "/actuator/gateway/routes", "/actuator/logfile",
      "/actuator/threaddump", "/actuator/scheduledtasks"],
     ['"propertySources"', '"_links"', '"contexts"', '"routes"', '"beans"'],
     "high",
     "The env endpoint lists properties including secrets, and the heap dump carries the heap. The "
     "markers are actuator JSON shapes, so a bare /actuator index that only lists health is not "
     "what this skill reads."),
    ("graphiql-ui",
     "Ask for the GraphQL development consoles a production deploy should have switched off, and "
     "raise each one that answered with a console page.",
     ["/graphiql", "/graphiql/index.html", "/graphql/graphiql", "/playground", "/altair",
      "/graphql/playground"],
     ["GraphiQL", "graphiql", "Altair", "GraphQL Playground"],
     "low",
     "A console is an interface, not a break, and many APIs publish one on purpose. The finding "
     "states which paths answered with a console and stops, which is why the severity stays low."),
    ("observability-panels",
     "Ask for the dashboards an operations team usually runs on the same host, and raise each one "
     "that answered with a dashboard page.",
     ["/kibana", "/grafana", "/grafana/login", "/prometheus", "/jaeger", "/zipkin", "/cerebro",
      "/prometheus/targets"],
     ["kibana", "Grafana", "prometheus", "jaeger", "zipkin", "Cerebro"],
     "low",
     "A dashboard answers publicly on plenty of internal-only deployments because an allowlist "
     "answers differently to a browser. The finding states which paths answered and stops."),
    ("message-brokers",
     "Ask for the broker consoles an operations team usually runs on the same host, and raise each "
     "one that answered with a console page.",
     ["/rabbitmq", "/rabbitmq/mgmt", "/activemq", "/kafka-ui", "/kafka", "/nats",
      "/rocketmq-console", "/rabbitmq/api/overview"],
     ["RabbitMQ", "ActiveMQ", "kafka-ui", "NATS", "overview"],
     "low",
     "The RabbitMQ management API answers JSON with queue names and connection lists when it is "
     "open. The markers are console and API shapes, so an application page is not raised."),
    ("cms-wordpress",
     "Ask for the WordPress surface a default install exposes, and raise each part that answered "
     "with WordPress content.",
     ["/wp-json", "/wp-content/", "/wp-login.php", "/xmlrpc.php", "/wp-includes/"],
     ['wp-json', "WordPress", "xmlrpc", "wp-content"],
     "low",
     "The REST root and xmlrpc answer on every default install, so this is a fingerprint, not a "
     "break. The finding names what answered so the owner can decide whether any part should be "
     "closed."),
    ("wp-user-enumeration",
     "Ask the WordPress REST users list, and raise it when it answers with a user array.",
     ["/wp-json/wp/v2/users", "/?rest_route=/wp/v2/users"],
     ['"avatar_urls"', '"capabilities"', '"slug"', '"name":'],
     "medium",
     "A users list that answers publicly hands out usernames, which is half of every login. The "
     "markers are REST user fields, so a page that mentions users is not raised."),
    ("cms-joomla",
     "Ask for the Joomla surface a default install exposes, and raise each part that answered with "
     "Joomla content.",
     ["/administrator/", "/administrator/index.php", "/language/en-GB/en-GB.xml", "/joomla/"],
     ["Joomla", "joomla"],
     "low",
     "The administrator path answers publicly on plenty of installs. This is a fingerprint and a "
     "path list for the owner to check, not a break."),
    ("cms-drupal",
     "Ask for the Drupal surface a default install exposes, and raise each part that answered with "
     "Drupal content.",
     ["/misc/drupal.js", "/core/misc/drupal.js", "/user/login", "/?q=user/login"],
     ["Drupal", "drupal"],
     "low",
     "The script path and the login form are fingerprints. The finding names what answered and "
     "stops."),
    ("cms-magento",
     "Ask for the Magento surface a default install exposes, and raise each part that answered "
     "with Magento content.",
     ["/magento_version", "/checkout/", "/customer/account/login"],
     ["Magento", "magento"],
     "low",
     "The version endpoint answers with a version string on a default install, which is exactly "
     "what an attacker reads before choosing a published exploit."),
    ("cms-typo3",
     "Ask for the TYPO3 surface a default install exposes, and raise each part that answered with "
     "TYPO3 content.",
     ["/typo3/", "/typo3/login"],
     ["TYPO3"],
     "low",
     "The backend path is a fingerprint. The finding names what answered and stops."),
    ("cms-ghost",
     "Ask for the Ghost surface a default install exposes, and raise each part that answered with "
     "Ghost content.",
     ["/ghost/", "/ghost/api", "/ghost/api/v4/content/posts/"],
     ["Ghost", '"posts"'],
     "low",
     "The admin path and content API are fingerprints. The finding names what answered and stops."),
    ("framework-django",
     "Ask for the Django surface a default install exposes, and raise each part that answered with "
     "Django content.",
     ["/admin/login/", "/accounts/login/", "/admin/"],
     ["Django", "Django site admin", "csrfmiddlewaretoken"],
     "low",
     "The admin login answers with its own marker on every default install. This is a "
     "fingerprint, not a break."),
    ("framework-laravel-telescope",
     "Ask for the Laravel Telescope dashboard, and raise it when it answers with Telescope "
     "content.",
     ["/telescope", "/telescope/requests", "/horizon", "/horizon/dashboard"],
     ["Telescope", "Horizon", "laravel"],
     "medium",
     "Telescope records every request with payloads and headers, so an open dashboard is a window "
     "into other users' traffic. The markers are the dashboard's own words."),
    ("laravel-ignition",
     "Ask for the Laravel Ignition error page and its paths, and raise it when it answers.",
     ["/_ignition", "/_ignition/health-check", "/_ignition/execute-solution", "/ignition"],
     ["Ignition", '"flare"', "health-check"],
     "high",
     "Ignition is the error page the laravel-ignition RCE was found through, so an open endpoint "
     "is raised at high severity. This skill sends GET only: the execute-solution path is read, "
     "not called with a solution, and the record says so."),
    ("framework-rails",
     "Ask for the Rails development surface a production deploy should not serve, and raise each "
     "part that answered.",
     ["/rails/info/prop", "/rails/info/routes", "/rails/mailers"],
     ["Rails", "Puma", "ruby"],
     "low",
     "The info routes are a development mode feature. Their presence means the app runs in a mode "
     "that serves internals, which is the finding."),
    ("aspnet-trace",
     "Ask for the ASP.NET tracing and error views a production deploy should have disabled, and "
     "raise each one that answered.",
     ["/trace.axd", "/elmah.axd", "/elmah/elmah.axd", "/elmah"],
     ["ELMAH", "Trace.axd", "Request Details", "error log"],
     "high",
     "ELMAH stores every error with stack traces and request data. The markers are the views' own "
     "words."),
    ("server-tomcat",
     "Ask for the Tomcat surface a default install exposes, and raise each part that answered with "
     "Tomcat content.",
     ["/docs/", "/examples/", "/host-manager/html", "/manager/status", "/tomcat-docs/"],
     ["Tomcat", "Apache Tomcat"],
     "low",
     "The docs and examples are fingerprints of a default install. The finding names what "
     "answered and stops."),
    ("tomcat-manager",
     "Ask for the Tomcat manager application, and raise it when it answers with the manager page "
     "or an auth challenge that names it.",
     ["/manager/html", "/manager/text/list", "/manager/html/list"],
     ["Tomcat Web Application Manager", '"OK"', 'Manager app'],
     "medium",
     "The manager deploys and undeploys applications, so an open manager is one step from code "
     "execution. A 401 whose realm names the manager is reported too, because it advertises the "
     "endpoint; the text API answering OK is the stronger finding."),
    ("server-weblogic",
     "Ask for the WebLogic console, and raise it when it answers with the console login.",
     ["/console/login/LoginForm.jsp", "/console"],
     ["WebLogic", "Oracle WebLogic"],
     "low",
     "The console path is a fingerprint. The finding names what answered and stops."),
    ("server-jboss",
     "Ask for the JBoss management surfaces an older install exposes, and raise each one that "
     "answered.",
     ["/web-console/", "/admin-console/", "/jmx-console/", "/status"],
     ["JBoss", "jboss", "JBossWeb"],
     "low",
     "The jmx-console answers with its own title on an open install. The finding names what "
     "answered and stops."),
    ("phpmyadmin-adminer",
     "Ask for the database administration tools a web root should not publish, and raise each one "
     "that answered with a login page.",
     ["/phpmyadmin/", "/pma/", "/adminer.php", "/adminer", "/sql/", "/mysql/"],
     ["phpMyAdmin", "Adminer", "phpMyAdmin setup"],
     "medium",
     "A database tool on the same host as the database is one credential from everything. The "
     "markers are the tools' own words."),
    ("jenkins-exposed",
     "Ask for the Jenkins surface, and raise each part that answered with Jenkins content.",
     ["/jenkins", "/jenkins/script", "/jenkins/manage", "/script"],
     ["Jenkins", "Groovy"],
     "medium",
     "The script console runs Groovy on the server, so an open console is one step from code "
     "execution. The markers are Jenkins' own words."),
    ("gitlab-exposed",
     "Ask for the GitLab surface on the same host, and raise it when it answers with GitLab "
     "content.",
     ["/gitlab", "/users/sign_in", "/gitlab/users/sign_in"],
     ["GitLab", "gitlab"],
     "low",
     "GitLab on the same host as the application widens what one stolen credential opens. This is "
     "a fingerprint, not a break."),
    ("k8s-dashboard",
     "Ask for the Kubernetes dashboard and the API surface a cluster exposes, and raise each part "
     "that answered with cluster content.",
     ["/dashboard", "/kubernetes-dashboard", "/api/v1/namespaces", "/api/v1/pods"],
     ['"kind"', "Kubernetes", "kubernetes-dashboard", '"items"'],
     "high",
     "The API answering namespaces or pods without credentials is the whole cluster's inventory. "
     "The marker is Kubernetes JSON structure."),
    ("portainer",
     "Ask for the Portainer container console, and raise it when it answers.",
     ["/portainer", "/api/endpoints", "/portainer/api/endpoints"],
     ["Portainer", '"endpoints"'],
     "medium",
     "Portainer is a container console: an open instance is a window into every container on the "
     "host. The markers are the console's own words."),
    ("webmail-exposed",
     "Ask for the webmail applications an operations host usually runs, and raise each one that "
     "answered with a login page.",
     ["/webmail", "/roundcube", "/mail", "/horde", "/squirrelmail"],
     ["Roundcube", "webmail", "Horde", "SquirrelMail"],
     "low",
     "Webmail on the same host as the application widens what one stolen credential opens. This "
     "is a fingerprint, not a break."),
    ("analytics-panels",
     "Ask for the analytics dashboards an operations host usually runs, and raise each one that "
     "answered.",
     ["/matomo", "/piwik", "/plausible", "/umami", "/fathom"],
     ["Matomo", "Plausible", "Umami", "Fathom"],
     "low",
     "Dashboards answer publicly on plenty of internal-only deployments because an allowlist "
     "answers differently to a browser. The finding states which paths answered and stops."),
    ("crm-erp",
     "Ask for the business suites an office host usually runs, and raise each one that answered.",
     ["/odoo", "/erp", "/crm", "/suitecrm/", "/suitecrm/index.php"],
     ["Odoo", "SuiteCRM", "SugarCRM"],
     "low",
     "A business suite on the same host as the application widens what one stolen credential "
     "opens. This is a fingerprint, not a break."),
    ("metrics-endpoints",
     "Ask for the metrics and debug endpoints a server usually exposes by mistake, and raise each "
     "one that answered with metric or debug content.",
     ["/metrics", "/debug/metrics", "/debug/pprof", "/debug/pprof/cmdline", "/debug/vars",
      "/server-info", "/status", "/.well-known/metrics"],
     ["go_gc", "expvar", "http_requests_total", "Apache Server Information", "process_cpu"],
     "low",
     "Metrics name the stack, the endpoints and the load, which is reconnaissance handed over. "
     "The markers are metric line shapes."),
    ("flask-debug",
     "Ask for the Werkzeug debugger surface a development server should not run in production, "
     "and raise it when it answers.",
     ["/console", "/_debug_toolbar/static/", "/_debug_toolbar"],
     ["Werkzeug", "debug", "Traceback"],
     "medium",
     "The Werkzeug console executes Python behind a PIN, and the toolbar records request "
     "internals. The markers are the debugger's own words."),
    ("struts-console",
     "Ask for the Struts development console an old install exposes, and raise it when it "
     "answers.",
     ["/struts/webconsole.html", "/struts2-showcase/", "/struts2-rest-showcase/"],
     ["Struts", "WebConsole", "Config Browser"],
     "medium",
     "The config browser lists every action and parameter, and old Struts versions are the "
     "source of several RCEs. The markers are the console's own words."),
    ("h2-console",
     "Ask for the H2 database console a development deploy should not serve, and raise it when it "
     "answers.",
     ["/h2-console", "/h2-console/"],
     ["H2 Console", "jdbc:h2"],
     "medium",
     "The H2 console connects to the database from the browser, and on old versions it is a known "
     "RCE path. The markers are the console's own words."),
    ("svn-repos",
     "Ask for the version control metadata a checkout should never have been deployed with, and "
     "raise each one that answered with repository bytes.",
     ["/.svn/entries", "/.svn/wc.db", "/.svn/", "/.hg/store", "/.hg/", "/.bzr/README"],
     ["SQLite format", "svn", "dir\n"],
     "high",
     "Repository metadata lists every file and, for Subversion 1.7+, holds a SQLite database of "
     "the working copy. The marker is the SQLite magic number, not the filename word svn."),
    ("htaccess-exposure",
     "Ask for the Apache access files a deploy should never have copied, and raise each one that "
     "answered with directive content.",
     ["/.htaccess", "/.htaccess.bak", "/.htaccess~", "/.htpasswd", "/.htpasswd.bak"],
     ["RewriteRule", "AuthType", "<Limit", "require user"],
     "high",
     "htpasswd holds password hashes and htaccess names the rules the server applies. The markers "
     "are directive shapes."),
    ("wellknown-securitytxt",
     "Ask for the security contact files a site publishes on purpose, and raise each one that "
     "answered, as information.",
     ["/.well-known/security.txt", "/security.txt", "/humans.txt"],
     ["Contact:", "Encryption:", "Policy:"],
     "info",
     "security.txt is published on purpose, so this finding is information: it names the contact "
     "the site itself declares, which the report should carry forward rather than rediscover."),
    ("clientaccesspolicy",
     "Ask for the Silverlight cross-domain policy file, and raise it when it answers with policy "
     "content.",
     ["/clientaccesspolicy.xml"],
     ["<access-policy", "<cross-domain-access"],
     "low",
     "The policy names the domains the server accepts cross-domain calls from, which is part of "
     "the attack surface map. The marker is policy structure."),
    ("cgi-bin-exposure",
     "Ask for the CGI surface an old server exposes, and raise each part that answered with CGI "
     "environment content.",
     ["/cgi-bin/", "/cgi-bin/test-cgi", "/cgi-bin/printenv", "/cgi-bin/"],
     ["GATEWAY_INTERFACE", "SERVER_SOFTWARE", "CGI"],
     "low",
     "printenv and test-cgi echo the server environment, which is reconnaissance handed over. The "
     "markers are CGI variable names."),
    ("cert-keys",
     "Ask for the private key files a deploy should never have copied into the web root, and raise "
     "each one that answered with key bytes.",
     ["/server.pem", "/server.key", "/private.key", "/id_rsa", "/.ssh/id_rsa",
      "/certificate.p12", "/keystore.jks", "/server.key.old", "/private.pem"],
     ["PRIVATE KEY", "BEGIN RSA", "keystore", "PKCS"],
     "critical",
     "A private key in the web root is the credential to everything TLS protects. The marker is "
     "PEM header text, which binary key stores also carry. GET only: the file is read and "
     "reported, nothing else."),
    ("vpn-configs",
     "Ask for the VPN profile files a deploy should never have published, and raise each one that "
     "answered with profile content.",
     ["/client.ovpn", "/config.ovpn", "/openvpn", "/vpn/", "/tunnel.ovpn"],
     ["client", "remote ", "proto ", "ca "],
     "medium",
     "An ovpn profile names the VPN endpoint and its certificate authority, which is half of a "
     "VPN credential. The markers are profile directive shapes."),
    ("database-files",
     "Ask for the database files a web root should never hold, and raise each one that answered "
     "with SQLite or Access bytes.",
     ["/database.sqlite", "/db.sqlite3", "/data.mdb", "/database.db", "/app.db", "/site.db",
      "/data.db", "/sqlite/db.sqlite3"],
     ["SQLite format", "Standard Jet DB"],
     "high",
     "A database file is the data itself: users, hashes, tokens. The marker is the file magic, "
     "not the filename word database."),
    ("readme-docs",
     "Ask for the project documents a web root should not publish, and raise each one that "
     "answered with document content.",
     ["/README", "/README.md", "/CHANGELOG.md", "/TODO.md", "/INSTALL", "/CHANGELOG",
      "/readme.txt", "/NOTICE"],
     ["install", "version", "TODO", "changelog"],
     "low",
     "Documents name the framework, the version and the deployment steps, which is "
     "reconnaissance handed over. The markers are document shapes, so an application page is not "
     "raised."),
    ("js-bundle-maps",
     "Ask for the source maps a build should have stripped, and raise each one that answered with "
     "map JSON.",
     ["/bundle.js.map", "/app.js.map", "/main.js.map", "/static/bundle.js.map",
      "/assets/main.js.map", "/js/app.js.map"],
     ['"sources"', '"version": 3', "sourceMappingURL"],
     "low",
     "A source map restores the original source, including comments that name internal hosts and "
     "authors. The marker is map JSON structure."),
    ("socketio-dev",
     "Ask the Socket.IO polling endpoint, and raise it when it answers with a session handshake.",
     ["/socket.io/?EIO=4&transport=polling", "/socket.io/?EIO=3&transport=polling"],
     ['"sid"', '"upgrades"', "socket.io"],
     "low",
     "A socket endpoint names the realtime surface, which the report should map. This is a "
     "fingerprint, not a break."),
    ("webalizer",
     "Ask for the Webalizer statistics pages an old host exposes, and raise each one that "
     "answered.",
     ["/webalizer/", "/webalizer", "/usage/", "/usage_"],
     ["Webalizer", "Usage Statistics"],
     "low",
     "Statistics pages list every URL the site has served, which is reconnaissance handed over. "
     "The markers are the pages' own words."),
    ("graphql-voyager",
     "Ask for the GraphQL schema visualizers a production deploy should have switched off, and "
     "raise each one that answered.",
     ["/voyager", "/graphql/voyager", "/graphql-voyager"],
     ["Voyager", "voyager"],
     "low",
     "A visualizer renders the whole schema, which is the API's map. The markers are the "
     "visualizer's own words."),
    ("uptime-status",
     "Ask for the status page applications an operations host usually runs, and raise each one "
     "that answered.",
     ["/status", "/uptime", "/cachet", "/cachet-hq"],
     ["Uptime Kuma", "Cachet", "uptime"],
     "low",
     "A status page is published on purpose on plenty of hosts, so this is a fingerprint. The "
     "finding names what answered and stops."),
    ("bugtrackers",
     "Ask for the issue trackers an office host usually runs, and raise each one that answered.",
     ["/jira", "/redmine", "/mantisbt", "/issues"],
     ["Jira", "Redmine", "MantisBT"],
     "low",
     "An issue tracker on the same host widens what one stolen credential opens, and public "
     "issues often carry internal paths. This is a fingerprint, not a break."),
    ("windows-files",
     "Ask for the Windows metadata files a deploy from a Windows machine leaves behind, and raise "
     "each one that answered.",
     ["/Thumbs.db", "/desktop.ini", "/_vti_inf.html"],
     ["Thumbs", "Desktop", "vti"],
     "low",
     "Thumbs.db lists image filenames, desktop.ini names folders. Small, but they say the "
     "directory was copied by hand and can be read back."),
    ("npmrc-exposure",
     "Ask for the npm credential file a deploy should never have copied, and raise it when it "
     "answered with a token line.",
     ["/.npmrc", "/.yarnrc"],
     ["_authToken", "//registry.npmjs.org/:_authToken", "always-auth"],
     "high",
     "An .npmrc authToken is a publish-and-install credential for the registry. The marker is the "
     "directive itself."),
    ("shell-history",
     "Ask for the shell history files a web root should never hold, and raise each one that "
     "answered with command lines.",
     ["/.bash_history", "/.zsh_history", "/.history", "/.sh_history"],
     ["cd ", "ssh ", "export ", "mysql "],
     "high",
     "A shell history is a transcript of everything an operator typed, including passwords passed "
     "on command lines. The markers are command shapes."),
    ("secrets-files",
     "Ask for the secret stores a deploy should never have published, and raise each one that "
     "answered with credential-shaped JSON.",
     ["/secrets.json", "/credentials.json", "/tokens.json", "/key.json", "/service-account.json",
      "/firebase-adminsdk.json", "/gcloud-service-key.json"],
     ['"password"', '"secret"', '"token"', '"private_key"', '"client_email"'],
     "high",
     "A service account JSON is a cloud credential, and a secrets store is everything at once. "
     "The markers are credential JSON fields, so a page that mentions secrets is not raised."),
    ("aws-credentials",
     "Ask for the AWS credential files a web root should never hold, and raise each one that "
     "answered with an access key line.",
     ["/.aws/credentials", "/aws/credentials", "/.aws/config", "/aws_credentials"],
     ["aws_access_key_id", "aws_secret_access_key", "[default]"],
     "critical",
     "An AWS credentials file is the account. The marker is the directive itself, and the finding "
     "never quotes the key value: it states that the file answered and stops."),
    ("uploads-listing",
     "Ask the upload and cache directories a server should keep unlisted, and raise each one that "
     "answered with a directory index.",
     ["/uploads/", "/tmp/", "/temp/", "/cache/", "/files/", "/storage/", "/media/",
      "/attachments/"],
     ["<title>Index of", "Directory listing for", "Parent Directory"],
     "medium",
     "A directory index hands out every uploaded file's name, which is where sensitive documents "
     "usually live. The markers are the index page's own words."),
    ("redoc-docs",
     "Ask for the API documentation pages a production deploy should decide about, and raise each "
     "one that answered with a documentation page.",
     ["/redoc", "/docs", "/api/documentation", "/documentation", "/swagger-ui.html",
      "/swagger-ui/", "/stoplight"],
     ["Redoc", "redoc", "swagger-ui", "OpenAPI"],
     "low",
     "A published description maps the whole surface. Whether that is a problem depends on the "
     "API: a public one publishes it on purpose, so the finding states which paths answered and "
     "stops."),
    ("actuator-gateway-routes",
     "Ask the Spring Cloud Gateway route list, and raise it when it answers with route JSON.",
     ["/actuator/gateway/routes", "/gateway/routes", "/routes"],
     ['"route_id"', '"predicate"', '"uri"', '"routes"'],
     "high",
     "The route list names every internal service the gateway proxies, which is the internal "
     "network's map. The marker is gateway JSON structure."),
    ("nacos-console",
     "Ask for the Nacos configuration console a service mesh usually runs, and raise it when it "
     "answers.",
     ["/nacos/", "/nacos/#/login", "/nacos/v1/auth/users"],
     ["nacos", '"username"'],
     "medium",
     "Nacos holds every service's configuration, and its default accounts are public knowledge. "
     "The markers are the console's own words."),
    ("druid-console",
     "Ask for the Alibaba Druid monitoring console a Java host usually runs, and raise it when it "
     "answers.",
     ["/druid/", "/druid/index.html", "/druid/login.html"],
     ["Druid", "druid"],
     "medium",
     "Druid Monitor lists SQL statements with parameters, which is data handed over. The markers "
     "are the console's own words."),
    ("solr-admin",
     "Ask for the Solr administration console a search host usually runs, and raise it when it "
     "answers.",
     ["/solr/", "/solr/admin/", "/solr/#/"],
     ["Solr", "solr-admin"],
     "medium",
     "The Solr admin lists every core and query interface, and old Solr versions are the source "
     "of known RCEs. The markers are the console's own words."),
    ("elasticsearch-exposed",
     "Ask the Elasticsearch cluster endpoints, and raise each one that answered with cluster "
     "JSON.",
     ["/_cluster/health", "/_cat/indices", "/_all/_search?size=1", "/9200/_cluster/health"],
     ['"cluster_name"', '"number_of_nodes"', '"indices"', '"hits"'],
     "high",
     "An open Elasticsearch answers cluster health and every document index it holds. The marker "
     "is cluster JSON structure."),
    ("couchdb-exposed",
     "Ask the CouchDB endpoints, and raise each one that answered with database JSON.",
     ["/_all_dbs", "/_uuids?count=1", "/_session"],
     ['"couchdb"', '"uuids"', '"ok":true'],
     "high",
     "An open CouchDB answers with the list of every database it holds. The marker is CouchDB "
     "JSON structure."),
    ("redis-web-panel",
     "Ask for the Redis web consoles an operations host usually runs, and raise each one that "
     "answered.",
     ["/phpRedisAdmin/", "/redis-admin", "/redisadmin", "/predis-admin/"],
     ["phpRedisAdmin", "redis"],
     "medium",
     "A Redis console reads and writes the cache, where sessions and tokens usually live. The "
     "markers are the console's own words."),
    ("traefik-dashboard",
     "Ask for the Traefik dashboard a proxy host usually runs, and raise it when it answers.",
     ["/dashboard/", "/api/http/routers", "/traefik/dashboard/"],
     ["Traefik", '"routers"', "dashboard"],
     "medium",
     "The Traefik API names every router and backend service, which is the proxy's map. The "
     "markers are the dashboard's own words."),
    ("nginx-status",
     "Ask the nginx stub status endpoint, and raise it when it answers with the status lines.",
     ["/nginx_status", "/stub_status", "/status/nginx", "/basic_status"],
     ["Active connections:", "server accepts handled requests", "Reading: Writing:"],
     "low",
     "The status page names the connection counts and the server's own reads, which is "
     "reconnaissance handed over. The markers are the status format itself."),
    ("iis-shortname-hint",
     "Ask for the IIS short-name corner, and raise it when a tilde path answers differently from "
     "a control.",
     ["/*~1*/.aspx", "/a~1", "/s~1", "/i~1"],
     ["The resource cannot be found", "404"],
     "low",
     "Old IIS answers a tilde path differently from a nonexistent one, which reveals the first "
     "letters of hidden files. The markers are the error pages' own words, and the finding states "
     "that this is a hint to confirm by hand, not a file name."),
]

BYPASS_DB = [
    ("auth-bypass-path-encoding",
     "Take a path the server refuses and ask for it in the shapes a URL decoder and a router "
     "disagree about: an encoded dot, a semicolon, a double slash, a null fragment and a query "
     "start. Compare each answer with the baseline.",
     [
         {"id": "semicolon", "suffix": ";"},
         {"id": "dot-enc", "suffix": "%2e"},
         {"id": "dotdot-semi", "suffix": "..;/"},
         {"id": "double-slash", "suffix": "//"},
         {"id": "fragment", "suffix": "%23"},
         {"id": "query-start", "suffix": "?"},
         {"id": "space", "suffix": "%20"},
         {"id": "tab", "suffix": "%09"},
         {"id": "dot-semi", "suffix": "/.;"},
     ],
     "Every variant is a GET on the same path with a different spelling, so nothing in this skill "
     "writes anything. A bypass is raised only from a recorded comparison: baseline at or above "
     "400 and a variant below 400, both in the evidence store."),
    ("auth-bypass-client-ip",
     "Take a path the server refuses and ask for it again with each client-ip header an "
     "infrastructure layer reads, every one pointing at loopback. Compare each answer with the "
     "baseline.",
     [
         {"id": "xff", "headers": {"X-Forwarded-For": "127.0.0.1"}},
         {"id": "real-ip", "headers": {"X-Real-IP": "127.0.0.1"}},
         {"id": "client-ip", "headers": {"Client-IP": "127.0.0.1"}},
         {"id": "true-client-ip", "headers": {"True-Client-IP": "127.0.0.1"}},
         {"id": "cf-connecting-ip", "headers": {"CF-Connecting-IP": "127.0.0.1"}},
         {"id": "x-client-ip", "headers": {"X-Client-IP": "127.0.0.1"}},
         {"id": "x-originating-ip", "headers": {"X-Originating-IP": "127.0.0.1"}},
         {"id": "x-remote-ip", "headers": {"X-Remote-IP": "127.0.0.1"}},
         {"id": "x-remote-addr", "headers": {"X-Remote-Addr": "127.0.0.1"}},
     ],
     "The claim this skill can raise is narrow: an allowlist that trusts a client-ip header. A "
     "bypass is raised only when a variant answers below 400 where the baseline answered 400 or "
     "above, and the finding quotes both exchanges."),
    ("auth-bypass-url-headers",
     "Take a path the server refuses and ask for it again with each url-rewrite header a proxy "
     "layer reads. Compare each answer with the baseline.",
     [
         {"id": "x-rewrite-url", "headers": {"X-Rewrite-URL": "{target}{path}"}},
         {"id": "x-forwarded-host", "headers": {"X-Forwarded-Host": "127.0.0.1"}},
         {"id": "x-host", "headers": {"X-Host": "127.0.0.1"}},
         {"id": "x-custom-ip", "headers": {"X-Custom-IP-Authorization": "127.0.0.1"}},
         {"id": "x-forwarded-server", "headers": {"X-Forwarded-Server": "127.0.0.1"}},
         {"id": "x-original-host", "headers": {"X-Original-Host": "127.0.0.1"}},
     ],
     "X-Rewrite-URL carries the refused path itself, which is the header IIS rewrite rules read. "
     "A bypass is raised only from a recorded comparison, and the finding quotes both exchanges."),
    ("auth-bypass-verbs",
     "Take a path the server refuses and ask for it again with each method a route table "
     "sometimes maps differently. Every request is read-only in intent: no body, no writes.",
     [
         {"id": "post", "method": "POST"},
         {"id": "put", "method": "PUT"},
         {"id": "patch", "method": "PATCH"},
         {"id": "delete", "method": "DELETE"},
         {"id": "head", "method": "HEAD"},
         {"id": "options", "method": "OPTIONS"},
         {"id": "trace", "method": "TRACE"},
     ],
     "PUT, PATCH and DELETE are sent with no body and to the single path the run was signed for, "
     "so this skill asks about the route table's answer, not about changing anything. A bypass is "
     "raised only when a variant answers below 400 where the baseline answered 400 or above."),
]

REFLECT_DB = [
    ("cors-any-origin",
     "Ask the endpoint twice, once with an Origin the target does not own, and raise the finding "
     "when the Access-Control-Allow-Origin header echoes that origin back.",
     "header_reflect",
     {"headers": {"Origin": "https://saqr-probe.example"}},
     "access-control-allow-origin", "saqr-probe.example", "medium",
     "An echoed origin means any site can read the answer with the visitor's credentials when the "
     "browser also allows credentials. The finding quotes the header the server sent and notes "
     "that the client did not follow any redirect."),
    ("cors-null-origin",
     "Ask the endpoint twice, once with the Origin value null, which a sandboxed document or a "
     "local file sends, and raise the finding when the server echoes null back.",
     "header_reflect",
     {"headers": {"Origin": "null"}},
     "access-control-allow-origin", "null", "low",
     "A reflected null origin is the weaker cousin of any-origin, but it still lets a sandboxed "
     "page read answers. The finding quotes the header the server sent."),
    ("x-forwarded-host-location",
     "Ask the endpoint twice, once with an X-Forwarded-Host the target does not own, and raise "
     "the finding when the Location header the server sends carries that host.",
     "header_reflect",
     {"headers": {"X-Forwarded-Host": "saqr-probe.example"}},
     "location", "saqr-probe.example", "medium",
     "A reflected forwarded host means the server builds redirects from a header an attacker "
     "chooses, which is the link-injection half of password-reset poisoning. The client does not "
     "follow the redirect, and the record says so."),
    ("referer-body-echo",
     "Ask the endpoint twice, once with a Referer that carries a unique marker, and raise the "
     "finding when the marker comes back in the body.",
     "body_reflect",
     {"headers": {"Referer": "https://saqr-probe.example/SAQR9C1F"}},
     "", "SAQR9C1F", "low",
     "A reflected Referer is where cross-site leakage and injection chains start, because the "
     "value is attacker-chosen text the page may render. The marker is unique to this run, so the "
     "baseline cannot match it by accident."),
    ("user-agent-body-echo",
     "Ask the endpoint twice, once with a User-Agent that carries a unique marker, and raise the "
     "finding when the marker comes back in the body.",
     "body_reflect",
     {"headers": {"User-Agent": "SAQR9C1F/1.0"}},
     "", "SAQR9C1F", "low",
     "A reflected User-Agent is the same shape as a reflected parameter: attacker-chosen text the "
     "page renders, often in logs and admin views the attacker cannot see directly."),
    ("param-echo",
     "Ask the endpoint twice, once with a query parameter that carries a unique marker, and raise "
     "the finding when the marker comes back in the body.",
     "body_reflect",
     {"suffix": "?q=SAQR9C1F"},
     "", "SAQR9C1F", "low",
     "A reflected parameter is the raw material of XSS and injection chains; this skill only "
     "proves the echo happened, and the finding quotes the body line it came back on."),
]

HEADER_DB = [
    ("hsts-absent", "strict-transport-security", ["https"], "medium",
     "HSTS is checked only over https, because a plain-http response cannot set it and a skill "
     "that reported it missing there would be inventing a problem."),
    ("referrer-policy-absent", "referrer-policy", None, "low",
     "A response with no Referrer-Policy sends the visitor's full URL to every page it links to, "
     "including query strings. The finding states what was not set and stops."),
    ("permissions-policy-absent", "permissions-policy", None, "low",
     "A response with no Permissions-Policy lets any script it loads ask for camera, microphone "
     "and location. The finding states what was not set and stops."),
    ("corp-absent", "cross-origin-resource-policy", None, "low",
     "CORP stops other origins from embedding this resource. The finding states what was not set "
     "and stops."),
    ("coep-absent", "cross-origin-embedder-policy", None, "low",
     "COEP stops this page from loading resources that do not opt in. The finding states what was "
     "not set and stops."),
    ("coop-absent", "cross-origin-opener-policy", None, "low",
     "COOP stops a page it opens from reaching back into this window. The finding states what was "
     "not set and stops."),
    ("xpcdp-absent", "x-permitted-cross-domain-policies", None, "info",
     "The header is an Adobe-era control most modern sites leave unset, so the finding is "
     "informational: it states what was not there and stops."),
    ("aspnet-banner", "x-aspnet-version", "banner", "low",
     "A version banner names the exact framework build, which is what an attacker reads before "
     "choosing which published bug applies. The pattern decides, not the header."),
]

COOKIE_DB = [
    ("cookie-flags-login", "/login", "the login path, for example /login",
     "Read the cookies the login response sets and raise each one missing HttpOnly, SameSite, or "
     "Secure over https.",
     "The login response is the one that usually sets the session credential, so its flags are "
     "the ones that matter. The quote never carries the cookie's value."),
    ("cookie-flags-account", "/account", "the account path, for example /account",
     "Read the cookies the account response sets and raise each one missing HttpOnly, SameSite, "
     "or Secure over https.",
     "The account response usually carries the authenticated session, so its flags are the ones "
     "that matter. The quote never carries the cookie's value."),
]

PLAIN_HTTP_DB = [
    ("plain-http-login", "/login", "the login path, for example /login",
     "Say whether the login page answers on plain HTTP and stays there, from the recorded request "
     "and answer.",
     "A login form submitted in clear hands the credential to anyone on the path, so this is the "
     "one page where the transport finding is a break rather than an observation."),
]


def main() -> int:
    written, failed = [], []
    for name, desc, paths, markers, severity, note in MARKER_DB:
        try:
            p = marker_skill(name, desc, paths, markers, severity, note)
            written.append(p)
        except Exception as exc:  # noqa: BLE001 - the report names every failure
            failed.append((name, str(exc)))
    for name, desc, variants, note in BYPASS_DB:
        try:
            p = bypass_skill(name, desc, variants, note)
            written.append(p)
        except Exception as exc:  # noqa: BLE001
            failed.append((name, str(exc)))
    for name, desc, kind, variant, header, marker, severity, note in REFLECT_DB:
        try:
            p = reflect_skill(name, desc, kind, variant, header, marker, severity, note)
            written.append(p)
        except Exception as exc:  # noqa: BLE001
            failed.append((name, str(exc)))
    for name, header, schemes, severity, note in HEADER_DB:
        try:
            if schemes is None and header == "x-aspnet-version":
                p = header_banner_skill(name, "Read one response and raise the finding when the "
                                             "x-aspnet-version header names a version.",
                                        header, severity, note)
            else:
                p = header_absent_skill(name, "Read one response and raise the finding when the "
                                              + header + " header did not come back.",
                                        header, severity, note, schemes)
            written.append(p)
        except Exception as exc:  # noqa: BLE001
            failed.append((name, str(exc)))
    for name, path, path_help, desc, note in COOKIE_DB:
        try:
            written.append(cookie_skill(name, desc, path, path_help, note))
        except Exception as exc:  # noqa: BLE001
            failed.append((name, str(exc)))
    for name, path, path_help, desc, note in PLAIN_HTTP_DB:
        try:
            written.append(plain_http_skill(name, desc, path, path_help, note))
        except Exception as exc:  # noqa: BLE001
            failed.append((name, str(exc)))

    # the report is what loaded, re-verified by the real discover() over the whole directory
    all_skills = discover(OUT)
    good = [row for row in all_skills if row["skill"] is not None]
    broken = [{"path": row["path"], "problem": row["problem"]}
              for row in all_skills if row["skill"] is None]
    report = {
        "compiled_this_run": len(written),
        "failed_this_run": [{"name": n, "problem": p} for n, p in failed],
        "directory": str(OUT),
        "total_runnable": len(good),
        "total_broken": len(broken),
        "broken_files": broken,
        "compiled_names": sorted(OWN | {p.stem for p in written}),
    }
    report_path = REPO / "skills" / "compiled_report.json"
    report_path.write_text(yaml.safe_dump(report, sort_keys=False, allow_unicode=True),
                           encoding="utf-8")
    print("compiled:", len(written), "failed:", len(failed))
    print("directory total:", len(good), "runnable,", len(broken), "broken")
    for n, p in failed:
        print("  FAILED", n, "->", p[:200])
    for row in broken:
        print("  BROKEN", row["path"], "->", row["problem"][:200])
    return 1 if (failed or broken) else 0


if __name__ == "__main__":
    raise SystemExit(main())
