"""Language analyzers: static, structural, provenance-stamped.

Python is read with the `ast` module — real parsing, real call shapes, real
argument names. The other languages are read with structural patterns tuned to
how each actually expresses the dangerous call; a pattern is honest about what
it saw (`pattern` keeps the construct verbatim) and never claims more than the
text shows.

Every analyzer returns (endpoints, sources, sinks) for one file, and every item
carries the file and the line it came from. Nothing here executes anything.
"""
from __future__ import annotations

import ast
import re

from .model import LANG_BY_EXT, Endpoint, Sink, Source, TechStack

# ---- shared pattern families -------------------------------------------------

FRAMEWORK_HINTS = {
    "python": [
        ("django", r"\bdjango\b|django\.conf|django\.urls"),
        ("flask", r"from flask|import flask|\bFlask\("),
        ("fastapi", r"from fastapi|import fastapi|\bFastAPI\("),
        ("starlette", r"from starlette|import starlette"),
        ("tornado", r"import tornado|\btornado\.web"),
        ("bottle", r"from bottle|import bottle"),
        ("pyramid", r"from pyramid|import pyramid"),
        ("litestar", r"from litestar|import litestar"),
    ],
    "php": [
        ("laravel", r"Illuminate\\|laravel|Route::|\bArtisan\b"),
        ("symfony", r"Symfony\\|Symfony\\Component"),
        ("wordpress", r"wp_enqueue|\$wpdb|add_action\(|wp_head"),
        ("codeigniter", r"CI_Controller|load->view"),
        ("yii", r"Yii::|\byii2\b"),
    ],
    "javascript": [
        ("express", r"require\(['\"]express|from ['\"]express|app\.use\("),
        ("next", r"next\/|getServerSideProps|NextResponse|app\/(page|route)"),
        ("koa", r"require\(['\"]koa|from ['\"]koa"),
        ("nestjs", r"@Controller|@Injectable|nestjs"),
        ("fastify", r"require\(['\"]fastify|from ['\"]fastify"),
        ("react", r"from ['\"]react|require\(['\"]react"),
        ("vue", r"from ['\"]vue|Vue\("),
    ],
    "java": [
        ("spring", r"@RestController|@Controller|@RequestMapping|springframework"),
        ("struts", r"org\.apache\.struts|ActionSupport"),
        ("jsf", r"javax\.faces|jakarta\.faces"),
    ],
    "go": [
        ("gin", r"github\.com/gin-gonic/gin"),
        ("echo", r"github\.com/labstack/echo"),
        ("net/http", r"net/http|http\.HandleFunc"),
        ("beego", r"github\.com/astaxie/beego|github\.com/beego/beego"),
    ],
    "ruby": [
        ("rails", r"Rails\.|ActionController|ApplicationController"),
        ("sinatra", r"require ['\"]sinatra"),
    ],
    "csharp": [
        ("aspnet-mvc", r"System\.Web\.Mvc|\[Route\(|ControllerBase"),
        ("aspnet-core", r"Microsoft\.AspNetCore|app\.MapControllers"),
    ],
    "jsp": [
        ("jsp/servlet", r"javax\.servlet|<%@\s*page|request\.getParameter"),
    ],
    "asp": [
        ("asp-classic", r"Request\.|Server\.CreateObject|ADODB"),
    ],
}

DATABASE_HINTS = [
    ("mysql", r"\bmysqli?\b|pymysql|mysqlclient|mysql-connector|Mysql2|PDO\(['\"]mysql"),
    ("postgres", r"\bpsycopg2?\b|pg_connect|node-postgres|\bpgx\b|pg8000"),
    ("sqlite", r"\bsqlite3?\b|better-sqlite"),
    ("mssql", r"pymssql|pyodbc|sqlsrv_|mssql"),
    ("mongodb", r"pymongo|mongoose|mongodb|\bMongoClient"),
    ("redis", r"\bredis\b|ioredis|aioredis"),
    ("elasticsearch", r"elasticsearch|Elasticsearch"),
    ("oracle", r"cx_Oracle|oracledb"),
]

TEMPLATE_HINTS = [
    ("jinja2", r"jinja2|render_template\(|Template\("),
    ("mako", r"\bmako\b|mako\.template"),
    ("django-templates", r"render\(request|django\.template"),
    ("twig", r"Twig\\\\|twig\.render|\{\{.*\}\}"),
    ("smarty", r"\bsmarty\b|Smarty\("),
    ("blade", r"@extends|\{!!|blade\.compile"),
    ("erb", r"\berb\b|<%="),
    ("ejs", r"ejs\.render|<%="),
    ("pug", r"\bpug\b|jade"),
    ("freemarker", r"freemarker|FreeMarkerConfig"),
    ("velocity", r"velocity|VelocityEngine"),
    ("thymeleaf", r"thymeleaf"),
    ("handlebars", r"handlebars"),
]

SERVER_HINTS = [
    ("gunicorn", r"\bgunicorn\b"),
    ("uvicorn", r"\buvicorn\b"),
    ("nginx", r"nginx"),
    ("apache", r"mod_\w+\.conf|httpd\.conf|apache"),
    ("pm2", r"\bpm2\b"),
    ("tomcat", r"\btomcat\b|catalina"),
    ("iis", r"\biis\b|web\.config"),
    ("php-fpm", r"php-fpm|fpm"),
]

# ---- source patterns per language --------------------------------------------

SOURCE_PATTERNS = {
    "python": [
        ("query", r"request\.(?:args|GET|query_params)\.get(?:_list)?\s*\("),
        ("body", r"request\.(?:form|POST|json|data|get_json|body|values)\b"),
        ("cookie", r"request\.(?:cookies|COOKIES)\.(?:get\s*\(|\[)"),
        ("header", r"request\.(?:headers|META\.get\(['\"]HTTP_|META\['HTTP_)"),
        ("file", r"request\.(?:FILES|files)\b"),
        ("url_path", r"request\.path\b|<[^>]+>"),
    ],
    "php": [
        ("query", r"\$_(?:GET|REQUEST)\s*\["),
        ("body", r"\$_(?:POST|REQUEST)\s*\[|php://input|file_get_contents\(['\"]php://input"),
        ("cookie", r"\$_COOKIE\s*\["),
        ("header", r"\$_SERVER\s*\[\s*['\"]HTTP_|getallheaders\s*\(|apache_request_headers"),
        ("file", r"\$_FILES\s*\["),
        ("url_path", r"\$_SERVER\s*\[\s*['\"](?:REQUEST_URI|PHP_SELF|PATH_INFO)"),
        ("env", r"getenv\s*\(|\$_SERVER\s*\[\s*['\"](?:argv|ARGC)"),
    ],
    "javascript": [
        ("query", r"req\.(?:query|searchParams|params)\b|URLSearchParams"),
        ("body", r"req\.body\b|JSON\.parse\s*\(\s*req\.|await\s+req\.(?:json|text|formData)\s*\("),
        ("cookie", r"req\.cookies?\b|document\.cookie"),
        ("header", r"req\.(?:headers|get)\s*[('.]|headers\["),
        ("file", r"req\.file|multer| formidable"),
        ("url_path", r"req\.path\b|req\.url\b|window\.location|location\.search"),
        ("env", r"process\.env\.|import\.meta\.env\."),
    ],
    "java": [
        ("query", r"getParameter\s*\(|getQueryString\s*\(|@RequestParam|@PathVariable"),
        ("body", r"getReader\s*\(|@RequestBody|getInputStream\s*\("),
        ("cookie", r"getCookies\s*\("),
        ("header", r"getHeader\s*\(|getHeaders?\s*\(|@RequestHeader"),
        ("file", r"getPart\s*\(|MultipartFile"),
    ],
    "jsp": [
        ("query", r"request\.getParameter\s*\("),
        ("header", r"request\.getHeader\s*\("),
        ("cookie", r"request\.getCookies\s*\("),
    ],
    "asp": [
        ("query", r"Request(?:\.QueryString)?\s*(?:\.|\()\s*[\"']?\w"),
        ("body", r"Request\.Form|Request\.BinaryRead"),
        ("cookie", r"Request\.Cookies"),
        ("header", r"Request\.ServerVariables\s*\(\s*\"HTTP_"),
    ],
    "go": [
        ("query", r"r\.URL\.Query\(\)|FormValue\s*\(|PostFormValue\s*\("),
        ("body", r"io\.ReadAll\s*\(\s*r\.Body|ParseForm\s*\(|ParseMultipartForm"),
        ("cookie", r"r\.Cookie\s*\("),
        ("header", r"r\.Header\.Get\s*\("),
        ("file", r"FormFile\s*\("),
        ("url_path", r"r\.URL\.Path\b|chi\.URLParam|c\.Param\s*\("),
    ],
    "ruby": [
        ("query", r"params\["),
        ("body", r"request\.body|request\.raw_post"),
        ("cookie", r"cookies\["),
        ("header", r"request\.headers\[|request\.env\["),
    ],
    "csharp": [
        ("query", r"Request\.Query\[|Request\.QueryString\[|\[FromQuery\]|Request\["),
        ("body", r"Request\.Form\[|Request\.Body|ReadFormAsync|\[FromBody\]"),
        ("cookie", r"Request\.Cookies\[|\[FromCookie\]"),
        ("header", r"Request\.Headers\[|\[FromHeader\]"),
        ("file", r"IFormFile"),
        ("url_path", r"Request\.Path\b|\[FromRoute\]"),
    ],
}

# ---- sink patterns per family per language -----------------------------------
# order matters: a file is scanned once, each pattern tries in turn

SINK_PATTERNS = {
    "python": [
        ("sqli", r"(?:execute|executemany|raw|extra)\s*\(\s*(?:f['\"]|['\"][^'\"]*%s[^'\"]*['\"]\s*%|\+\s*\w|\w+\s*\+)"),
        ("sqli", r"cursor\.execute\s*\(\s*f?['\"].*(?:SELECT|INSERT|UPDATE|DELETE).*['\"]\s*(?:%|\+|\.format)"),
        ("sqli", r"\.raw\s*\(\s*f?['\"]|RawSQL\s*\(|text\s*\(\s*f?['\"]"),
        ("cmdi", r"os\.(?:system|popen)\s*\(|subprocess\.(?:call|run|Popen|check_output)\s*\(.*shell\s*=\s*True"),
        ("cmdi", r"os\.exec[lv]p?e?\s*\(|commands\.get\w+\s*\("),
        ("ssti", r"render_template_string\s*\(|Template\s*\(\s*\w+\s*\)\.render\s*\("),
        ("xss", r"markupsafe\.Markup\s*\(|Markup\s*\(|\|\s*safe\b"),
        ("traversal", r"open\s*\(\s*(?:os\.path\.join\s*\(\s*)?['\"]?[^'\"]*['\"]?\s*(?:%|\+|\.format|f['\"])"),
        ("ssrf", r"requests\.(?:get|post|head|put|delete|request)\s*\(\s*\w+|httpx\.(?:get|post|request)\s*\(\s*\w+|urlopen\s*\(\s*\w+"),
        ("xxe", r"(?:lxml\.)?etree\.parse\s*\(|XMLParser|fromstring\s*\(|xmlrpc"),
        ("deserialization", r"pickle\.loads?\s*\(|yaml\.load\s*\((?![^)]*Loader)|marshal\.loads?\s*\(|dill\.loads?\s*\("),
        ("ldap", r"ldap(?:3)?\.(?:search|search_s)\s*\(.*(?:%|\+|\.format|f['\"])"),
        ("headeri", r"HttpResponse\s*\(.*headers\[|response\[.{1,40}\]\s*=.*(?:%|\+|f['\"])"),
        ("openredirect", r"HttpResponseRedirect\s*\(\s*(?!['\"]/)|redirect\s*\(\s*\w+\s*\)"),
        ("crypto", r"hashlib\.(?:md5|sha1)\s*\(|DES\b|ECB"),
    ],
    "php": [
        ("sqli", r"(?:mysqli_query|mysqli::query|->query)\s*\(\s*['\"]?(?:SELECT|INSERT|UPDATE|DELETE|\$)"),
        ("sqli", r"(?:->query|->raw|DB::select|DB::statement|->exec)\s*\(\s*['\"][^'\"]*\{\$|->query\s*\(\s*\$|\.\s*\$_"),
        ("cmdi", r"\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\("),
        ("cmdi", r"`\$_|\`[^`]*\$_"),
        ("ssti", r"(?:Smarty|Twig)->(?:display|render|fetch)\s*\(\s*\$"),
        ("xss", r"\becho\s+[^;]*\$|\bprint(?:\s|\()\s*[^;]*\$|<?=\s*\$"),
        ("traversal", r"(?:file_get_contents|fopen|readfile|file|include|require)\s*\(\s*\$"),
        ("ssrf", r"curl_setopt\s*\(\s*\$[^,]+,\s*CURLOPT_URL\s*,\s*\$|file_get_contents\s*\(\s*\$(?!_SERVER)|fopen\s*\(\s*\$url"),
        ("xxe", r"simplexml_load_string\s*\(|DOMDocument->load(?:XML)?\s*\(|xml_parse"),
        ("deserialization", r"\bunserialize\s*\("),
        ("upload", r"move_uploaded_file\s*\("),
        ("ldap", r"ldap_search\s*\(.*\$"),
        ("openredirect", r"header\s*\(\s*['\"]Location:\s*['\"]?\s*\.?\s*\$"),
        ("headeri", r"header\s*\(\s*['\"][^'\"]*\$"),
        ("crypto", r"md5\s*\(|sha1\s*\(|mcrypt|DES-|rc4"),
    ],
    "javascript": [
        ("sqli", r"\.(?:query|exec)\s*\(\s*[`'\"][^`'\"]*(?:SELECT|INSERT|UPDATE|DELETE)[^`'\"]*(?:\$\{|['\"]\s*\+)"),
        ("sqli", r"mysql\.query\s*\(\s*[`'\"][^`'\"]*\$\{|knex\.raw\s*\(\s*[`'\"][^`'\"]*\$\{"),
        ("nosqli", r"\.(?:find|findOne|aggregate|countDocuments|deleteOne|deleteMany|updateOne|updateMany)\s*\(\s*(?:req\.|\{\s*\$)"),
        ("cmdi", r"(?:child_process|exec|execSync|spawn|spawnSync|execFile)\s*\(\s*(?:[`'\"]?\s*\$|\w+\s*\+)"),
        ("ssti", r"(?:ejs|pug|handlebars|nunjucks|mustache)\.render(?:File)?\s*\(\s*\w+\s*,"),
        ("xss", r"innerHTML\s*=|outerHTML\s*=|document\.write(?:ln)?\s*\(|insertAdjacentHTML\s*\(|dangerouslySetInnerHTML"),
        ("ssrf", r"(?:axios|fetch|got|request|http\.get|https\.get|node-fetch)\s*\(\s*(?:\w+|`[^`]*\$\{)"),
        ("traversal", r"(?:fs\.)?(?:readFile|createReadStream|readFileSync|writeFile)\s*\(\s*(?:path\.join\s*\(\s*[^,]+,\s*)?\w+\s*[+)]"),
        ("deserialization", r"(?:node-serialize|serialize-javascript)\.un?serialize\s*\(|vm\.runIn(?:New)?Context\s*\(|eval\s*\(|new\s+Function\s*\("),
        ("xxe", r"(?:libxml|sax|expat)\s*\.|xml2js\.parseString"),
        ("openredirect", r"res\.redirect\s*\(\s*(?:\w+|req\.)|window\.location\s*=\s*\w+"),
        ("headeri", r"res\.set(?:Header)?\s*\(\s*['\"][^'\"]*\$\{|res\.writeHead\s*\(\s*\d+\s*,\s*\{[^}]*\$\{"),
        ("crypto", r"createHash\s*\(\s*['\"](?:md5|sha1)|DES-|rc4"),
    ],
    "java": [
        ("sqli", r"(?:createQuery|createSQLQuery|createNativeQuery|prepareStatement|executeQuery|executeUpdate)\s*\(\s*['\"][^'\"]*(?:\+\s*\w|%s\s*,)"),
        ("sqli", r"Statement\.execute\s*\(\s*\w+\s*\+"),
        ("cmdi", r"Runtime\.getRuntime\(\)\.exec\s*\(|ProcessBuilder\s*\("),
        ("ssti", r"(?:FreeMarkerConfigurer|VelocityEngine|Template)\.process|Configuration\.getTemplate\s*\("),
        ("xss", r"(?:JspWriter|out)\.print(?:ln)?\s*\(\s*\w+\s*\+|\.setHeader\s*\(\s*['\"][^'\"]*,\s*\w+\s*\+"),
        ("traversal", r"new\s+(?:File|FileInputStream|FileOutputStream)\s*\(\s*\w+\s*\+"),
        ("ssrf", r"new\s+URL\s*\(\s*\w+\s*\)|HttpClient|openConnection\s*\("),
        ("xxe", r"DocumentBuilderFactory|SAXParserFactory|XMLInputFactory"),
        ("deserialization", r"ObjectInputStream|readObject\s*\(|XMLDecoder\s*\("),
        ("crypto", r"MessageDigest\.getInstance\s*\(\s*['\"](?:MD5|SHA-?1)|\"DES\""),
    ],
    "go": [
        ("sqli", r"(?:Query|QueryRow|Exec)\s*\(\s*(?:fmt\.Sprintf|\`\s*SELECT[^`]*\$\{|\"SELECT[^\"]*\"\s*\+)"),
        ("cmdi", r"exec\.Command\s*\(\s*['\"](?:sh|bash|cmd)['\"],\s*['\"]-c['\"]"),
        ("ssti", r"template\.(?:New|Must|ParseFiles?|Parse)\s*\(.*Execute"),
        ("ssrf", r"http\.Get\s*\(\s*\w+|http\.NewRequest\s*\(\s*\w+"),
        ("xss", r"(?:template\.HTML)\s*\(|w\.Write\s*\(\s*\[\]byte\s*\(\s*(?:fmt\.Sprintf)?\s*\("),
        ("deserialization", r"gob\.Decode|yaml\.Unmarshal\s*\(\s*\w+\s*,\s*&?(?:interface|\w+Map)"),
        ("traversal", r"os\.(?:Open|ReadFile|Create)\s*\(\s*(?:filepath\.Join\s*\(\s*[^,]+,\s*)?\w+\s*\)"),
    ],
    "ruby": [
        ("sqli", r"\.where\s*\(\s*[\"'][^\"']*(?:\#\{|\sOR\s)|(?:execute|query)\s*\(\s*[\"'][^\"']*(?:SELECT|INSERT)[^\"']*(?:\#\{|\+)"),
        ("cmdi", r"\`[^\`]*\#\{|\b(?:system|exec|popen|spawn|Open3\.\w+)\s*\(?\s*[\"']?[^\s)]*\#\{"),
        ("ssti", r"ERB\.new\s*\(\s*\w+|render\s+inline:"),
        ("deserialization", r"\bMarshal\.load|YAML\.load\s*\((?![^)]*safe)"),
        ("xss", r"raw\s+|\bhtml_safe\b"),
        ("traversal", r"(?:File\.open|File\.read|IO\.read)\s*\(\s*(?:params|File\.join\([^,]+,\s*params)"),
    ],
    "csharp": [
        ("sqli", r"new\s+(?:SqlCommand|OleDbCommand|MySqlCommand)\s*\(\s*[^,]*\+|ExecuteReader\s*\(\s*\)|CommandText\s*[+]?="),
        ("cmdi", r"Process\.Start\s*\(\s*(?:new\s+ProcessStartInfo\s*\(\s*)?\w+\s*\+|cmd\s*/c"),
        ("ssti", r"Razor\.Parse|Template\.Parse\s*\("),
        ("xss", r"Response\.Write\s*\(\s*\w+\s*\+|Html\.Raw\s*\("),
        ("deserialization", r"BinaryFormatter|JavaScriptSerializer|TypeNameHandling"),
        ("traversal", r"File\.(?:ReadAllText|ReadAllBytes|Open)\s*\(\s*[^,]*\+|Path\.Combine\s*\(\s*[^,]+,\s*(?:Request|user)"),
        ("ssrf", r"WebClient|HttpClient\.Get(?:Async|StringAsync)\s*\(\s*\w+\s*\)"),
    ],
    "jsp": [
        ("sqli", r"(?:executeQuery|executeUpdate|prepareStatement)\s*\(\s*['\"][^'\"]*(?:\+|%s)"),
        ("xss", r"out\.(?:print|println)\s*\(\s*(?:request\.|\w+\s*\+)"),
        ("traversal", r"new\s+(?:File|FileInputStream)\s*\(\s*(?:request\.get|\w+\s*\+)"),
        ("deserialization", r"ObjectInputStream"),
        ("ssrf", r"new\s+URL\s*\(\s*\w+\s*\)"),
    ],
    "asp": [
        ("sqli", r"(?:Execute|Open)\s*\(?\s*['\"][^'\"]*(?:SELECT|INSERT|UPDATE)[^'\"]*[\"']?\s*&"),
        ("xss", r"Response\.Write\s+[^<]*(?:Request|\w+)"),
        ("traversal", r"(?:Server\.MapPath|ADODB\.Stream|FileSystemObject|OpenTextFile)\s*\(?\s*[^)]*(?:Request|&)"),
        ("cmdi", r"Server\.CreateObject\s*\(\s*['\"]WScript\.Shell['\"]\)"),
    ],
}

# ---- route declarations per language/framework -------------------------------

ROUTE_PATTERNS = {
    "python": [
        ("django", r"path\s*\(\s*['\"]([^'\"]*)['\"]", "*"),
        ("flask", r"@app\.route\s*\(\s*['\"]([^'\"]+)['\"](?:.*methods\s*=\s*\[([^\]]*)\])?", "GET"),
        ("fastapi", r"@(?:app|router)\.(get|post|put|delete|patch|options)\s*\(\s*['\"]([^'\"]+)['\"]", "{m}"),
        ("flask-methodview", r"@blueprint\.route\s*\(\s*['\"]([^'\"]+)['\"]", "GET"),
    ],
    "php": [
        ("laravel", r"Route::(get|post|put|delete|patch|any)\s*\(\s*['\"]([^'\"]+)['\"]", "{m}"),
        ("symfony", r"@Route\s*\(\s*['\"]([^'\"]+)['\"]", "GET"),
        ("slim", r"\$app->(get|post|put|delete|map)\s*\(\s*['\"]([^'\"]+)['\"]", "{m}"),
        ("wordpress", r"add_rewrite_rule\s*\(\s*['\"]([^'\"]+)['\"]", "GET"),
    ],
    "javascript": [
        ("express", r"\bapp\.(get|post|put|delete|patch|all)\s*\(\s*['\"`]([^'\"`]+)['\"`]", "{m}"),
        ("express-router", r"router\.(get|post|put|delete|patch)\s*\(\s*['\"`]([^'\"`]+)['\"`]", "{m}"),
        ("next", r"(?:export\s+(?:default\s+)?(?:async\s+)?function\s+)(GET|POST|PUT|DELETE|PATCH)\b", "{m:path}"),
        ("fastify", r"fastify\.(get|post|put|delete|patch)\s*\(\s*['\"]([^'\"]+)['\"]", "{m}"),
        ("koa", r"router\.(get|post|put|delete|patch)\s*\(\s*['\"]([^'\"]+)['\"]", "{m}"),
    ],
    "java": [
        ("spring", r"@(?:Request|Get|Post|Put|Delete|Patch)Mapping\s*\(\s*(?:value\s*=\s*)?['\"]([^'\"]+)['\"]", "GET"),
        ("spring-class", r"@RequestMapping\s*\(\s*['\"]([^'\"]+)['\"]", "GET"),
    ],
    "go": [
        ("gin", r"\.(?:GET|POST|PUT|DELETE|PATCH)\s*\(\s*['\"]([^'\"]+)['\"]", "GET"),
        ("net-http", r"HandleFunc\s*\(\s*['\"]([^'\"]+)['\"]", "GET"),
        ("echo", r"\.(?:GET|POST|PUT|DELETE)\s*\(\s*['\"]([^'\"]+)['\"]", "GET"),
    ],
    "ruby": [
        ("rails", r"^\s*(get|post|put|patch|delete)\s+['\"]([^'\"]+)['\"]", "{m}"),
        ("sinatra", r"\b(get|post|put|patch|delete)\s+['\"]([^'\"]+)['\"]", "{m}"),
    ],
    "csharp": [
        ("aspnet", r"\[(?:Http)?(?:Get|Post|Put|Delete|Patch|Route)\s*\(\s*['\"]([^'\"]+)['\"]", "GET"),
        ("aspnet-attr", r"\[(?:HttpGet|HttpPost|HttpPut|HttpDelete)\b", "GET"),
    ],
    "jsp": [
        ("web-xml", r"<url-pattern>([^<]+)</url-pattern>", "GET"),
    ],
}

# params the route's own language reads (for endpoint.params)
PARAM_HINTS = {
    "python": r"(?:request\.(?:args|GET|POST|form|json|values|cookies|headers|files)\.get\s*\(\s*['\"](\w+)['\"]|<(\w+):\w+>|<(\w+)>)",
    "php": r"\$_(?:GET|POST|REQUEST|COOKIE)\s*\[\s*['\"](\w+)['\"]",
    "javascript": r"req\.(?:query|body|params|cookies)\.(\w+)|params\.(\w+)",
    "java": r"getParameter\s*\(\s*['\"](\w+)['\"]|@RequestParam(?:\([^)]*value\s*=\s*)?['\"](\w+)['\"]",
    "go": r"FormValue\s*\(\s*['\"](\w+)['\"]|Query\(\)\.Get\s*\(\s*['\"](\w+)['\"]",
    "ruby": r"params\[:(\w+)\]|params\[\"(\w+)\"\]",
    "csharp": r"Request\.(?:Query|Form|Cookies)\[\"(\w+)\"\]|\[FromQuery\]\s*string\s+(\w+)",
    "jsp": r"request\.getParameter\s*\(\s*['\"](\w+)['\"]",
    "asp": r"Request(?:\.QueryString|\.Form)?\s*\(?\"(\w+)\"",
}

MAX_FILE_BYTES = 1_500_000     # skip generated bundles bigger than this
MAX_FILE_READ = 400_000        # read head of a big source file
SKIP_DIRS = {".git", "node_modules", "vendor", "__pycache__", ".venv", "venv",
             "dist", "build", "target", "out", ".next", "coverage", ".tox",
             ".mypy_cache", ".pytest_cache", "site-packages", "migrations"}
SKIP_EXT = {".min.js": 1, ".map": 1, ".lock": 1, ".pyc": 1, ".class": 1,
            ".jar": 1, ".png": 1, ".jpg": 1, ".gif": 1, ".svg": 1, ".ico": 1,
            ".woff": 1, ".woff2": 1, ".ttf": 1, ".eot": 1, ".pdf": 1, ".zip": 1}


def _short(text: str, limit: int = 120) -> str:
    """One line, trimmed: the pattern field keeps the construct readable."""
    collapsed = " ".join(str(text).split())
    return collapsed[:limit] + ("…" if len(collapsed) > limit else "")


def _hit(pattern: str, text: str) -> re.Match | None:
    try:
        return re.search(pattern, text, re.IGNORECASE | re.MULTILINE)
    except re.error:
        return None


COMMENT_LINE = re.compile(r"^\s*(?:#|//|/\*|\*|<!--|--|\")")


def _code_hits(pattern: str, text: str, limit: int = 40):
    """Matches that live in code lines, not in comments — a doc that mentions
    mysqli is not a database. Returns (match, line_text) pairs."""
    out = []
    try:
        for m in re.finditer(pattern, text, re.IGNORECASE | re.MULTILINE):
            line_start = text.rfind("\n", 0, m.start()) + 1
            line = text[line_start:text.find("\n", m.end()) if text.find("\n", m.end()) != -1 else len(text)]
            if not COMMENT_LINE.match(line):
                out.append((m, line))
                if len(out) >= limit:
                    break
    except re.error:
        pass
    return out


def stack_facts(text: str, language: str, rel: str, stack: TechStack, _seen: set) -> None:
    """Record framework/db/template/server evidence, once per name, with the file.

    A hint only counts when it appears on a code line — documentation that
    mentions mysql is not a database."""
    def add(bucket, name, evidence):
        key = (id(stack), name)
        if key not in _seen:
            _seen.add(key)
            bucket.append({"name": name, "file": rel, "evidence": _short(evidence, 90)})

    for name, pat in FRAMEWORK_HINTS.get(language, []):
        hits = _code_hits(pat, text, limit=1)
        if hits:
            add(stack.frameworks, name, hits[0][0].group(0))
    for bucket, hints in ((stack.databases, DATABASE_HINTS),
                          (stack.template_engines, TEMPLATE_HINTS),
                          (stack.servers, SERVER_HINTS)):
        for name, pat in hints:
            hits = _code_hits(pat, text, limit=1)
            if hits and name not in bucket:
                bucket.append(name)


def _dedupe(seq):
    seen, out = set(), []
    for item in seq:
        key = item if isinstance(item, str) else tuple(sorted(item.items()))
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def analyze_python(rel: str, text: str):
    """AST walk: real call shapes for sinks, decorators for routes."""
    endpoints, sources, sinks = [], [], []
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return endpoints, sources, sinks
    src_lines = text.splitlines()

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            decos = [ast.unparse(d) for d in node.decorator_list]
            for deco in decos:
                m = re.match(r"(?:app|router|blueprint|bp|api)\.(get|post|put|delete|patch|route)\s*\(\s*['\"]([^'\"]+)['\"]", deco)
                if m:
                    method = "GET" if m.group(1) in ("route", "get") else m.group(1).upper()
                    if m.group(1) == "route" and ".route" in deco and "methods=" in deco:
                        mm = re.search(r"methods\s*=\s*\[\s*['\"](\w+)['\"]", deco)
                        method = mm.group(1).upper() if mm else "GET"
                    endpoints.append(Endpoint(
                        method=method, path=m.group(2), file=rel, line=node.lineno,
                        language="python", framework="python-web",
                        auth=_short(decos[0], 60) if len(decos) == 1 else ""))
        if isinstance(node, ast.Call):
            call = ""
            try:
                call = ast.unparse(node.func)
            except Exception:
                call = ""
            arg0 = ""
            try:
                arg0 = ast.unparse(node.args[0]) if node.args else ""
            except Exception:
                arg0 = ""
            if re.search(r"request\.(args|GET|query_params|form|POST|json|values|cookies|headers|files)", call + " " + arg0):
                sources.append(Source(kind=_src_kind(call), pattern=_short(call + "(" + arg0),
                                      file=rel, line=node.lineno, language="python"))
            fam = _py_sink_family(call, arg0)
            if fam:
                sinks.append(Sink(family=fam, pattern=_short(call + "(" + arg0),
                                  file=rel, line=node.lineno, language="python"))
    return endpoints, sources, sinks


def _src_kind(call: str) -> str:
    if re.search(r"args|GET\b|query_params", call):
        return "query"
    if re.search(r"form|POST\b|json|values|get_json|body|data", call):
        return "body"
    if "cookie" in call.lower():
        return "cookie"
    if "header" in call.lower() or "META" in call:
        return "header"
    if "files" in call.lower():
        return "file"
    return "request"


def _py_sink_family(call: str, arg0: str) -> str | None:
    c = call.lower()
    a = arg0.lower()
    if re.search(r"execute|executemany|raw\b|text\(|rawsql", c) and re.search(r"f['\"]|%s|\+|format", a + call):
        return "sqli"
    if re.search(r"system|popen|subprocess|check_output|exec[lv]", c):
        return "cmdi"
    if "render_template_string" in c or ("template" in c and "render" in c and "string" in c):
        return "ssti"
    if re.search(r"markup|\|\s*safe", c + a):
        return "xss"
    if re.match(r"^(open|os\.path\.join)", c) and re.search(r"%|\+|format|f['\"]|\bjoin\b.*request|join\b.*params", a):
        return "traversal"
    if re.search(r"requests\.|httpx\.|urlopen|urllib\.request", c):
        return "ssrf"
    if re.search(r"etree|xmlparser|fromstring|xmlrpc", c):
        return "xxe"
    if re.search(r"pickle\.loads?|yaml\.load|marshal|dill", c):
        return "deserialization"
    if "ldap" in c:
        return "ldap"
    if re.search(r"redirect", c):
        return "openredirect"
    if re.search(r"md5|sha1\b", c):
        return "crypto"
    return None


def analyze_regex(rel: str, language: str, text: str):
    """Structural scan for non-Python languages: routes, sources, sinks."""
    endpoints, sources, sinks = [], [], []
    for framework, pat, method in ROUTE_PATTERNS.get(language, []):
        for m in re.finditer(pat, text, re.MULTILINE | re.IGNORECASE):
            path = ""
            meth = method
            if method == "{m}":
                # pattern captures the verb first, then the path
                meth = m.group(1).upper()
                path = m.group(2) if m.lastindex and m.lastindex >= 2 else ""
            elif method == "{m:path}":
                # a file-routed handler (Next.js app router): the verb is the capture,
                # the path comes from the file's own location, filled by the engine
                meth = m.group(1).upper()
                path = f"file-route:{m.group(1).upper()}"
            else:
                path = m.group(1) if m.lastindex else ""
            if not path:
                continue
            line = text.count("\n", 0, m.start()) + 1
            endpoints.append(Endpoint(method=meth, path=path, file=rel, line=line,
                                      language=language, framework=framework))
    for kind, pat in SOURCE_PATTERNS.get(language, []):
        for m in re.finditer(pat, text):
            line = text.count("\n", 0, m.start()) + 1
            sources.append(Source(kind=kind, pattern=_short(m.group(0)), file=rel,
                                  line=line, language=language))
    for family, pat in SINK_PATTERNS.get(language, []):
        for m in re.finditer(pat, text, re.IGNORECASE):
            line = text.count("\n", 0, m.start()) + 1
            sinks.append(Sink(family=family, pattern=_short(m.group(0)), file=rel,
                              line=line, language=language))
    return endpoints, sources, sinks


def _endpoint_params(text: str, language: str, lo: int, hi: int, endpoints: list) -> None:
    """Fill each endpoint's params from the PARAM_HINTS seen in its function body."""
    hint = PARAM_HINTS.get(language)
    if not hint:
        return
    window = text[lo:hi]
    found = set()
    for m in re.finditer(hint, window):
        for g in m.groups():
            if g:
                found.add(g)
    for ep in endpoints:
        if not ep.params:
            ep.params = sorted(found)[:12]
            break  # first unmatched endpoint in this window takes the params


def sink_families_in(text: str, language: str) -> list[str]:
    fams = []
    for family, pat in SINK_PATTERNS.get(language, []):
        if _hit(pat, text) and family not in fams:
            fams.append(family)
    return fams


def iter_code_files(root):
    """Yield (rel_path, language, text) for every readable source file under root."""
    from pathlib import Path
    root = Path(root)
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        name = path.name.lower()
        if any(name.endswith(ext) for ext in SKIP_EXT):
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        ext = "".join(path.suffixes[-1:]) if path.suffix else ""
        language = LANG_BY_EXT.get(ext.lower())
        if not language:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")[:MAX_FILE_READ]
        except OSError:
            continue
        yield str(path.relative_to(root)), language, text
