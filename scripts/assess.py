#!/usr/bin/env -S uv run --script
# -*- coding: utf-8 -*-
# /// script
# requires-python = ">=3.8"
# dependencies = []
# ///
"""
Codebase assessment - read-only collector and report renderer.

Usage (uv runs it as a self-contained script; plain python3 works the same way)
  uv run assess.py <folder-with-your-repos> [--out DIR]     # measure + write report
  uv run assess.py render --out DIR                          # re-render after notes are added
  uv run assess.py check  --out DIR                          # re-scan the output folder for leaks

Safety rules, enforced in this file (search for "SAFETY" to review each one):
  1. No network. No HTTP library is imported, Python sockets are disabled at start-up,
     and git runs with every remote protocol and lazy fetching switched off.
  2. Writes only inside the output folder. Every write goes through OutputFolder.write(),
     which refuses any path outside that folder. No bytecode cache is written.
  3. Runs nothing from your projects: no build, test, install, package script or hook.
     The only program started is `git`, limited to the read-only subcommands in
     GIT_READONLY, with hooks, fsmonitor, external diff and textconv drivers disabled.
  4. Never copies source code, secrets, customer data or personal names/emails into the
     output. File contents are read in memory only to count lines and match patterns.
     Contributors are hashed in memory and reported as counts. Suspected secrets are
     reported as counts only, with no paths. Paths are shown at directory level
     (default: two levels). A final sanitizer removes anything shaped like an email,
     credential, key, token or URL with a password from every file written.

Requires git, and uv or Python 3.8+. Standard library only: there are no packages to install.
"""

import sys

sys.dont_write_bytecode = True  # SAFETY 2: never write __pycache__ next to this script

import argparse
import collections
import datetime
import hashlib
import html
import json
import os
import re
import subprocess
import time

VERSION = "1.0.0"
REFERENCE_DATE = "December 2026"  # date of the offline framework-version table below

# --------------------------------------------------------------------------------------
# SAFETY 1: disable network access for this process.
# --------------------------------------------------------------------------------------
import socket  # noqa: E402  (imported only to disable it)


def _network_disabled(*_a, **_k):
    raise RuntimeError("Network access is disabled in the codebase assessment script.")


socket.socket = _network_disabled  # type: ignore
socket.create_connection = _network_disabled  # type: ignore
socket.getaddrinfo = _network_disabled  # type: ignore
socket.socketpair = _network_disabled  # type: ignore

# --------------------------------------------------------------------------------------
# SAFETY 3: git, read-only subcommands only.
# --------------------------------------------------------------------------------------
GIT_READONLY = {"log", "rev-parse", "rev-list", "for-each-ref", "ls-files"}


def _git_env():
    env = dict(os.environ)
    env.update(
        {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_NO_LAZY_FETCH": "1",  # partial clones must not download missing objects
            "GIT_ALLOW_PROTOCOL": "none",  # no transport protocol is allowed
            "GIT_OPTIONAL_LOCKS": "0",  # do not refresh or lock the index
            "GIT_PAGER": "cat",
            "PAGER": "cat",
            "LC_ALL": "C",
        }
    )
    env.pop("GIT_SSH", None)
    env.pop("GIT_SSH_COMMAND", None)
    env.pop("GIT_EXTERNAL_DIFF", None)
    return env


def git(repo, *args, timeout=600):
    if not args or args[0] not in GIT_READONLY:
        raise RuntimeError("git subcommand not allowed: %r" % (args[:1],))
    cmd = [
        "git",
        "-C",
        repo,
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "diff.external=",
        "-c",
        "core.pager=cat",
        "--no-pager",
    ] + list(args)
    try:
        res = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            env=_git_env(),
            timeout=timeout,
            shell=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if res.returncode != 0:
        return None
    return res.stdout.decode("utf-8", "replace")


# --------------------------------------------------------------------------------------
# SAFETY 4: sanitizer applied to everything written.
# --------------------------------------------------------------------------------------
_SANITIZE = [
    ("email", re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")),
    ("url-credential", re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s/:@'\"]+:[^\s@'\"]+@")),
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("aws-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})")),
    ("slack-token", re.compile(r"\bxox[abposr]-[A-Za-z0-9\-]{10,}")),
    ("stripe-key", re.compile(r"\b[rs]k_(?:live|test)_[0-9A-Za-z]{16,}")),
    ("google-key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
    ("long-token", re.compile(r"\b[A-Za-z0-9+/_\-]{48,}={0,2}")),
]
_FENCE = re.compile(r"```.*?```", re.S)


def sanitize(text, counter=None):
    for name, rx in _SANITIZE:
        text, n = rx.subn("[removed]", text)
        if n and counter is not None:
            counter[name] += n
    return text


# --------------------------------------------------------------------------------------
# SAFETY 5: company and product names are hidden.
# Names come from git remote owners, package scopes, shared repository-name prefixes and
# the scanned folder's own name, plus any --hide-name you pass. Every output file has them
# replaced with "company". Only salted fingerprints are kept, so `check` can prove that
# no hidden name is left without storing the names themselves.
# --------------------------------------------------------------------------------------
NAME_REPLACEMENT = "company"
GENERIC_WORDS = {
    "web", "www", "api", "app", "apps", "mobile", "ios", "android", "service", "services", "svc", "infra",
    "frontend", "front", "backend", "back", "docs", "doc", "core", "common", "shared", "platform", "admin",
    "data", "lib", "libs", "ui", "test", "tests", "tools", "tool", "deploy", "config", "configs", "site", "cms",
    "legacy", "new", "old", "main", "master", "dev", "prod", "staging", "code", "src", "repos", "repo",
    "projects", "project", "work", "git", "workspace", "workspaces", "github", "gitlab", "bitbucket", "home",
    "users", "user", "desktop", "documents", "monorepo", "mono", "server", "client", "clients", "portal",
    "public", "private", "internal", "team", "teams", "org", "company", "group", "the", "and", "terraform",
    "helm", "charts", "k8s", "ops", "devops", "scripts", "packages", "modules", "components", "design",
    "system", "email", "emails", "auth", "gateway", "proxy", "worker", "workers", "jobs", "cron", "etl",
    "analytics", "marketing", "content", "blog", "landing", "static", "assets", "images", "ml", "ai",
}
PUBLIC_GIT_HOSTS = {"github.com", "gitlab.com", "bitbucket.org", "dev.azure.com", "ssh.dev.azure.com",
                    "vs-ssh.visualstudio.com", "codeberg.org", "sr.ht", "git.sr.ht"}


def _norm_name(term):
    return "".join(re.findall(r"[a-z0-9]+", term.lower()))


class NameFilter:
    def __init__(self, terms):
        self.terms = []
        for t in terms or ():
            t = t.strip()
            if len(_norm_name(t)) >= 3 and _norm_name(t) not in [_norm_name(x) for x in self.terms]:
                self.terms.append(t)
        self.terms.sort(key=lambda t: -len(_norm_name(t)))
        self.rx = [self._pattern(t) for t in self.terms]
        self.replaced = 0

    @staticmethod
    def _pattern(term):
        chunks = re.findall(r"[a-z0-9]+", term.lower())
        body = "[-_. ]?".join("[-_.]?".join(re.escape(c) for c in ch) for ch in chunks)
        return re.compile(body, re.I)

    @staticmethod
    def _case(m):
        w = m.group(0)
        if w.isupper() and len(w) > 1:
            return NAME_REPLACEMENT.upper()
        return NAME_REPLACEMENT.capitalize() if w[:1].isupper() else NAME_REPLACEMENT

    def apply(self, text):
        for rx in self.rx:
            text, n = rx.subn(self._case, text)
            self.replaced += n
        return text

    def fingerprints(self, salt):
        return [{"h": name_hash(salt, _norm_name(t)), "n": len(_norm_name(t)), "spaced": bool(re.search(r"[^a-z0-9]", t.lower()))}
                for t in self.terms]


def name_hash(salt, norm):
    return hashlib.blake2b(norm.encode("utf-8"), key=bytes.fromhex(salt), digest_size=16).hexdigest()


def find_hidden_names(text, salt, fps):
    """Count places where a fingerprinted name still appears (any case, with or without separators)."""
    if not fps:
        return 0
    low = re.sub(r"\b[0-9a-f]{32}\b", " ", text.lower())
    variants = {False: re.sub(r"[-_.]", "", low), True: re.sub(r"[-_.\s]", "", low)}
    hits = 0
    for spaced in (False, True):
        want = collections.defaultdict(set)
        for f in fps:
            if bool(f.get("spaced")) == spaced:
                want[f["n"]].add(f["h"])
        t = variants[spaced]
        for n, hs in want.items():
            for i in range(len(t) - n + 1):
                w = t[i:i + n]
                if w.isalnum() and name_hash(salt, w) in hs:
                    hits += 1
    return hits


def detect_names(root, repos):
    """Candidate company and product names, from the code's own metadata. Read-only."""
    found = collections.Counter()

    def add(token, weight=1):
        t = _norm_name(token)
        if len(t) >= 4 and t not in GENERIC_WORDS and not t.isdigit():
            found[token.lower()] += weight

    for repo in repos:
        cfg = os.path.join(repo, ".git", "config")
        if os.path.isfile(cfg):
            try:
                with open(cfg, encoding="utf-8", errors="replace") as fh:
                    urls = re.findall(r"^\s*url\s*=\s*(\S+)", fh.read(), re.M)
            except OSError:
                urls = []
            for u in urls:
                m = re.match(r"^(?:[a-z+]+://)?(?:[^@/]+@)?([^/:]+)[:/](.+?)(?:\.git)?/?$", u)
                if not m:
                    continue
                host, path = m.group(1).lower(), m.group(2)
                segs = [x for x in path.split("/") if x and x not in ("_git", "scm", "v3")]
                for seg in segs[:-1]:
                    add(seg, 3)
                if host not in PUBLIC_GIT_HOSTS:
                    labels = [x for x in host.split(".") if x not in ("git", "gitlab", "github", "code", "scm", "www", "dev")]
                    if len(labels) >= 2:
                        add(labels[-2], 3)
        for d, dirs, fnames in os.walk(repo):
            depth = os.path.relpath(d, repo).count(os.sep)
            dirs[:] = [x for x in dirs if x not in SKIP_DIRS and not x.startswith(".")] if depth < 2 else []
            for fn in ("package.json", "composer.json", "go.mod"):
                if fn not in fnames:
                    continue
                try:
                    with open(os.path.join(d, fn), encoding="utf-8", errors="replace") as fh:
                        text = fh.read(65536)
                except OSError:
                    continue
                if fn == "package.json":
                    m = re.search(r'"name"\s*:\s*"@([\w.-]+)/', text)
                elif fn == "composer.json":
                    m = re.search(r'"name"\s*:\s*"([\w.-]+)/', text)
                else:
                    m = re.search(r"^module\s+[\w.-]+/([\w.-]+)/", text, re.M)
                if m:
                    add(m.group(1), 2)
    firsts = collections.Counter(re.split(r"[-_.]", os.path.basename(r).lower())[0] for r in repos)
    for tok, n in firsts.items():
        if n >= 2 and n * 3 >= len(repos):
            add(tok, 2)
    add(os.path.basename(os.path.realpath(root)), 1)
    # Never hide a word this script itself uses (framework, service or tool names).
    own = _norm_name(open(os.path.realpath(__file__), encoding="utf-8").read())
    return sorted(t for t in found if _norm_name(t) not in own)


# --------------------------------------------------------------------------------------
# SAFETY 2: the only place that writes files.
# --------------------------------------------------------------------------------------
class OutputFolder:
    ALLOWED = {
        "facts.json",
        "notes.json",
        "report.md",
        "report.html",
        "manifest.json",
    }

    def __init__(self, path, scan_roots=()):
        self.root = os.path.realpath(os.path.expanduser(path))
        for r in scan_roots:
            r = os.path.realpath(r)
            if self.root == r or r.startswith(self.root + os.sep):
                raise SystemExit("Output folder must not be the scanned folder or contain it.")
        self.removed = collections.Counter()
        self.names = NameFilter(())

    def ensure(self):
        os.makedirs(self.root, exist_ok=True)

    def path(self, name):
        if name not in self.ALLOWED:
            raise RuntimeError("refusing to write unexpected file %r" % name)
        p = os.path.realpath(os.path.join(self.root, name))
        if os.path.dirname(p) != self.root:
            raise RuntimeError("refusing to write outside the output folder")
        return p

    def write(self, name, text):
        text = sanitize(self.names.apply(text), self.removed)
        p = self.path(name)
        if os.path.islink(p):
            raise RuntimeError("refusing to write through a symlink: %s" % name)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
        return p

    def read(self, name):
        p = self.path(name)
        if not os.path.exists(p):
            return None
        with open(p, encoding="utf-8") as fh:
            return fh.read()


# --------------------------------------------------------------------------------------
# Static tables
# --------------------------------------------------------------------------------------
SKIP_DIRS = {
    ".git", "node_modules", "bower_components", "jspm_packages", "vendor", "dist", "build",
    "out", ".next", ".nuxt", ".svelte-kit", ".output", "coverage", ".cache", "tmp", "temp",
    "log", "logs", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache",
    ".ruff_cache", "target", "obj", ".gradle", ".idea", "Pods", "DerivedData", ".terraform",
    ".serverless", "storybook-static", ".turbo", ".yarn", ".pnpm-store", "site-packages",
    ".expo", ".angular", ".parcel-cache", ".docusaurus", ".vercel", ".netlify", "public/assets",
    ".bundle", "elm-stuff", "_site", ".sass-cache",
}
VENDORED_DIRS = {"node_modules", "bower_components", "vendor", "dist", "build"}
NON_UNIT_DIRS = {"fixtures", "__fixtures__", "examples", "example", "samples", "docs", "testdata",
                 "test-fixtures", "templates", "template", "boilerplate", "stubs"}

LANG = {
    ".ts": "TypeScript", ".tsx": "TypeScript", ".mts": "TypeScript", ".cts": "TypeScript",
    ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
    ".py": "Python", ".rb": "Ruby", ".rake": "Ruby", ".php": "PHP", ".java": "Java",
    ".kt": "Kotlin", ".kts": "Kotlin", ".scala": "Scala", ".go": "Go", ".rs": "Rust",
    ".cs": "C#", ".vb": "Visual Basic", ".fs": "F#", ".swift": "Swift", ".m": "Objective-C",
    ".dart": "Dart", ".ex": "Elixir", ".exs": "Elixir", ".erl": "Erlang", ".clj": "Clojure",
    ".coffee": "CoffeeScript", ".vue": "Vue", ".svelte": "Svelte", ".elm": "Elm",
    ".html": "HTML", ".htm": "HTML", ".erb": "Ruby templates", ".haml": "Ruby templates",
    ".slim": "Ruby templates", ".hbs": "Handlebars", ".handlebars": "Handlebars", ".ejs": "EJS",
    ".twig": "Twig", ".jsp": "JSP", ".cshtml": "Razor", ".razor": "Razor", ".gjs": "JavaScript",
    ".gts": "TypeScript", ".css": "CSS", ".scss": "SCSS", ".sass": "SCSS", ".less": "Less",
    ".styl": "Stylus", ".sql": "SQL", ".graphql": "GraphQL", ".gql": "GraphQL",
    ".proto": "Protocol Buffers", ".sh": "Shell", ".bash": "Shell", ".ps1": "PowerShell",
    ".tf": "Terraform", ".hcl": "Terraform", ".lua": "Lua", ".pl": "Perl", ".r": "R",
    ".c": "C", ".h": "C", ".cpp": "C++", ".cc": "C++", ".hpp": "C++",
}
MARKUP_LANGS = {"HTML", "CSS", "SCSS", "Less", "Stylus"}
CONFIG_EXT = {".json", ".yml", ".yaml", ".toml", ".xml", ".gradle", ".properties", ".cfg",
              ".ini", ".conf", ".feature", ".po", ".pot", ".xlf", ".xliff", ".resx",
              ".strings", ".lock", ".mod", ".csproj", ".sln", ".plist", ".robot", ".side",
              ".md", ".mdx", ".txt", ".env", ".jsonc", ".webmanifest"}
TEXT_NAMES = {"Dockerfile", "Jenkinsfile", "Gemfile", "Procfile", "Makefile", "Rakefile",
              "Podfile", "Brewfile", "CODEOWNERS", "Pipfile", "Vagrantfile", ".nvmrc",
              ".node-version", ".ruby-version", ".python-version", ".tool-versions",
              ".cursorrules", ".windsurfrules", "Gemfile.lock"}
MANIFESTS = {"package.json", "Gemfile", "pyproject.toml", "setup.py", "requirements.txt",
             "go.mod", "pom.xml", "build.gradle", "build.gradle.kts", "composer.json",
             "Cargo.toml", "pubspec.yaml", "mix.exs", "wp-config.php", "wp-config-sample.php"}

# Approximate current major versions (offline reference, REFERENCE_DATE).
CURRENT_MAJOR = {
    "react": 19, "react-dom": 19, "next": 16, "vue": 3, "nuxt": 4, "@angular/core": 21,
    "svelte": 5, "express": 5, "typescript": 5, "webpack": 5, "vite": 7, "jquery": 3,
    "jest": 30, "vitest": 4, "cypress": 15, "@playwright/test": 1, "selenium-webdriver": 4,
    "bootstrap": 5, "tailwindcss": 4, "eslint": 9, "@reduxjs/toolkit": 2, "redux": 5,
    "react-router": 7, "react-router-dom": 7, "@mui/material": 7, "graphql": 16,
    "@apollo/client": 4, "mongoose": 8, "sequelize": 6, "prisma": 6, "@prisma/client": 6,
    "ember-source": 6, "@nestjs/core": 11, "storybook": 9, "axios": 1, "lodash": 4,
    "rails": 8, "django": 6, "flask": 3, "fastapi": 0, "laravel/framework": 12,
    "spring-boot": 4, "styled-components": 6, "sass": 1, "node-sass": 0, "gatsby": 5,
}
DEPRECATED = {
    "request": "unmaintained HTTP client", "node-sass": "deprecated (use sass)",
    "tslint": "deprecated (use ESLint)", "enzyme": "unmaintained React test library",
    "protractor": "end-of-life end-to-end test runner", "moment": "maintenance only",
    "bower": "deprecated package manager", "gulp": "legacy build tool", "grunt": "legacy build tool",
    "coffee-script": "legacy language", "coffeescript": "legacy language",
    "angular": "AngularJS 1.x, end of life", "backbone": "legacy framework",
    "karma": "deprecated test runner", "react-scripts": "Create React App, deprecated",
    "core-js@2": "unmaintained", "babel-core": "Babel 6, unmaintained",
    "@babel/polyfill": "deprecated", "querystring": "deprecated", "left-pad": "deprecated",
    "phantomjs": "unmaintained headless browser", "phantomjs-prebuilt": "unmaintained",
    "selenium-webdriver@3": "old Selenium", "nightwatch@1": "old Nightwatch",
    "webdriverio@4": "old WebdriverIO", "uglify-js": "legacy minifier",
}
RUNTIME_EOL = {  # runtime -> minimum supported major (approx., REFERENCE_DATE)
    "node": 22, "python": 3.10, "ruby": 3.3, "php": 8.2, "java": 17, "dotnet": 8,
}
ENV_WORDS = {"dev": "development", "develop": "development", "development": "development",
             "local": "local", "test": "test", "testing": "test", "qa": "QA", "uat": "UAT",
             "staging": "staging", "stage": "staging", "stg": "staging", "preprod": "pre-production",
             "pre-prod": "pre-production", "preview": "preview", "sandbox": "sandbox",
             "demo": "demo", "perf": "performance", "load": "performance", "prod": "production",
             "production": "production", "prd": "production", "live": "production", "dr": "disaster recovery",
             "integration": "integration", "int": "integration", "ci": "CI"}

FLAG_VENDORS = {
    "ff_launchdarkly": "LaunchDarkly", "ff_unleash": "Unleash", "ff_flagsmith": "Flagsmith",
    "ff_split": "Split", "ff_growthbook": "GrowthBook", "ff_optimizely": "Optimizely",
    "ff_vwo": "VWO", "ff_statsig": "Statsig", "ff_configcat": "ConfigCat",
    "ff_abtasty": "AB Tasty", "ff_dynamicyield": "Dynamic Yield", "ff_kameleoon": "Kameleoon",
    "ff_flipper": "Flipper", "ff_waffle": "Waffle", "ff_posthog": "PostHog flags",
    "ff_gopt": "Google Optimize", "ff_generic": "In-house flags",
}
OBS_VENDORS = {
    "ob_sentry": "Sentry", "ob_datadog": "Datadog", "ob_newrelic": "New Relic",
    "ob_otel": "OpenTelemetry", "ob_prom": "Prometheus", "ob_honeycomb": "Honeycomb",
    "ob_bugsnag": "Bugsnag", "ob_rollbar": "Rollbar", "ob_logrocket": "LogRocket",
    "ob_elastic": "Elastic APM", "ob_appinsights": "Application Insights",
    "ob_grafana": "Grafana/Loki", "ob_pagerduty": "PagerDuty/Opsgenie",
    "ob_cwalarm": "CloudWatch alarms (as code)", "ob_ddmonitor": "Datadog monitors (as code)",
    "ob_logger": "Structured logger", "ob_health": "Health-check endpoint",
}
DB_KINDS = {
    "db_prisma": "Prisma", "db_typeorm": "TypeORM", "db_sequelize": "Sequelize", "db_knex": "Knex",
    "db_mongoose": "Mongoose", "db_mongo": "MongoDB driver", "db_pg": "PostgreSQL driver",
    "db_mysql": "MySQL driver", "db_sqlserver": "SQL Server driver", "db_redis": "Redis",
    "db_dynamo": "DynamoDB", "db_ar": "ActiveRecord", "db_django": "Django ORM",
    "db_sqlalchemy": "SQLAlchemy", "db_drizzle": "Drizzle", "db_ef": "Entity Framework",
    "db_jpa": "JPA/Hibernate", "db_eloquent": "Eloquent", "db_wpdb": "WordPress DB",
    "db_elastic": "Elasticsearch/OpenSearch", "db_rawsql": "Raw SQL strings",
}
AUTH_KINDS = {
    "au_jwt": "JWT/bearer tokens", "au_session": "Server sessions/cookies", "au_nextauth": "Auth.js",
    "au_passport": "Passport", "au_auth0": "Auth0", "au_cognito": "Cognito", "au_okta": "Okta",
    "au_devise": "Devise", "au_firebase": "Firebase Auth", "au_clerk": "Clerk",
    "au_oauth": "OAuth/OIDC", "au_keycloak": "Keycloak",
}
INTEGRATIONS = {
    "Payments & bank data": {"stripe": "Stripe", "braintree": "Braintree", "paypal": "PayPal",
                             "moneris": "Moneris", "adyen": "Adyen", "plaid": "Plaid",
                             "flinks": "Flinks", "inverite": "Inverite", "square": "Square"},
    "Credit & identity": {"equifax": "Equifax", "transunion": "TransUnion", "onfido": "Onfido",
                          "jumio": "Jumio", "veriff": "Veriff", "persona": "Persona",
                          "trulioo": "Trulioo"},
    "CRM & marketing": {"salesforce": "Salesforce", "jsforce": "Salesforce", "hubspot": "HubSpot",
                        "marketo": "Marketo", "braze": "Braze", "iterable": "Iterable",
                        "customerio": "Customer.io", "klaviyo": "Klaviyo", "mailchimp": "Mailchimp",
                        "intercom": "Intercom", "zendesk": "Zendesk"},
    "Email & SMS": {"sendgrid": "SendGrid", "mailgun": "Mailgun", "postmark": "Postmark",
                    "client-ses": "Amazon SES", "twilio": "Twilio", "nodemailer": "Nodemailer"},
    "Content (CMS)": {"contentful": "Contentful", "sanity": "Sanity", "strapi": "Strapi",
                      "prismic": "Prismic", "storyblok": "Storyblok", "builder.io": "Builder.io",
                      "wp-json": "WordPress", "wordpress": "WordPress", "ghost": "Ghost",
                      "drupal": "Drupal"},
    "Search": {"algolia": "Algolia", "typesense": "Typesense", "meilisearch": "Meilisearch"},
    "Queues & jobs": {"sidekiq": "Sidekiq", "celery": "Celery", "bullmq": "BullMQ", "bull": "Bull",
                      "kafka": "Kafka", "amqplib": "RabbitMQ", "client-sqs": "Amazon SQS",
                      "resque": "Resque", "hangfire": "Hangfire"},
    "E-signature & documents": {"docusign": "DocuSign", "hellosign": "Dropbox Sign",
                                "pdfkit": "PDFKit", "puppeteer": "Puppeteer (PDF/rendering)"},
    "AI services": {"openai": "OpenAI", "@anthropic-ai": "Anthropic", "langchain": "LangChain",
                    "bedrock": "Amazon Bedrock", "vertexai": "Vertex AI"},
    "Maps & location": {"googlemaps": "Google Maps", "@react-google-maps": "Google Maps",
                        "mapbox": "Mapbox", "loqate": "Loqate", "addresscomplete": "AddressComplete",
                        "smartystreets": "Smarty", "getaddress": "getAddress.io"},
}

# --------------------------------------------------------------------------------------
# Content signals (one combined regex per family; matched once per file)
# --------------------------------------------------------------------------------------
_SIG_I = {
    # cookies & tracking & consent (cross-cutting concerns)
    "ck_doc": r"document\.cookie",
    "ck_lib": r"\b(?:js-cookie|universal-cookie|react-cookie|nookies|cookies-next|cookie-parser|tough-cookie|vue-cookies|ngx-cookie)\b",
    "ck_api": r"\bCookies\.(?:get|set|remove)\b|\breq\.cookies\b|\bres\.(?:cookie|clearCookie)\s*\(|\bcookies\(\)|\bsetcookie\s*\(|\bcookies\.(?:signed|encrypted|permanent|delete)\b|request\.COOKIES|\.set_cookie\s*\(|set-cookie|\$_COOKIE|HttpCookie|Response\.Cookies|Request\.Cookies",
    "an_ga": r"\bgtag\s*\(|googletagmanager|google-analytics|\bdataLayer\b",
    "an_seg": r"\banalytics\.(?:track|identify|page)\s*\(|@segment/|segment\.io|rudderstack|rudder-sdk",
    "an_other": r"\bmixpanel\b|\bamplitude\b|\bheap\.(?:track|identify)|hotjar|\bfbq\s*\(|snowplow|posthog|fullstory|_linkedin_partner|clarity\.ms|\buetq\b|\bttq\.(?:track|page)|appmeasurement|adobedtm",
    "cs_vendor": r"onetrust|optanon|cookiebot|\bosano\b|usercentrics|didomi|\btermly\b|consentmanager|cookieyes|iubenda|trustarc|__tcfapi",
    "cs_generic": r"\bconsent(?:ed|state|mode|given|_state|_mode|_given)?\b",
    # flags and experiments
    "ff_launchdarkly": r"launchdarkly|\bldclient\b|ld-client",
    "ff_unleash": r"\bunleash\b", "ff_flagsmith": r"flagsmith", "ff_split": r"@splitsoftware|split\.io",
    "ff_growthbook": r"growthbook", "ff_optimizely": r"optimizely", "ff_vwo": r"\bvwo\b|visualwebsiteoptimizer",
    "ff_statsig": r"statsig", "ff_configcat": r"configcat", "ff_abtasty": r"abtasty",
    "ff_dynamicyield": r"dynamicyield|dynamic_yield", "ff_kameleoon": r"kameleoon",
    "ff_flipper": r"\bFlipper\.(?:enabled|enable)", "ff_waffle": r"waffle\.(?:flag_is_active|switch_is_active)",
    "ff_posthog": r"isFeatureEnabled|getFeatureFlag|useFeatureFlag",
    "ff_gopt": r"optimize\.google|googleoptimize",
    "ff_generic": r"feature[_-]?flags?\b|featureToggle|feature_toggle|isFeatureOn|\bfeatureEnabled\(",
    # observability
    "ob_sentry": r"@sentry/|sentry_sdk|sentry-ruby|sentry-raven|sentry\.init|raven-js|sentry-laravel|sentry\.(?:capture|configure)",
    "ob_datadog": r"dd-trace|\bddtrace\b|@datadog/|datadog-",
    "ob_newrelic": r"newrelic|new_relic|new-relic", "ob_otel": r"opentelemetry",
    "ob_prom": r"prom-client|prometheus_client|prometheus-client", "ob_honeycomb": r"honeycomb|libhoney",
    "ob_bugsnag": r"bugsnag", "ob_rollbar": r"rollbar", "ob_logrocket": r"logrocket",
    "ob_elastic": r"elastic-apm|elasticapm", "ob_appinsights": r"applicationinsights|appinsights",
    "ob_grafana": r"grafana|\bloki\b", "ob_pagerduty": r"pagerduty|opsgenie",
    "ob_cwalarm": r"aws_cloudwatch_metric_alarm|AWS::CloudWatch::Alarm|cloudwatch\.Alarm|new\s+Alarm\(",
    "ob_ddmonitor": r"datadog_monitor\b",
    "ob_logger": r"\bwinston\b|\bpino\b|\bbunyan\b|lograge|structlog|loguru|serilog|log4j|logback|monolog|semantic_logger",
    "ob_health": r"['\"/](?:health|healthz|healthcheck|ready|readiness|liveness)['\"]",
    # database access
    "db_prisma": r"@prisma/client|\bprisma\.\w+\.(?:find\w*|create|update|delete|upsert)",
    "db_typeorm": r"\btypeorm\b", "db_sequelize": r"\bsequelize\b", "db_knex": r"\bknex\b",
    "db_mongoose": r"\bmongoose\b", "db_mongo": r"\bMongoClient\b|\bpymongo\b|from ['\"]mongodb['\"]|require\(['\"]mongodb['\"]\)",
    "db_pg": r"\bpg-promise\b|from ['\"]pg['\"]|require\(['\"]pg['\"]\)|\bpsycopg2?\b|\basyncpg\b|\bNpgsql\b|postgres\.js",
    "db_mysql": r"from ['\"]mysql2?(?:/promise)?['\"]|require\(['\"]mysql2?['\"]\)|\bpymysql\b|\bMySqlConnector\b|\bmysqli_|new\s+mysqli\b|\bPDO\(",
    "db_sqlserver": r"\bmssql\b|\btedious\b|\bpyodbc\b|\bSqlConnection\b|System\.Data\.SqlClient",
    "db_redis": r"\bioredis\b|from ['\"]redis['\"]|require\(['\"]redis['\"]\)|\bRedis\.new\b|\bimport redis\b",
    "db_dynamo": r"dynamodb", "db_ar": r"<\s*(?:ApplicationRecord|ActiveRecord::Base)\b",
    "db_django": r"from django\.db import|\(models\.Model\)|\.objects\.(?:filter|get|all|create|exclude)\(",
    "db_sqlalchemy": r"\bsqlalchemy\b", "db_drizzle": r"drizzle-orm", "db_ef": r"\bDbContext\b|EntityFrameworkCore",
    "db_jpa": r"@Entity\b|JpaRepository|javax\.persistence|jakarta\.persistence",
    "db_eloquent": r"Illuminate\\Database|DB::(?:table|select|insert)", "db_wpdb": r"\$wpdb->",
    "db_elastic": r"@elastic/elasticsearch|\belasticsearch\b|\bopensearch\b",
    # authentication style
    "au_jwt": r"jsonwebtoken|\bjwt\b|\bpyjwt\b|\bjose\b|Authorization['\"]?\s*[:=]\s*[`'\"]Bearer",
    "au_session": r"express-session|cookie-session|iron-session|\bsession\[|request\.session|SessionMiddleware|req\.session|HttpContext\.Session",
    "au_nextauth": r"next-auth|@auth/", "au_passport": r"\bpassport\b", "au_auth0": r"auth0",
    "au_cognito": r"cognito", "au_okta": r"\bokta\b", "au_devise": r"\bdevise\b",
    "au_firebase": r"firebase/auth|firebase-admin", "au_clerk": r"@clerk/",
    "au_oauth": r"\boauth2?\b|openid", "au_keycloak": r"keycloak",
    # end-to-end and other test tooling
    "tt_selenium": r"selenium|org\.openqa|OpenQA\.Selenium|\bwebdriver\b",
    "tt_playwright": r"@playwright/test|from playwright|playwright\.(?:chromium|firefox|webkit)|require\(['\"]playwright",
    "tt_cypress": r"\bcy\.(?:visit|get|contains|request|intercept)\b",
    "tt_puppeteer": r"\bpuppeteer\b", "tt_wdio": r"@wdio/|webdriverio|\bbrowser\.\$\(",
    "tt_testcafe": r"testcafe", "tt_nightwatch": r"nightwatch", "tt_protractor": r"protractor",
    "tt_capybara": r"\bcapybara\b|\bvisit\s+\w+_path|\bpage\.has_(?:content|css|selector)",
    "tt_codecept": r"codeceptjs", "tt_supertest": r"\bsupertest\b|\bTestClient\(|self\.client\.(?:get|post)|ActionDispatch::IntegrationTest|\bWebApplicationFactory\b|\bMockMvc\b",
    "tt_pact": r"@pact-foundation|\bpact\b", "tt_k6": r"from ['\"]k6|\bk6/http\b|\blocust\b|artillery|jmeter|gatling",
    "tt_visual": r"percy|chromatic|backstopjs|applitools|toHaveScreenshot|toMatchImageSnapshot",
    "tt_a11y": r"axe-core|@axe-core|jest-axe|cypress-axe|pa11y",
    # legacy signals
    "lg_jquery": r"\bjQuery\(|\$\.ajax\(|from ['\"]jquery['\"]|require\(['\"]jquery['\"]\)|jquery(?:\.min)?\.js",
    "lg_angularjs": r"angular\.module\(", "lg_backbone": r"Backbone\.(?:View|Model|Collection)",
    "lg_react_class": r"extends\s+(?:React\.)?(?:Pure)?Component\b",
    "lg_hooks": r"\buse(?:State|Effect|Memo|Callback|Reducer|Context)\(",
    "lg_todo": r"\b(?:TODO|FIXME|HACK|XXX)\b",
    # mobile / PWA
    "mb_sw": r"serviceWorker\.register|workbox|next-pwa|vite-plugin-pwa",
    # personal data handled (counts of files only)
    "pd_fields": r"date_?of_?birth|\bdob\b|\bssn\b|social_?security|social_?insurance|national_?insurance|\bsin_?number\b|passport_?(?:no|number)|tax_?id|annual_?income|credit_?score|employment_?income|marital_?status",
    # language/locale references
    "i18n_loc": r"['\"][a-z]{2}[-_][A-Z]{2}['\"]",
    "i18n_wp": r"\b__\(\s*['\"]|\b_e\(\s*['\"]|esc_html__\(|\bwpml\b|polylang",
    "i18n_fn": r"\bt\(\s*['\"][\w.:-]+['\"]|\buseTranslation\(|\bFormattedMessage\b|\bintl\.formatMessage|\bI18n\.t\(|\bgettext\(|\{%\s*trans\b|\b_\(\s*['\"]|\$t\(\s*['\"]",
}
_SIG_CS = {
    "db_rawsql": r"\b(?:SELECT\s+[\w\*,\s\.\(\)]+?\s+FROM\s+[\w\.\"`]+|INSERT\s+INTO\s+[\w\.\"`]+|UPDATE\s+[\w\.\"`]+\s+SET\s|DELETE\s+FROM\s+[\w\.\"`]+)",
    "sec_privkey": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----",
    "sec_aws": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "sec_github": r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|github_pat_[A-Za-z0-9_]{50,}",
    "sec_slack": r"\bxox[abposr]-[0-9A-Za-z\-]{10,}",
    "sec_stripe": r"\b[rs]k_live_[0-9a-zA-Z]{20,}",
    "sec_google": r"\bAIza[0-9A-Za-z\-_]{35}\b",
    "sec_sendgrid": r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b",
    "sec_connstr": r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?|mssql)://[^:\s/'\"@]+:[^@\s/'\"$<{]+@",
}
_SEC_GENERIC = re.compile(
    r"(?i)(?:password|passwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret|auth[_-]?token)[\"']?\s*[:=]\s*[\"']([^\"'\s]{12,})[\"']"
)
_SEC_PLACEHOLDER = re.compile(r"(?i)\$\{|process\.env|ENV\[|<|xxx|change.?me|example|dummy|test|placeholder|your[_-]|fake|sample|\*\*\*|getenv|os\.environ")
try:  # the regex parser lives in re._parser from Python 3.11, sre_parse before
    import re._parser as _sre_parse  # type: ignore
except ImportError:  # pragma: no cover
    import sre_parse as _sre_parse  # type: ignore


def _literal_anchors(items, lower):
    """Return a set of strings, one of which must appear in any match of `items`
    (a parsed regex sequence), or None when no useful anchor can be proven.
    Used only as a fast pre-check before the real regex search."""
    options, run = [], []

    def close_run():
        if run:
            options.append({"".join(run).lower() if lower else "".join(run)})
            run.clear()

    for op, av in items:
        if op is _sre_parse.LITERAL:
            run.append(chr(av))
            continue
        close_run()
        if op is _sre_parse.BRANCH:
            alts = [_literal_anchors(list(b), lower) for b in av[1]]
            if all(alts):
                options.append(set().union(*alts))
        elif op is _sre_parse.SUBPATTERN:
            inner = _literal_anchors(list(av[-1]), lower)
            if inner:
                options.append(inner)
        elif op in (_sre_parse.MAX_REPEAT, _sre_parse.MIN_REPEAT) and av[0] >= 1:
            inner = _literal_anchors(list(av[2]), lower)
            if inner:
                options.append(inner)
    close_run()
    options = [o for o in options if min(len(s) for s in o) >= 2]
    if not options:
        return None
    return max(options, key=lambda o: (min(len(s) for s in o), -len(o)))


def _compile_signals(table, flags):
    out = []
    for key, pat in table.items():
        anchors = _literal_anchors(list(_sre_parse.parse(pat, flags)), bool(flags & re.I))
        out.append((key, re.compile(pat, flags), tuple(sorted(anchors)) if anchors else None))
    return out


SIG_I = _compile_signals(_SIG_I, re.I)
SIG_CS = _compile_signals(_SIG_CS, 0)


def content_signals(text):
    """Names of the content signals present in `text` (presence only, never the match)."""
    hits = set()
    low = text.lower()
    for table, hay in ((SIG_I, low), (SIG_CS, text)):
        for key, rx, anchors in table:
            if anchors is not None and not any(a in hay for a in anchors):
                continue
            if rx.search(text):
                hits.add(key)
    if "lg_react_class" in hits and not REACT_FILE_RX.search(text):
        hits.discard("lg_react_class")
    return hits


REACT_FILE_RX = re.compile(r"from\s+['\"]react['\"]|require\(\s*['\"]react['\"]\s*\)|\bReact\.")
SECRET_LABELS = {
    "sec_privkey": "Private key blocks", "sec_aws": "AWS access key IDs", "sec_github": "GitHub tokens",
    "sec_slack": "Slack tokens", "sec_stripe": "Stripe live keys", "sec_google": "Google API keys",
    "sec_sendgrid": "SendGrid keys", "sec_connstr": "Database/queue URLs with an embedded password",
    "sec_generic": "Hard-coded password/key assignments (low confidence)",
}

# Endpoints / routes (counted as occurrences)
ROUTE_RX = {
    "Express/Koa/Fastify": re.compile(r"\b(?:app|router|server|api|fastify)\.(?:get|post|put|patch|delete)\s*\(\s*['\"`]/", re.I),
    "NestJS": re.compile(r"@(?:Get|Post|Put|Patch|Delete)\s*\("),
    "FastAPI": re.compile(r"@(?:app|router|\w+_router)\.(?:get|post|put|patch|delete)\s*\("),
    "Flask": re.compile(r"@(?:app|bp|blueprint|\w+_bp)\.route\s*\("),
    "Spring": re.compile(r"@(?:Get|Post|Put|Patch|Delete|Request)Mapping\b"),
    "ASP.NET": re.compile(r"\[Http(?:Get|Post|Put|Patch|Delete)\b|\bMap(?:Get|Post|Put|Delete)\("),
    "Laravel": re.compile(r"Route::(?:get|post|put|patch|delete|resource|apiResource)\s*\("),
    "WordPress REST": re.compile(r"register_rest_route\s*\("),
    "tRPC": re.compile(r"\b(?:public|protected|authed|admin)Procedure\b"),
    "Server actions": re.compile(r"^\s*['\"]use server['\"]", re.M),
}
DJANGO_URL_RX = re.compile(r"^\s*(?:re_)?path\s*\(\s*r?['\"]", re.M)
RAILS_ROUTE_RX = re.compile(r"^\s*(?:get|post|put|patch|delete|resources?|match|root)\b", re.M)
EMBER_ROUTE_RX = re.compile(r"\bthis\.route\(\s*['\"]")
CLIENT_ROUTE_RX = re.compile(r"<Route\s[^>]*path=|\bpath:\s*['\"`]/?[\w:/\-\*]*['\"`]")

TEST_CASE_RX = {
    "js": re.compile(r"^\s*(?:it|test|specify)(?:\.(?:only|skip|each\s*\([^)]*\)|concurrent))?\s*\(", re.M),
    "py": re.compile(r"^\s*(?:async\s+)?def\s+test_?\w*\s*\(", re.M),
    "rb": re.compile(r"^\s*(?:it|scenario|specify|test)\s*(?:['\"(]|do\b|\{)|^\s*def\s+test_", re.M),
    "java": re.compile(r"@Test\b"),
    "cs": re.compile(r"\[(?:Test|Fact|Theory|TestMethod|TestCase)\b"),
    "php": re.compile(r"function\s+test\w*\s*\(|@test\b|#\[Test\]"),
    "go": re.compile(r"^func\s+Test\w+\s*\(", re.M),
    "feature": re.compile(r"^\s*Scenario(?:\s+Outline)?\s*:", re.M),
    "robot": re.compile(r"^\*\*\*\s*Test Cases", re.M),
}
JS_IMPORT_RX = re.compile(
    r"""(?:^|[;\s])(?:import|export)\s[^'"`;]*?from\s*['"]([^'"]+)['"]|(?:^|[^\w.])require\(\s*['"]([^'"]+)['"]\s*\)|(?:^|[^\w.])import\(\s*['"]([^'"]+)['"]\s*\)|^\s*import\s+['"]([^'"]+)['"]""",
    re.M,
)
PY_IMPORT_RX = re.compile(r"^\s*(?:from\s+(\.*[\w\.]*)\s+import|import\s+([\w\.]+))", re.M)
LANG_CODES = ("en|fr|es|de|it|pt|nl|sv|nb|nn|no|da|fi|pl|cs|sk|hu|ro|bg|el|tr|ru|uk|ar|he|fa|hi|bn|ur|ta|te|"
              "ml|mr|th|vi|id|ms|tl|zh|ja|ko|ca|eu|gl|hr|sr|sl|lt|lv|et|is|ga|cy|sw|af|zu")
LOCALE_RX = re.compile(r"(?:^|[/._\-])((?:%s)(?:[-_](?:[a-z]{2}|hans|hant|latn|cyrl))?)(?=[/._\-]|$)" % LANG_CODES, re.I)
LOCALE_EXT = {".json", ".yml", ".yaml", ".po", ".properties", ".xlf", ".xliff", ".resx", ".strings", ".js", ".ts"}


# --------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------
def now_utc():
    return datetime.datetime.now(datetime.timezone.utc)


SYNC_MERGE_RX = re.compile(r"^Merge (?:remote-tracking )?branch '(?:origin/)?(?:main|master|develop|dev|staging|trunk)'", re.I)
PR_SUBJECT_RX = re.compile(r"\(#\d+\)\s*$|\bpull request #\d+|\bSee merge request\b", re.I)
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def month_label(key):
    y, m = key.split("-")
    return "%s '%s" % (MONTHS[int(m) - 1], y[2:])


def month_key(ts):
    d = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc)
    return "%04d-%02d" % (d.year, d.month)


def last_months(n):
    d = now_utc()
    keys = []
    y, m = d.year, d.month
    for _ in range(n):
        keys.append("%04d-%02d" % (y, m))
        m -= 1
        if m == 0:
            y, m = y - 1, 12
    return list(reversed(keys))


def hashed(s):
    return hashlib.sha256(("assess-salt:" + s.strip().lower()).encode("utf-8", "replace")).hexdigest()[:16]


def major_of(spec):
    if not isinstance(spec, str):
        return None
    s = spec.strip()
    if s.startswith(("git", "http", "file:", "link:", "workspace:", "npm:", "github:", "portal:")):
        return None
    m = re.search(r"(\d+)(?:\.(\d+))?", s)
    if not m:
        return None
    major = int(m.group(1))
    if major == 0 and m.group(2):
        return float("0." + m.group(2))
    return major


KIND_PLURALS = {"shared library": "shared libraries", "workspace root": "workspace roots", "API/service": "APIs/services", "worker/function": "workers/functions",
                "infrastructure": "infrastructure folders", "other": "other parts"}


def plural(n, word, many=None):
    if word == "infrastructure" and n == 1:
        word = "infrastructure folder"
    return "%s %s" % (fmt_int(n), word if n == 1 else (many or KIND_PLURALS.get(word) or word + "s"))


def nfiles(n):
    return plural(n, "file")


def fmt_int(n):
    try:
        return "{:,}".format(int(n))
    except (TypeError, ValueError):
        return str(n)


def pct(a, b):
    return 0 if not b else round(100.0 * a / b)


def read_text(path, max_bytes):
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not os.path.isfile(path) or os.path.islink(path) or st.st_size > max_bytes:
        return None
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", "replace")


def is_minified(name, text):
    if ".min." in name or name.endswith(".map"):
        return True
    if text and len(text) > 5000 and text.count("\n") < len(text) / 1000:
        return True
    return False


def bucket(n, edges=(1, 3, 6, 10)):
    for i, e in enumerate(edges):
        if n <= e:
            return i
    return len(edges)


# --------------------------------------------------------------------------------------
# Discovery
# --------------------------------------------------------------------------------------
def discover_repos(root, max_depth=5, excludes=()):
    root = os.path.realpath(root)
    repos = []

    def walk(d, depth):
        if os.path.exists(os.path.join(d, ".git")):
            repos.append(d)
        if depth >= max_depth:
            return
        try:
            entries = sorted(os.scandir(d), key=lambda e: e.name)
        except OSError:
            return
        for e in entries:
            if e.is_dir(follow_symlinks=False) and e.name not in SKIP_DIRS and not e.name.startswith("."):
                rel = os.path.relpath(e.path, root)
                if any(_glob_match(rel, g) for g in excludes):
                    continue
                walk(e.path, depth + 1)

    walk(root, 0)
    if not repos:
        repos = [root]
    return repos


def _glob_match(rel, pattern):
    import fnmatch

    return fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(rel + "/", pattern)


def list_files(repo, nested_repos, excludes, out_root):
    """Return (files, tracked, vendored_dirs). Uses git's tracked-file list when possible."""
    vendored = set()
    tracked = True
    files = []
    out = git(repo, "ls-files", "-z", "--cached")
    nested_rel = [os.path.relpath(n, repo) + "/" for n in nested_repos if n != repo and n.startswith(repo + os.sep)]
    if out is None:
        tracked = False
        for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
            rel_dir = os.path.relpath(dirpath, repo)
            keep = []
            for dn in dirnames:
                full = os.path.join(dirpath, dn)
                if os.path.realpath(full) == out_root:
                    continue
                if dn in SKIP_DIRS or (dn == "env" and os.path.exists(os.path.join(full, "pyvenv.cfg"))):
                    if dn in VENDORED_DIRS:
                        vendored.add(dn)
                    continue
                if os.path.exists(os.path.join(full, ".git")) and full != repo:
                    continue
                keep.append(dn)
            dirnames[:] = keep
            for fn in filenames:
                rel = fn if rel_dir == "." else os.path.join(rel_dir, fn)
                files.append(rel.replace(os.sep, "/"))
    else:
        for rel in out.split("\0"):
            if not rel:
                continue
            parts = rel.split("/")
            skip = False
            for p in parts[:-1]:
                if p in SKIP_DIRS:
                    if p in VENDORED_DIRS:
                        vendored.add(p)
                    skip = True
                    break
            if skip:
                continue
            files.append(rel)
    files = [f for f in files if not any(f.startswith(n) for n in nested_rel)]
    files = [f for f in files if not any(_glob_match(f, g) for g in excludes)]
    return files, tracked, sorted(vendored)


# --------------------------------------------------------------------------------------
# Manifests & dependencies
# --------------------------------------------------------------------------------------
def parse_manifest(name, text):
    """Return dict(deps={name: spec}, meta={...}). Never returns code."""
    deps, meta = {}, {}
    try:
        if name == "package.json":
            j = json.loads(text)
            for k in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                for dn, spec in (j.get(k) or {}).items():
                    deps[dn] = spec if isinstance(spec, str) else ""
            meta["pkg_name"] = j.get("name") if isinstance(j.get("name"), str) else None
            meta["workspaces"] = bool(j.get("workspaces"))
            meta["private"] = bool(j.get("private"))
            eng = j.get("engines") or {}
            if isinstance(eng, dict) and isinstance(eng.get("node"), str):
                meta["node"] = major_of(eng["node"])
            scripts = j.get("scripts") or {}
            meta["script_names"] = sorted([s for s in scripts if isinstance(s, str)])[:60]
            jest = j.get("jest") or {}
            if isinstance(jest, dict) and jest.get("coverageThreshold"):
                meta["coverage_threshold"] = True
        elif name == "Gemfile":
            for m in re.finditer(r"^\s*gem\s+['\"]([\w\-\.]+)['\"](?:\s*,\s*['\"]([^'\"]+)['\"])?", text, re.M):
                deps[m.group(1)] = m.group(2) or ""
            m = re.search(r"^\s*ruby\s+['\"]([\d\.]+)", text, re.M)
            if m:
                meta["ruby"] = m.group(1)
        elif name in ("requirements.txt",):
            for line in text.splitlines():
                line = line.split("#")[0].strip()
                m = re.match(r"([A-Za-z0-9_\-\.\[\]]+)\s*(?:[=<>~!]=?\s*([\w\.\*]+))?", line)
                if m and not line.startswith("-"):
                    deps[m.group(1).split("[")[0].lower()] = m.group(2) or ""
        elif name == "pyproject.toml":
            for m in re.finditer(r"^\s*['\"]?([A-Za-z0-9_\-\.]+)(?:\[[^\]]*\])?\s*(?:['\"]?\s*=\s*['\"]([^'\"]*)['\"]|([<>=~!]=?\s*[\w\.]+)['\"])", text, re.M):
                dn = m.group(1).lower()
                if dn not in ("name", "version", "description", "python", "readme", "requires-python", "license", "authors"):
                    deps[dn] = m.group(2) or m.group(3) or ""
            m = re.search(r"(?:requires-python|python)\s*=\s*['\"][^\d]*([\d\.]+)", text)
            if m:
                meta["python"] = m.group(1)
        elif name == "setup.py":
            for m in re.finditer(r"['\"]([A-Za-z0-9_\-\.]+)\s*(?:[=<>~!]=?\s*([\w\.]+))?['\"]", text):
                pass
        elif name == "composer.json":
            j = json.loads(text)
            for k in ("require", "require-dev"):
                for dn, spec in (j.get(k) or {}).items():
                    deps[dn] = spec if isinstance(spec, str) else ""
            if "php" in deps:
                meta["php"] = deps.pop("php")
        elif name == "go.mod":
            for m in re.finditer(r"^\s*([\w\.\-/]+)\s+v([\d\.]+)", text, re.M):
                deps[m.group(1)] = m.group(2)
            m = re.search(r"^go\s+([\d\.]+)", text, re.M)
            if m:
                meta["go"] = m.group(1)
        elif name == "pom.xml":
            for m in re.finditer(r"<artifactId>([\w\.\-]+)</artifactId>\s*(?:<version>([^<]+)</version>)?", text):
                deps[m.group(1)] = m.group(2) or ""
            m = re.search(r"<(?:java\.version|maven\.compiler\.source|release)>([\d\.]+)<", text)
            if m:
                meta["java"] = m.group(1)
        elif name in ("build.gradle", "build.gradle.kts"):
            for m in re.finditer(r"['\"]([\w\.\-]+):([\w\.\-]+):([\w\.\-]+)['\"]", text):
                deps[m.group(2)] = m.group(3)
        elif name.endswith(".csproj"):
            for m in re.finditer(r"<PackageReference\s+Include=\"([^\"]+)\"(?:\s+Version=\"([^\"]+)\")?", text):
                deps[m.group(1)] = m.group(2) or ""
            m = re.search(r"<TargetFrameworks?>([^<]+)<", text)
            if m:
                meta["dotnet"] = m.group(1)
        elif name == "pubspec.yaml":
            meta["flutter"] = "flutter:" in text
        elif name == "Cargo.toml":
            for m in re.finditer(r"^\s*([\w\-]+)\s*=\s*(?:['\"]([^'\"]+)['\"]|\{[^}]*version\s*=\s*['\"]([^'\"]+))", text, re.M):
                deps[m.group(1)] = m.group(2) or m.group(3) or ""
    except (ValueError, AttributeError, TypeError):
        meta["parse_error"] = True
    return {"deps": deps, "meta": meta}


FRAMEWORK_DEPS = [
    ("next", "Next.js"), ("nuxt", "Nuxt"), ("@angular/core", "Angular"), ("angular", "AngularJS"),
    ("vue", "Vue"), ("svelte", "Svelte"), ("@sveltejs/kit", "SvelteKit"), ("react-native", "React Native"),
    ("expo", "Expo"), ("@capacitor/core", "Capacitor"), ("cordova", "Cordova"), ("ember-source", "Ember"),
    ("gatsby", "Gatsby"), ("@remix-run/react", "Remix"), ("astro", "Astro"), ("react", "React"),
    ("preact", "Preact"), ("jquery", "jQuery"), ("backbone", "Backbone"),
    ("@nestjs/core", "NestJS"), ("express", "Express"), ("koa", "Koa"), ("fastify", "Fastify"),
    ("hapi", "hapi"), ("@hapi/hapi", "hapi"), ("apollo-server", "Apollo Server"), ("@apollo/server", "Apollo Server"),
    ("serverless", "Serverless Framework"), ("aws-cdk-lib", "AWS CDK"),
    ("rails", "Rails"), ("sinatra", "Sinatra"), ("hanami", "Hanami"),
    ("django", "Django"), ("djangorestframework", "Django REST"), ("flask", "Flask"), ("fastapi", "FastAPI"),
    ("laravel/framework", "Laravel"), ("symfony/framework-bundle", "Symfony"), ("slim/slim", "Slim"),
    ("spring-boot-starter-web", "Spring Boot"), ("spring-boot-starter", "Spring Boot"),
    ("Microsoft.AspNetCore.App", "ASP.NET Core"), ("gin-gonic/gin", "Gin"), ("github.com/gin-gonic/gin", "Gin"),
    ("github.com/labstack/echo/v4", "Echo"), ("tailwindcss", "Tailwind"), ("bootstrap", "Bootstrap"),
    ("@mui/material", "MUI"), ("styled-components", "styled-components"), ("redux", "Redux"),
    ("@reduxjs/toolkit", "Redux Toolkit"), ("graphql", "GraphQL"), ("@trpc/server", "tRPC"),
    ("storybook", "Storybook"), ("@storybook/react", "Storybook"),
]
TEST_DEPS = {
    "jest": "Jest", "vitest": "Vitest", "mocha": "Mocha", "jasmine": "Jasmine", "jasmine-core": "Jasmine",
    "karma": "Karma", "@testing-library/react": "Testing Library", "@testing-library/vue": "Testing Library",
    "enzyme": "Enzyme", "cypress": "Cypress", "@playwright/test": "Playwright", "playwright": "Playwright",
    "selenium-webdriver": "Selenium", "webdriverio": "WebdriverIO", "@wdio/cli": "WebdriverIO",
    "nightwatch": "Nightwatch", "testcafe": "TestCafe", "puppeteer": "Puppeteer", "protractor": "Protractor",
    "@cucumber/cucumber": "Cucumber", "cucumber": "Cucumber", "qunit": "QUnit", "ember-qunit": "QUnit",
    "rspec": "RSpec", "rspec-rails": "RSpec", "minitest": "Minitest", "capybara": "Capybara",
    "selenium-webdriver(rb)": "Selenium", "pytest": "pytest", "selenium": "Selenium",
    "pytest-django": "pytest", "behave": "Behave", "robotframework": "Robot Framework",
    "phpunit/phpunit": "PHPUnit", "codeception/codeception": "Codeception", "junit": "JUnit",
    "junit-jupiter": "JUnit", "xunit": "xUnit", "nunit": "NUnit", "MSTest.TestFramework": "MSTest",
    "Selenium.WebDriver": "Selenium", "Microsoft.Playwright": "Playwright", "k6": "k6", "locust": "Locust",
    "@pact-foundation/pact": "Pact", "msw": "MSW", "supertest": "Supertest", "nock": "nock",
    "factory_bot": "factory_bot", "simplecov": "SimpleCov", "nyc": "nyc", "c8": "c8",
    "@vitest/coverage-v8": "Vitest coverage", "pytest-cov": "pytest-cov", "coverage": "coverage.py",
}


# --------------------------------------------------------------------------------------
# Collector
# --------------------------------------------------------------------------------------
class Collector:
    def __init__(self, root, out_root, depth=2, hide_paths=False, months=12, max_kb=1024, excludes=()):
        self.root = os.path.realpath(root)
        self.out_root = out_root
        self.depth = depth
        self.hide = hide_paths
        self.months = months
        self.max_bytes = max_kb * 1024
        self.excludes = list(excludes)
        self.aliases = {}
        self.stats = collections.Counter()

    # ----- naming (directory level, optional hiding) -----
    def label(self, kind, real):
        if not self.hide:
            return real
        key = (kind, real)
        if key not in self.aliases:
            n = sum(1 for k in self.aliases if k[0] == kind) + 1
            self.aliases[key] = "%s-%02d" % (kind, n)
        return self.aliases[key]

    def dir_of(self, rel, depth=None):
        depth = self.depth if depth is None else depth
        parts = rel.split("/")[:-1]
        if not parts:
            return "(top level)"
        return "/".join(parts[:depth])

    # ----- main -----
    def run(self):
        t0 = time.time()
        repos = discover_repos(self.root, excludes=self.excludes)
        facts = {
            "tool": {"name": "codebase-assessment", "version": VERSION, "reference_date": REFERENCE_DATE},
            "generated_at": now_utc().strftime("%Y-%m-%d"),
            "settings": {"path_depth": self.depth, "paths_hidden": self.hide, "history_months": self.months,
                         "max_file_kb": self.max_bytes // 1024, "excluded_patterns": len(self.excludes)},
            "repos": [],
        }
        for repo in repos:
            sys.stderr.write("  scanning %s\n" % (os.path.relpath(repo, self.root) if repo != self.root else os.path.basename(repo)))
            facts["repos"].append(self.scan_repo(repo, repos))
        facts["totals"] = self.totals(facts["repos"])
        facts["cross_repo"] = self.cross_repo(facts["repos"])
        facts["scores"] = score_readiness(facts)
        facts["areas"] = rank_areas(facts)
        facts["run"] = {"seconds": round(time.time() - t0, 1), "files_read": self.stats["read"],
                        "files_skipped_large": self.stats["large"], "files_skipped_binary_or_minified": self.stats["binary"]}
        for r in facts["repos"]:
            r.pop("_private", None)
        return facts

    # ----- repo scan -----
    def scan_repo(self, repo, all_repos):
        name = os.path.basename(repo) if repo != self.root or len(all_repos) == 1 else os.path.basename(repo)
        rel_repo = os.path.relpath(repo, self.root)
        files, tracked, vendored = list_files(repo, all_repos, self.excludes, self.out_root)
        R = {
            "name": self.label("repo", name if rel_repo == "." else rel_repo),
            "is_git": git(repo, "rev-parse", "--git-dir") is not None,
            "tracked_files_only": tracked,
            "vendored_dirs_committed": vendored,
        }
        units = self.find_units(repo, files)
        unit_dirs = sorted(units.keys(), key=len, reverse=True)
        unit_cache = {}

        def unit_for(rel):
            d = rel.rsplit("/", 1)[0] if "/" in rel else ""
            if d in unit_cache:
                return unit_cache[d]
            u = ""
            for ud in unit_dirs:
                if ud == "" or d == ud or d.startswith(ud + "/"):
                    u = ud
                    break
            unit_cache[d] = u
            return u

        if "" not in units:
            units[""] = self.new_unit("")
        lang_files = collections.Counter()
        lang_loc = collections.Counter()
        tests = {"files": collections.Counter(), "cases": collections.Counter(), "tools": collections.Counter(),
                 "frameworks": collections.Counter(), "loc": 0, "e2e_dirs": set(), "page_objects": 0,
                 "stories": 0, "feature_files": 0, "selenium_langs": collections.Counter()}
        sig_files = collections.Counter()
        sig_dirs = collections.defaultdict(set)
        sig_units = collections.defaultdict(set)
        sig_test_files = collections.Counter()
        secrets = collections.Counter()
        secrets_in_tests = 0
        routes = collections.Counter()
        routes_by_unit = collections.Counter()
        pages_by_unit = collections.Counter()
        client_routes = collections.Counter()
        dir_loc = collections.Counter()
        big_files_by_dir = collections.Counter()
        big_files = 0
        js_imports = []  # (src_rel, spec)
        py_imports = []
        py_packages = {}
        locale = {"files": collections.Counter(), "keys": collections.Counter(), "pairs": [], "formats": collections.Counter()}
        openapi = {"files": 0, "paths": 0}
        graphql = {"files": 0, "operations": 0}
        ci_files = []
        iac = {"terraform_files": 0, "tf_resources": collections.Counter(), "tf_modules": 0,
               "cfn_templates": 0, "cfn_resources": collections.Counter(), "helm_charts": 0,
               "k8s": collections.Counter(), "dockerfiles": 0, "base_images": collections.Counter(),
               "compose_files": 0, "compose_services": 0, "serverless_files": 0, "pulumi": 0,
               "ansible": 0, "hosting": set()}
        envs = collections.Counter()
        env_other = 0
        env_files_tracked = 0
        ai = collections.Counter()
        ai_lines = 0
        quality = collections.Counter()
        coverage_reports = []
        runtimes = collections.defaultdict(set)
        mobile = collections.Counter()
        integrations = collections.defaultdict(set)
        legacy = collections.Counter()
        coffee = 0
        codeowners_rules = 0

        ext_counter = collections.Counter()
        for rel in files:
            base = rel.rsplit("/", 1)[-1]
            ext = os.path.splitext(base)[1].lower()
            ext_counter[ext] += 1
            parts = rel.split("/")
            lower = rel.lower()
            u = unit_for(rel)
            U = units[u]
            full = os.path.join(repo, rel)
            lang = LANG.get(ext)
            is_cfg = ext in CONFIG_EXT or base in TEXT_NAMES or base.startswith("Dockerfile") or base.startswith(".env") or ext == ".csproj"

            # --- path-only facts (no reading) ---
            if base.startswith(".env") and not re.search(r"\.(example|sample|template|dist|defaults?)$", base):
                env_files_tracked += 1 if tracked else 0
                suffix = base[4:].lstrip(".").lower()
                if suffix:
                    w = ENV_WORDS.get(suffix.split(".")[0])
                    if w:
                        envs[w] += 1
                    else:
                        env_other += 1
                continue  # SAFETY 4: never read .env contents
            for seg in parts[:-1]:
                w = ENV_WORDS.get(seg.lower())
                if w and w not in ("test", "CI", "local", "integration") and any(p in lower for p in ("terraform", "infra", "deploy", "k8s", "helm", "environments", "overlays", "config/env")):
                    envs[w] += 1
            m = re.match(r"(?:appsettings|application|values|settings|config)[._-]([A-Za-z]+)\.(?:json|ya?ml|py|rb|properties)$", base)
            if m and ENV_WORDS.get(m.group(1).lower()):
                envs[ENV_WORDS[m.group(1).lower()]] += 1
            if rel.startswith("config/environments/") and ext == ".rb":
                w = ENV_WORDS.get(base[:-3].lower())
                if w:
                    envs[w] += 1
            if ext == ".coffee":
                coffee += 1
            if ext in (".stories.tsx",) or ".stories." in base:
                tests["stories"] += 1
            if ext == ".feature":
                tests["feature_files"] += 1
            self._ai_path(rel, base, ai)
            self._quality_path(rel, base, quality)
            self._mobile_path(rel, base, mobile)
            self._hosting_path(base, rel, iac)

            if base in ("CLAUDE.md", "AGENTS.md", "GEMINI.md", "copilot-instructions.md") or "/.cursor/rules/" in "/" + rel or base.endswith(".instructions.md") or (
                    base == "SKILL.md" and ("/.claude/" in "/" + rel or "/.agents/" in "/" + rel)):
                t_ai = read_text(full, self.max_bytes)
                if t_ai:
                    ai_lines += sum(1 for line in t_ai.splitlines() if line.strip())
            if not (lang or is_cfg):
                continue
            text = read_text(full, self.max_bytes)
            if text is None:
                try:
                    if os.path.getsize(full) > self.max_bytes:
                        self.stats["large"] += 1
                    else:
                        self.stats["binary"] += 1
                except OSError:
                    pass
                continue
            if lang and is_minified(base, text):
                self.stats["binary"] += 1
                continue
            self.stats["read"] += 1
            loc = sum(1 for line in text.splitlines() if line.strip())
            is_test, ttype = classify_test(rel, base, text, lang)
            if lang:
                lang_files[lang] += 1
                lang_loc[lang] += loc
                if is_test:
                    tests["loc"] += loc
                    U["test_loc"] += loc
                    U["test_files"] += 1
                else:
                    U["loc"] += loc
                    U["files"] += 1
                    U["langs"][lang] += loc
                    dir_loc[self.dir_of(rel)] += loc
                    if loc > 1000 and lang not in MARKUP_LANGS:
                        big_files += 1
                        big_files_by_dir[self.dir_of(rel)] += 1
            if is_test:
                tests["files"][ttype] += 1
                fam = case_family(ext, base)
                n = len(TEST_CASE_RX[fam].findall(text)) if fam else 0
                tests["cases"][ttype] += n
                U["test_types"][ttype] += 1
                if ttype == "end-to-end":
                    tests["e2e_dirs"].add(self.dir_of(rel))
                if re.search(r"(?:^|/)(?:page[-_]?objects?|pageobjects|pages)/", lower) and ttype == "end-to-end":
                    tests["page_objects"] += 1

            # --- combined content signals ---
            hits = content_signals(text)
            if lang or ext in (".json", ".yml", ".yaml", ".xml", ".properties", ".toml", ".tf"):
                for m in _SEC_GENERIC.finditer(text):
                    if not _SEC_PLACEHOLDER.search(m.group(0)):
                        hits.add("sec_generic")
                        break
            for h in hits:
                if h.startswith("sec_"):
                    if is_test or "fixture" in lower or "spec/" in lower:
                        secrets_in_tests += 1
                    else:
                        secrets[h] += 1
                    continue
                if h.startswith("tt_"):
                    if is_test or "e2e" in lower or "test" in lower or "spec" in lower:
                        tests["tools"][h] += 1
                        if h == "tt_selenium":
                            tests["selenium_langs"][lang or ext] += 1
                    continue
                if is_test:
                    sig_test_files[h] += 1
                    continue
                if not lang and not h.startswith(("ob_", "ff_", "db_", "au_")):
                    continue
                sig_files[h] += 1
                sig_dirs[h].add(self.dir_of(rel))
                sig_units[h].add(u)
                U["signals"][h] += 1
            if lang and "lg_todo" in hits:
                legacy["todo_files"] += 1

            if not is_test and lang:
                # --- routes / endpoints ---
                for k, rx in ROUTE_RX.items():
                    c = len(rx.findall(text))
                    if c:
                        routes[k] += c
                        routes_by_unit[u] += c
                if base == "urls.py":
                    c = len(DJANGO_URL_RX.findall(text))
                    routes["Django"] += c
                    routes_by_unit[u] += c
                if re.search(r"(?:^|/)config/routes(?:/[\w\-]+)?\.rb$", rel) or base == "routes.rb":
                    c = len(RAILS_ROUTE_RX.findall(text))
                    routes["Rails"] += c
                    routes_by_unit[u] += c
                if base in ("router.js", "router.ts"):
                    c = len(EMBER_ROUTE_RX.findall(text))
                    client_routes["Ember"] += c
                    pages_by_unit[u] += c
                if re.search(r"(?:^|/)(?:app|src/app)/(?:.*/)?route\.(?:ts|js)$", rel) or re.search(r"(?:^|/)pages/api/", rel):
                    routes["Next.js API routes"] += 1
                    routes_by_unit[u] += 1
                if re.search(r"(?:^|/)app/(?:.*/)?page\.(?:tsx|jsx|ts|js|mdx)$", rel) or (
                    re.search(r"(?:^|/)pages/(?!api/)", rel) and ext in (".tsx", ".jsx") and not base.startswith("_")
                ):
                    pages_by_unit[u] += 1
                    client_routes["Next.js pages"] += 1
                if ext in (".tsx", ".jsx", ".ts", ".js", ".vue") and ("route" in lower or "router" in lower):
                    c = len(CLIENT_ROUTE_RX.findall(text))
                    if c:
                        client_routes["Client-side routes"] += c
                        pages_by_unit[u] += c
                if lower.startswith("app/views/") or "/app/views/" in lower:
                    if not base.startswith("_"):
                        client_routes["Server-rendered views"] += 1
                        pages_by_unit[u] += 1
                if "wp-content/themes/" in lower and ext == ".php":
                    client_routes["WordPress theme templates"] += 1
                    pages_by_unit[u] += 1
                # --- imports for coupling ---
                if ext in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte", ".gjs", ".gts"):
                    for m in JS_IMPORT_RX.finditer(text):
                        spec = m.group(1) or m.group(2) or m.group(3) or m.group(4)
                        if spec:
                            js_imports.append((rel, spec))
                elif ext == ".py":
                    for m in PY_IMPORT_RX.finditer(text):
                        spec = m.group(1) or m.group(2)
                        if spec:
                            py_imports.append((rel, spec))
                if lang == "React" or ext in (".tsx", ".jsx", ".js"):
                    if "lg_react_class" in hits:
                        legacy["react_class_files"] += 1
                    if "lg_hooks" in hits:
                        legacy["react_hook_files"] += 1
                for k in ("lg_jquery", "lg_angularjs", "lg_backbone"):
                    if k in hits:
                        legacy[k] += 1
            if base == "__init__.py":
                pkg_dir = rel.rsplit("/", 1)[0] if "/" in rel else ""
                top = pkg_dir.split("/")[-1] if pkg_dir else ""
                if top and (pkg_dir.count("/") <= (u.count("/") + 2 if u else 1)):
                    py_packages.setdefault(top, u)

            # --- config-specific parsing ---
            if base in MANIFESTS or ext == ".csproj":
                pm = parse_manifest(base if ext != ".csproj" else "x.csproj", text)
                d = rel.rsplit("/", 1)[0] if "/" in rel else ""
                if d in units:
                    units[d]["deps"].update(pm["deps"])
                    units[d]["meta"].update(pm["meta"])
                for k in ("node", "ruby", "python", "php", "go", "java", "dotnet"):
                    if pm["meta"].get(k):
                        runtimes[k].add(str(pm["meta"][k]))
                if pm["meta"].get("coverage_threshold"):
                    quality["coverage_threshold"] += 1
                if base == "wp-config.php" or base == "wp-config-sample.php":
                    units.get(d, units[""])["frameworks"].add("WordPress")
            if base in (".nvmrc", ".node-version"):
                runtimes["node"].add(text.strip().lstrip("v")[:8])
            if base == ".ruby-version":
                runtimes["ruby"].add(text.strip()[:8])
            if base == ".python-version":
                runtimes["python"].add(text.strip()[:8])
            if base == ".tool-versions":
                for line in text.splitlines():
                    p = line.split()
                    if len(p) >= 2 and p[0] in ("nodejs", "ruby", "python", "php", "java"):
                        runtimes[p[0].replace("nodejs", "node")].add(p[1][:8])
            if base == "Gemfile.lock":
                m = re.search(r"^\s{4}rails \(([\d\.]+)\)", text, re.M)
                if m:
                    units.get(rel.rsplit("/", 1)[0] if "/" in rel else "", units[""])["deps"]["rails"] = m.group(1)
            if base == "CODEOWNERS":
                codeowners_rules += sum(1 for line in text.splitlines() if line.strip() and not line.strip().startswith("#"))
            if base.startswith("Dockerfile") or base.endswith(".dockerfile"):
                iac["dockerfiles"] += 1
                for m in re.finditer(r"^\s*FROM\s+(?:--platform=\S+\s+)?([\w\.\-/]+)(?::([\w\.\-]+))?", text, re.M | re.I):
                    img = m.group(1).split("/")[-1]
                    if img.lower() in ("scratch",) or "$" in img:
                        continue
                    tag = (m.group(2) or "latest")[:24]
                    iac["base_images"]["%s:%s" % (img, tag)] += 1
                    mm = re.match(r"(node|python|ruby|php|openjdk|eclipse-temurin|golang)$", img)
                    if mm:
                        v = re.match(r"(\d+(?:\.\d+)?)", tag)
                        if v:
                            k = {"openjdk": "java", "eclipse-temurin": "java", "golang": "go"}.get(img, img)
                            runtimes[k].add(v.group(1))
            if re.match(r"(?:docker-)?compose(?:\.[\w\-]+)?\.ya?ml$", base):
                iac["compose_files"] += 1
                iac["compose_services"] += len(re.findall(r"^\s{2}[\w\-]+:\s*$", text, re.M))
            if ext == ".tf":
                iac["terraform_files"] += 1
                for m in re.finditer(r"^\s*resource\s+\"([a-z0-9]+)_([a-z0-9_]+)\"", text, re.M):
                    fam = m.group(1) + "_" + m.group(2).split("_")[0]
                    iac["tf_resources"][fam] += 1
                iac["tf_modules"] += len(re.findall(r"^\s*module\s+\"", text, re.M))
            if ext in (".yml", ".yaml", ".json", ".template"):
                if "AWSTemplateFormatVersion" in text or re.search(r"Type:\s*['\"]?AWS::", text):
                    iac["cfn_templates"] += 1
                    for m in re.finditer(r"AWS::(\w+)::", text):
                        iac["cfn_resources"][m.group(1)] += 1
                if re.search(r"^apiVersion:\s*\S+", text, re.M):
                    for m in re.finditer(r"^kind:\s*(Deployment|Service|Ingress|CronJob|StatefulSet|Job|HorizontalPodAutoscaler|ConfigMap)\b", text, re.M):
                        iac["k8s"][m.group(1)] += 1
                if base in ("serverless.yml", "serverless.yaml"):
                    iac["serverless_files"] += 1
                if base == "Chart.yaml":
                    iac["helm_charts"] += 1
                if base in ("Pulumi.yaml", "Pulumi.yml"):
                    iac["pulumi"] += 1
                if re.search(r"^\s*-\s*hosts:\s*", text, re.M) and "tasks:" in text:
                    iac["ansible"] += 1
                if re.match(r"(openapi|swagger)", base, re.I) or re.search(r"^\s*['\"]?(?:openapi|swagger)['\"]?\s*:\s*['\"]?[23]", text[:2000], re.M):
                    openapi["files"] += 1
                    openapi["paths"] += len(re.findall(r"^\s{2}['\"]?/[\w{}/.\-:]*['\"]?\s*:\s*$", text, re.M)) + len(re.findall(r"^\s{4}\"/[\w{}/.\-:]*\"\s*:\s*\{", text, re.M))
            if ext in (".graphql", ".gql"):
                graphql["files"] += 1
                graphql["operations"] += count_graphql_ops(text)
            if is_ci_file(rel, base):
                ci_files.append(parse_ci(rel, base, text, self))
            if ext in LOCALE_EXT and (re.search(r"(?:^|/)(?:locales?|i18n|lang|languages|translations?|messages|intl)(?:/|$)", lower) or ext in (".po", ".xlf", ".xliff", ".resx", ".strings")):
                lm = LOCALE_RX.search(rel)
                if lm:
                    loc_code = lm.group(1).lower()[:2]
                    keys = count_locale_keys(ext, text)
                    locale["files"][loc_code] += 1
                    locale["keys"][loc_code] += keys
                    locale["formats"][ext] += 1
                    locale["pairs"].append((rel, lm.start(1), lm.end(1), loc_code, ext, locale_key_set(ext, text)))
            for cov in coverage_from_file(rel, base, text):
                coverage_reports.append(cov)
            if base == "package.json" or base in ("Gemfile", "requirements.txt", "composer.json", "pyproject.toml", "pom.xml") or ext == ".csproj":
                low = text.lower()
                for cat, vendors in INTEGRATIONS.items():
                    for key, vname in vendors.items():
                        if key in low:
                            integrations[cat].add(vname)
            if base in (".mcp.json", "mcp.json"):
                try:
                    ai["mcp_servers"] += len((json.loads(text).get("mcpServers") or {}))
                except (ValueError, AttributeError):
                    pass

        # --- untracked coverage reports present locally (read-only) ---
        for cand in ("coverage/coverage-summary.json", "coverage/lcov.info", "coverage.xml", "coverage/.last_run.json",
                     "coverage/cobertura-coverage.xml", "htmlcov/status.json"):
            for u in list(units.keys())[:200]:
                p = os.path.join(repo, u, cand)
                if os.path.isfile(p) and not os.path.islink(p):
                    t = read_text(p, 50 * 1024 * 1024)
                    if t:
                        for cov in coverage_from_file(cand, os.path.basename(cand), t):
                            cov["age_days"] = int((time.time() - os.path.getmtime(p)) / 86400)
                            coverage_reports.append(cov)

        # ----- units: frameworks, kinds -----
        workspace_names = {}
        for ud, U in units.items():
            fw = set(U["frameworks"])
            for dep, label in FRAMEWORK_DEPS:
                if dep in U["deps"]:
                    fw.add(label)
            if ud == "" and os.path.exists(os.path.join(repo, "config", "application.rb")):
                fw.add("Rails")
            if os.path.exists(os.path.join(repo, ud, "manage.py")):
                fw.add("Django")
            U["frameworks"] = fw
            U["test_frameworks"] = sorted({v for k, v in TEST_DEPS.items() if k in U["deps"]})
            for tf in U["test_frameworks"]:
                tests["frameworks"][tf] += 1
            pn = U["meta"].get("pkg_name")
            if pn:
                workspace_names[pn] = ud
            U["kind"] = unit_kind(ud, U, pages_by_unit[ud], routes_by_unit[ud], mobile)

        # ----- coupling -----
        cross = collections.Counter()  # (src_unit, dst_unit) -> imports
        dir_in = collections.defaultdict(set)  # dst_dir -> {src_dirs}
        for src, spec in js_imports:
            su = unit_for(src)
            dst_rel = None
            if spec.startswith("."):
                base_dir = src.rsplit("/", 1)[0] if "/" in src else ""
                dst_rel = os.path.normpath(os.path.join(base_dir, spec)).replace(os.sep, "/")
                if dst_rel.startswith(".."):
                    continue
                du = unit_for(dst_rel + "/x")
            else:
                pkg = "/".join(spec.split("/")[:2]) if spec.startswith("@") else spec.split("/")[0]
                if pkg in workspace_names:
                    du = workspace_names[pkg]
                else:
                    continue
            if du != su:
                cross[(su, du)] += 1
            if dst_rel is not None:
                sd, dd = self.dir_of(src), self.dir_of(dst_rel + "/x")
                if sd != dd:
                    dir_in[dd].add(sd)
        for src, spec in py_imports:
            if spec.startswith("."):
                continue
            top = spec.split(".")[0]
            if top in py_packages:
                su, du = unit_for(src), py_packages[top]
                if su != du:
                    cross[(su, du)] += 1
                sd = self.dir_of(src)
                dd = None
                for ud2, U2 in units.items():
                    pass
                tgt_dir = (py_packages[top] + "/" + top) if py_packages[top] else top
                dd = self.dir_of(tgt_dir + "/x")
                if sd != dd:
                    dir_in[dd].add(sd)
        fan_in = collections.Counter()
        fan_out = collections.Counter()
        for (su, du), n in cross.items():
            fan_in[du] += 1
            fan_out[su] += 1
        shared_dirs = sorted(((d, len(s)) for d, s in dir_in.items()), key=lambda x: -x[1])[:12]

        # ----- git history -----
        hist = self.git_history(repo, unit_for, units)

        # ----- i18n -----
        i18n = summarize_locales(locale)
        i18n["locale_code_files"] = sig_files.get("i18n_loc", 0)
        i18n["translation_call_files"] = sig_files.get("i18n_fn", 0) + sig_files.get("i18n_wp", 0)
        i18n["libraries"] = sorted({lbl for U in units.values() for dep, lbl in (
            ("i18next", "i18next"), ("react-i18next", "react-i18next"), ("next-i18next", "next-i18next"),
            ("next-intl", "next-intl"), ("react-intl", "react-intl"), ("@formatjs/intl", "FormatJS"),
            ("vue-i18n", "vue-i18n"), ("@ngx-translate/core", "ngx-translate"), ("@angular/localize", "Angular i18n"),
            ("i18n-js", "i18n-js"), ("@lingui/core", "Lingui"), ("rails-i18n", "rails-i18n"), ("i18n", "Ruby i18n"),
            ("django-modeltranslation", "django-modeltranslation"), ("polyglot", "Polyglot"),
            ("ember-intl", "ember-intl"), ("@fluent/bundle", "Fluent"), ("gettext", "gettext")) if dep in U["deps"]})
        if sig_files.get("i18n_wp"):
            i18n["libraries"].append("WordPress i18n")
        if any("Rails" in U["frameworks"] for U in units.values()) and (locale["formats"].get(".yml") or locale["formats"].get(".yaml")) \
                and "Ruby i18n" not in i18n["libraries"] and "rails-i18n" not in i18n["libraries"]:
            i18n["libraries"].append("Rails I18n")

        # ----- units out -----
        units_out = []
        for ud, U in units.items():
            if U["loc"] + U["test_loc"] == 0:
                continue
            label = self.label("area", ud or "(top level)")
            units_out.append({
                "id": ud, "name": label, "kind": U["kind"],
                "language": U["langs"].most_common(1)[0][0] if U["langs"] else "-",
                "frameworks": sorted(U["frameworks"])[:6], "test_frameworks": U["test_frameworks"],
                "loc": U["loc"], "files": U["files"], "test_loc": U["test_loc"], "test_files": U["test_files"],
                "test_types": dict(U["test_types"]),
                "dependencies": len(U["deps"]), "pages_or_views": pages_by_unit[ud], "endpoints": routes_by_unit[ud],
                "depends_on_internal": fan_out[ud], "depended_on_by": fan_in[ud],
                "db_access_files": sum(v for k, v in U["signals"].items() if k.startswith("db_")),
                "cookie_tracking_files": sum(U["signals"].get(k, 0) for k in ("ck_doc", "ck_lib", "ck_api", "an_ga", "an_seg", "an_other", "cs_vendor")),
                "auth_styles": sorted({AUTH_KINDS[k] for k in U["signals"] if k in AUTH_KINDS}),
                "commits_12m": hist["unit_commits"].get(ud, 0) if hist else 0,
                "people_12m": len(hist["unit_people"].get(ud, ())) if hist else 0,
                "bus_factor": bus_factor(hist["unit_people"].get(ud)) if hist else None,
                "own_pipeline": False,
            })
        units_out.sort(key=lambda x: -(x["loc"] + x["test_loc"]))
        # pipelines with path filters
        for ci in ci_files:
            for pf in ci.pop("_paths", []):
                for uo in units_out:
                    if uo["id"] and pf.startswith(uo["id"]):
                        uo["own_pipeline"] = True
        for uo in units_out:
            uo["top_level"] = uo.pop("id") == ""  # the folder path is only needed above; names come from the labelled "name"

        # ----- dependencies & freshness -----
        deps_summary = dependency_summary(units, workspace_names)

        # ----- assemble -----
        total_loc = sum(lang_loc.values())
        R.update({
            "languages": [{"language": k, "files": lang_files[k], "loc": v, "share_pct": pct(v, total_loc)}
                          for k, v in lang_loc.most_common()],
            "loc": total_loc, "test_loc": tests["loc"], "files": len(files),
            "units": units_out,
            "tests": {
                "files_by_type": dict(tests["files"]), "cases_by_type": dict(tests["cases"]),
                "e2e_tools": {k[3:]: v for k, v in tests["tools"].items()},
                "frameworks": dict(tests["frameworks"]),
                "e2e_folders": sorted(self.label("dir", d) for d in tests["e2e_dirs"])[:15],
                "page_object_files": tests["page_objects"], "story_files": tests["stories"],
                "gherkin_feature_files": tests["feature_files"],
                "selenium_file_languages": dict(tests["selenium_langs"]),
                "coverage_reports": coverage_reports[:20],
                "coverage_thresholds_configured": quality.get("coverage_threshold", 0) + quality.get("coverage_cfg", 0),
                "units_without_tests": sum(1 for u in units_out if u["test_files"] == 0 and u["kind"] in ("web app", "API/service", "worker/function") and u["loc"] > 500),
            },
            "ci": ci_files,
            "history": hist and {k: v for k, v in hist.items() if not k.startswith("unit_") and k != "dir_people"},
            "coupling": {
                "cross_unit_links": len(cross), "cross_unit_imports": sum(cross.values()),
                "shared_folders": [{"folder": self.label("dir", d), "imported_from_folders": n} for d, n in shared_dirs if n >= 3],
                "db_access": {DB_KINDS[k]: {"files": sig_files[k], "folders": len(sig_dirs[k]), "areas": len(sig_units[k])}
                              for k in DB_KINDS if sig_files.get(k)},
                "db_access_folders": len(set().union(*[sig_dirs[k] for k in DB_KINDS if k in sig_dirs])) if any(k in sig_dirs for k in DB_KINDS) else 0,
                "db_access_areas": len(set().union(*[sig_units[k] for k in DB_KINDS if k in sig_units])) if any(k in sig_units for k in DB_KINDS) else 0,
            },
            "cross_cutting": cross_cutting(sig_files, sig_dirs, sig_units),
            "api": {"endpoints_by_style": dict(routes), "openapi_specs": openapi["files"], "openapi_paths": openapi["paths"],
                    "graphql_schema_files": graphql["files"], "graphql_operations": graphql["operations"],
                    "auth_styles": {AUTH_KINDS[k]: sig_files[k] for k in AUTH_KINDS if sig_files.get(k)},
                    "ui_routes": dict(client_routes)},
            "i18n": i18n,
            "flags": {FLAG_VENDORS[k]: sig_files[k] for k in FLAG_VENDORS if sig_files.get(k)},
            "observability": {OBS_VENDORS[k]: sig_files[k] for k in OBS_VENDORS if sig_files.get(k)},
            "infra": {
                "terraform_files": iac["terraform_files"], "terraform_resource_types": dict(iac["tf_resources"].most_common(15)),
                "terraform_modules": iac["tf_modules"], "cloudformation_templates": iac["cfn_templates"],
                "cloudformation_services": dict(iac["cfn_resources"].most_common(12)), "helm_charts": iac["helm_charts"],
                "kubernetes_objects": dict(iac["k8s"]), "dockerfiles": iac["dockerfiles"],
                "base_images": dict(iac["base_images"].most_common(12)), "compose_files": iac["compose_files"],
                "serverless_configs": iac["serverless_files"], "pulumi_projects": iac["pulumi"], "ansible_playbooks": iac["ansible"],
                "hosting_signals": sorted(iac["hosting"]),
                "environments": dict(envs), "other_environment_names": env_other,
            },
            "dependencies": deps_summary,
            "runtimes": {k: sorted(v)[:6] for k, v in runtimes.items()},
            "legacy": {
                "coffeescript_files": coffee, "jquery_files": legacy["lg_jquery"], "angularjs_files": legacy["lg_angularjs"],
                "backbone_files": legacy["lg_backbone"], "react_class_component_files": legacy["react_class_files"],
                "react_hook_files": legacy["react_hook_files"], "files_over_1000_lines": big_files,
                "folders_with_most_large_files": [{"folder": self.label("dir", d), "files": n} for d, n in big_files_by_dir.most_common(6)],
                "todo_fixme_files": legacy["todo_files"],
                "javascript_vs_typescript_loc": [lang_loc.get("JavaScript", 0), lang_loc.get("TypeScript", 0)],
                "server_template_files": sum(lang_files.get(k, 0) for k in ("Ruby templates", "Handlebars", "EJS", "Twig", "JSP", "Razor")),
                "dormant_code_pct": hist["dormant_loc"] * 100 // max(1, sum(dir_loc.values())) if hist and "dormant_dirs" in hist else None,
            },
            "ai_tooling": dict(ai, instruction_lines=ai_lines),
            "quality_tooling": {k: v for k, v in quality.items() if k not in ("coverage_threshold",)},
            "codeowners_rules": codeowners_rules,
            "security_hygiene": {
                "suspected_secret_files": {SECRET_LABELS[k]: v for k, v in secrets.items()},
                "suspected_secret_files_in_tests_or_fixtures": secrets_in_tests,
                "env_files_tracked_in_git": env_files_tracked,
                "personal_data_field_files": sig_files.get("pd_fields", 0),
            },
            "mobile": dict(mobile, service_worker_files=sig_files.get("mb_sw", 0)),
            "integrations": {k: sorted(v) for k, v in integrations.items()},
        })
        if hist and "dormant_dirs" in hist:
            R["legacy"]["dormant_code_pct"] = pct(sum(dir_loc[d] for d in dir_loc if d not in hist["active_dirs_set"]), sum(dir_loc.values()))
            hist.pop("dormant_dirs", None)
        if R.get("history"):
            R["history"].pop("active_dirs_set", None)
            R["history"].pop("dormant_dirs", None)
            R["history"].pop("dormant_loc", None)
        return R

    # ----- units -----
    def new_unit(self, d):
        return {"dir": d, "deps": {}, "meta": {}, "frameworks": set(), "langs": collections.Counter(),
                "loc": 0, "files": 0, "test_loc": 0, "test_files": 0, "test_types": collections.Counter(),
                "signals": collections.Counter(), "kind": "library"}

    def find_units(self, repo, files):
        units = {}
        for rel in files:
            base = rel.rsplit("/", 1)[-1]
            if base in MANIFESTS or base.endswith(".csproj"):
                d = rel.rsplit("/", 1)[0] if "/" in rel else ""
                segs = d.split("/") if d else []
                if any(s.lower() in NON_UNIT_DIRS for s in segs):
                    continue
                if any(s in ("test", "tests", "spec", "__tests__") for s in segs) and base != "package.json":
                    continue
                if base == "requirements.txt" and any(d.startswith(x + "/") or d == x for x in units if x):
                    continue
                if d not in units:
                    units[d] = self.new_unit(d)
            if base in ("AndroidManifest.xml", "Podfile") or base.endswith(".xcodeproj"):
                d = "/".join(rel.split("/")[:1]) if "/" in rel else ""
                units.setdefault(d, self.new_unit(d))
        return units

    # ----- path classifiers -----
    def _ai_path(self, rel, base, ai):
        low = rel.lower()
        if base == "CLAUDE.md" or base == "CLAUDE.local.md":
            ai["claude_md_files"] += 1
        elif base == "AGENTS.md":
            ai["agents_md_files"] += 1
        elif base == "GEMINI.md":
            ai["gemini_md_files"] += 1
        if "/.claude/skills/" in "/" + rel and base == "SKILL.md":
            ai["claude_skills"] += 1
        elif "/.claude/commands/" in "/" + rel and base.endswith(".md"):
            ai["claude_commands"] += 1
        elif "/.claude/agents/" in "/" + rel and base.endswith(".md"):
            ai["claude_subagents"] += 1
        elif rel.endswith(".claude/settings.json"):
            ai["claude_settings"] += 1
        if low.endswith(".github/copilot-instructions.md"):
            ai["copilot_instructions"] += 1
        elif "/.github/instructions/" in "/" + low or "/.github/prompts/" in "/" + low:
            ai["copilot_instruction_files"] += 1
        if base in (".coderabbit.yaml", ".coderabbit.yml"):
            ai["coderabbit_config"] += 1
        if "/.cursor/rules/" in "/" + rel or base == ".cursorrules":
            ai["cursor_rules"] += 1
        if base in (".windsurfrules",) or "/.windsurf/" in "/" + rel:
            ai["windsurf_rules"] += 1
        if base.startswith(".aider"):
            ai["aider_config"] += 1
        if "/.codex/" in "/" + rel or "/.agents/skills/" in "/" + rel and base == "SKILL.md":
            ai["codex_or_agents_skills"] += 1

    def _quality_path(self, rel, base, q):
        if re.match(r"(?:\.eslintrc(?:\.\w+)?|eslint\.config\.\w+)$", base):
            q["eslint"] += 1
        elif re.match(r"(?:\.prettierrc(?:\.\w+)?|prettier\.config\.\w+)$", base):
            q["prettier"] += 1
        elif base == ".rubocop.yml":
            q["rubocop"] += 1
        elif base in ("ruff.toml", ".ruff.toml", ".flake8", ".pylintrc", "mypy.ini", ".mypy.ini"):
            q["python_linters"] += 1
        elif base in ("biome.json", "biome.jsonc"):
            q["biome"] += 1
        elif re.match(r"\.stylelintrc", base):
            q["stylelint"] += 1
        elif base == "tsconfig.json":
            q["tsconfig"] += 1
        elif base in (".pre-commit-config.yaml", "lefthook.yml", "lefthook.yaml") or rel.startswith(".husky/"):
            q["pre_commit_hooks"] += 1
        elif base in ("dependabot.yml", "dependabot.yaml") or base in ("renovate.json", ".renovaterc", "renovate.json5"):
            q["dependency_bots"] += 1
        elif base.lower().startswith("pull_request_template"):
            q["pr_templates"] += 1
        elif base in ("sonar-project.properties", ".codeclimate.yml", "codecov.yml", ".codecov.yml", ".coveragerc", ".nycrc", ".nycrc.json", ".simplecov"):
            q["coverage_cfg" if "cov" in base else "code_quality_service"] += 1
        elif base.lower() == "readme.md":
            q["readme_files"] += 1
        if re.search(r"(?:^|/)(?:adr|adrs|decisions|architecture/decisions)/[^/]+\.md$", rel.lower()):
            q["architecture_decision_records"] += 1
        if base == "CODEOWNERS":
            q["codeowners"] += 1

    def _mobile_path(self, rel, base, mobile):
        if base == "AndroidManifest.xml":
            mobile["android_projects"] += 1
        elif base.endswith(".xcodeproj") or base == "Podfile" or base.endswith(".pbxproj"):
            mobile["ios_projects"] += 1
        elif base == "pubspec.yaml":
            mobile["flutter_projects"] += 1
        elif base in ("app.json", "app.config.js", "app.config.ts") and "expo" in rel.lower():
            mobile["expo_configs"] += 1
        elif base in ("capacitor.config.json", "capacitor.config.ts"):
            mobile["capacitor_configs"] += 1
        elif base.endswith(".webmanifest") or base == "manifest.json" and "public" in rel:
            mobile["web_manifests"] += 1

    def _hosting_path(self, base, rel, iac):
        m = {"vercel.json": "Vercel", "netlify.toml": "Netlify", "Procfile": "Heroku-style Procfile",
             "fly.toml": "Fly.io", "render.yaml": "Render", "railway.json": "Railway", "amplify.yml": "AWS Amplify",
             "app.yaml": "Google App Engine", ".platform.app.yaml": "Platform.sh", "firebase.json": "Firebase",
             "wrangler.toml": "Cloudflare Workers", "wrangler.jsonc": "Cloudflare Workers", "skaffold.yaml": "Skaffold",
             "Dockerrun.aws.json": "AWS Elastic Beanstalk", "appspec.yml": "AWS CodeDeploy",
             "task-definition.json": "AWS ECS", "kustomization.yaml": "Kustomize"}
        if base in m:
            iac["hosting"].add(m[base])
        if rel.startswith(".ebextensions/"):
            iac["hosting"].add("AWS Elastic Beanstalk")

    # ----- git history -----
    def git_history(self, repo, unit_for, units):
        if git(repo, "rev-parse", "--git-dir") is None:
            return None
        since = (now_utc() - datetime.timedelta(days=int(self.months * 30.44))).strftime("%Y-%m-%d")
        shallow = (git(repo, "rev-parse", "--is-shallow-repository") or "").strip() == "true"
        total = (git(repo, "rev-list", "--count", "HEAD") or "0").strip()
        first = git(repo, "log", "--max-parents=0", "--format=%ct", "HEAD")
        first_year = None
        if first:
            ts = [int(x) for x in first.split() if x.isdigit()]
            if ts:
                first_year = datetime.datetime.fromtimestamp(min(ts), datetime.timezone.utc).year
        fmt = "%x1e%H%x1f%ct%x1f%aE%x1f%aN%x1f%P%x1f%s%x1f%(trailers:key=Co-authored-by,valueonly,separator=%x1d)"
        out = git(repo, "log", "HEAD", "--since=" + since, "--no-renames", "--no-ext-diff", "--no-textconv",
                  "--numstat", "--format=" + fmt, timeout=1800)
        if out is None:
            return {"available": False}
        months = last_months(self.months)
        by_month = collections.OrderedDict((m, 0) for m in months)
        merges_by_month = collections.OrderedDict((m, 0) for m in months)
        people_12m, people_90d = set(), set()
        bots = 0
        ai_assisted = 0
        reverts = 0
        fixes = 0
        hotfix = 0
        commits = 0
        dir_commits = collections.Counter()
        dir_lines = collections.Counter()
        dir_fix = collections.Counter()
        dir_people = collections.defaultdict(collections.Counter)
        unit_commits = collections.Counter()
        unit_people = collections.defaultdict(collections.Counter)
        weekday = collections.Counter()
        files_per_commit = []
        cutoff_90 = time.time() - 90 * 86400
        active_dirs = set()
        for rec in out.split("\x1e"):
            if not rec.strip():
                continue
            head, _, body = rec.partition("\n")
            f = head.split("\x1f")
            if len(f) < 7:
                continue
            _sha, ct, email, aname, parents, subject, trailers = f[:7]
            try:
                ct = int(ct)
            except ValueError:
                continue
            mk = month_key(ct)
            is_merge = len(parents.split()) > 1
            low_email = email.lower()
            is_bot = "[bot]" in low_email or "[bot]" in aname.lower() or any(b in low_email for b in ("dependabot", "renovate", "github-actions", "snyk-bot", "greenkeeper"))
            person = hashed(email or aname)  # SAFETY 4: identities are hashed immediately
            email = aname = None
            tl = trailers.lower()
            if is_merge:
                if mk in merges_by_month and not SYNC_MERGE_RX.search(subject):
                    merges_by_month[mk] += 1
                continue
            if PR_SUBJECT_RX.search(subject) and mk in merges_by_month:
                merges_by_month[mk] += 1  # squash- or rebase-merged pull request
            commits += 1
            if mk in by_month:
                by_month[mk] += 1
            weekday[datetime.datetime.fromtimestamp(ct, datetime.timezone.utc).weekday()] += 1
            if is_bot:
                bots += 1
            else:
                people_12m.add(person)
                if ct >= cutoff_90:
                    people_90d.add(person)
            if any(k in tl for k in ("claude", "anthropic", "copilot", "cursor", "codex", "openai", "devin", "aider", "gemini", "coderabbit", "windsurf")) or any(k in low_email for k in ("anthropic", "copilot", "devin-ai", "cursoragent")):
                ai_assisted += 1
            s = subject.lower()
            is_fix = bool(re.search(r"\b(fix|bug|hotfix|patch|regression|broken|revert)\b", s))
            if s.startswith("revert"):
                reverts += 1
            if is_fix:
                fixes += 1
            if "hotfix" in s:
                hotfix += 1
            subject = None
            touched_dirs, touched_units = set(), set()
            nfiles = 0
            for line in body.splitlines():
                p = line.split("\t")
                if len(p) != 3:
                    continue
                a, d, path = p
                nfiles += 1
                dd = self.dir_of(path)
                touched_dirs.add(dd)
                touched_units.add(unit_for(path))
                try:
                    dir_lines[dd] += int(a) + int(d)
                except ValueError:
                    pass
            files_per_commit.append(nfiles)
            for dd in touched_dirs:
                dir_commits[dd] += 1
                if not is_bot:
                    dir_people[dd][person] += 1
                if is_fix:
                    dir_fix[dd] += 1
                active_dirs.add(dd)
            for uu in touched_units:
                unit_commits[uu] += 1
                if not is_bot:
                    unit_people[uu][person] += 1
        tags = git(repo, "for-each-ref", "refs/tags", "--format=%(creatordate:unix)") or ""
        tags_by_month = collections.OrderedDict((m, 0) for m in months)
        for t in tags.split():
            if t.isdigit():
                mk = month_key(int(t))
                if mk in tags_by_month:
                    tags_by_month[mk] += 1
        weeks = max(1.0, self.months * 4.345)
        recent3 = months[-3:]
        hotspots = []
        for dd, c in dir_commits.most_common(15):
            hotspots.append({"folder": self.label("dir", dd), "commits": c, "lines_changed": dir_lines[dd],
                             "fix_commit_pct": pct(dir_fix[dd], c), "people": len(dir_people[dd]),
                             "bus_factor": bus_factor(dir_people[dd])})
        bf_values = [bus_factor(v) for d, v in dir_people.items() if dir_commits[d] >= 10]
        files_per_commit.sort()
        return {
            "available": True, "shallow_clone": shallow, "total_commits": int(total) if total.isdigit() else None,
            "first_commit_year": None if shallow else first_year, "window_months": self.months,
            "commits": commits, "merges": sum(merges_by_month.values()), "tags": sum(tags_by_month.values()),
            "commits_by_month": dict(by_month), "merges_by_month": dict(merges_by_month), "tags_by_month": dict(tags_by_month),
            "commits_per_week": round(commits / weeks, 1), "merges_per_week": round(sum(merges_by_month.values()) / weeks, 1),
            "tags_per_week": round(sum(tags_by_month.values()) / weeks, 2),
            "merges_per_week_last_3m": round(sum(merges_by_month[m] for m in recent3) / 13.0, 1),
            "tags_per_week_last_3m": round(sum(tags_by_month[m] for m in recent3) / 13.0, 2),
            "contributors_12m": len(people_12m), "contributors_90d": len(people_90d), "bot_commits": bots,
            "ai_assisted_commits": ai_assisted, "ai_assisted_pct": pct(ai_assisted, commits),
            "revert_commits": reverts, "fix_commit_pct": pct(fixes, commits), "hotfix_commits": hotfix,
            "weekend_commit_pct": pct(weekday[5] + weekday[6], commits),
            "median_files_per_commit": files_per_commit[len(files_per_commit) // 2] if files_per_commit else 0,
            "large_commits_over_50_files": sum(1 for n in files_per_commit if n > 50),
            "hotspots": hotspots,
            "areas_with_one_key_person_pct": pct(sum(1 for b in bf_values if b == 1), len(bf_values)),
            "median_bus_factor": sorted(bf_values)[len(bf_values) // 2] if bf_values else None,
            "unit_commits": unit_commits, "unit_people": unit_people,
            "active_dirs_set": active_dirs, "dormant_dirs": True, "dormant_loc": 0,
        }

    # ----- totals / cross-repo -----
    def totals(self, repos):
        t = {"repos": len(repos), "loc": sum(r["loc"] for r in repos), "test_loc": sum(r["test_loc"] for r in repos),
             "files": sum(r["files"] for r in repos), "units": sum(len(r["units"]) for r in repos)}
        kinds = collections.Counter()
        for r in repos:
            for u in r["units"]:
                kinds[u["kind"]] += 1
        t["units_by_kind"] = dict(kinds)
        langs = collections.Counter()
        for r in repos:
            for l in r["languages"]:
                langs[l["language"]] += l["loc"]
        t["languages"] = [{"language": k, "loc": v, "share_pct": pct(v, t["loc"])} for k, v in langs.most_common(12)]
        tf, tc = collections.Counter(), collections.Counter()
        for r in repos:
            tf.update(r["tests"]["files_by_type"])
            tc.update(r["tests"]["cases_by_type"])
        t["test_files_by_type"] = dict(tf)
        t["test_cases_by_type"] = dict(tc)
        h = [r["history"] for r in repos if r.get("history") and r["history"].get("available")]
        t["commits_12m"] = sum(x["commits"] for x in h)
        t["merges_12m"] = sum(x["merges"] for x in h)
        t["tags_12m"] = sum(x["tags"] for x in h)
        t["ai_assisted_commits_12m"] = sum(x["ai_assisted_commits"] for x in h)
        months = last_months(self.months)
        t["commits_by_month"] = {m: sum(x["commits_by_month"].get(m, 0) for x in h) for m in months}
        t["merges_by_month"] = {m: sum(x["merges_by_month"].get(m, 0) for x in h) for m in months}
        t["tags_by_month"] = {m: sum(x["tags_by_month"].get(m, 0) for x in h) for m in months}
        t["any_shallow"] = any(x.get("shallow_clone") for x in h)
        return t

    def cross_repo(self, repos):
        # Packages from one repo's workspace names used in another repo's dependencies.
        return {}


DEPLOYABLE = ("web app", "API/service", "worker/function", "mobile app")


def short_name(name, limit=50):
    if len(name) <= limit:
        return name
    return name[:limit].rsplit(" ", 1)[0].rstrip(" ,;:-") + "..."


RUNNABLE_SCRIPTS = ("dev", "start", "serve", "preview", "start:prod", "start:dev")


def unit_kind(ud, U, pages, endpoints, mobile):
    kind = _unit_kind(ud, U, pages, endpoints, mobile)
    meta = U["meta"]
    if ud == "" and meta.get("workspaces"):
        return "workspace root"
    # a JavaScript package with nothing to start is used by other parts, not deployed on its own
    if kind in ("web app", "API/service") and "script_names" in meta and not any(n in RUNNABLE_SCRIPTS for n in meta["script_names"]) \
            and not (U["frameworks"] & {"Next.js", "Nuxt", "Gatsby", "Remix", "Astro", "SvelteKit"} and "build" in meta["script_names"]):
        return "shared library"
    return kind


def _unit_kind(ud, U, pages, endpoints, mobile):
    fw = U["frameworks"]
    deps = U["deps"]
    low = ud.lower()
    if fw & {"React Native", "Expo", "Capacitor", "Cordova"} or U["meta"].get("flutter") or low in ("android", "ios", "mobile"):
        return "mobile app"
    if fw & {"Next.js", "Nuxt", "Angular", "AngularJS", "Vue", "Svelte", "SvelteKit", "Ember", "Gatsby", "Remix", "Astro", "WordPress"} or pages >= 3:
        return "web app"
    if fw & {"Rails", "Django", "Laravel", "Symfony"}:
        return "web app" if pages else "API/service"
    test_only = U["test_loc"] > 0 and U["loc"] < U["test_loc"] * 0.3
    named_test = any(k in low for k in ("e2e", "qa", "automation", "selenium", "regression", "acceptance"))
    if test_only or (named_test and U["test_loc"] >= U["loc"]):
        return "test suite"
    if fw & {"Express", "Koa", "Fastify", "NestJS", "hapi", "Apollo Server", "Flask", "FastAPI", "Spring Boot", "ASP.NET Core", "Gin", "Echo", "Sinatra", "Django REST"} or endpoints >= 3:
        return "API/service"
    if fw & {"Serverless Framework"} or "lambda" in low or "functions" in low or "worker" in low:
        return "worker/function"
    if fw & {"AWS CDK"} or any(k in low for k in ("infra", "terraform", "deploy", "ops")):
        return "infrastructure"
    if "React" in fw and (U["meta"].get("private") is False or "ui" in low or "design" in low or "components" in low):
        return "shared library"
    if "React" in fw:
        return "web app" if pages else "shared library"
    return "shared library" if U["meta"].get("pkg_name") else "other"


def classify_test(rel, base, text, lang):
    low = rel.lower()
    name_test = bool(re.search(r"(?:\.(?:test|spec|cy|e2e|steps)\.\w+$|_test\.\w+$|^test_\w+\.py$|_spec\.rb$|Tests?\.(?:java|kt|cs)$|\.feature$|\.robot$)", base))
    dir_test = bool(re.search(r"(?:^|/)(?:tests?|spec|specs|__tests__|e2e|cypress|playwright|selenium|acceptance|qa|automation|features|integration-tests?|test-automation|ui-tests?)(?:/|$)", low))
    if not (name_test or dir_test):
        return False, None
    if not lang and not base.endswith((".feature", ".robot")):
        return False, None
    if dir_test and not name_test:
        fam = case_family(os.path.splitext(base)[1].lower(), base)
        if not fam or not TEST_CASE_RX[fam].search(text):
            if not re.search(r"(?:selenium|webdriver|playwright|cy\.)", text, re.I):
                # helpers, page objects and fixtures count as test code but not as test files
                if re.search(r"(?:page[-_]?objects?|pageobjects|/pages/|support|helpers?|fixtures?)", low):
                    return True, "end-to-end" if re.search(r"(?:e2e|cypress|playwright|selenium|acceptance|automation|ui-tests?)", low) else "support"
                return False, None
    t = text[:20000]
    if re.search(r"(?:^|/)(?:e2e|cypress|playwright|selenium|acceptance|ui-tests?|automation|test-automation|end-to-end|features|system)(?:/|$)", low) or base.endswith((".cy.js", ".cy.ts", ".e2e.ts", ".e2e.js", ".feature", ".robot")) or re.search(r"selenium|webdriver|@playwright/test|\bcy\.visit|puppeteer|testcafe|nightwatch|capybara", t, re.I):
        return True, "end-to-end"
    if re.search(r"(?:^|/)(?:integration|requests?|functional|api|contract|controllers)(?:/|$)", low) or re.search(r"supertest|TestClient\(|self\.client\.|IntegrationTest|WebApplicationFactory|MockMvc|@SpringBootTest|testcontainers|pact", t):
        return True, "integration"
    return True, "unit"


def case_family(ext, base):
    if ext in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".gjs", ".gts", ".coffee", ".vue"):
        return "js"
    return {".py": "py", ".rb": "rb", ".java": "java", ".kt": "java", ".cs": "cs", ".php": "php", ".go": "go",
            ".feature": "feature", ".robot": "robot"}.get(ext)


def count_graphql_ops(text):
    n = 0
    for m in re.finditer(r"(?:extend\s+)?type\s+(?:Query|Mutation|Subscription)\s*\{([^}]*)\}", text):
        n += len(re.findall(r"^\s*\w+\s*[\(:]", m.group(1), re.M))
    return n


def count_locale_keys(ext, text):
    if ext == ".json":
        try:
            j = json.loads(text)
        except ValueError:
            return 0

        def leaves(o):
            if isinstance(o, dict):
                return sum(leaves(v) for v in o.values())
            if isinstance(o, list):
                return sum(leaves(v) for v in o)
            return 1

        return leaves(j)
    if ext in (".yml", ".yaml"):
        return len(yaml_leaf_keys(text))
    if ext == ".po":
        return max(0, len(re.findall(r"^msgid\s", text, re.M)) - 1)
    if ext == ".properties":
        return len(re.findall(r"^\s*[^#!\s][^=:]*[=:]", text, re.M))
    if ext in (".xlf", ".xliff"):
        return len(re.findall(r"<trans-unit\b", text))
    if ext == ".resx":
        return len(re.findall(r"<data\s+name=", text))
    if ext == ".strings":
        return len(re.findall(r"^\s*\"[^\"]+\"\s*=", text, re.M))
    if ext in (".js", ".ts"):
        return len(re.findall(r"^\s*['\"]?[\w.\-]+['\"]?\s*:\s*['\"`]", text, re.M))
    return 0


YAML_KEY_RX = re.compile(r"""^( *)(?:"([^"]*)"|'([^']*)'|([^\s#'"][^:#]*?))\s*:(?:\s+(.*))?$""")
LOCALE_CODE_RX = re.compile(r"^[a-z]{2}(?:[-_][A-Za-z]{2})?$")


def yaml_leaf_keys(text):
    """Leaf key paths of a simple translation YAML file, without a top-level locale key such as en: or fr:."""
    keys, stack, block = set(), [], None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        ind = len(line) - len(line.lstrip(" "))
        if block is not None:
            if ind > block:
                continue
            block = None
        m = YAML_KEY_RX.match(line)
        if not m:
            continue
        key = next(g for g in m.group(2, 3, 4) if g is not None).strip()
        val = (m.group(5) or "").strip()
        while stack and stack[-1][0] >= ind:
            stack.pop()
        path = [k for _, k in stack] + [key]
        if val and not val.startswith("#"):
            if val[0] in "|>":
                block = ind
            if path and LOCALE_CODE_RX.match(path[0]) and len(path) > 1:
                path = path[1:]
            keys.add(".".join(path))
        else:
            stack.append((ind, key))
    return keys


def locale_key_set(ext, text):
    if ext == ".json":
        try:
            j = json.loads(text)
        except ValueError:
            return None
        if isinstance(j, dict) and len(j) == 1 and LOCALE_CODE_RX.match(next(iter(j))):
            j = next(iter(j.values()))
        return frozenset(flatten_keys(j))
    if ext in (".yml", ".yaml"):
        return frozenset(yaml_leaf_keys(text))
    return None


def base_locale(keys):
    """The language the others are translated from: English if present, otherwise the one with most keys."""
    if not keys:
        return None
    return "en" if keys.get("en") else max(sorted(keys), key=lambda k: keys[k])


def summarize_locales(locale):
    base = base_locale(locale["keys"])
    # parallel files: same path with the base language swapped for another
    missing = collections.Counter()
    compared = 0
    by_path = {}
    for rel, s, e, code, ext, keyset in locale["pairs"]:
        if keyset is not None:
            key = rel[:s] + "{L}" + rel[e:]
            by_path.setdefault(key, {})[code] = keyset
    for key, d in by_path.items():
        if base in d:
            for code, ks in d.items():
                if code != base:
                    compared += 1
                    missing[code] += len(d[base] - ks)
    locale["pairs"] = []
    return {"locale_files": dict(locale["files"]), "keys": dict(locale["keys"]), "formats": dict(locale["formats"]),
            "base_locale": base, "paired_files_compared": compared, "keys_missing_vs_base": dict(missing)}


def flatten_keys(o, prefix=""):
    out = set()
    if isinstance(o, dict):
        for k, v in o.items():
            out |= flatten_keys(v, prefix + str(k) + ".")
    else:
        out.add(prefix)
    return out


def coverage_from_file(rel, base, text):
    res = []
    try:
        if base == "coverage-summary.json":
            j = json.loads(text)
            p = j.get("total", {}).get("lines", {}).get("pct")
            if isinstance(p, (int, float)):
                res.append({"format": "Istanbul summary", "line_pct": round(p)})
        elif base == "lcov.info":
            lf = sum(int(x) for x in re.findall(r"^LF:(\d+)", text, re.M))
            lh = sum(int(x) for x in re.findall(r"^LH:(\d+)", text, re.M))
            if lf:
                res.append({"format": "lcov", "line_pct": pct(lh, lf)})
        elif base in ("coverage.xml", "cobertura-coverage.xml"):
            m = re.search(r"<coverage[^>]*\sline-rate=\"([\d\.]+)\"", text[:5000])
            if m:
                res.append({"format": "Cobertura", "line_pct": round(float(m.group(1)) * 100)})
        elif base == ".last_run.json":
            j = json.loads(text)
            r = j.get("result", {})
            p = r.get("line") if isinstance(r.get("line"), (int, float)) else r.get("covered_percent")
            if isinstance(p, (int, float)):
                res.append({"format": "SimpleCov", "line_pct": round(p)})
        elif base == "status.json" and "htmlcov" in rel:
            pass
    except (ValueError, AttributeError):
        pass
    return res


def is_ci_file(rel, base):
    low = rel.lower()
    return (low.startswith(".github/workflows/") and low.endswith((".yml", ".yaml"))) or base in (
        ".gitlab-ci.yml", "bitbucket-pipelines.yml", ".travis.yml", "azure-pipelines.yml", ".drone.yml",
        "appveyor.yml", "codemagic.yaml", "bitrise.yml", "cloudbuild.yaml", "cloudbuild.yml", "buildspec.yml",
    ) or base.startswith("Jenkinsfile") or low.startswith(".circleci/") and base == "config.yml" or low.startswith(".buildkite/") and low.endswith((".yml", ".yaml")) or (base.startswith("azure-pipelines") and base.endswith((".yml", ".yaml"))) or (base.startswith("buildspec") and base.endswith((".yml", ".yaml")))


STAGE_KEYWORDS = [
    ("lint", r"\b(?:eslint|lint|rubocop|flake8|ruff|prettier|stylelint|biome|golangci)\b"),
    ("type check", r"\b(?:tsc\b|type-?check|mypy|pyright|sorbet)"),
    ("unit/integration tests", r"\b(?:jest|vitest|pytest|rspec|mocha|go test|qunit|phpunit|dotnet test|mvn test|gradle test|npm (?:run )?test|yarn test|pnpm test|rake test|rails test|ember test|test:unit|karma)\b"),
    ("end-to-end tests", r"\b(?:cypress|playwright|selenium|e2e|webdriver|wdio|testcafe|nightwatch|system tests?|acceptance)\b"),
    ("build", r"\b(?:build|compile|webpack|docker build|docker/build-push-action|bundle|assets:precompile)\b"),
    ("security scan", r"\b(?:codeql|snyk|trivy|npm audit|yarn audit|brakeman|bundler-audit|semgrep|gitleaks|sonar|dependency-check|bandit|zap)\b"),
    ("deploy", r"\b(?:deploy|kubectl|helm upgrade|terraform apply|ecs|serverless deploy|vercel|netlify|heroku|eb deploy|cdk deploy|rsync|capistrano|cap production|aws s3 sync|gcloud run|az webapp|argocd)\b"),
    ("release/versioning", r"\b(?:semantic-release|changesets?|release-please|npm publish|gh release|create-release|tag)\b"),
    ("AI review", r"\b(?:coderabbit|claude-code-action|anthropics/claude|copilot)\b"),
    ("preview environments", r"\b(?:preview|review app|ephemeral)\b"),
]


def parse_ci(rel, base, text, col):
    low = text.lower()
    system = ("GitHub Actions" if rel.lower().startswith(".github/") else "GitLab CI" if base == ".gitlab-ci.yml" else
              "Jenkins" if base.startswith("Jenkinsfile") else "CircleCI" if ".circleci" in rel else
              "Bitbucket Pipelines" if base.startswith("bitbucket") else "Azure Pipelines" if base.startswith("azure") else
              "Buildkite" if ".buildkite" in rel else "Travis CI" if "travis" in base else
              "AWS CodeBuild" if base.startswith("buildspec") else "Google Cloud Build" if base.startswith("cloudbuild") else base)
    stages = [name for name, rx in STAGE_KEYWORDS if re.search(rx, low)]
    triggers = []
    if system == "GitHub Actions":
        for t in ("push", "pull_request", "schedule", "workflow_dispatch", "release", "workflow_call", "merge_group", "workflow_run"):
            if re.search(r"(?:^|\s|\[|,)%s\s*[:,\]\n]" % t, text) or re.search(r"^on:\s*%s\s*$" % t, text, re.M):
                triggers.append(t)
        jobs = 0
        in_jobs = False
        for line in text.splitlines():
            if re.match(r"^jobs:\s*$", line):
                in_jobs = True
                continue
            if in_jobs and re.match(r"^\S", line):
                in_jobs = False
            if in_jobs and re.match(r"^  [\w\-]+:\s*$", line):
                jobs += 1
    else:
        jobs = len(re.findall(r"^[\w\-\.]+:\s*$", text, re.M)) if base.endswith((".yml", ".yaml")) else len(re.findall(r"\bstage\s*\(", text))
        if "when: manual" in low or "input " in low or "input(" in low:
            triggers.append("manual step")
        if "schedule" in low or "cron" in low:
            triggers.append("schedule")
    name_m = re.search(r"^name:\s*['\"]?([^'\"\n]{1,200})", text, re.M)
    timeouts = [int(x) for x in re.findall(r"timeout-minutes:\s*(\d+)", text)] + [int(x) for x in re.findall(r"timeout:\s*(\d+)\s*(?:m\b|minutes)", text)]
    envs = sorted({ENV_WORDS[w.lower()] for w in re.findall(r"environment:\s*(?:\n\s*name:\s*)?['\"]?([A-Za-z\-]+)", text) if w.lower() in ENV_WORDS})
    paths = re.findall(r"^\s*-\s*['\"]?([\w\-./]+?)/\*\*", text, re.M)
    return {
        "system": system,
        "name": col.label("pipeline", short_name(name_m.group(1).strip()) if name_m else os.path.splitext(base)[0]),
        "folder": col.label("dir", col.dir_of(rel, 1) if "/" in rel else "(top level)"),
        "jobs": jobs, "stages": stages, "triggers": triggers,
        "max_timeout_minutes": max(timeouts) if timeouts else None,
        "environments": envs, "self_hosted_runners": "self-hosted" in low,
        "matrix": "matrix:" in low or "parallel:" in low or "parallelism" in low,
        "manual_approval": "workflow_dispatch" in low or "when: manual" in low or "input(" in low,
        "_paths": paths,
    }


def bus_factor(counter):
    if not counter:
        return None
    total = sum(counter.values())
    acc, n = 0, 0
    for _, c in counter.most_common():
        acc += c
        n += 1
        if acc >= 0.8 * total:
            break
    return n


def dependency_summary(units, workspace_names):
    eco = collections.Counter()
    majors = collections.defaultdict(lambda: collections.defaultdict(set))
    outdated = []
    deprecated = collections.Counter()
    seen_key = set()
    total_direct = 0
    lockless = 0
    for ud, U in units.items():
        deps = U["deps"]
        total_direct += len(deps)
        for dn, spec in deps.items():
            if dn in workspace_names:
                continue
            mj = major_of(spec)
            if mj is not None:
                majors[dn][mj].add(ud)
            if dn in DEPRECATED:
                deprecated[dn] += 1
            if dn == "selenium-webdriver" and mj is not None and mj < 4:
                deprecated["selenium-webdriver@3"] += 1
            if dn in CURRENT_MAJOR and mj is not None and isinstance(mj, int) and CURRENT_MAJOR[dn]:
                behind = CURRENT_MAJOR[dn] - mj
                if behind >= 1 and (dn, mj) not in seen_key:
                    seen_key.add((dn, mj))
                    outdated.append({"package": dn, "declared_major": mj, "current_major": CURRENT_MAJOR[dn], "majors_behind": behind})
    drift = []
    for dn, d in majors.items():
        if len(d) > 1 and not dn.startswith("@types/"):
            drift.append({"package": dn, "majors_in_use": sorted(d.keys(), key=lambda x: float(x))})
    drift.sort(key=lambda x: -len(x["majors_in_use"]))
    outdated.sort(key=lambda x: (-x["majors_behind"], x["package"]))
    framework_keys = [k for k in CURRENT_MAJOR if any(k in U["deps"] for U in units.values())]
    behind_fw = {o["package"] for o in outdated if o["package"] in framework_keys}
    return {
        "direct_dependency_declarations": total_direct,
        "key_frameworks_tracked": len(framework_keys),
        "key_frameworks_behind": len(behind_fw),
        "behind_current_major": outdated[:25],
        "deprecated_or_risky": [{"package": k, "why": DEPRECATED[k], "areas": v} for k, v in deprecated.most_common(15)],
        "version_drift_count": len(drift),
        "version_drift_examples": drift[:10],
        "note": "Offline check against a reference table dated %s. Known vulnerabilities (CVEs) are not checked because the script never uses the network." % REFERENCE_DATE,
    }


def cross_cutting(sig_files, sig_dirs, sig_units):
    groups = {
        "Cookies (read/write)": ("ck_doc", "ck_lib", "ck_api"),
        "Analytics & tracking tags": ("an_ga", "an_seg", "an_other"),
        "Consent management": ("cs_vendor",),
        "Authentication & sessions": tuple(AUTH_KINDS.keys()),
        "Feature flags & experiments": tuple(FLAG_VENDORS.keys()),
        "Personal-data fields": ("pd_fields",),
    }
    out = {}
    for name, keys in groups.items():
        f = sum(sig_files.get(k, 0) for k in keys)
        if not f:
            continue
        dirs = set().union(*[sig_dirs.get(k, set()) for k in keys])
        units = set().union(*[sig_units.get(k, set()) for k in keys])
        out[name] = {"files": f, "folders": len(dirs), "areas": len(units)}
    return out


# --------------------------------------------------------------------------------------
# Scoring (deterministic; rules are printed in the report appendix)
# --------------------------------------------------------------------------------------
def score_readiness(facts):
    repos = facts["repos"]
    T = facts.get("totals") or {}
    scores = []

    def add(key, title, score, why):
        scores.append({"key": key, "dimension": title, "score": max(0, min(5, score)), "why": why})

    # 1. automated safety net
    tf = collections.Counter()
    for r in repos:
        tf.update(r["tests"]["files_by_type"])
    e2e = tf.get("end-to-end", 0)
    ratio = pct(T.get("test_loc", 0), T.get("loc", 0))
    ci_e2e = any("end-to-end tests" in c["stages"] for r in repos for c in r["ci"])
    ci_tests = any("unit/integration tests" in c["stages"] for r in repos for c in r["ci"])
    cov = [c["line_pct"] for r in repos for c in r["tests"]["coverage_reports"]]
    s = 0 + (1 if ratio >= 10 else 0) + (1 if ratio >= 25 else 0) + (1 if ci_tests else 0) + (1 if e2e >= 20 else 0) + (1 if ci_e2e else 0)
    why = "Test code is %d%% of all code; %s end-to-end test files; tests %s in CI; end-to-end tests %s in CI." % (
        ratio, fmt_int(e2e), "run" if ci_tests else "not found running", "run" if ci_e2e else "not found running")
    if cov:
        why += " Local coverage reports show %d%%-%d%% line coverage." % (min(cov), max(cov))
    add("safety_net", "Automated regression safety net", s, why)

    # 2. release automation
    cis = [c for r in repos for c in r["ci"]]
    deploy = any("deploy" in c["stages"] for c in cis)
    tags_wk = sum(r["history"]["tags_per_week"] for r in repos if r.get("history") and r["history"].get("available"))
    merges_wk = sum(r["history"]["merges_per_week"] for r in repos if r.get("history") and r["history"].get("available"))
    repos_with_ci = sum(1 for r in repos if r["ci"])
    s = (1 if cis else 0) + (1 if repos_with_ci >= max(1, len(repos) * 0.7) else 0) + (1 if deploy else 0) + (1 if tags_wk >= 1 or merges_wk >= 5 else 0) + (1 if any(c["environments"] for c in cis) else 0)
    add("release", "Release automation", s, "%d pipeline files across %d of %d repositories; automated deploy step %s; %.1f merged pull requests and %.2f release tags per week." % (
        len(cis), repos_with_ci, len(repos), "found" if deploy else "not found", merges_wk, tags_wk))

    # 3. modularity
    units = [u for r in repos for u in r["units"] if u["kind"] in ("web app", "API/service", "worker/function", "mobile app")]
    coupled = sum(1 for u in units if u["depended_on_by"] + u["depends_on_internal"] >= 3)
    db_areas = sum(r["coupling"]["db_access_areas"] for r in repos)
    s = 5 if units else 2
    if units:
        s -= min(2, round(2.0 * coupled / len(units)))
    if db_areas > max(2, len(units) // 2):
        s -= 1
    biggest = max((u["loc"] for u in units), default=0)
    if T.get("loc") and biggest > 0.6 * T["loc"]:
        s -= 1
    add("modularity", "Separable parts", s, "%s found; %d %s tightly linked to 3+ others; direct database access in %s; the largest part holds %d%% of all code." % (
        plural(len(units), "app or service", "apps and services"), coupled, "is" if coupled == 1 else "are", plural(db_areas, "part"), pct(biggest, T.get("loc", 0))))

    # 4. observability
    obs = collections.Counter()
    for r in repos:
        obs.update(r["observability"])
    err = any(k in obs for k in ("Sentry", "Bugsnag", "Rollbar", "Datadog", "New Relic", "Application Insights", "LogRocket"))
    apm = any(k in obs for k in ("Datadog", "New Relic", "OpenTelemetry", "Elastic APM", "Honeycomb", "Prometheus", "Application Insights"))
    alerts = any(k in obs for k in ("CloudWatch alarms (as code)", "Datadog monitors (as code)", "PagerDuty/Opsgenie"))
    s = (2 if err else 0) + (1 if apm else 0) + (1 if alerts else 0) + (1 if "Structured logger" in obs or "Health-check endpoint" in obs else 0)
    add("observability", "Monitoring & alerting in code", s, "Found: %s." % (", ".join(sorted(obs)) or "no monitoring libraries"))

    # 5. dependency health
    behind = sum(r["dependencies"]["key_frameworks_behind"] for r in repos)
    tracked = sum(r["dependencies"]["key_frameworks_tracked"] for r in repos)
    dep_bad = sum(len(r["dependencies"]["deprecated_or_risky"]) for r in repos)
    bots = sum(r["quality_tooling"].get("dependency_bots", 0) for r in repos)
    s = 5 - min(3, round(3.0 * behind / max(1, tracked))) - (1 if dep_bad >= 3 else 0) + (0 if bots else -1)
    add("dependencies", "Dependency health", s, "%d of %s %s a major version or more behind; %s; automated dependency updates %s." % (
        behind, plural(tracked, "tracked framework"), "is" if tracked == 1 else "are", plural(dep_bad, "deprecated or risky package"), "configured" if bots else "not configured"))

    # 6. knowledge spread
    one = [r["history"]["areas_with_one_key_person_pct"] for r in repos if r.get("history") and r["history"].get("available")]
    avg_one = round(sum(one) / len(one)) if one else None
    if avg_one is None:
        add("knowledge", "Knowledge spread", 2, "No git history available.")
    else:
        s = 5 - (1 if avg_one > 20 else 0) - (1 if avg_one > 40 else 0) - (1 if avg_one > 60 else 0)
        add("knowledge", "Knowledge spread", s, "%d%% of active folders had one person making 80%% of changes in the last %d months." % (avg_one, facts["settings"]["history_months"]))

    # 7. context for AI and new engineers
    ai = collections.Counter()
    q = collections.Counter()
    for r in repos:
        ai.update({k: v for k, v in r["ai_tooling"].items() if isinstance(v, int)})
        q.update(r["quality_tooling"])
    s = (1 if ai.get("claude_md_files") or ai.get("agents_md_files") else 0) + (1 if ai.get("instruction_lines", 0) > 200 else 0) + (1 if custom_ai(ai) else 0) + (1 if q.get("architecture_decision_records") else 0) + (1 if q.get("readme_files", 0) >= len(repos) else 0)
    add("context", "Written context (docs & AI instructions)", s, "%d agent instruction files (%s lines); %d custom skills, commands, rules or scoped instructions; %d architecture decision records; %d READMEs." % (
        ai.get("claude_md_files", 0) + ai.get("agents_md_files", 0) + ai.get("gemini_md_files", 0) + ai.get("copilot_instructions", 0), fmt_int(ai.get("instruction_lines", 0)),
        custom_ai(ai), q.get("architecture_decision_records", 0), q.get("readme_files", 0)))

    # 8. languages (scored only when the code holds more than one language)
    L = locale_totals(repos)
    if len(L["keys"]) >= 2:
        base = L["base"]
        others = [c for c in L["keys"] if c != base]
        worst = min(others, key=lambda c: L["keys"][c])
        cover = pct(L["keys"][worst], L["keys"][base])
        miss = sum(L["missing"].values())
        s = 5 - (0 if cover >= 95 else 1 if cover >= 80 else 2) - (1 if len(L["libs"]) > 2 else 0) - (1 if miss > 50 else 0)
        add("languages", "Translations", s, "%s; the least complete has %d%% of the %s keys; %s keys missing in paired files; translation libraries: %s." % (
            plural(len(L["keys"]), "language"), cover, base, fmt_int(miss), ", ".join(L["libs"]) or "none detected"))
    return scores


def locale_totals(repos):
    keys, files, missing = collections.Counter(), collections.Counter(), collections.Counter()
    for r in repos:
        keys.update(r["i18n"]["keys"])
        files.update(r["i18n"]["locale_files"])
        missing.update(r["i18n"].get("keys_missing_vs_base", {}))
    keys = collections.Counter({k: v for k, v in keys.items() if v})
    return {"keys": keys, "files": files, "missing": missing, "base": base_locale(keys),
            "libs": sorted({l for r in repos for l in r["i18n"]["libraries"]}),
            "pairs": sum(r["i18n"]["paired_files_compared"] for r in repos),
            "call_files": sum(r["i18n"]["translation_call_files"] for r in repos),
            "code_files": sum(r["i18n"].get("locale_code_files", 0) for r in repos)}


def custom_ai(ai):
    return sum(ai.get(k, 0) for k in ("claude_skills", "claude_commands", "claude_subagents", "copilot_instruction_files",
                                       "cursor_rules", "windsurf_rules", "codex_or_agents_skills"))


RANKABLE = ("web app", "API/service", "worker/function", "mobile app", "test suite", "shared library")


def legacy_line(leg):
    found = [txt % nfiles(leg[k]) for k, txt in (("jquery_files", "%s using jQuery"), ("angularjs_files", "%s using AngularJS"),
                                                  ("backbone_files", "%s using Backbone"), ("coffeescript_files", "%s in CoffeeScript"),
                                                  ("react_class_component_files", "%s with React class components")) if leg.get(k)]
    hooks = " (vs %s using React hooks)" % nfiles(leg["react_hook_files"]) if leg.get("react_class_component_files") and leg.get("react_hook_files") else ""
    if not found:
        return "Older front-end patterns: none found (jQuery, AngularJS, Backbone, CoffeeScript, React class components)."
    return "Older front-end patterns: " + ", ".join(found) + hooks + "."


def rank_areas(facts):
    out = []
    min_loc = max(1000, int(facts["totals"]["loc"] * 0.005))
    for r in facts["repos"]:
        n_units = len([u for u in r["units"] if u["kind"] not in ("other", "workspace root")])
        sized = [u for u in r["units"] if u["kind"] in RANKABLE and u["loc"] >= min_loc]
        for u in sized:
            if u.get("top_level") and len(sized) > 1:
                continue  # the top level of a repository with other parts is the core, not a separable area
            s, reasons = 100, []
            if u["depended_on_by"]:
                s -= min(50, 8 * u["depended_on_by"])
                reasons.append("used by %s" % plural(u["depended_on_by"], "other part"))
            if u["depends_on_internal"]:
                s -= min(25, 5 * u["depends_on_internal"])
                reasons.append("imports from %s" % plural(u["depends_on_internal"], "other internal part"))
            if u["db_access_files"] and r["coupling"]["db_access_areas"] > 1:
                s -= 10
                reasons.append("reads/writes a database that other parts may share")
            if u["files"] and u["cookie_tracking_files"] * 20 > u["files"]:
                s -= 10
                reasons.append("cookie/tracking code in %d files" % u["cookie_tracking_files"])
            if u["test_files"] == 0 and u["kind"] != "test suite":
                s -= 10
                reasons.append("no automated tests")
            if u["own_pipeline"]:
                s += 5
                reasons.append("has its own pipeline")
            if n_units <= 2:
                s += 10
                reasons.append("lives in its own repository")
            if not reasons:
                reasons.append("no links to other parts found")
            out.append({"repo": r["name"], "area": u["name"], "kind": u["kind"], "isolation_score": max(0, min(100, s)),
                        "loc": u["loc"], "test_files": u["test_files"], "commits_12m": u["commits_12m"],
                        "people_12m": u["people_12m"], "reasons": reasons})
    out.sort(key=lambda x: (-x["isolation_score"], -x["commits_12m"]))
    return out[:20]


# --------------------------------------------------------------------------------------
# Notes (reviewer judgement) template
# --------------------------------------------------------------------------------------
TEAM_QUESTIONS = [
    "Which repositories or systems were NOT included in this scan (for example a CMS, data pipelines, partner integrations)?",
    "How many people, and how many hours, does manual regression testing take per release today?",
    "What are the release steps from merge to production, and who approves them?",
    "How long does a full CI run take on the main web application, roughly?",
    "Which environments exist (for example dev, QA, staging, production) and how are they refreshed with data?",
    "How many production incidents or hotfixes happened in the last quarter, roughly?",
    "Which three user journeys would hurt most if they broke (for example sign-up, checkout or an application form)?",
    "How are your product teams mapped to the areas listed in this report (counts only, no names)?",
    "What is planned for 2027 that is not built yet (for example native mobile apps)?",
    "Which third-party systems need vendor credentials or contracts before someone new can work on them?",
    "Are there data-residency or regulatory constraints for code, test data or tooling (for example hosting in a particular country)?",
    "How do outside engineers or vendors get access today (VPN, SSO, GitHub organisation, separate accounts)?",
]


def notes_template():
    return {
        "_how_to_fill": "Written by the reviewing agent and checked by your team. Plain language. No source code, secrets, customer data or people's names. Leave a field empty to omit its section.",
        "prepared_by_role": "",
        "executive_summary": [],
        "system_overview": "",
        "candidate_first_areas": [
            {"name": "", "what_it_is": "", "why_it_can_be_separated": "", "depends_on": "", "size": "S|M|L", "risks": "", "first_deliverable": ""}
        ],
        "regression_priorities": [
            {"journey": "", "why_it_matters": "", "current_protection": "", "suggested_tests": ""}
        ],
        "change_cost_notes": "",
        "mobile_readiness_notes": "",
        "transition_risks": [{"risk": "", "why": "", "mitigation": ""}],
        "measurement_corrections": [],
        "team_answers": [{"question": q, "answer": ""} for q in TEAM_QUESTIONS],
    }


def clean_note(s, limit=1500):
    if not isinstance(s, str):
        return ""
    s = _FENCE.sub("[code removed]", s)
    s = re.sub(r"`([^`]{80,})`", "[code removed]", s)
    s = s.replace("\r", "").strip()
    return s[:limit]


# --------------------------------------------------------------------------------------
# Report rendering (one document model -> Markdown and HTML)
# --------------------------------------------------------------------------------------
class Doc:
    def __init__(self):
        self.blocks = []

    def h(self, level, text, anchor=None):
        self.blocks.append(("h", level, text, anchor))

    def p(self, text):
        self.blocks.append(("p", text))

    def note(self, text):
        self.blocks.append(("note", text))

    def ul(self, items):
        items = [i for i in items if i]
        if items:
            self.blocks.append(("ul", items))

    def table(self, headers, rows, numeric=()):
        if rows:
            self.blocks.append(("table", headers, rows, set(numeric)))

    def bars(self, title, items, suffix="", col="Count"):
        if items:
            self.blocks.append(("bars", title, items, suffix, col))

    def scores(self, rows):
        self.blocks.append(("scores", rows))

    def kpis(self, items):
        self.blocks.append(("kpis", items))

    def pagebreak(self):
        self.blocks.append(("pb",))

    # ---------- markdown ----------
    def markdown(self):
        out = []
        for b in self.blocks:
            t = b[0]
            if t == "h":
                out.append("\n" + "#" * b[1] + " " + b[2] + "\n")
            elif t == "p":
                out.append(b[1] + "\n")
            elif t == "note":
                out.append("> " + b[1].replace("\n", "\n> ") + "\n")
            elif t == "ul":
                out.append("\n".join("- " + str(i).replace("\n", " ") for i in b[1]) + "\n")
            elif t == "table":
                hd, rows = b[1], b[2]
                out.append("| " + " | ".join(hd) + " |")
                out.append("|" + "|".join("---:" if i in b[3] else "---" for i in range(len(hd))) + "|")
                for r in rows:
                    out.append("| " + " | ".join(str(c).replace("|", "/").replace("\n", " ") for c in r) + " |")
                out.append("")
            elif t == "bars":
                out.append("**%s**\n" % b[1])
                out.append("| Month | %s |\n|---|---:|" % b[4])
                for lbl, v in b[2]:
                    out.append("| %s | %s%s |" % (lbl, fmt_int(v), b[3]))
                out.append("")
            elif t == "scores":
                out.append("| Area | Score (0-5) | Why |\n|---|---|---|")
                for r in b[1]:
                    out.append("| %s | %s %d/5 | %s |" % (r["dimension"], "●" * r["score"] + "○" * (5 - r["score"]), r["score"], r["why"]))
                out.append("")
            elif t == "kpis":
                out.append("| " + " | ".join(k for k, _ in b[1]) + " |")
                out.append("|" + "|".join("---" for _ in b[1]) + "|")
                out.append("| " + " | ".join(str(v) for _, v in b[1]) + " |\n")
            elif t == "pb":
                pass
        return "\n".join(out).strip() + "\n"

    # ---------- html ----------
    def html(self, title, subtitle, org=""):
        e = html.escape
        body = []
        toc = []
        for b in self.blocks:
            t = b[0]
            if t == "h":
                anchor = b[3] or re.sub(r"[^a-z0-9]+", "-", b[2].lower()).strip("-")
                if b[1] == 2:
                    toc.append((anchor, b[2]))
                body.append('<h%d id="%s">%s</h%d>' % (b[1], anchor, e(b[2]), b[1]))
            elif t == "p":
                body.append("<p>%s</p>" % inline(e(b[1])))
            elif t == "note":
                body.append('<p class="note">%s</p>' % inline(e(b[1])))
            elif t == "ul":
                body.append("<ul>%s</ul>" % "".join("<li>%s</li>" % inline(e(str(i))) for i in b[1]))
            elif t == "table":
                hd = "".join('<th class="%s">%s</th>' % ("n" if i in b[3] else "", e(h)) for i, h in enumerate(b[1]))
                rows = "".join("<tr>%s</tr>" % "".join('<td class="%s">%s</td>' % ("n" if i in b[3] else "", e(str(c))) for i, c in enumerate(r)) for r in b[2])
                body.append('<div class="tw"><table><thead><tr>%s</tr></thead><tbody>%s</tbody></table></div>' % (hd, rows))
            elif t == "bars":
                mx = max([v for _, v in b[2]] + [1])
                cols = "".join('<div class="bc"><div class="bv">%s</div><div class="bb" style="height:%dpx"></div><div class="bl">%s</div></div>' % (
                    e(fmt_int(v)), max(2, int(90 * v / mx)), e(lbl)) for lbl, v in b[2])
                body.append('<figure class="bars"><figcaption>%s</figcaption><div class="br">%s</div></figure>' % (e(b[1]), cols))
            elif t == "scores":
                rows = "".join('<tr><td class="dim">%s</td><td class="sc"><span class="dots">%s</span> <b>%d</b>/5</td><td>%s</td></tr>' % (
                    e(r["dimension"]), "".join('<i class="%s"></i>' % ("on" if i < r["score"] else "") for i in range(5)), r["score"], e(r["why"])) for r in b[1])
                body.append('<div class="tw"><table class="scores"><thead><tr><th>Area</th><th>Score</th><th>Why</th></tr></thead><tbody>%s</tbody></table></div>' % rows)
            elif t == "kpis":
                body.append('<div class="kpis">%s</div>' % "".join('<div class="kpi"><div class="kv">%s</div><div class="kl">%s</div></div>' % (e(str(v)), e(k)) for k, v in b[1]))
            elif t == "pb":
                body.append('<div class="pb"></div>')
        nav = "".join('<li><a href="#%s">%s</a></li>' % (a, e(t)) for a, t in toc)
        return HTML_TEMPLATE.replace("{{KICKER}}", e("Grail × " + org if org else "Grail")).replace("{{H1}}", "Codebase assessment").replace("{{TITLE}}", e(title)).replace("{{SUBTITLE}}", e(subtitle)).replace("{{TOC}}", nav).replace("{{BODY}}", "\n".join(body))


def inline(s):
    return re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", s)


HTML_TEMPLATE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{TITLE}}</title>
<style>
:root{--ink:#16181d;--muted:#5b6170;--line:#e3e5ea;--soft:#f5f6f8;--accent:#2f5bd3;--good:#1f8a4c;--warn:#b7791f;--bad:#c0392b}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{margin:0;background:#fff;color:var(--ink);font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:980px;margin:0 auto;padding:40px 20px 80px}
header{border-bottom:2px solid var(--ink);padding-bottom:14px;margin-bottom:20px}.kicker{font-size:12px;font-weight:700;letter-spacing:.12em;text-transform:uppercase;color:var(--accent);margin-bottom:6px}
header h1{margin:0 0 6px;font-size:28px;letter-spacing:-.01em}header p{margin:0;color:var(--muted)}
nav.toc{background:var(--soft);border-radius:8px;padding:12px 16px;margin:0 0 28px}
nav.toc ol{margin:0;padding-left:20px;columns:2;column-gap:28px;font-size:14px}nav.toc li{margin:0 0 4px;break-inside:avoid}nav.toc a{color:var(--ink);text-decoration:none}
h2{font-size:21px;margin:28px 0 8px;padding-top:10px;border-top:1px solid var(--line);break-after:avoid}
h3{font-size:16px;margin:18px 0 6px;break-after:avoid}
h2#summary{border-top:none;margin-top:0;padding-top:0}
p.note{color:var(--muted);font-size:13.5px;border-left:3px solid var(--line);padding-left:10px}
.tw{overflow-x:auto;margin:10px 0 16px}
table{border-collapse:collapse;width:100%;font-size:13.5px}
th,td{text-align:left;padding:7px 9px;border-bottom:1px solid var(--line);vertical-align:top}
th{background:var(--soft);font-weight:600;white-space:nowrap}td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
table.scores td.dim{font-weight:600;white-space:nowrap}table.scores td.sc{white-space:nowrap}
.dots i{display:inline-block;width:10px;height:10px;border-radius:50%;background:var(--line);margin-right:2px}.dots i.on{background:var(--accent)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(115px,1fr));gap:10px;margin:12px 0 18px}
.kpi{background:var(--soft);border-radius:8px;padding:12px}.kv{font-size:22px;font-weight:700;font-variant-numeric:tabular-nums}.kl{font-size:12.5px;color:var(--muted)}
figure.bars{margin:12px 0 18px}figure.bars figcaption{font-size:13px;color:var(--muted);margin-bottom:6px}
.br{display:flex;align-items:flex-end;gap:4px;height:140px;border-bottom:1px solid var(--line)}
.bc{flex:1;display:flex;flex-direction:column;align-items:center;justify-content:flex-end;min-width:0}
.bb{width:70%;background:var(--accent);border-radius:3px 3px 0 0}.bv{font-size:10.5px;color:var(--muted)}.bl{font-size:10px;color:var(--muted);margin-top:3px;white-space:nowrap}
ul{padding-left:20px}li{margin:3px 0}
footer{margin-top:32px;color:var(--muted);font-size:12.5px;border-top:1px solid var(--line);padding-top:12px}
@media (max-width:640px){nav.toc ol{columns:1}main{padding:24px 16px 60px}.bl{display:none}}
@media print{@page{size:A4;margin:14mm}main{max-width:none;padding:0}nav.toc{display:none}h2{margin-top:20px}
tr,.kpi,figure{break-inside:avoid}.tw{overflow:visible}body{font-size:12.5px}}
</style></head><body><main>
<header><div class="kicker">{{KICKER}}</div><h1>{{H1}}</h1><p>{{SUBTITLE}}</p></header>
<nav class="toc"><ol>{{TOC}}</ol></nav>
{{BODY}}
<footer>Produced by a read-only assessment script. Contains counts, folder names and reviewer notes only: no source code, secrets, customer data or personal names.</footer>
</main></body></html>
"""


def build_report(facts, notes, org):
    D = Doc()
    T = facts["totals"]
    repos = facts["repos"]
    has_notes = notes and any(notes.get(k) for k in ("executive_summary", "system_overview")) or bool(notes and any(
        (a.get("name") if isinstance(a, dict) else a) for a in (notes.get("candidate_first_areas") or [])))
    n = notes or {}

    # ---- 1. Executive summary ----
    D.h(2, "Executive summary", "summary")
    if has_notes and n.get("executive_summary"):
        D.ul([clean_note(x, 600) for x in n["executive_summary"]][:8])
    D.kpis([
        ("Repositories", fmt_int(T["repos"])), ("Apps and services", fmt_int(sum(v for k, v in T["units_by_kind"].items() if k in DEPLOYABLE))),
        ("Lines of code", fmt_int(T["loc"])), ("Test code share", "%d%%" % pct(T["test_loc"], T["loc"])),
        ("Commits, 12 months", fmt_int(T["commits_12m"])), ("Merged pull requests, 12 months", fmt_int(T["merges_12m"])),
    ])
    D.ul(auto_summary(facts))
    if not has_notes:
        D.note("This report contains measurements only. The reviewer notes (candidate areas, test priorities, risks) have not been added yet.")

    # ---- 2. Readiness ----
    D.h(2, "Scorecard", "scorecard")
    D.p("Each area is scored 0-5 from the measurements, using the fixed rules in the appendix. A low score marks where work is needed first; it is not a judgement of the team.")
    D.scores(facts["scores"])

    # ---- 3. System map ----
    D.h(2, "What is in the codebase", "system")
    if n.get("system_overview"):
        D.p(clean_note(n["system_overview"], 2500))
    rows = []
    for r in repos:
        h = r.get("history") or {}
        rows.append([r["name"], fmt_int(r["loc"]), "%d%%" % pct(r["test_loc"], r["loc"]), ", ".join(l["language"] for l in r["languages"][:3]),
                     fmt_int(sum(1 for u in r["units"] if u["kind"] in DEPLOYABLE)), fmt_int(h.get("commits", 0)) if h.get("available") else "-", fmt_int(h.get("contributors_12m", 0)) if h.get("available") else "-"])
    D.h(3, "Repositories")
    D.table(["Repository", "Lines of code", "Test share", "Main languages", "Apps and services", "Commits (12 mo)", "People (12 mo)"], rows, numeric=(1, 2, 4, 5, 6))
    D.h(3, "Languages")
    D.table(["Language", "Lines of code", "Share"], [[l["language"], fmt_int(l["loc"]), "%d%%" % l["share_pct"]] for l in T["languages"]], numeric=(1, 2))
    urows = []
    for r in repos:
        for u in r["units"]:
            if u["loc"] < 200 and u["test_loc"] < 200:
                continue
            urows.append([r["name"] if len(repos) > 1 else "", u["name"], u["kind"], u["language"], ", ".join(u["frameworks"][:3]) or "-",
                          fmt_int(u["loc"]), fmt_int(u["test_files"]), fmt_int(u["pages_or_views"]), fmt_int(u["endpoints"]), fmt_int(u["commits_12m"])])
    urows.sort(key=lambda x: -int(x[5].replace(",", "")))
    D.h(3, "Parts (apps, services, libraries, test suites)")
    D.p("A part is a folder with its own package or build file. %s" % ("Folder names are shown as anonymous labels." if facts["settings"]["paths_hidden"] else "Parts are named by their folder path; other folders are shown to %d levels." % facts["settings"]["path_depth"]))
    hdr = ["Repository", "Part", "Type", "Language", "Frameworks", "Lines", "Test files", "Pages/views", "Endpoints", "Commits (12 mo)"]
    if len(repos) == 1:
        hdr, urows = hdr[1:], [r[1:] for r in urows]
    D.table(hdr, urows[:40], numeric=tuple(range(len(hdr) - 5, len(hdr))))
    if len(urows) > 40:
        D.note("%d smaller parts not shown; see facts.json." % (len(urows) - 40))

    # ---- 4. Candidate areas ----
    D.h(2, "Candidate first areas", "areas")
    cands = [a for a in (n.get("candidate_first_areas") or []) if isinstance(a, dict) and a.get("name")]
    if cands:
        for a in cands[:6]:
            D.h(3, clean_note(a.get("name"), 120))
            D.ul([
                "**What it is:** " + clean_note(a.get("what_it_is"), 600) if a.get("what_it_is") else "",
                "**Why it can be separated:** " + clean_note(a.get("why_it_can_be_separated"), 800) if a.get("why_it_can_be_separated") else "",
                "**Depends on:** " + clean_note(a.get("depends_on"), 500) if a.get("depends_on") else "",
                "**Size:** " + clean_note(a.get("size"), 40) if a.get("size") and a.get("size") != "S|M|L" else "",
                "**Risks:** " + clean_note(a.get("risks"), 600) if a.get("risks") else "",
                "**First deliverable:** " + clean_note(a.get("first_deliverable"), 600) if a.get("first_deliverable") else "",
            ])
    D.h(3, "Measured isolation ranking")
    D.p("Higher scores mean fewer links to the rest of the system: fewer imports in or out, no shared database access, little cookie or tracking code, tests present. Parts under %s lines are left out because they are too small to be a first area on their own." % fmt_int(max(1000, int(T["loc"] * 0.005))))
    D.table(["Repository", "Part", "Type", "Isolation (0-100)", "Lines", "Test files", "Commits (12 mo)", "Why"],
            [[a["repo"], a["area"], a["kind"], a["isolation_score"], fmt_int(a["loc"]), fmt_int(a["test_files"]), fmt_int(a["commits_12m"]), "; ".join(a["reasons"])] for a in facts["areas"][:12]],
            numeric=(3, 4, 5, 6))

    # ---- 5. Testing ----
    D.h(2, "Testing and QA", "testing")
    tf, tc = T["test_files_by_type"], T["test_cases_by_type"]
    D.table(["Test type", "Files", "Test cases (approx.)"],
            [[k, fmt_int(tf.get(k, 0)), fmt_int(tc.get(k, 0))] for k in ("unit", "integration", "end-to-end", "support") if tf.get(k)], numeric=(1, 2))
    tools = collections.Counter()
    fws = collections.Counter()
    for r in repos:
        tools.update(r["tests"]["e2e_tools"])
        fws.update(r["tests"]["frameworks"])
    lines = []
    if fws:
        lines.append("Test frameworks declared: " + ", ".join(("%s (%s)" % (k, plural(v, "repository", "repositories")) if len(repos) > 1 else k) for k, v in fws.most_common(10)) + ".")
    if tools:
        nm = {"selenium": "Selenium", "playwright": "Playwright", "cypress": "Cypress", "puppeteer": "Puppeteer", "wdio": "WebdriverIO",
              "testcafe": "TestCafe", "nightwatch": "Nightwatch", "protractor": "Protractor", "capybara": "Capybara", "codecept": "CodeceptJS",
              "supertest": "API test clients", "pact": "Contract tests (Pact)", "k6": "Load tests", "visual": "Visual comparison", "a11y": "Accessibility checks"}
        lines.append("Browser and other test tooling (files): " + ", ".join("%s %d" % (nm.get(k, k), v) for k, v in tools.most_common()) + ".")
    po = sum(r["tests"]["page_object_files"] for r in repos)
    gh = sum(r["tests"]["gherkin_feature_files"] for r in repos)
    st = sum(r["tests"]["story_files"] for r in repos)
    if po:
        lines.append("%s." % plural(po, "page-object or end-to-end helper file"))
    if gh:
        lines.append("%d Gherkin feature files (plain-language test scenarios)." % gh)
    if st:
        lines.append("%d component story files (Storybook)." % st)
    cov = [(r["name"], c) for r in repos for c in r["tests"]["coverage_reports"]]
    if cov:
        lines.append("Local coverage reports found: " + "; ".join("%s %d%% (%s%s)" % (nm_, c["line_pct"], c["format"], ", %d days old" % c["age_days"] if "age_days" in c else "") for nm_, c in cov[:6]) + ".")
    else:
        lines.append("No coverage reports were found on disk, so coverage is not measured here.")
    thr = sum(r["tests"]["coverage_thresholds_configured"] for r in repos)
    lines.append("Coverage thresholds or coverage services configured: %d." % thr)
    nt = sum(r["tests"]["units_without_tests"] for r in repos)
    if nt:
        lines.append("%d apps or services over 500 lines have no test files." % nt)
    e2e_dirs = [d for r in repos for d in r["tests"]["e2e_folders"]]
    if e2e_dirs:
        lines.append("End-to-end tests live in: " + ", ".join(e2e_dirs[:10]) + (" and %d more folders" % (len(e2e_dirs) - 10) if len(e2e_dirs) > 10 else "") + ".")
    D.ul(lines)
    pri = [x for x in (n.get("regression_priorities") or []) if isinstance(x, dict) and x.get("journey")]
    if pri:
        D.h(3, "Regression test priorities")
        D.table(["Journey", "Why it matters", "Protection today", "Suggested tests"],
                [[clean_note(x.get("journey"), 200), clean_note(x.get("why_it_matters"), 400), clean_note(x.get("current_protection"), 300), clean_note(x.get("suggested_tests"), 400)] for x in pri[:12]])

    # ---- 6. Delivery ----
    D.h(2, "Delivery pipeline and release rhythm", "delivery")
    cis = [(r["name"], c) for r in repos for c in r["ci"]]
    if cis:
        D.table(["Repository", "Pipeline", "System", "Jobs", "Stages found", "Triggers", "Environments", "Max timeout (min)"],
                [[rn, c["name"], c["system"], c["jobs"], ", ".join(c["stages"]) or "-", ", ".join(c["triggers"]) or "-", ", ".join(c["environments"]) or "-", c["max_timeout_minutes"] or "-"] for rn, c in cis[:25]],
                numeric=(3, 7))
        if len(cis) > 25:
            D.note("%d more pipeline files are listed in facts.json." % (len(cis) - 25))
    else:
        D.p("No pipeline configuration files were found in the scanned repositories.")
    D.note("Pipeline run times are not stored in the code, so they are not measured. Timeouts are upper limits set in configuration.")
    months = list(T["commits_by_month"].keys())
    D.bars("Commits per month (all repositories, excluding merge commits)", [(month_label(m), T["commits_by_month"][m]) for m in months], col="Commits")
    if T["merges_12m"]:
        D.bars("Merged pull requests per month", [(month_label(m), T["merges_by_month"][m]) for m in months], col="Merged pull requests")
    if T["tags_12m"]:
        D.bars("Release tags per month", [(month_label(m), T["tags_by_month"][m]) for m in months], col="Release tags")
    hl = []
    for r in repos:
        h = r.get("history") or {}
        if not h.get("available"):
            continue
        hl.append([r["name"], h["commits_per_week"], h["merges_per_week"], h["merges_per_week_last_3m"], h["tags_per_week"], "%d%%" % h["fix_commit_pct"],
                   h["revert_commits"], h["contributors_90d"], "%d%%" % h["ai_assisted_pct"]])
    D.table(["Repository", "Commits/week", "Merged PRs/week", "Merged PRs/week (last 3 mo)", "Tags/week", "Fix commits", "Reverts", "People (90 days)", "AI-assisted commits"], hl, numeric=tuple(range(1, 9)))
    if T.get("any_shallow"):
        D.note("At least one repository is a shallow clone, so history older than the clone depth is missing.")

    # ---- 7. Change cost ----
    D.h(2, "What makes changes slow", "change-cost")
    if n.get("change_cost_notes"):
        D.p(clean_note(n["change_cost_notes"], 2500))
    cc = collections.defaultdict(lambda: [0, 0, 0, 0])
    for r in repos:
        for k, v in r["cross_cutting"].items():
            cc[k][0] += v["files"]
            cc[k][1] += v["folders"]
            cc[k][2] += v["areas"]
            cc[k][3] += 1
    if cc:
        D.h(3, "Concerns spread across the code")
        D.p("These concerns touch many places, so a change to one of them (for example adding cookie consent) has to be traced through every folder listed.")
        D.table(["Concern", "Files", "Folders", "Parts", "Repositories"], [[k, fmt_int(v[0]), fmt_int(v[1]), fmt_int(v[2]), v[3]] for k, v in sorted(cc.items(), key=lambda x: -x[1][0])], numeric=(1, 2, 3, 4))
    db = collections.defaultdict(lambda: [0, 0])
    for r in repos:
        for k, v in r["coupling"]["db_access"].items():
            db[k][0] += v["files"]
            db[k][1] += v["folders"]
    if db:
        D.h(3, "Database access")
        D.p("Direct database access found in %d folders across %d parts. The more places that touch a database directly, the harder it is to change its structure safely." % (
            sum(r["coupling"]["db_access_folders"] for r in repos), sum(r["coupling"]["db_access_areas"] for r in repos)))
        D.table(["Access method", "Files", "Folders"], [[k, fmt_int(v[0]), fmt_int(v[1])] for k, v in sorted(db.items(), key=lambda x: -x[1][0])], numeric=(1, 2))
    sh = [(r["name"], s) for r in repos for s in r["coupling"]["shared_folders"]]
    if sh:
        D.h(3, "Most shared folders")
        D.p("Folders imported by many other folders. Changes here ripple widely.")
        D.table(["Repository", "Folder", "Imported from (folders)"], [[rn, s["folder"], s["imported_from_folders"]] for rn, s in sorted(sh, key=lambda x: -x[1]["imported_from_folders"])[:12]], numeric=(2,))
    hs = [(r["name"], x) for r in repos if (r.get("history") or {}).get("available") for x in r["history"]["hotspots"]]
    if hs:
        D.h(3, "Busiest folders in the last 12 months")
        D.table(["Repository", "Folder", "Commits", "Lines changed", "Fix commits", "People", "People making 80% of changes"],
                [[rn, x["folder"], fmt_int(x["commits"]), fmt_int(x["lines_changed"]), "%d%%" % x["fix_commit_pct"], x["people"], x["bus_factor"]] for rn, x in sorted(hs, key=lambda y: -y[1]["commits"])[:15]],
                numeric=(2, 3, 4, 5, 6))

    # ---- 8. Mobile readiness ----
    D.h(2, "Mobile app readiness", "mobile")
    if n.get("mobile_readiness_notes"):
        D.p(clean_note(n["mobile_readiness_notes"], 2500))
    mob = collections.Counter()
    ep = collections.Counter()
    auth = collections.Counter()
    ui = collections.Counter()
    oa = gq = gqo = 0
    for r in repos:
        mob.update({k: v for k, v in r["mobile"].items() if isinstance(v, int)})
        ep.update(r["api"]["endpoints_by_style"])
        auth.update(r["api"]["auth_styles"])
        ui.update(r["api"]["ui_routes"])
        oa += r["api"]["openapi_specs"]
        gq += r["api"]["graphql_schema_files"]
        gqo += r["api"]["graphql_operations"]
    native = mob.get("android_projects", 0) + mob.get("ios_projects", 0) + mob.get("flutter_projects", 0) + mob.get("expo_configs", 0) + mob.get("capacitor_configs", 0)
    D.ul([
        "Existing mobile projects: %s." % ("none found" if not native else ", ".join("%s %d" % (k.replace("_", " "), v) for k, v in mob.items() if v and k != "service_worker_files")),
        "Server endpoints found: %s (%s)." % (fmt_int(sum(ep.values())), ", ".join("%s %s" % (k, fmt_int(v)) for k, v in ep.most_common(8)) or "none"),
        "Published API descriptions: %d OpenAPI/Swagger files (%s paths), %d GraphQL schema files (%s operations)." % (oa, fmt_int(sum(r["api"]["openapi_paths"] for r in repos)), gq, fmt_int(gqo)),
        "Authentication style (files): %s." % (", ".join("%s %d" % (k, v) for k, v in auth.most_common(8)) or "not detected"),
        "Screens and routes in web apps: %s." % (", ".join("%s %s" % (k, fmt_int(v)) for k, v in ui.most_common()) or "not detected"),
        "Offline/installable web app support: %s, %s." % (plural(mob.get("service_worker_files", 0), "service-worker file"), plural(mob.get("web_manifests", 0), "web manifest")),
    ])
    D.note("A mobile app needs stable server endpoints with token-based sign-in. Logic that only exists inside web pages (for example pricing or eligibility rules written in browser code) has to be moved behind an API or shared as a package first.")

    # ---- 9. Languages ----
    D.h(2, "Languages and translations", "languages")
    L = locale_totals(repos)
    if not L["keys"]:
        D.p("No translation files found. If the product serves more than one language, its text may live in a CMS or be written into the code.")
    else:
        base = L["base"]
        D.table(["Language", "Files", "Keys", "Share of %s keys" % base, "Missing in paired files"],
                [[c, fmt_int(L["files"].get(c, 0)), fmt_int(v), "base" if c == base else "%d%%" % pct(v, L["keys"][base]),
                  "" if c == base else fmt_int(L["missing"].get(c, 0))] for c, v in L["keys"].most_common(12)], numeric=(1, 2, 3, 4))
    D.ul([
        "Paired translation files compared key by key: %s." % fmt_int(L["pairs"]),
        "Translation libraries: %s." % (", ".join(L["libs"]) or "none detected"),
        "Files that call a translation function: %s. Files that name a regional locale code directly (such as a language-country pair): %s." % (fmt_int(L["call_files"]), fmt_int(L["code_files"])),
    ])

    # ---- 10. Platform ----
    D.h(2, "Infrastructure, monitoring and experiments", "platform")
    inf = collections.Counter()
    envs = collections.Counter()
    hosting = set()
    images = collections.Counter()
    tfr = collections.Counter()
    for r in repos:
        i = r["infra"]
        for k in ("terraform_files", "terraform_modules", "cloudformation_templates", "helm_charts", "dockerfiles", "compose_files", "serverless_configs", "pulumi_projects", "ansible_playbooks"):
            inf[k] += i[k]
        envs.update(i["environments"])
        hosting |= set(i["hosting_signals"])
        images.update(i["base_images"])
        tfr.update(i["terraform_resource_types"])
        for k, v in i["kubernetes_objects"].items():
            inf["k8s " + k] += v
    D.ul([
        "Infrastructure as code: " + (", ".join("%s %d" % (k.replace("_", " "), v) for k, v in inf.items() if v) or "none found") + ".",
        "Most-used Terraform resource families: " + ", ".join("%s (%d)" % (k, v) for k, v in tfr.most_common(8)) + "." if tfr else "",
        "Hosting signals: " + ", ".join(sorted(hosting)) + "." if hosting else "",
        "Container base images: " + ", ".join("%s (%d)" % (k, v) for k, v in images.most_common(8)) + "." if images else "",
        "Environment names seen in configuration: " + (", ".join("%s (%d)" % (k, v) for k, v in envs.most_common()) or "none") + ".",
    ])
    obs = collections.Counter()
    fl = collections.Counter()
    for r in repos:
        obs.update(r["observability"])
        fl.update(r["flags"])
    D.h(3, "Monitoring")
    D.p(", ".join("%s (%s)" % (k, nfiles(v)) for k, v in obs.most_common()) + "." if obs else "No monitoring or error-tracking libraries found in code.")
    D.h(3, "Feature flags and experiments")
    D.p(", ".join("%s (%s)" % (k, nfiles(v)) for k, v in fl.most_common()) + "." if fl else "No feature-flag or experiment tooling found in code.")
    integ = collections.defaultdict(set)
    for r in repos:
        for k, v in r["integrations"].items():
            integ[k] |= set(v)
    if integ:
        D.h(3, "Third-party services declared in dependencies")
        D.table(["Category", "Services"], [[k, ", ".join(sorted(v))] for k, v in sorted(integ.items())])

    # ---- 11. Dependencies & legacy ----
    D.h(2, "Dependencies and older code", "dependencies")
    beh = {}
    for r in repos:
        for o in r["dependencies"]["behind_current_major"]:
            k = (o["package"], o["declared_major"])
            beh[k] = o
    if beh:
        D.table(["Package", "Declared major", "Current major", "Majors behind"], [[o["package"], o["declared_major"], o["current_major"], o["majors_behind"]] for o in sorted(beh.values(), key=lambda x: -x["majors_behind"])[:20]], numeric=(1, 2, 3))
    dep = collections.Counter()
    why = {}
    for r in repos:
        for d in r["dependencies"]["deprecated_or_risky"]:
            dep[d["package"]] += d["areas"]
            why[d["package"]] = d["why"]
    rt = collections.defaultdict(set)
    for r in repos:
        for k, v in r["runtimes"].items():
            rt[k] |= set(v)
    leg = collections.Counter()
    for r in repos:
        for k, v in r["legacy"].items():
            if isinstance(v, int):
                leg[k] += v
    dormant = [r["legacy"]["dormant_code_pct"] for r in repos if r["legacy"].get("dormant_code_pct") is not None]
    js, ts = sum(r["legacy"]["javascript_vs_typescript_loc"][0] for r in repos), sum(r["legacy"]["javascript_vs_typescript_loc"][1] for r in repos)
    D.ul([
        "Deprecated or risky packages: " + ", ".join("%s (%s, %d)" % (k, why[k], v) for k, v in dep.most_common(10)) + "." if dep else "No packages from the deprecated list were found.",
        "Packages declared at different major versions in different parts: %d." % sum(r["dependencies"]["version_drift_count"] for r in repos),
        "Runtime versions declared: " + "; ".join("%s %s" % (k, ", ".join(sorted(v))) for k, v in sorted(rt.items())) + "." if rt else "",
        "JavaScript vs TypeScript lines: %s vs %s." % (fmt_int(js), fmt_int(ts)) if js or ts else "",
        legacy_line(leg),
        "Very large files (over 1,000 lines): %d. Files with TODO/FIXME notes: %s." % (leg["files_over_1000_lines"], fmt_int(leg["todo_fixme_files"])),
        "Code in folders with no commits in the last 12 months: %s." % ", ".join("%d%%" % d for d in dormant) if dormant else "",
        "Oldest commit year: %s." % ", ".join(str(r["history"]["first_commit_year"]) for r in repos if (r.get("history") or {}).get("first_commit_year")) if any((r.get("history") or {}).get("first_commit_year") for r in repos) else "",
    ])
    D.note(repos[0]["dependencies"]["note"] if repos else "")

    # ---- 12. AI tooling & engineering hygiene ----
    D.h(2, "AI tools and engineering hygiene", "ai")
    ai = collections.Counter()
    q = collections.Counter()
    for r in repos:
        ai.update({k: v for k, v in r["ai_tooling"].items() if isinstance(v, int)})
        q.update(r["quality_tooling"])
    labels = {"claude_md_files": "CLAUDE.md files", "agents_md_files": "AGENTS.md files", "gemini_md_files": "GEMINI.md files",
              "claude_skills": "Claude Code skills", "claude_commands": "Claude Code commands", "claude_subagents": "Claude Code subagents",
              "claude_settings": "Claude Code settings files", "copilot_instructions": "Copilot instruction files",
              "copilot_instruction_files": "Copilot scoped instructions/prompts", "coderabbit_config": "CodeRabbit configs",
              "cursor_rules": "Cursor rules", "windsurf_rules": "Windsurf rules", "aider_config": "Aider configs",
              "codex_or_agents_skills": "Codex/agent skills", "mcp_servers": "MCP servers configured", "instruction_lines": "Lines of agent instructions"}
    D.table(["AI tool configuration", "Count"], [[labels.get(k, k), fmt_int(v)] for k, v in ai.items() if v], numeric=(1,))
    D.p("AI-assisted commits in the last 12 months (by co-author trailer): %s of %s." % (fmt_int(T["ai_assisted_commits_12m"]), fmt_int(T["commits_12m"])))
    qlabels = {"eslint": "ESLint configs", "prettier": "Prettier configs", "rubocop": "RuboCop configs", "python_linters": "Python linter configs",
               "biome": "Biome configs", "stylelint": "Stylelint configs", "tsconfig": "TypeScript configs", "pre_commit_hooks": "Pre-commit hook files",
               "dependency_bots": "Dependabot/Renovate configs", "pr_templates": "Pull request templates", "coverage_cfg": "Coverage configs",
               "code_quality_service": "Code-quality service configs", "readme_files": "READMEs", "architecture_decision_records": "Architecture decision records",
               "codeowners": "CODEOWNERS files"}
    D.table(["Engineering hygiene", "Count"], [[qlabels.get(k, k), fmt_int(v)] for k, v in q.most_common() if v], numeric=(1,))
    sec = collections.Counter()
    sec_t = envf = pdf = 0
    for r in repos:
        sec.update(r["security_hygiene"]["suspected_secret_files"])
        sec_t += r["security_hygiene"]["suspected_secret_files_in_tests_or_fixtures"]
        envf += r["security_hygiene"]["env_files_tracked_in_git"]
        pdf += r["security_hygiene"]["personal_data_field_files"]
    D.h(3, "Security hygiene (counts only)")
    D.ul([
        "Files with suspected secrets outside tests: %s%s." % (fmt_int(sum(sec.values())), " (" + ", ".join("%s %d" % (k, v) for k, v in sec.most_common()) + ")" if sec else ""),
        "Files with suspected secrets inside tests or fixtures: %d." % sec_t,
        "Environment (.env) files committed to git: %d." % envf,
        "Files that name personal-data fields (date of birth, income, credit score and similar): %s." % fmt_int(pdf),
    ])
    D.note("No file paths are given for suspected secrets. Your team can find them by running a secret scanner of your choice locally.")

    # ---- 13. Risks ----
    risks = [x for x in (n.get("transition_risks") or []) if isinstance(x, dict) and x.get("risk")]
    if risks:
        D.h(2, "Transition risks", "risks")
        D.table(["Risk", "Why", "Mitigation"], [[clean_note(x.get("risk"), 200), clean_note(x.get("why"), 500), clean_note(x.get("mitigation"), 500)] for x in risks[:12]])
    corr = [clean_note(x, 400) for x in (n.get("measurement_corrections") or []) if x]
    if corr:
        D.h(3, "Where the measurements mislead")
        D.ul(corr)
    ans = [x for x in (n.get("team_answers") or []) if isinstance(x, dict) and x.get("answer")]
    if ans:
        D.h(2, "Answers from the team", "answers")
        D.table(["Question", "Answer"], [[clean_note(x.get("question"), 300), clean_note(x.get("answer"), 800)] for x in ans])

    # ---- 14. Contains / doesn't ----
    D.h(2, "What this report contains and what it does not", "contents")
    D.p("**Contains:** counts (files, lines, tests, commits, pipelines, dependencies), folder names %s, names of public frameworks, packages and services, environment names from a fixed list, and the reviewer's written notes." % (
        "replaced by anonymous labels" if facts["settings"]["paths_hidden"] else "(each part's folder path, and other folders down to %d levels; no file names)" % facts["settings"]["path_depth"]))
    nh = facts.get("name_hiding") or {}
    if nh.get("names_hidden"):
        D.p("**Company and product names:** %s found in the code's own metadata (or given by the person running the scan) were replaced with \"%s\" everywhere in this report." % (
            plural(nh["names_hidden"], "name"), NAME_REPLACEMENT))
    D.p("**Does not contain:** source code or code snippets, file contents, secrets or keys, values from .env files (they are never opened), customer or production data, database contents, people's names, emails or usernames, individual commit messages, or file-level paths for suspected secrets.")
    D.p("**How it was produced:** a script that reads the repositories on disk without network access, writes only to its output folder, and runs nothing from the projects (no builds, tests, installs or hooks). The only program it starts is git, for read-only history queries. Contributor identities are hashed in memory and only counted. A final filter removes anything shaped like an email, key, token or password-bearing URL from every output file.")
    D.p("**Limits:** numbers are pattern-based estimates; coverage, pipeline durations and vulnerabilities (CVEs) are not measured; private or ignored files are skipped; a part that is generated or vendored may be miscounted.")
    D.p("Generated %s by version %s of the script; scan took %s seconds across %s files." % (facts["generated_at"], facts["tool"]["version"], facts["run"]["seconds"], fmt_int(facts["run"]["files_read"])))

    # ---- appendix ----
    D.h(2, "Appendix: scoring rules", "appendix")
    D.ul([
        "**Automated regression safety net:** +1 test code at least 10% of code; +1 at least 25%; +1 unit/integration tests run in CI; +1 at least 20 end-to-end test files; +1 end-to-end tests run in CI.",
        "**Release automation:** +1 any pipeline; +1 pipelines in at least 70% of repositories; +1 automated deploy step; +1 at least 1 release tag or 5 merged pull requests per week; +1 named environments in pipelines.",
        "**Separable parts:** starts at 5; up to -2 for the share of parts linked to 3 or more others; -1 if direct database access is spread over more than half the parts; -1 if one part holds over 60% of the code.",
        "**Monitoring & alerting in code:** +2 error tracking; +1 tracing/metrics; +1 alerts defined as code or paging tool; +1 structured logging or health checks.",
        "**Dependency health:** starts at 5; up to -3 for the share of tracked frameworks a major version behind; -1 for 3+ deprecated packages; -1 with no automated dependency updates.",
        "**Knowledge spread:** starts at 5; -1 each when more than 20%, 40% and 60% of active folders depend on one person for 80% of changes.",
        "**Written context:** +1 agent instruction files; +1 over 200 lines of them; +1 custom skills, commands, editor rules or scoped Copilot instructions; +1 architecture decision records; +1 a README per repository.",
        "**Translations** (scored only when the code holds two or more languages): starts at 5; -1 or -2 when the least complete language has under 95% or 80% of the base language's keys; -1 for more than two translation libraries; -1 for over 50 keys missing in paired files.",
        "**Isolation score (0-100):** starts at 100; -8 per part that imports it (max -50); -5 per internal part it imports (max -25); -10 shared database access; -10 dense cookie/tracking code; -10 no tests; +5 own pipeline; +10 own repository.",
    ])
    title = "Grail × %s · Codebase assessment" % org if org else "Grail · Codebase assessment"
    sub = "%s, %s lines of code. Generated %s." % (plural(T["repos"], "repository", "repositories"), fmt_int(T["loc"]), facts["generated_at"])
    return D, title, sub


def auto_summary(f):
    T = f["totals"]
    repos = f["repos"]
    s = []
    kinds = T["units_by_kind"]
    parts = ", ".join(plural(v, k) for k, v in sorted(kinds.items(), key=lambda x: -x[1]) if k not in ("other", "workspace root"))
    s.append("%s with %s lines of code%s." % (plural(T["repos"], "repository", "repositories"), fmt_int(T["loc"]), ": " + parts if parts else ""))
    tf = T["test_files_by_type"]
    s.append("Automated tests: %s unit, %s integration and %s end-to-end test files; test code is %d%% of all code." % (
        fmt_int(tf.get("unit", 0)), fmt_int(tf.get("integration", 0)), fmt_int(tf.get("end-to-end", 0)), pct(T["test_loc"], T["loc"])))
    if T["commits_12m"]:
        s.append("Last 12 months: %s commits, %s merged pull requests, %s release tags; %d%% of commits carry an AI co-author." % (
            fmt_int(T["commits_12m"]), fmt_int(T["merges_12m"]), fmt_int(T["tags_12m"]), pct(T["ai_assisted_commits_12m"], T["commits_12m"])))
    ck = sum(r["cross_cutting"].get("Cookies (read/write)", {}).get("folders", 0) for r in repos)
    an = sum(r["cross_cutting"].get("Analytics & tracking tags", {}).get("folders", 0) for r in repos)
    if ck or an:
        where = " and ".join(x for x in ("cookie code in %s" % plural(ck, "folder") if ck else "", "tracking tags in %s" % plural(an, "folder") if an else "") if x)
        s.append(where[0].upper() + where[1:] + ", so a consent or tracking change has to be traced through each of them.")
    native = sum(r["mobile"].get("android_projects", 0) + r["mobile"].get("ios_projects", 0) + r["mobile"].get("flutter_projects", 0) for r in repos)
    ep = sum(sum(r["api"]["endpoints_by_style"].values()) for r in repos)
    s.append("Mobile: %s; %s server endpoints found that an app could build on." % ("no native app found" if not native else "%d native projects found" % native, fmt_int(ep)))
    low = [x for x in sorted(f["scores"], key=lambda x: x["score"]) if x["score"] <= 3][:2]
    if low:
        s.append("Lowest scores: " + " and ".join("%s (%d/5)" % (x["dimension"], x["score"]) for x in low) + ".")
    if f["areas"]:
        a = f["areas"][0]
        s.append("Most separable part by measurement: %s (%s, isolation %d/100)." % (a["area"], a["kind"], a["isolation_score"]))
    return s


# --------------------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------------------
def file_sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        h.update(fh.read())
    return h.hexdigest()


def cmd_collect(args):
    roots = args.root
    if len(roots) != 1:
        raise SystemExit("Give exactly one folder to scan (it can contain many repositories).")
    root = os.path.realpath(os.path.expanduser(roots[0]))
    if not os.path.isdir(root):
        raise SystemExit("Not a folder: %s" % root)
    out = OutputFolder(args.out, scan_roots=[root])
    out.ensure()
    sys.stderr.write("Codebase assessment %s - read-only scan of %s\n" % (VERSION, root))
    col = Collector(root, out.root, depth=args.depth, hide_paths=args.hide_paths, months=args.months,
                    max_kb=args.max_file_kb, excludes=args.exclude or [])
    names = [] if args.show_names else detect_names(root, discover_repos(root, excludes=args.exclude or []))
    names += args.hide_name or []
    out.names = NameFilter(names)
    if out.names.terms:
        sys.stderr.write("Hiding %s (replaced with \"%s\"): %s\n" % (plural(len(out.names.terms), "name"), NAME_REPLACEMENT, ", ".join(out.names.terms)))
        sys.stderr.write("Add product names or short forms this missed with --hide-name.\n")
    facts = col.run()
    facts = json.loads(out.names.apply(json.dumps(facts, default=list)))
    salt = os.urandom(16).hex()
    facts["name_hiding"] = {"names_hidden": len(out.names.terms), "replacements": out.names.replaced, "salt": salt,
                            "fingerprints": out.names.fingerprints(salt)}
    out.write("facts.json", json.dumps(facts, indent=1, sort_keys=False, default=list))
    if out.read("notes.json") is None:
        out.write("notes.json", json.dumps(notes_template(), indent=2))
    render(out, args.org)
    sys.stderr.write("\nDone in %ss. Output folder: %s\n" % (facts["run"]["seconds"], out.root))
    sys.stderr.write("Next: review report.html, add notes in notes.json (or let the agent do it), then run:\n  uv run %s render --out %s\n" % (os.path.basename(__file__), out.root))


def render(out, org=None):
    facts = json.loads(out.read("facts.json") or "null")
    if not facts:
        raise SystemExit("facts.json not found in %s; run the scan first." % out.root)
    try:
        notes = json.loads(out.read("notes.json") or "{}")
    except ValueError as exc:
        raise SystemExit("notes.json is not valid JSON: %s" % exc)
    D, title, sub = build_report(facts, notes, org or "")
    out.write("report.md", "# %s\n\n_%s_\n\n%s" % (title, sub, D.markdown()))
    out.write("report.html", D.html(title, sub, org))
    write_manifest(out)


def write_manifest(out):
    files = {}
    for name in sorted(OutputFolder.ALLOWED - {"manifest.json"}):
        p = out.path(name)
        if os.path.exists(p):
            files[name] = {"sha256": file_sha(p), "bytes": os.path.getsize(p)}
    m = {
        "tool": "codebase-assessment", "version": VERSION,
        "script_sha256": file_sha(os.path.realpath(__file__)),
        "files": files,
        "sanitizer_removed_this_run": dict(out.removed),
        "names_hidden": (json.loads(out.read("facts.json") or "{}").get("name_hiding") or {}).get("names_hidden", 0),
        "share": ["report.html", "report.md"],
        "optional_share": ["facts.json (all raw counts behind the report)", "notes.json (reviewer notes)"],
    }
    out.write("manifest.json", json.dumps(m, indent=2))


def cmd_render(args):
    out = OutputFolder(args.out)
    out.names = NameFilter(args.hide_name or [])
    render(out, args.org)
    sys.stderr.write("Rendered report.md and report.html in %s\n" % out.root)


def cmd_check(args):
    out = OutputFolder(args.out)
    if not os.path.isdir(out.root):
        sys.stderr.write("No output folder at %s. Run 'collect' first, or pass --out.\n" % out.root)
        return 2
    problems = 0
    try:
        nh = (json.loads(out.read("facts.json") or "{}").get("name_hiding") or {})
    except ValueError:
        nh = {}
    extra_fps = []
    if args.hide_name:
        salt = nh.get("salt") or os.urandom(16).hex()
        nh = {"salt": salt, "fingerprints": list(nh.get("fingerprints") or []) + NameFilter(args.hide_name).fingerprints(salt)}
    for name in sorted(OutputFolder.ALLOWED):
        t = out.read(name)
        if t is None:
            continue
        hits = find_hidden_names(t, nh.get("salt", "00"), nh.get("fingerprints") or [])
        if hits:
            problems += hits
            sys.stdout.write("%s: contains a hidden company or product name %s; replace it with \"%s\" or rewrite the sentence\n" % (
                name, plural(hits, "time"), NAME_REPLACEMENT))
        for label, rx in _SANITIZE:
            for m in rx.finditer(t):
                if m.group(0) == "[removed]":
                    continue
                problems += 1
                sys.stdout.write("%s: possible %s\n" % (name, label))
        if name in ("report.md", "notes.json") and re.search(r"```|^\s{4}\S.*[;{}]\s*$", t, re.M):
            sys.stdout.write("%s: contains something that looks like code; review it\n" % name)
            problems += 1
    extra = [f for f in os.listdir(out.root) if f not in OutputFolder.ALLOWED]
    if extra:
        sys.stdout.write("Unexpected files in the output folder (not written by this script): %s\n" % ", ".join(sorted(extra)))
    sys.stdout.write("Check finished: %d possible issue(s).\n" % problems)
    return 1 if problems else 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] not in ("collect", "render", "check", "-h", "--help", "--version"):
        argv = ["collect"] + argv
    ap = argparse.ArgumentParser(prog="assess.py", description="Read-only codebase assessment. No network, no builds, writes only to --out.")
    ap.add_argument("--version", action="version", version=VERSION)
    sub = ap.add_subparsers(dest="cmd")
    default_out = os.path.join(os.path.expanduser("~"), "codebase-assessment")
    c = sub.add_parser("collect", help="scan a folder of repositories and write the report")
    c.add_argument("root", nargs="+", help="folder that holds your repositories (or one repository)")
    c.add_argument("--out", default=default_out, help="output folder (default: %(default)s)")
    c.add_argument("--depth", type=int, default=2, help="folder levels shown in the report (default: 2)")
    c.add_argument("--hide-paths", action="store_true", help="replace every repository and folder name with an anonymous label")
    c.add_argument("--months", type=int, default=12, help="months of git history to summarise (default: 12)")
    c.add_argument("--max-file-kb", type=int, default=1024, help="skip files larger than this (default: 1024)")
    c.add_argument("--exclude", action="append", help="glob of paths to skip, repeatable (e.g. 'legacy-archive/*')")
    c.add_argument("--org", default="", help="organisation name for the report title (optional; off by default so the report carries no company name)")
    c.add_argument("--hide-name", action="append", metavar="NAME", help="company or product name to hide, repeatable (adds to the names found automatically)")
    c.add_argument("--show-names", action="store_true", help="do not hide names found automatically")
    r = sub.add_parser("render", help="re-render the report after notes.json is edited")
    r.add_argument("--out", default=default_out)
    r.add_argument("--org", default="")
    r.add_argument("--hide-name", action="append", metavar="NAME")
    k = sub.add_parser("check", help="scan the output folder for anything that should not be shared")
    k.add_argument("--out", default=default_out)
    k.add_argument("--hide-name", action="append", metavar="NAME", help="also fail if this name appears")
    args = ap.parse_args(argv)
    if args.cmd == "collect":
        cmd_collect(args)
    elif args.cmd == "render":
        cmd_render(args)
    elif args.cmd == "check":
        sys.exit(cmd_check(args))
    else:
        ap.print_help()


if __name__ == "__main__":
    main()
