#!/usr/bin/env python3
"""
vulnfix.py - guided fixer for vulnerable dependencies (npm, Gradle, Maven, Go).

For every finding in your CSV it walks you through five steps, explaining each
one before it runs it:

  1. TRACE   - where the package comes from (direct / transitive, runtime / dev)
  2. EXPLAIN - what the package is for, and why your project pulls it in
  3. CHECK   - is the fixed version in your INTERNAL repo, or only public?
               If only public: when it was published, and the date it should
               reach the internal repo (7-day sync period, see --sync-days)
  4. FIX     - the recommended fix, applied only after you confirm
  5. VERIFY  - trace again and confirm only fixed versions remain

At the end it writes vulnfix-report.md, ready to paste into the MR.

Usage:
  python vulnfix.py                            # run in the project folder
  python vulnfix.py --project ../app
  python vulnfix.py --add                      # add more findings first
  python vulnfix.py my-findings.csv            # use another findings file

The findings live in vulns.csv. You don't have to edit it: when it is missing or
empty, the script creates it and asks you for each finding (package, fixed
version, CVE, severity), then saves your answers there for the next run.

Standard library only. Python 3.8+.
"""

import argparse
import base64
import csv
import datetime
import email.utils
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
from urllib.error import HTTPError, URLError

# --------------------------------------------------------------------------
# Output helpers
# --------------------------------------------------------------------------

USE_COLOR = True
PAUSE = True


def _c(code, text):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def bold(t): return _c("1", t)
def red(t): return _c("31", t)
def green(t): return _c("32", t)
def yellow(t): return _c("33", t)
def cyan(t): return _c("36", t)
def dim(t): return _c("2", t)


def banner(text):
    print()
    print(bold(cyan("=" * 78)))
    print(bold(cyan(text)))
    print(bold(cyan("=" * 78)))


def step(num, total, title, why):
    print()
    print(bold(f">> STEP {num}/{total}  {title}"))
    print(dim(f"   Why: {why}"))


def say(text=""):
    print(f"   {text}")


def show_cmd(cmd):
    print(dim("   $ " + " ".join(cmd)))


def result(text):
    print(f"   {bold('Result:')} {text}")


class Skip(Exception):
    pass


class Quit(Exception):
    pass


def next_step(text):
    print(f"   {cyan('Next:')} {text}")
    if not PAUSE:
        return
    ans = input(dim("   [Enter] continue  [s] skip this finding  [q] quit > ")).strip().lower()
    if ans == "s":
        raise Skip()
    if ans == "q":
        raise Quit()


def confirm(question):
    ans = input(f"   {yellow('?')} {question} [y/N] > ").strip().lower()
    return ans in ("y", "yes")


def run(cmd, cwd, env=None, show=True):
    """Run a command, return (exit_code, stdout, stderr). Never raises."""
    if show:
        show_cmd(cmd)
    exe = shutil.which(cmd[0]) or cmd[0]
    full_env = dict(os.environ)
    if env:
        full_env.update(env)
    try:
        p = subprocess.run([exe] + cmd[1:], cwd=cwd, env=full_env,
                           capture_output=True, text=True,
                           encoding="utf-8", errors="replace")
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", f"command not found: {cmd[0]}"


# --------------------------------------------------------------------------
# Versions
# --------------------------------------------------------------------------

def vkey(v):
    """Sortable key for a version string. Releases sort after pre-releases."""
    v = v.strip().lstrip("vV")
    main, _, pre = v.partition("-")
    nums = [int(n) for n in re.findall(r"\d+", main)] or [0]
    nums += [0] * (4 - len(nums))
    return (nums, 0 if pre else 1, pre)


def vcmp(a, b):
    ka, kb = vkey(a), vkey(b)
    return (ka > kb) - (ka < kb)


def major(v):
    nums = re.findall(r"\d+", v.lstrip("vV"))
    if not nums:
        return "0"
    # 0.x versions: the minor acts as the major line (npm caret, Go v0)
    if nums[0] == "0" and len(nums) > 1:
        return f"0.{nums[1]}"
    return nums[0]


def is_prerelease(v):
    return bool(re.search(r"-|alpha|beta|rc|snapshot|milestone|\.M\d", v, re.I))


def relevant_fix(current, fixes):
    """The fixed version that applies to the major line of `current`."""
    same = [f for f in fixes if major(f) == major(current)]
    pool = same or fixes
    higher = [f for f in pool if vcmp(f, current) > 0] or pool
    return sorted(higher, key=vkey)[0]


def is_vulnerable(current, fixes):
    return vcmp(current, relevant_fix(current, fixes)) < 0


def pick_target(current, fix, available, fixes=None):
    """Lowest available version >= fix, preferring the current major line.

    With `fixes`, a version on another major line must also be fixed on ITS line
    (6.0.5 -> 7.0.3 is no fix when 7.x is fixed only in 7.0.5)."""
    ok = [v for v in available if vcmp(v, fix) >= 0
          and (not is_prerelease(v) or is_prerelease(fix))
          and (fixes is None or not is_vulnerable(v, fixes))]
    if not ok:
        return None, False
    same = sorted([v for v in ok if major(v) == major(current)], key=vkey)
    if same:
        return same[0], False
    return sorted(ok, key=vkey)[0], True  # True = major upgrade


def short_desc(text, limit=90):
    """First sentence of a description, on one line, at most `limit` characters."""
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > limit:
        m = re.match(r"(.+?[.!?])(\s|$)", text)
        if m and len(m.group(1)) >= 20:
            text = m.group(1)
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


def mark(version, fixes):
    return red(f"[X] {version}") if is_vulnerable(version, fixes) else green(f"[OK] {version}")


# --------------------------------------------------------------------------
# Internal mirror sync estimate
# --------------------------------------------------------------------------

SYNC_DAYS = 7  # a version published publicly reaches the internal repo after this many days


def today_utc():
    return datetime.datetime.now(datetime.timezone.utc).date()


def to_date(text):
    """'2024-11-14T18:05:23.456Z' (anything starting with YYYY-MM-DD) -> date, else None."""
    m = re.match(r"\s*(\d{4})-(\d{2})-(\d{2})", text or "")
    if not m:
        return None
    try:
        return datetime.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None


def plural(n, word):
    return f"{n} {word}{'' if n == 1 else 's'}"


def sync_estimate(published, days=SYNC_DAYS, today=None):
    """When a version published publicly on `published` should reach the internal repo.

    Returns (lines to print, short note for the report, overdue?)."""
    today = today or today_utc()
    eta = published + datetime.timedelta(days=days)
    ago = max((today - published).days, 0)
    left = (eta - today).days
    first = (f"Published publicly on {published.isoformat()} "
             f"({'today' if ago == 0 else plural(ago, 'day') + ' ago'}).")
    if left > 0:
        return ([first, f"Expected in the internal repo in about {plural(left, 'day')}, "
                        f"on {eta.isoformat()} ({days}-day sync period)."],
                f"expected internally {eta.isoformat()}", False)
    if left == 0:
        return ([first, f"Expected in the internal repo today, {eta.isoformat()} ({days}-day sync period)."],
                f"expected internally {eta.isoformat()}", False)
    return ([first, f"Should have reached the internal repo on {eta.isoformat()}: "
                    f"{plural(-left, 'day')} overdue. Ask the repository owners why it has not synced."],
            f"overdue since {eta.isoformat()}, ask repo owners", True)


# --------------------------------------------------------------------------
# Ecosystem base
# --------------------------------------------------------------------------

class Copy:
    """One resolved copy of the package in the tree."""

    def __init__(self, version, path, scope="runtime"):
        self.version = version
        self.path = path          # list of names from the project down to the package
        self.scope = scope        # runtime | dev/test | unused

    @property
    def direct(self):
        return len(self.path) <= 2

    @property
    def parent(self):
        return self.path[-2] if len(self.path) >= 2 else None


class Ecosystem:
    name = "?"

    def __init__(self, root, args):
        self.root = root
        self.args = args

    def trace(self, pkg):
        raise NotImplementedError

    def trace_cmd_text(self, pkg):
        raise NotImplementedError

    def versions(self, pkg, public):
        raise NotImplementedError

    def fix(self, finding, copies, targets):
        """Explain and (after confirmation) apply. Returns action text or None."""
        raise NotImplementedError

    def verify_hint(self):
        return ""

    def published(self, pkg, version):
        """Date `version` was published on the PUBLIC registry, or None if unknown."""
        return None

    # ---- descriptions (what is this package for?) ----
    _desc_cache = None

    def describe(self, entry):
        """Short, one-line description of a package entry from the tree, or ''."""
        if self._desc_cache is None:
            self._desc_cache = {}
        key = self.display_name(entry)
        if key not in self._desc_cache:
            try:
                self._desc_cache[key] = short_desc(self._describe(entry) or "")
            except Exception:
                self._desc_cache[key] = ""
        return self._desc_cache[key]

    def _describe(self, entry):
        return ""

    def display_name(self, entry):
        return entry


# --------------------------------------------------------------------------
# npm
# --------------------------------------------------------------------------

class Npm(Ecosystem):
    name = "npm"
    PUBLIC = "https://registry.npmjs.org"

    def trace_cmd_text(self, pkg):
        return f"npm ls {pkg} --all"

    def _walk(self, node, pkg, path, out):
        for name, child in (node.get("dependencies") or {}).items():
            here = path + [f"{name}@{child.get('version', '?')}"]
            if name == pkg and child.get("version"):
                out.append((child["version"], here))
            self._walk(child, pkg, here, out)

    def _ls(self, pkg, omit_dev, show):
        cmd = ["npm", "ls", pkg, "--all", "--json"]
        if omit_dev:
            cmd.append("--omit=dev")
        code, out, err = run(cmd, self.root, show=show)
        try:
            data = json.loads(out or "{}")
        except json.JSONDecodeError:
            say(red("Could not read npm output:") + " " + (err.strip()[:300] or out[:300]))
            return None
        found = []
        root_name = f"{data.get('name', 'project')}@{data.get('version', '')}".rstrip("@")
        self._walk(data, pkg, [root_name], found)
        return found

    def trace(self, pkg):
        all_copies = self._ls(pkg, omit_dev=False, show=True)
        if all_copies is None:
            return []
        prod = self._ls(pkg, omit_dev=True, show=False) or []
        prod_paths = {tuple(p) for _, p in prod}
        copies = []
        seen = set()
        for ver, path in all_copies:
            key = tuple(path)
            if key in seen:
                continue
            seen.add(key)
            copies.append(Copy(ver, path, "runtime" if key in prod_paths else "dev/test"))
        return copies

    def versions(self, pkg, public):
        cmd = ["npm", "view", pkg, "versions", "--json"]
        if public:
            cmd += ["--registry", self.PUBLIC]
        code, out, err = run(cmd, self.root)
        if code != 0:
            return None
        try:
            data = json.loads(out)
        except json.JSONDecodeError:
            return None
        return data if isinstance(data, list) else [data]

    def _parent_hint(self, pkg, copies):
        parents = []
        for c in copies:
            if not c.direct and c.parent:
                name = c.parent.rsplit("@", 1)[0]
                if name not in parents:
                    parents.append(name)
        for name in parents[:3]:
            code, out, _ = run(["npm", "view", f"{name}@latest", "version", "dependencies", "--json"],
                               self.root, show=False)
            try:
                data = json.loads(out)
                latest = data.get("version", "?")
                rng = (data.get("dependencies") or {}).get(pkg)
            except (json.JSONDecodeError, AttributeError):
                continue
            if rng:
                say(f"Parent {bold(name)}: latest is {latest}, it asks for {pkg} {bold(rng)}")
            else:
                say(f"Parent {bold(name)}: latest is {latest}, it {green('no longer depends on')} {pkg}")

    def fix(self, f, copies, targets):
        pkg = f["package"]
        direct = [c for c in copies if c.direct and is_vulnerable(c.version, f["fixes"])]
        trans = [c for c in copies if not c.direct and is_vulnerable(c.version, f["fixes"])]
        actions = []

        if direct:
            c = direct[0]
            tgt = targets.get(major(c.version))
            flag = ["--save-dev"] if c.scope == "dev/test" else []
            say(f"Fix (direct dependency): bump {pkg} in package.json to {bold(tgt)}.")
            cmd = ["npm", "install", f"{pkg}@{tgt}"] + flag
            if confirm(f"Run `{' '.join(cmd)}` now?"):
                code, out, err = run(cmd, self.root)
                say(green("Done.") if code == 0 else red("npm install failed:\n" + err[-800:]))
                if code == 0:
                    actions.append(f"bumped direct dependency to {tgt}")

        if trans:
            say("Preferred (transitive): upgrade the parent. Here is what the "
                "latest version of each parent declares:")
            self._parent_hint(pkg, trans)
            say("If a parent's latest already allows the fixed version, upgrading that parent is "
                "the cleanest fix (check its changelog for breaking changes).")
            say("")
            majors = sorted({major(c.version) for c in trans}, key=vkey)
            overrides = {}
            for m in majors:
                tgt = targets.get(m)
                if not tgt:
                    continue
                key = pkg if len(majors) == 1 else f"{pkg}@^{m}" if not m.startswith("0.") else f"{pkg}@~{m}"
                overrides[key] = f"^{tgt}" if not m.startswith("0.") else f"~{tgt}"
            if not overrides:
                return "; ".join(actions) or None
            say("Fallback (force it): add this to package.json:")
            snippet = json.dumps({"overrides": overrides}, indent=2)
            for line in snippet.splitlines():
                say(cyan(line))
            if confirm("Add these overrides to package.json and run `npm install`?"):
                self._write_overrides(overrides)
                code, out, err = run(["npm", "install"], self.root)
                say(green("Done.") if code == 0 else red("npm install failed:\n" + err[-800:]))
                if code == 0:
                    actions.append("override " + ", ".join(f"{k} -> {v}" for k, v in overrides.items()))
        return "; ".join(actions) or None

    def display_name(self, entry):
        if entry.startswith("@") and entry.count("@") == 1:
            return entry
        return entry.rsplit("@", 1)[0]

    def _describe(self, entry):
        name = self.display_name(entry)
        code, out, _ = run(["npm", "view", name, "description"], self.root, show=False)
        if code != 0 or not out.strip():
            code, out, _ = run(["npm", "view", name, "description", "--registry", self.PUBLIC],
                               self.root, show=False)
        return out.strip() if code == 0 else ""

    def _write_overrides(self, overrides):
        path = os.path.join(self.root, "package.json")
        with open(path, encoding="utf-8") as fh:
            raw = fh.read()
        m = re.search(r'^([ \t]+)"', raw, re.M)
        indent = m.group(1) if m else "  "
        data = json.loads(raw)
        data.setdefault("overrides", {}).update(overrides)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(data, indent=indent, ensure_ascii=False) + "\n")
        say(green("package.json updated."))

    def published(self, pkg, version):
        code, out, _ = run(["npm", "view", pkg, "time", "--json", "--registry", self.PUBLIC],
                           self.root, show=False)
        if code != 0:
            return None
        try:
            return to_date((json.loads(out) or {}).get(version))
        except (json.JSONDecodeError, AttributeError):
            return None

    def verify_hint(self):
        return "npm run build && npm test   (then: npm audit)"


# --------------------------------------------------------------------------
# Maven repository helpers (shared by Gradle and Maven)
# --------------------------------------------------------------------------

MAVEN_CENTRAL = "https://repo1.maven.org/maven2"


PUBLIC_MAVEN_HOSTS = ("repo1.maven.org", "repo.maven.apache.org", "central.sonatype.com",
                      "oss.sonatype.org", "s01.oss.sonatype.org", "plugins.gradle.org",
                      "jcenter.bintray.com", "maven.google.com", "dl.google.com",
                      "jitpack.io", "repo.spring.io")
# url "https://..." / url = uri("https://...") / maven("https://...")
GRADLE_URL = re.compile(r"""(?:\burl\s*[=(]?\s*(?:uri\s*\(\s*)?|\bmaven\s*\(\s*)["'](https?://[^"'\s]+)["']""")
# gradle.properties entries whose key looks like a repository: artifactoryUrl=https://...
REPO_PROP = re.compile(r"^\s*([\w.\-]*(?:repo|maven|artifactory|nexus|mirror)[\w.\-]*)\s*[=:]\s*(https?\\?://\S+)",
                       re.I | re.M)


def _read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def mask_url(url):
    """Hide credentials written into a URL (https://user:pass@host)."""
    return re.sub(r"//[^/@\s]+@", "//***@", url)


def _xml_urls(text, block):
    """<url> values inside every <block>...</block> of an XML file."""
    urls = []
    for b in re.findall(rf"<{block}>(.*?)</{block}>", text, re.S):
        urls += re.findall(r"<url>\s*(https?://[^<\s]+)\s*</url>", b)
    return urls


def maven_repo_candidates(root, kind):
    """Possible internal Maven repo URLs, most likely first, as (url, where it was found).

    Gradle: ~/.gradle init scripts, gradle.properties, settings/build files, then ~/.m2.
    Maven:  ~/.m2/settings.xml mirrors and repositories, then pom.xml <repositories>
            (never the project's own <url>, <scm> or <distributionManagement>).
    Public repositories (Maven Central, Gradle plugin portal, Google, JitPack...) are skipped."""
    home = os.path.expanduser("~")
    gradle_home = os.environ.get("GRADLE_USER_HOME") or os.path.join(home, ".gradle")

    m2_text = _read(os.path.join(home, ".m2", "settings.xml"))
    m2_found = [(u, "~/.m2/settings.xml <mirror>") for u in _xml_urls(m2_text, "mirror")]
    m2_found += [(u, "~/.m2/settings.xml <repository>") for u in _xml_urls(m2_text, "repository")]

    gradle_found = []
    inits = [os.path.join(gradle_home, n) for n in ("init.gradle", "init.gradle.kts")]
    inits += sorted(glob.glob(os.path.join(gradle_home, "init.d", "*.gradle*")))
    for p in inits:
        gradle_found += [(u, p) for u in GRADLE_URL.findall(_read(p))]
    for p in (os.path.join(root, "gradle.properties"), os.path.join(gradle_home, "gradle.properties")):
        gradle_found += [(u.replace("\\:", ":"), f"{p} ({k})") for k, u in REPO_PROP.findall(_read(p))]
    for n in ("settings.gradle", "settings.gradle.kts", "build.gradle", "build.gradle.kts"):
        gradle_found += [(u, n) for u in GRADLE_URL.findall(_read(os.path.join(root, n)))]

    pom = _read(os.path.join(root, "pom.xml"))
    pom_found = [(u, "pom.xml <repositories>") for u in _xml_urls(pom, "repositories")]
    pom_found += [(u, "pom.xml <pluginRepositories>") for u in _xml_urls(pom, "pluginRepositories")]

    ordered = gradle_found + m2_found if kind == "gradle" else m2_found + pom_found
    out, seen = [], set()
    for url, src in ordered:
        url = url.rstrip("/")
        if url in seen or any(h in url for h in PUBLIC_MAVEN_HOSTS):
            continue
        seen.add(url)
        out.append((url, src))
    return out


def add_repo_auth(req):
    """Add VULNFIX_REPO_USER / VULNFIX_REPO_TOKEN. Only ever call this for the INTERNAL repo."""
    user = os.environ.get("VULNFIX_REPO_USER")
    token = os.environ.get("VULNFIX_REPO_TOKEN")
    if token and user:
        req.add_header("Authorization", "Basic " + base64.b64encode(f"{user}:{token}".encode()).decode())
    elif token:
        req.add_header("Authorization", "Bearer " + token)


def http_get(url, quiet=False, auth=False):
    """GET a URL (with repo credentials only if auth=True). Returns (text, http_status or None)."""
    req = urllib.request.Request(url)
    if auth:
        add_repo_auth(req)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.read().decode("utf-8", "replace"), r.status
    except HTTPError as e:
        return None, e.code
    except (URLError, OSError) as e:
        if not quiet:
            say(yellow(f"Could not reach {mask_url(url)}: {e}"))
        return None, None


def split_coord(entry):
    """'g:a:v' or 'g:a:v -> v2' -> (group, artifact, version)."""
    left, _, resolved = entry.partition(" -> ")
    parts = left.strip().split(":")
    if len(parts) < 2:
        return None, None, None
    version = resolved.strip() or (parts[2] if len(parts) > 2 else "")
    return parts[0], parts[1], version


def maven_pom_description(repos, entry):
    group, artifact, version = split_coord(entry)
    if not group or not version:
        return ""
    for repo in repos:
        if not repo:
            continue
        url = f"{repo.rstrip('/')}/{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}.pom"
        text, _ = http_get(url, quiet=True, auth=repo != MAVEN_CENTRAL)
        if not text:
            continue
        text = re.sub(r"<parent>.*?</parent>", "", text, flags=re.S)
        m = re.search(r"<description>\s*(.*?)\s*</description>", text, re.S) or \
            re.search(r"<name>\s*(.*?)\s*</name>", text, re.S)
        if m and "${" not in m.group(1):
            return m.group(1)
    return ""


def maven_versions(repo, coord):
    group, _, artifact = coord.partition(":")
    url = f"{repo.rstrip('/')}/{group.replace('.', '/')}/{artifact}/maven-metadata.xml"
    show_cmd(["GET", mask_url(url)])
    req = urllib.request.Request(url)
    if repo != MAVEN_CENTRAL:
        add_repo_auth(req)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            xml = r.read().decode("utf-8", "replace")
    except HTTPError as e:
        say(yellow(f"HTTP {e.code} from {mask_url(url)}"))
        return [] if e.code == 404 else None
    except (URLError, OSError) as e:
        say(yellow(f"Could not reach {mask_url(url)}: {e}"))
        return None
    return re.findall(r"<version>\s*([^<\s]+)\s*</version>", xml)


def maven_published(coord, version):
    """Date a version was published on Maven Central (Last-Modified of its .pom), or None."""
    group, _, artifact = coord.partition(":")
    url = f"{MAVEN_CENTRAL}/{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}.pom"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, method="HEAD"), timeout=20) as r:
            modified = r.headers.get("Last-Modified")
        return email.utils.parsedate_to_datetime(modified).date() if modified else None
    except (HTTPError, URLError, OSError, TypeError, ValueError):
        return None


def find_lines(root, files, needle):
    hits = []
    for name in files:
        p = os.path.join(root, name)
        if not os.path.exists(p):
            continue
        for i, line in enumerate(open(p, encoding="utf-8", errors="replace"), 1):
            if needle in line:
                hits.append(f"{name}:{i}: {line.strip()}")
    return hits


# --------------------------------------------------------------------------
# Gradle
# --------------------------------------------------------------------------

class Gradle(Ecosystem):
    name = "gradle"
    TREE_LINE = re.compile(r"^((?:[| ]    )*)[+\\]--- (.+)$")

    def __init__(self, root, args):
        super().__init__(root, args)
        win = os.name == "nt"
        wrapper = os.path.join(root, "gradlew.bat" if win else "gradlew")
        self.gradle = wrapper if os.path.exists(wrapper) else "gradle"
        self.kts = os.path.exists(os.path.join(root, "build.gradle.kts"))
        self.build_file = "build.gradle.kts" if self.kts else "build.gradle"
        self.repo = None

    def _task(self, name):
        mod = self.args.gradle_module
        return f":{mod.strip(':')}:{name}" if mod else name

    def trace_cmd_text(self, pkg):
        return f"gradlew dependencyInsight --dependency {pkg.split(':')[-1]} --configuration runtimeClasspath"

    def _insight(self, pkg, config, show):
        cmd = [self.gradle, "-q", self._task("dependencyInsight"),
               "--dependency", pkg, "--configuration", config]
        code, out, err = run(cmd, self.root, show=show)
        return out if code == 0 else ""

    def _parse(self, out, pkg, scope):
        copies = []
        current = None
        stack = []
        head = re.compile(rf"^{re.escape(pkg)}:(\S+)(?: -> (\S+))?")
        for line in out.splitlines():
            m = head.match(line)
            if m:
                current = m.group(2) or m.group(1)
                stack = []
                continue
            t = self.TREE_LINE.match(line)
            if t and current:
                depth = len(t.group(1)) // 5
                name = re.sub(r"\s*\(.*\)$", "", t.group(2)).strip()
                stack = stack[:depth] + [name]
                is_config = ":" not in name
                if is_config:
                    # stack is target <- ... <- configuration; reverse it into a path
                    path = ["project"] + list(reversed(stack[:-1])) + [f"{pkg}:{current}"]
                    copies.append(Copy(current, path, scope))
        return copies

    def trace(self, pkg):
        out = self._insight(pkg, "runtimeClasspath", True)
        copies = self._parse(out, pkg, "runtime")
        if not copies:
            say(dim("Not on runtimeClasspath; checking testRuntimeClasspath..."))
            out = self._insight(pkg, "testRuntimeClasspath", True)
            copies = self._parse(out, pkg, "dev/test")
        # one entry per distinct path
        uniq = {}
        for c in copies:
            uniq.setdefault(tuple(c.path), c)
        return list(uniq.values())

    def internal_repo(self):
        if self.repo is None:
            given = (self.args.maven_repo if self.args else None) or os.environ.get("VULNFIX_MAVEN_REPO")
            if given:
                self.repo = given.rstrip("/")
                say(dim(f"Internal repo: {mask_url(self.repo)}  (from --maven-repo / VULNFIX_MAVEN_REPO)"))
                return self.repo
            found = maven_repo_candidates(self.root, self.name)
            self.repo = found[0][0] if found else ""
            if found:
                say(dim(f"Internal repo: {mask_url(found[0][0])}  (found in {found[0][1]}; "
                        "override with --maven-repo)"))
            if len(found) > 1:
                say(yellow(f"{len(found)} possible internal repos found; using the first. "
                           "If it is the wrong one, rerun with --maven-repo <url>:"))
                for url, where in found:
                    say(dim(f"  {mask_url(url)}   ({where})"))
        return self.repo

    def published(self, pkg, version):
        return maven_published(pkg, version)

    def display_name(self, entry):
        group, artifact, _ = split_coord(entry)
        return f"{group}:{artifact}" if artifact else entry

    def _describe(self, entry):
        return maven_pom_description([self.internal_repo(), MAVEN_CENTRAL], entry)

    def versions(self, pkg, public):
        if public:
            return maven_versions(MAVEN_CENTRAL, pkg)
        if not self.internal_repo():
            say(yellow("No internal repo URL found. Pass --maven-repo <url> or set VULNFIX_MAVEN_REPO."))
            return None
        return maven_versions(self.repo, pkg)

    def fix(self, f, copies, targets):
        pkg = f["package"]
        vuln = [c for c in copies if is_vulnerable(c.version, f["fixes"])]
        if not vuln:
            return None
        tgt = targets.get(major(vuln[0].version))
        files = [self.build_file, "gradle/libs.versions.toml", "gradle.properties"]
        artifact = pkg.split(":")[1]
        hits = find_lines(self.root, files, artifact)
        boot = find_lines(self.root, [self.build_file], "org.springframework.boot")

        if any(c.direct for c in vuln):
            say(f"Fix (direct dependency): change the version to {bold(tgt)} here:")
            for h in hits or [f"(not found by name; search {self.build_file} for {artifact})"]:
                say(cyan("  " + h))
            say("The script does not edit this line for you; change it, then rerun to verify.")
        if boot:
            say("Spring Boot detected: first check whether a newer Boot patch or minor release "
                "already manages the fixed version. That is the cleanest fix.")
            for h in boot[:2]:
                say(cyan("  " + h))
        conf = "testImplementation" if all(c.scope == "dev/test" for c in vuln) else "implementation"
        q = '"' if self.kts else "'"
        because = f'because("{f["cve"]}")' if self.kts else f"because '{f['cve']}'"
        block = [
            f"// vulnfix: {f['cve']} - remove once the parent ships the fix",
            "dependencies {",
            "    constraints {",
            f"        {conf}({q}{pkg}:{tgt}{q}) {{ {because} }}",
            "    }",
            "}",
        ]
        say(f"Fallback (force it): add a dependency constraint to {self.build_file}:")
        for line in block:
            say(cyan("  " + line))
        if confirm(f"Append this block to the end of {self.build_file}?"):
            with open(os.path.join(self.root, self.build_file), "a", encoding="utf-8") as fh:
                fh.write("\n" + "\n".join(block) + "\n")
            say(green(f"{self.build_file} updated."))
            return f"constraint {pkg}:{tgt}"
        return None

    def verify_hint(self):
        return "gradlew build   (runs compile + tests)"


# --------------------------------------------------------------------------
# Maven
# --------------------------------------------------------------------------

class Maven(Ecosystem):
    name = "maven"
    LINE = re.compile(r"^((?:[| ]  )*)[+\\]- (.+)$")

    def __init__(self, root, args):
        super().__init__(root, args)
        wrapper = os.path.join(root, "mvnw.cmd" if os.name == "nt" else "mvnw")
        self.mvn = wrapper if os.path.exists(wrapper) else "mvn"
        self.repo = None

    def trace_cmd_text(self, pkg):
        return f"mvn dependency:tree -Dincludes={pkg}"

    @staticmethod
    def _gav(coord):
        """g:a:type[:classifier]:v[:scope] -> g:a:v"""
        p = coord.split(":")
        if len(p) >= 6:
            return f"{p[0]}:{p[1]}:{p[4]}"
        if len(p) >= 4:
            return f"{p[0]}:{p[1]}:{p[3]}"
        return coord

    def trace(self, pkg):
        out_file = os.path.join(self.root, "target", "vulnfix-tree.txt")
        os.makedirs(os.path.dirname(out_file), exist_ok=True)
        if os.path.exists(out_file):
            os.remove(out_file)
        cmd = [self.mvn, "-B", "-q", "dependency:tree", f"-Dincludes={pkg}",
               f"-DoutputFile={out_file}", "-DappendOutput=true"]
        code, out, err = run(cmd, self.root)
        if not os.path.exists(out_file):
            say(red("mvn dependency:tree failed:") + " " + (out + err)[-600:])
            return []
        copies = []
        stack = []
        for line in open(out_file, encoding="utf-8", errors="replace"):
            line = line.rstrip()
            m = self.LINE.match(line)
            if not m:
                if line.strip():
                    stack = [line.strip()]  # module root line
                continue
            depth = len(m.group(1)) // 3 + 1
            coord = m.group(2).split(" ")[0]
            stack = stack[:depth] + [coord]
            parts = coord.split(":")
            if ":".join(parts[:2]) == pkg:
                ver, scope = (parts[3], parts[4]) if len(parts) == 5 else (parts[-2], parts[-1])
                path = [self._gav(s) for s in stack[:-1]] + [f"{pkg}:{ver}"]
                copies.append(Copy(ver, path, "dev/test" if scope in ("test", "provided") else "runtime"))
        return copies

    versions = Gradle.versions
    internal_repo = Gradle.internal_repo
    published = Gradle.published
    display_name = Gradle.display_name
    _describe = Gradle._describe

    def fix(self, f, copies, targets):
        pkg = f["package"]
        vuln = [c for c in copies if is_vulnerable(c.version, f["fixes"])]
        if not vuln:
            return None
        tgt = targets.get(major(vuln[0].version))
        group, artifact = pkg.split(":", 1)
        if any(c.direct for c in vuln):
            say(f"Fix (direct dependency): set the version to {bold(tgt)} here:")
            for h in find_lines(self.root, ["pom.xml"], artifact) or ["(search pom.xml for " + artifact + ")"]:
                say(cyan("  " + h))
        say("Fallback (force it): pin it in <dependencyManagement> in pom.xml:")
        for line in ["<dependencyManagement><dependencies>",
                     f"  <!-- vulnfix: {f['cve']} -->",
                     "  <dependency>",
                     f"    <groupId>{group}</groupId>",
                     f"    <artifactId>{artifact}</artifactId>",
                     f"    <version>{tgt}</version>",
                     "  </dependency>",
                     "</dependencies></dependencyManagement>"]:
            say(cyan("  " + line))
        say("The script does not edit pom.xml; add it, then press Enter to verify.")
        return f"pin {pkg}:{tgt} in dependencyManagement (manual)"

    def verify_hint(self):
        return "mvn -B verify"


# --------------------------------------------------------------------------
# Go
# --------------------------------------------------------------------------

class Go(Ecosystem):
    name = "go"
    PUBLIC = "https://proxy.golang.org,direct"

    def trace_cmd_text(self, pkg):
        return f"go mod graph | grep {pkg}   and   go mod why -m {pkg}"

    def trace(self, pkg):
        if pkg == "stdlib":
            code, out, _ = run(["go", "env", "GOVERSION"], self.root)
            return [Copy(out.strip().lstrip("go") or "?", ["project", "stdlib"], "runtime")]
        code, out, err = run(["go", "list", "-m", "-f", "{{.Version}}", pkg], self.root)
        if code != 0:
            say(red("Module not in the build list: ") + err.strip()[:300])
            return []
        selected = out.strip()
        code, graph, _ = run(["go", "mod", "graph"], self.root)
        parents = {}
        main = None
        for line in graph.splitlines():
            parts = line.split()
            if len(parts) != 2:
                continue
            a, b = parts
            if "@" not in a:
                main = a
            parents.setdefault(b, []).append(a)
        _, why, _ = run(["go", "mod", "why", "-m", pkg], self.root)
        scope = "unused" if "does not need" in why else "runtime"
        target = f"{pkg}@{selected}"
        paths = self._paths(target, parents, main)
        # go.mod lists transitive modules too, marked "// indirect": that edge is not a real
        # "you declared it" path, so drop it when a real parent path exists.
        gomod = open(os.path.join(self.root, "go.mod"), encoding="utf-8", errors="replace").read()
        indirect = re.search(rf"^\s*(?:require\s+)?{re.escape(pkg)}\s+\S+\s*//\s*indirect", gomod, re.M)
        if indirect and any(len(p) > 2 for p in paths):
            paths = [p for p in paths if len(p) > 2]
        return [Copy(selected, [p.split("@")[0] if p != target else target for p in path], scope)
                for path in paths] or [Copy(selected, [main or "project", target], scope)]

    def display_name(self, entry):
        return entry.split("@")[0]

    def _describe(self, entry):
        mod = self.display_name(entry)
        if mod == "stdlib":
            return "The Go standard library, compiled into every Go binary."
        code, out, _ = run(["go", "doc", mod], self.root, show=False)
        if code != 0:
            return ""
        lines = out.splitlines()
        # skip the "package x // import ..." header, keep the first paragraph
        start = next((i + 1 for i, l in enumerate(lines) if l.startswith("package ")), 0)
        para = []
        for l in lines[start:]:
            if not l.strip():
                if para:
                    break
                continue
            para.append(l.strip())
        text = " ".join(para)
        # no package comment: go doc lists declarations instead
        return "" if re.match(r"(func|type|var|const)\b", text) else text

    @staticmethod
    def _paths(target, parents, main, limit=3):
        """Shortest paths from the main module down to target (BFS upwards)."""
        out = []
        queue = [[target]]
        seen = {target}
        while queue and len(out) < limit:
            path = queue.pop(0)
            for p in parents.get(path[0], []):
                if p == main:
                    out.append([p] + path)
                elif p not in seen and len(path) < 8:
                    seen.add(p)
                    queue.append([p] + path)
        return out

    _proxy_checked = False

    def _check_goproxy(self):
        """Warn when GOPROXY is the public proxy: the 'internal' check would then be public too."""
        if self._proxy_checked:
            return
        self._proxy_checked = True
        code, out, _ = run(["go", "env", "GOPROXY"], self.root, show=False)
        first = re.split(r"[,|]", out.strip())[0] if code == 0 else ""
        if not first or "proxy.golang.org" in first:
            say(yellow("GOPROXY is the public proxy (proxy.golang.org), so the 'internal' check below is "
                       "really a public one. Point it at your internal proxy: go env -w GOPROXY=<url>"))

    def published(self, pkg, version):
        if pkg == "stdlib":
            return None

        def esc(s):  # module proxy path escaping: uppercase -> !lowercase
            return re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), s)
        text, _ = http_get(f"https://proxy.golang.org/{esc(pkg)}/@v/{esc(version)}.info", quiet=True)
        try:
            return to_date(json.loads(text).get("Time")) if text else None
        except (json.JSONDecodeError, AttributeError):
            return None

    def versions(self, pkg, public):
        if pkg == "stdlib":
            say(dim("Standard library: the fix is a newer Go release (go.dev/dl)."))
            return None
        if not public:
            self._check_goproxy()
        env = {"GOPROXY": self.PUBLIC, "GOFLAGS": "-mod=mod"} if public else None
        code, out, err = run(["go", "list", "-m", "-versions", pkg], self.root, env=env)
        if code != 0:
            return None
        return out.split()[1:]

    def fix(self, f, copies, targets):
        pkg = f["package"]
        vuln = [c for c in copies if is_vulnerable(c.version, f["fixes"])]
        if not vuln:
            return None
        if pkg == "stdlib":
            fix = relevant_fix(vuln[0].version, f["fixes"])
            say(f"Raise Go to {bold(fix)}: the `go`/`toolchain` line in go.mod AND the Go image in CI.")
            for h in find_lines(self.root, ["go.mod"], "go ") + find_lines(self.root, [".gitlab-ci.yml", "Dockerfile"], "golang"):
                say(cyan("  " + h))
            return f"raise Go toolchain to {fix} (manual)"
        tgt = targets.get(major(vuln[0].version))
        if not tgt.startswith("v"):
            tgt = "v" + tgt
        kind = "direct" if vuln[0].direct else "transitive (Go records it as // indirect)"
        say(f"The fix is the same for direct and transitive in Go ({kind}): "
            f"require the fixed version and let `go mod tidy` clean up.")
        if confirm(f"Run `go get {pkg}@{tgt}` and `go mod tidy` now?"):
            code, out, err = run(["go", "get", f"{pkg}@{tgt}"], self.root)
            if code != 0:
                say(red("go get failed:\n" + err[-800:]))
                return None
            run(["go", "mod", "tidy"], self.root)
            say(green("go.mod and go.sum updated."))
            return f"go get {pkg}@{tgt}"
        return None

    def verify_hint(self):
        return "go build ./... && go test ./...   (then: govulncheck ./...)"


# --------------------------------------------------------------------------
# Main flow
# --------------------------------------------------------------------------

def detect(root, args):
    forced = args.ecosystem
    checks = [("npm", "package.json", Npm), ("gradle", "build.gradle", Gradle),
              ("gradle", "build.gradle.kts", Gradle), ("maven", "pom.xml", Maven), ("go", "go.mod", Go)]
    for name, marker, cls in checks:
        if forced in (None, "auto", name) and os.path.exists(os.path.join(root, marker)):
            return cls(root, args)
    return None


CSV_HEADER = ["package", "fixed_version", "cve", "severity"]

PACKAGE_HINT = {
    "npm": "the package name, e.g. cross-spawn",
    "gradle": "group:artifact, e.g. com.fasterxml.jackson.core:jackson-databind",
    "maven": "group:artifact, e.g. com.fasterxml.jackson.core:jackson-databind",
    "go": "the module path, e.g. golang.org/x/net  (stdlib for the Go standard library)",
}
SEVERITIES = {"c": "critical", "h": "high", "m": "medium", "l": "low", "i": "info", "u": "unknown"}


def split_fixes(text):
    """'6.0.7;7.0.5', '6.0.7, 7.0.5' or 'Upgrade to version 7.0.5 or above' -> versions."""
    return [t for t in re.split(r"[;,|\s]+", text or "") if re.match(r"v?\d", t)]


def normalize_package(eco_name, pkg):
    """GitLab shows Maven/Gradle packages as group/artifact; the tools want group:artifact."""
    pkg = pkg.strip()
    if eco_name in ("gradle", "maven") and ":" not in pkg and pkg.count("/") == 1:
        pkg = pkg.replace("/", ":")
    return pkg


def normalize_cve(cve):
    cve = cve.strip()
    return cve.upper() if cve.lower().startswith(("cve-", "ghsa-")) else (cve or "-")


def normalize_severity(sev):
    sev = sev.strip().lower()
    return SEVERITIES.get(sev[:1], sev) if sev else "-"


def load_findings(path):
    findings = []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        rows = [r for r in fh if r.strip() and not r.lstrip().startswith("#")]
    # header row is optional: without one, columns are package,fixed_version,cve,severity
    has_header = bool(rows) and "package" in rows[0].lower()
    for row in csv.DictReader(rows, fieldnames=None if has_header else CSV_HEADER):
        row = {k.strip().lower(): (v or "").strip() for k, v in row.items() if isinstance(k, str)}
        fixes = split_fixes(row.get("fixed_version"))
        if not row.get("package") or not fixes:
            continue
        findings.append({"package": row["package"], "fixes": fixes,
                         "cve": normalize_cve(row.get("cve") or ""),
                         "severity": normalize_severity(row.get("severity") or "")})
    return findings


def save_findings(path, findings):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(CSV_HEADER)
        for f in findings:
            w.writerow([f["package"], ";".join(f["fixes"]), f["cve"], f["severity"]])


def ask(question):
    try:
        return input(f"   {question} > ").strip()
    except EOFError:
        return ""


def prompt_findings(eco_name, start=1):
    """Ask for findings one question at a time. Returns the list (may be empty)."""
    banner("Add the findings from the MR's security widget")
    say("Open each finding in the MR and answer the questions below, one finding at a time.")
    say("You can paste text straight from the widget. Press Enter on an empty package to finish.")
    found = []
    while True:
        n = start + len(found)
        print()
        say(bold(f"Finding {n}"))
        say(dim(f"Package: {PACKAGE_HINT.get(eco_name, 'the package name')}"))
        pkg = normalize_package(eco_name, ask("Package (Enter = done)"))
        if not pkg:
            break
        if eco_name in ("gradle", "maven") and ":" not in pkg:
            say(yellow(f"For {eco_name} this needs the group too, as group:artifact. "
                       "Copy it from the widget's 'Dependency' line and try again."))
            continue
        say(dim("Fixed version: from the widget's 'Solution', e.g. 7.0.5. Several major lines? "
                "Enter them all: 6.0.6 7.0.5"))
        fixes = []
        while not fixes:
            fixes = split_fixes(ask("Fixed version(s)"))
            if not fixes:
                say(yellow("A fixed version is needed, e.g. 7.0.5 (or 'Upgrade to version 7.0.5' pasted as is)."))
        cve = normalize_cve(ask("CVE, e.g. CVE-2024-21538 (Enter = skip)"))
        sev = normalize_severity(ask("Severity: critical / high / medium / low  (c/h/m/l, Enter = skip)"))
        found.append({"package": pkg, "fixes": fixes, "cve": cve, "severity": sev})
        say(green(f"Added: {pkg}  fixed in {', '.join(fixes)}  {cve}  {sev}"))
    return found


def print_copies(copies, fixes):
    for c in copies:
        path = "  ->  ".join(c.path[:-1]) + "  ->  " + bold(c.path[-1])
        tag = {"runtime": "runtime", "dev/test": yellow("dev/test"), "unused": dim("not built")}[c.scope]
        say(f"{mark(c.version, fixes):<22} {tag:<10} {path}")


def explain(eco, f, vuln, row):
    """STEP 2: what the package is for and why it is in the project."""
    pkg = f["package"]
    what = eco.describe(vuln[0].path[-1])
    row["what"] = what
    say(f"{bold('What it is:')}  {pkg}  -  {what or dim('(no description published)')}")
    say("")
    # one chain per distinct top-level dependency, at most 3
    shown, chains = set(), []
    for c in vuln:
        top = eco.display_name(c.path[1]) if len(c.path) > 1 else pkg
        if top not in shown:
            shown.add(top)
            chains.append(c)
    for c in chains[:3]:
        hops = c.path[1:]
        if len(hops) > 5:
            hops = hops[:2] + ["..."] + hops[-2:]
        say(bold(f"Why it's here ({c.scope}):"))
        width = max(len(eco.display_name(h)) for h in hops)
        for i, h in enumerate(hops):
            if h == "...":
                say(dim("     ...           (more packages in between)"))
                continue
            label = "you declared" if i == 0 else "which uses  "
            name = eco.display_name(h)
            last = i == len(hops) - 1
            desc = eco.describe(h) if not last else ""
            text = f"     {label}  {bold(name.ljust(width))}"
            say(text + (dim(f"  - {desc}") if desc else red("  <- the vulnerable package") if last else ""))
        say("")
    if len(chains) > 3:
        say(dim(f"(+{len(chains) - 3} more top-level dependencies pull it in)"))
    # removal answer: rule-based
    direct = [c for c in vuln if c.direct]
    trans = [c for c in vuln if not c.direct]
    if trans:
        parents = sorted({eco.display_name(c.parent) for c in trans})
        row["needed_by"] = ", ".join(parents)
        say(f"{bold('Can you just remove it?')} No. {', '.join(parents)} "
            f"{'needs' if len(parents) == 1 else 'need'} it (declared in "
            f"{'its' if len(parents) == 1 else 'their'} own dependencies). Deleting it breaks "
            f"{'that package' if len(parents) == 1 else 'them'}, and the next install puts it back anyway.")
        say("To get rid of it, upgrade or replace the parent.")
    if direct:
        row["needed_by"] = (row.get("needed_by", "") + ", " if row.get("needed_by") else "") + "you (direct)"
        say(f"{bold('Can you just remove it?')} Only if your own code no longer uses it: "
            f"search your source for '{eco.display_name(direct[0].path[-1])}' before removing it.")
    if all(c.scope == "dev/test" for c in vuln):
        say(dim("Only dev/test tooling uses it: it does not ship in your production build."))
    if all(c.scope == "unused" for c in vuln):
        say(dim("Go does not compile it into your binary; it is only listed in the module graph."))


def handle(eco, f, idx, total, report):
    pkg = f["package"]
    row = {"cve": f["cve"], "package": pkg, "from": "", "to": "", "path": "", "what": "",
           "needed_by": "", "action": "", "status": ""}
    report.append(row)
    banner(f"Finding {idx}/{total}: {pkg}  |  {f['cve']} ({f['severity']})  |  fixed in {', '.join(f['fixes'])}")

    # ---- STEP 1: trace
    step(1, 5, f"Trace: where does {pkg} come from?",
         "you can only fix it in the right place if you know who pulls it in.")
    copies = eco.trace(pkg)
    if not copies:
        result(yellow("not found in the dependency tree.") +
               " It may already be gone, or the finding is from another module/lockfile.")
        row.update(status="not found in tree", action="none")
        return
    print_copies(copies, f["fixes"])
    vuln = [c for c in copies if is_vulnerable(c.version, f["fixes"])]
    row["from"] = ", ".join(sorted({c.version for c in vuln}, key=vkey)) or "-"
    row["path"] = " > ".join(vuln[0].path) if vuln else ""
    if not vuln:
        result(green("every copy is already at a fixed version.") + " Nothing to do here.")
        row.update(status="already fixed", action="none")
        return
    kinds = []
    if any(c.direct for c in vuln):
        kinds.append("DIRECT (you declare it)")
    if any(not c.direct for c in vuln):
        parents = sorted({c.parent.rsplit("@", 1)[0] for c in vuln if not c.direct})
        kinds.append("TRANSITIVE via " + ", ".join(parents))
    scopes = sorted({c.scope for c in vuln})
    result(f"{len(vuln)} vulnerable cop{'y' if len(vuln) == 1 else 'ies'} | " +
           " + ".join(kinds) + " | scope: " + ", ".join(scopes))
    if scopes == ["unused"]:
        say(dim("Go says no package of yours imports it: it is in the graph but not built in."))
    next_step(f"explain what {pkg} is and why your project needs it.")

    # ---- STEP 2: explain
    step(2, 5, f"Explain: what is {pkg} and why is it here?",
         "know what you are touching before you change it (descriptions from the registry).")
    if eco.args and getattr(eco.args, "no_describe", False):
        say(dim("Skipped (--no-describe)."))
    else:
        explain(eco, f, vuln, row)
    next_step("check whether the fixed version exists in your internal repo.")

    # ---- STEP 3: availability
    step(3, 5, "Check: is the fixed version available internally?",
         "builds only resolve from your internal repo; a public-only version will fail.")
    internal = eco.versions(pkg, public=False)
    public = eco.versions(pkg, public=True)
    targets = {}
    status_lines = []
    public_only = False
    wait_notes = []
    sync_days = getattr(eco.args, "sync_days", None) or SYNC_DAYS
    for m in sorted({major(c.version) for c in vuln}, key=vkey):
        cur = next(c.version for c in vuln if major(c.version) == m)
        fix = relevant_fix(cur, f["fixes"])
        t_int, jump_i = pick_target(cur, fix, internal or [], f["fixes"])
        t_pub, jump_p = pick_target(cur, fix, public or [], f["fixes"])
        waiting = None
        if t_int:
            targets[m] = t_int
            note = yellow(" (major upgrade!)") if jump_i else ""
            status_lines.append(green(f"[OK] {cur} -> {t_int} is available internally") + note)
            if jump_i and t_pub and not jump_p:
                waiting = t_pub  # same-major fix exists but has not synced: worth waiting for?
                status_lines.append(yellow(f"[WAIT] or stay on {major(cur)}.x: {cur} -> {t_pub} exists publicly "
                                           "but NOT in your internal repo yet"))
        elif t_pub:
            public_only = True
            waiting = t_pub
            status_lines.append(yellow(f"[WAIT] {cur} -> {t_pub} exists publicly but NOT in your internal repo"))
        elif internal is None and public is None:
            status_lines.append(yellow(f"[?] could not query either registry for {fix}"))
        else:
            status_lines.append(red(f"[NONE] no version >= {fix} published anywhere yet"))
        if waiting:
            t_pub = waiting
            pub = eco.published(pkg, t_pub)
            if pub:
                lines, note, overdue = sync_estimate(pub, sync_days)
                status_lines += ["       " + l for l in lines[:-1]]
                status_lines.append("       " + (red if overdue else yellow)(lines[-1]))
                wait_notes.append(f"{t_pub} {note}")
            else:
                status_lines.append(dim("       Public release date unknown: cannot estimate when it "
                                        "reaches the internal repo."))
                wait_notes.append(f"{t_pub} public only")
    for s in status_lines:
        say(s)
    if internal is None:
        say(dim("(Internal registry could not be queried; check your login/VPN/--maven-repo.)"))
    if not targets:
        if internal is None and public is None:
            result(yellow("could not check the registries.") + " Check your VPN/login and run it again.")
            row.update(status="not checked (registry unreachable)", action="none yet")
        elif public_only:
            result(yellow("blocked: waiting for the internal mirror to sync."))
            say("Note the expected date in the MR and run the script again after it. "
                "If it is overdue, ask the repository owners.")
            row.update(status="waiting for internal mirror" + (f" ({'; '.join(wait_notes)})" if wait_notes else ""),
                       action="none yet")
        else:
            result(red("no fixed version available.") + " Open a ticket and dismiss/accept with the reason.")
            row.update(status="no fix available", action="ticket")
        return
    result("fix version(s) to use: " + ", ".join(sorted(set(targets.values()), key=vkey)))
    if wait_notes:
        row["wait"] = "; ".join(wait_notes)
    row["to"] = ", ".join(sorted(set(targets.values()), key=vkey))
    next_step("see the recommended fix (nothing changes without your 'y').")

    # ---- STEP 4: fix
    step(4, 5, "Fix: apply the cleanest option",
         "upgrade the source first; force the version only when the source has no fix yet.")
    action = eco.fix(f, copies, targets)
    if not action:
        result(yellow("no change applied."))
        row.update(action="none (skipped)", status="open")
        return
    row["action"] = action
    next_step("trace again to prove the vulnerable version is gone.")

    # ---- STEP 5: verify
    step(5, 5, "Verify: trace again",
         "the lockfile/graph is the truth; the scanner reads the same thing.")
    after = eco.trace(pkg)
    print_copies(after, f["fixes"])
    still = [c for c in after if is_vulnerable(c.version, f["fixes"])]
    if still:
        result(red(f"{len(still)} vulnerable copy(ies) remain.") + " Check the paths above.")
        row["status"] = "partially fixed"
    else:
        result(green("fixed: no vulnerable copy left."))
        row["status"] = "fixed"


def write_report(path, report, eco):
    lines = ["## Dependency vulnerability fixes", "",
             "| CVE | Package | What it is | Needed by | From | To | Action | Status |",
             "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for r in report:
        what = (r.get("what") or "-").replace("|", "/")
        status = r["status"] or "-"
        if r.get("wait"):
            status += f" (also waiting: {r['wait']})"
        lines.append(f"| {r['cve']} | `{r['package']}` | {what} | {r.get('needed_by') or '-'} | "
                     f"{r['from'] or '-'} | {r['to'] or '-'} | {r['action'] or '-'} | {status} |")
    lines += ["", f"Verified with: `{eco.verify_hint()}`", ""]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def main():
    global USE_COLOR, PAUSE
    ap = argparse.ArgumentParser(description="Guided fixer for vulnerable dependencies.")
    ap.add_argument("csv", nargs="?", default="vulns.csv",
                    help="findings file (default: vulns.csv; created and filled in for you if missing or empty)")
    ap.add_argument("--add", action="store_true", help="add more findings to the file before running")
    ap.add_argument("--project", default=".", help="project folder (default: current folder)")
    ap.add_argument("--ecosystem", choices=["auto", "npm", "gradle", "maven", "go"], default="auto")
    ap.add_argument("--maven-repo", help="internal Maven repo URL (Gradle/Maven); or VULNFIX_MAVEN_REPO")
    ap.add_argument("--gradle-module", help="Gradle subproject, e.g. app (runs :app:dependencyInsight)")
    ap.add_argument("--report", default="vulnfix-report.md", help="report file for the MR")
    ap.add_argument("--sync-days", type=int, default=SYNC_DAYS,
                    help=f"days a public release takes to reach the internal repo (default {SYNC_DAYS})")
    ap.add_argument("--no-pause", action="store_true", help="don't stop between steps")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--no-describe", action="store_true", help="skip the Explain step (no registry lookups)")
    args = ap.parse_args()

    USE_COLOR = not args.no_color and sys.stdout.isatty() and not os.environ.get("NO_COLOR")
    PAUSE = not args.no_pause
    if os.name == "nt":
        os.system("")  # enables ANSI colours in Windows terminals

    root = os.path.abspath(args.project)
    eco = detect(root, args)
    if not eco:
        print(red(f"No package.json, build.gradle(.kts), pom.xml or go.mod found in {root}."))
        sys.exit(2)
    csv_path = os.path.abspath(args.csv)
    if not os.path.exists(csv_path):
        save_findings(csv_path, [])
        print(dim(f"Created an empty findings file: {csv_path}"))
    findings = load_findings(csv_path)
    for f in findings:
        f["package"] = normalize_package(eco.name, f["package"])
    if not findings or args.add:
        if findings:
            print(dim(f"{len(findings)} finding(s) already in {csv_path}."))
        new = prompt_findings(eco.name, start=len(findings) + 1)
        if new:
            findings += new
            save_findings(csv_path, findings)
            print()
            say(green(f"Saved {len(findings)} finding(s) to {csv_path}."))
            say(dim("Next time just run the same command; use --add to add more."))
    if not findings:
        print(red(f"No findings to work on. Run it again and enter at least one, or fill in {csv_path}."))
        sys.exit(2)

    banner(f"vulnfix  |  {eco.name} project at {root}  |  {len(findings)} finding(s)")
    say("For each finding: 1 Trace -> 2 Explain -> 3 Check availability -> 4 Fix -> 5 Verify")
    say("Nothing is changed without your confirmation.")

    report = []
    try:
        for i, f in enumerate(findings, 1):
            try:
                handle(eco, f, i, len(findings), report)
            except Skip:
                say(yellow("Skipped."))
                if report and report[-1]["package"] == f["package"] and not report[-1]["status"]:
                    report[-1]["status"] = "skipped"
    except (Quit, KeyboardInterrupt):
        print()
        say(yellow("Stopped. Writing the report for what was done so far."))

    banner("Summary")
    for r in report:
        colour = green if r["status"] == "fixed" or r["status"] == "already fixed" else yellow
        say(f"{r['cve']:<18} {r['package']:<45} {colour(r['status'] or '-')}")
    report_path = os.path.join(root, args.report)
    write_report(report_path, report, eco)
    say("")
    say(f"Report for the MR: {bold(report_path)}")
    say(f"Now build and test: {bold(eco.verify_hint())}")
    say("Then commit the fix on its own and paste the report into the MR description.")


if __name__ == "__main__":
    main()
