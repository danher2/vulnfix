# vulnfix

A guided fixer for vulnerable dependencies in **npm**, **Gradle**, **Maven** and **Go** projects.

For every finding in a CSV, `vulnfix.py` walks you through five steps, explaining each one before running it:

1. **Trace**: where the package comes from (direct or transitive, runtime or dev/test)
2. **Explain**: what the package does and which chain pulls it in
3. **Check**: whether the fixed version is in your internal repository or only public, and if only public, **the date it should reach the internal repo**
4. **Fix**: applies the cleanest fix, but only after you confirm
5. **Verify**: traces again to confirm only fixed versions remain

At the end it writes `vulnfix-report.md`, which you can paste into the merge request.

See [the runbook](./Fixing%20vulnerable%20dependencies%20runbook.pdf) for the full process behind it.

## Requirements

- Python 3.8+ (standard library only)
- The tooling for the project you analyze: `npm`, `gradle` (or the project's `gradlew`), `mvn` (or the project's `mvnw`) or `go`
- For the internal-repo check: your usual VPN and registry login

## Where to put the script

The script can live **anywhere**. It does not need to be inside the project you analyze. What matters is the folder you point it at: the one that contains `package.json`, `build.gradle(.kts)`, `pom.xml` or `go.mod`.

Keep it in its own folder so it never shows up in your project's git changes:

```
C:\tools\vulnfix\
    vulnfix.py
    vulns.csv              <- your copy of vulns.example.csv
    runbook.pdf

C:\code\my-app\            <- the project you want to analyze
    package.json   (or build.gradle / pom.xml / go.mod)
```

If you do copy `vulnfix.py` into the project instead, it still works. Just don't commit it.

## How to run it

**1. Check the tools** (one time):

```powershell
python --version     # 3.8 or later
npm --version        # or: gradle --version / mvn --version / go version
```

**2. Fill in the CSV.** Copy `vulns.example.csv` to `vulns.csv` and add one line per finding from the MR's security widget:

```
package,fixed_version,cve,severity
cross-spawn,6.0.7;7.0.5,CVE-2024-21538,critical
```

- npm: the package name
- Gradle/Maven: `group:artifact`, e.g. `com.fasterxml.jackson.core:jackson-databind`
- Go: the module path, or `stdlib` for Go standard-library findings
- Several fixed versions (one per major line) are separated with `;`
- Lines starting with `#` are ignored

**3. Run it**, either way:

```powershell
# A: from the project folder
cd C:\code\my-app
python C:\tools\vulnfix\vulnfix.py C:\tools\vulnfix\vulns.csv

# B: from the tool folder, pointing at the project
cd C:\tools\vulnfix
python vulnfix.py vulns.csv --project C:\code\my-app
```

**4. Follow the prompts.** At each pause press **Enter** to continue, **s** to skip the finding or **q** to stop. Nothing in your project changes until you answer **y**. Vulnerable copies are marked `[X]`, fixed ones `[OK]`.

**5. Afterwards:**

- The report is written **inside the project**: `C:\code\my-app\vulnfix-report.md`. Paste it into the MR description, then delete it (don't commit it).
- Run the build and test command the script prints at the end.
- Commit only the dependency changes (`package.json` + `package-lock.json`, `build.gradle`, `pom.xml`, or `go.mod` + `go.sum`), in their own commit.

## When the fix is public but not yet internal

A new version on the public registry takes **7 days** to reach the internal repository. When the fixed version exists publicly but not internally, the script looks up the date it was published publicly and tells you when to expect it internally:

```
[WAIT] 6.0.6 -> 6.0.7 exists publicly but NOT in your internal repo
       Published publicly on 2026-11-28 (5 days ago).
       Expected in the internal repo in about 2 days, on 2026-12-05 (7-day sync period).
```

- If the 7 days have passed and it is still missing, it says how many days it is **overdue**: ask the repository owners.
- If only a major upgrade is available internally, it also shows the same-major fix that is still syncing, so you can decide whether to wait for it instead.
- The expected date goes into `vulnfix-report.md`, e.g. `waiting for internal mirror (6.0.7 expected internally 2026-12-05)`.
- Change the period with `--sync-days N` if your repository's rule changes.

Where the public date comes from:

| Ecosystem | Source |
| --- | --- |
| npm | `npm view <pkg> time` on registry.npmjs.org |
| Gradle/Maven | `Last-Modified` of the version's `.pom` on Maven Central |
| Go | `Time` from proxy.golang.org (`/@v/<version>.info`); this is the version's tag/commit time, which is normally the same day |

## How it finds the internal repository

**npm and Go use your existing setup.** The internal check runs the normal tool, so it uses the registry you already build with:

| | Internal check | Public check |
| --- | --- | --- |
| npm | `npm view <pkg> versions`, using your `.npmrc` (project, then user), including `@scope:registry` entries | the same, with `--registry https://registry.npmjs.org` |
| Go | `go list -m -versions <module>`, using your `GOPROXY` | the same, with `GOPROXY=https://proxy.golang.org` |

For Go, if `GOPROXY` is not set, Go's default *is* the public proxy, and the script warns you that the "internal" check is really public. Fix it with `go env -w GOPROXY=<your internal proxy>`.

**Gradle and Maven: the script looks for the URL** and reads `maven-metadata.xml` from it. It uses the first one it finds:

1. `--maven-repo <url>`
2. the `VULNFIX_MAVEN_REPO` environment variable
3. *Gradle projects:* `~/.gradle/init.gradle(.kts)` and `~/.gradle/init.d/*`, then repository-looking entries in `gradle.properties` (project, then `~/.gradle`; keys containing `repo`, `maven`, `artifactory`, `nexus` or `mirror`), then `settings.gradle(.kts)` / `build.gradle(.kts)`, then `~/.m2/settings.xml`
4. *Maven projects:* `~/.m2/settings.xml` `<mirror>` and `<repository>` URLs, then `pom.xml` `<repositories>` / `<pluginRepositories>`. The project's own `<url>`, `<scm>` and `<distributionManagement>` are never used.

Public repositories (Maven Central, the Gradle plugin portal, Google, JitPack, Sonatype, Spring) are skipped.

At startup it prints which URL it chose and where it found it. If it found more than one possible internal repo, it lists them all so you can see whether it chose correctly. **Always check that line.** The most reliable option is to set the URL once:

```powershell
setx VULNFIX_MAVEN_REPO "https://your-artifactory/artifactory/maven-remote"
```

If the internal repo needs a login, set `VULNFIX_REPO_USER` and `VULNFIX_REPO_TOKEN` (token alone = bearer token). These credentials are sent **only** to the internal repo, never to Maven Central. Credentials written into a URL (`https://user:pass@host`) are masked in the output.

## Options

| Option | Use it when |
| --- | --- |
| `--project <folder>` | you run it from outside the project |
| `--gradle-module app` | the vulnerable dependency is in a Gradle subproject |
| `--maven-repo <url>` | the internal repo URL isn't detected, or the wrong one is |
| `VULNFIX_REPO_USER` + `VULNFIX_REPO_TOKEN` | the internal Maven repo needs a login |
| `--sync-days N` | the public-to-internal sync period isn't 7 days |
| `--no-pause` | you want the whole run without stopping |
| `--no-describe` | you want to skip the Explain step's registry lookups |
| `--report <file>` | you want the report under another name |

## Notes

- For Maven the script writes a temporary tree to `target\vulnfix-tree.txt` in the project (`target` is normally git-ignored).
- If a corporate certificate blocks HTTPS checks, point `SSL_CERT_FILE` at your company's CA bundle.
