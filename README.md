# vulnfix

A guided fixer for vulnerable dependencies in **npm**, **Gradle**, **Maven** and **Go** projects.

For every finding in a CSV, `vulnfix.py` walks you through five steps, explaining each one before running it:

1. **Trace**: where the package comes from (direct or transitive, runtime or dev/test)
2. **Explain**: what the package does and which chain pulls it in
3. **Check**: whether the fixed version is in your internal repository or only on the public one
4. **Fix**: applies the cleanest fix, but only after you confirm
5. **Verify**: traces again to confirm only fixed versions remain

At the end it writes `vulnfix-report.md`, which you can paste into the merge request.

## Requirements

Python 3.8+ (standard library only), plus the tooling for your project's ecosystem (`npm`, `gradle`/`gradlew`, `mvn`/`mvnw` or `go`).

## Usage

```sh
cp vulns.example.csv vulns.csv      # add one line per finding
python vulnfix.py vulns.csv         # run from the project folder
python vulnfix.py vulns.csv --project ../app
python vulnfix.py vulns.csv --no-pause
```

CSV columns: `package,fixed_version,cve,severity`. Use `group:artifact` for Gradle/Maven, the module path for Go and `stdlib` for Go standard-library findings. Separate several fixed versions (one per major line) with `;`.

| Option | Use it when |
| --- | --- |
| `--project <folder>` | you run it from outside the project |
| `--gradle-module app` | the dependency is in a Gradle subproject |
| `--maven-repo <url>` | the internal repo URL isn't detected from build files or `~/.m2/settings.xml` |
| `VULNFIX_REPO_USER` + `VULNFIX_REPO_TOKEN` | the internal Maven repo needs a login (token only = bearer) |
| `--no-pause` | you want the whole run without stopping |
| `--no-describe` | you want to skip the Explain step's registry lookups |

See [the runbook](./Fixing%20vulnerable%20dependencies%20runbook.pdf) for the full process.
