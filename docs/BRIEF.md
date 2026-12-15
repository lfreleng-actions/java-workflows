<!--
SPDX-License-Identifier: Apache-2.0
SPDX-FileCopyrightText: 2026 The Linux Foundation
-->

<!-- markdownlint-disable MD013 -->

# Design Brief: Java Workflows

This document records the design decisions behind `java-workflows`: the
reusable GitHub Actions workflows that build, test, scan and release JVM
projects in the `lfreleng-actions` organisation. It is the
language-specific instantiation of `workflows-template` for Java, and it
targets both Maven and Gradle projects.

The immediate driver is the ONAP `cps` migration off Jenkins + global-jjb
(Java 21, Maven 3.9 multi-module, plus some Gradle) onto GitHub Actions
reusable workflows. The patterns generalise to every LF Java project.

## Goal

Give Java projects a drop-in set of reusable workflows that reproduce the
Jenkins/global-jjb verify, merge and release lanes on GitHub Actions,
while inheriting the template's security posture (harden-runner block
mode, pinned SHAs, SBOM/Grype chain) and dual Gerrit/GitHub trigger model
by default.

## Maven and Gradle: one repository, two lanes

GitHub resolves reusable workflows only from the flat `.github/workflows/`
directory; subdirectories are not permitted for callable workflows. The
Maven and Gradle families are therefore delineated by **filename prefix**,
not by folder:

| File                     | Family | Lane          |
| ------------------------ | ------ | ------------- |
| `maven-build-test.yaml`  | Maven  | Verify (PR)   |
| `gradle-build-test.yaml` | Gradle | Verify (PR)   |
| `maven-merge.yaml`       | Maven  | Merge (push)  |

The repository ships the verify lane and the Maven merge lane. The
release lane, and a Gradle merge lane, will follow the same prefix
convention when added (`maven-stage.yaml`,
`maven-build-test-release.yaml`, and their Gradle counterparts); see
[Merge lane](#merge-lane) and [Release lane](#release-lane-planned).

Only `examples/` and `docs/` use real subfolders (`examples/maven/…`,
`examples/gradle/…`). Gradle is a first-class parallel track, not an
afterthought: there are fewer Gradle projects than Maven ones, but the
same verify/merge/release shape applies, so the Gradle workflows mirror
their Maven counterparts step-for-step and differ only in the toolchain
actions and their inputs.

## Verify lane (wired)

Both `maven-build-test.yaml` and `gradle-build-test.yaml` are fully
wired. The job graph is:

```text
gerrit-validate ─┬─ repository-metadata ─┐
                 └─ build ───────────────┴─ grype
```

One job owns the built tree: every step that reads it runs inside
`build`, so nothing is checked out, resolved or built twice. Only
`grype`, which reads nothing but the SBOM document, runs downstream,
with the dependency-change verdict from `repository-metadata`. That
job runs nothing from the project and is informational, except that
under change-scoped gating with the SBOM on it detects dependency
changes and publishes `dependencies_changed` as a job output; `grype`
reads it only when the job succeeded, so a failed or skipped metadata
job leaves the verdict empty and the scan gates. Detection watches
every preset of the detector, or, when `grype_dependency_ecosystems`
narrows them, the lane's own preset (`maven` or `gradle`) and the ones
the input names. The lane's preset covers `.mvn/jvm.config` or every
`*.gradle` and `*.gradle.kts` script, so the lanes add no patterns of
their own beside any `grype_dependency_patterns` the caller passes.

`build` job (Maven):

1. `build-metadata-action` (id `metadata`) — detects the project's Java
   version and version/release metadata; writes to the step summary.
2. `maven-build-action` (id `build`) — runs `setup-java` + `setup-maven`
   itself, then the configured Maven phases (default `clean install`).
   The Java version resolves as
   `inputs.java_version || metadata.java_version || '21'` so an explicit
   caller value wins, project detection is next, and 21 is the floor.
   `mvn_opts`, `mvn_pom_file` and `env_vars` pass through to the
   action's `mvn-opts`, `mvn-pom-file` and `env-vars`. A composite
   action applies a default only when an input is absent, never when it
   arrives empty, so each empty value falls back to the action's own
   default: the workflow restates the action's `mvn-opts` default (the
   `/tmp/r` local repository and quiet transfer logging), `pom.xml`,
   and `{}`. A non-empty `mvn_opts` replaces that default rather than
   adding to it, as it does on the action. `env_vars` takes a JSON
   object of named variables and replaces the legacy `toJSON(vars)`
   pattern, which exported every repository variable into the build.
   `build-metadata-action` reads the `pom.xml` in the directory it is
   given, so the build points it at the selected POM's directory. It
   cannot read a POM under another name and would report on whichever
   `pom.xml` sits beside it, so such a POM requires `java_version`, and
   the build fails early without one.
   A step straight after the build fails the job unless the JVM the
   build tool runs on, `JAVA_HOME`'s or else the `java` on `PATH`,
   reports the requested feature release as `java.specification.version`
   (`1.8` counting as 8). `actions/setup-java` can end without
   installing the JDK and still succeed, and the build then runs on
   the runner image's JDK. A `java_version` naming no single feature
   release, such as a range like `17 - 21`, from which `setup-java`
   installs the highest release, warns and skips the comparison. The
   steps below keep their own conditions.
3. A "Collect JUnit reports" step (id `reports`, `if: always()`) finds
   `*/target/*-reports/*.xml`, copies them under `junit-reports/`, and
   sets `found`.
4. When reports exist, they upload as the `maven-junit-reports` artefact
   and `junit-test-report-action` renders them into the job summary.
5. When `upload_build_artifacts` is set, a "Collect build artefacts"
   step stages the packaged output and uploads it.
6. `sbom-action` generates the SBOM and uploads it as `sbom-files-maven`;
   under `sbom_source: build` it merges the module BOMs the build wrote
   instead (see below).
7. `cbom-action` generates the CBOM and uploads it as `cbom-files-maven`.

Steps 3 onwards run whatever the build's outcome (`!cancelled()` or
`always()`), so a failed build still reports its tests and produces its
SBOM and CBOM; the `sbom_source: build` merge alone needs a successful
build. Each folded step keeps its own timeout input
(`tests_timeout_minutes`, `sbom_timeout_minutes`,
`cbom_timeout_minutes`) as a step-level `timeout-minutes`, all within
`build_timeout_minutes`, which bounds the whole job.

Build artefact publication is **opt-in**. The packaged output is large
and most verify lanes never read it back, so uploading it unconditionally
would charge storage to every consumer in order to serve a minority. The
cases that want it are real, though — publish and stage lanes, container
builds, CSIT, and a human pulling a jar out of a failed run — so the
workflow makes it a switch rather than omitting it.

Two shapes can come out of a Maven build, and they are not
interchangeable. A `deploy` phase writes a repository layout to `m2repo`
(`groupId/artifactId/version/...`), which is what Nexus staging and
`nexus-publish-action` consume; any other phase leaves packaged output
scattered through the reactor's `target/` directories. The collect step
prefers the former when it exists and records which it took in the
artefact name (`maven-build-artifacts-m2repo` or
`maven-build-artifacts-reactor`), so a consumer knows what it has
without inspecting the contents. Note the lane's default `mvn_phases` is
`clean install`, which produces the reactor shape; `m2repo` appears only
when a caller asks for `deploy`.

Gradle has no `m2repo` equivalent in a plain build, so its lane collects
one shape — each module's `build/libs` output — and names the artefact
`gradle-build-artifacts`, which the reactor shape describes too.

Both lanes publish the artefact as workflow outputs
(`build_artifact_name`, `build_artifact_shape`, `build_artifact_count`),
so a caller chaining a container build can download it without
re-deriving a name that depends on the run; the README documents the
layout each shape guarantees. The outputs come from the upload step's
own outcome, so a name is never published for an artefact that did not
upload. The reactor shape keeps each file at its path below
`path_prefix`, which the collect step guarantees by searching from
inside `path_prefix` rather than stripping it from each path: stripping
`${PATH_PREFIX}/` missed a prefix written with a trailing slash and left
the whole prefix in every path.

A global `settings.xml` (which commonly carries Nexus server credentials)
is never accepted as a plain input: the workflow declares a
`maven_global_settings` `workflow_call` secret and forwards it to
`maven-build-action`'s `global-settings`, keeping the value masked in logs
and the run UI. Callers typically synthesise it with
`maven-xml-settings-action` and omit the secret entirely when no global
settings are needed.

The test summary runs `junit-test-report-action` against
`junit-reports/**/*.xml` with
`fail-on-failure: ${{ !inputs.test_permit_fail }}`. The action writes a
results table to the job summary; it does not create a check-run. Its
own artefact upload is disabled (`artifact-upload: 'false'`) because the
build job already publishes the XML as `maven-junit-reports`. It runs
after a failed build step too: Maven and Gradle run the tests inside
the build, so a test failure fails the build step, and gating the
report on build success would hide exactly the failures the report
exists to show.

Because tests run in the build, `test_permit_fail` cannot soft-fail by
itself. The Maven workflow therefore adds
`-Dmaven.test.failure.ignore=true` so the build completes and the report
gate decides the verdict. Gradle has no equivalent CLI flag, so there
the input governs only the report gate; a project must set
`test.ignoreFailures` to tolerate failures at build level. The input
descriptions state this per toolchain.

The Gradle build job is identical in shape: `gradle-build-action` with
`java-version` / `gradle-version` / `build-arguments` (default `build`),
report discovery on `*/build/test-results/*/*.xml`, the same JDK check
after the build, reading the JVM Gradle runs on rather than a toolchain
the project selects, and the `gradle-junit-reports` artefact. `gradle-build-action` uploads test
reports itself by default, so the workflow sets `artifact-upload: false`
and manages the artefact under a stable name.

The SBOM steps generate a real CycloneDX document with `sbom-action`
and upload it for `grype`, which honours `grype_fail_on`,
`grype_permit_fail` and the `NO_BLOCK_AUDIT_FAIL` repository variable
(carried verbatim from the template). With the action's defaults it
writes `sbom-cyclonedx.json` and `sbom-cyclonedx.xml` at the workspace
root — the JSON document is the Grype job's scan contract — and reports
the component count to the job summary. The build job exposes
`sbom_uploaded`, and `grype` runs only when it is `true`.

The Maven lanes take `sbom_source`. Under `generate`, the default,
`sbom-action` resolves the graph as below, and retries a reactor whose
root sets `maven.deploy.skip` with `-Dcyclonedx.skipNotDeployed=false`.
Under `build`, `sbom-action`'s `merge` mode replaces it, merging the
`target/bom.json` each module's `cyclonedx-maven-plugin` `makeBom` wrote
during the build into one document under a `reactor:` root; the build
passes `-Dcyclonedx.skipNotDeployed=false`, so a module that skips
deploy writes one too. It runs no Maven, JDK or network request, so the
SBOM's environment-name checks and the global settings stay with
`generate`. The merge reads its modules from the reactor POM the build
ran and fails when a module that reactor requires wrote no BOM, so a
partial reactor never passes as a complete SBOM. The POM guard runs
under both, but under `build` passes any POM, since the merge reads the
one the build ran. It writes `sbom-cyclonedx.json` alone, which the
upload takes on its own, and the Grype job reads it unchanged; the
lanes publish `grype-scan-action`'s `provenance-source` as
`grype_provenance_source`, so a caller can see the scan read the
merged graph. The README lists what the merge skips and fails on.

Both lanes use `sbom-action`'s `cyclonedx` backend, because a Java
build file is an input to dependency resolution rather than a product
of it. Static analysis of `pom.xml` sees only the dependencies written
there, misses every transitive one, and reports versions managed by a
parent or an imported BOM as `UNKNOWN`, which Grype cannot match
(issue #47). Gradle fares worse: static analysis reads only a
`gradle.lockfile`, and dependency locking is opt-in, so most projects
yield nothing at all (issue #48). The backend drives each build tool's
own resolver instead: `cyclonedx-maven-plugin`'s `makeAggregateBom` for
Maven, and for Gradle an init script that applies
`cyclonedx-gradle-plugin` and runs `cyclonedxBom` on the root project,
covering every subproject without editing the consumer's build files.
Neither compiles, so the SBOM still generates when the build fails on a
test, and fails only when resolution fails, where there is no graph to
describe. Both read the dependencies the build has just resolved:
the Maven lane passes `-Dmaven.repo.local=/tmp/r`, the local repository
`maven-build-action`'s default `mvn-opts` populate, and the Gradle lane
shares the build's Gradle user home. Test-scoped dependencies (Gradle test configurations) stay
out: the SBOM describes the shipped artefact. Each lane names its build
tool through `dependency_manager` rather than leaving the action to
infer it.

`cyclonedx-gradle-plugin` needs Gradle 8.4 or newer, rising with the
JDK (8.5 on the default Java 21). Below that floor the backend skips
and writes no document. The SBOM runs the same Gradle the build does.
By default that is the project's wrapper, whose version
`build-metadata-action` reports. When a caller pins `gradle_version`,
the build runs a provisioned Gradle instead, already on `PATH`. Since
`sbom-action` prefers an executable `gradlew`, the lane clears the
wrapper's execute bit for the SBOM step and restores it on `always()`,
leaving the file itself untouched. Either way the lane passes that
version to the floor check, which then settles before anything
downloads. A skip raises a warning and a job summary line, uploads
nothing and skips Grype, rather than failing the upload on a missing
file and misattributing an old Gradle to a broken SBOM step.

The `cyclonedx` backend runs the build tool over the checkout. Maven
loads project extensions, and evaluating a Gradle build runs its build
scripts, so the checkout is executable input. The action's
`untrusted_checkout: auto` would skip on a fork pull request, losing the
SBOM, and cannot recognise a Gerrit change at all. The workflows set
`untrusted_checkout: 'false'` instead: the build step has already run
the same build over the same checkout with the same read-only token and
settings, so the SBOM step exposes nothing the build does not.

The SBOM resolves the graph the build resolves. It uses the same
Java version and, in the Maven lane, the `mvn_version` the build step
left on `PATH` (`sbom-action` runs whichever `mvn` it finds there). It
passes the same `mvn_profiles`, `mvn_opts`, `mvn_params` and
`maven_global_settings`, since each can add modules, repositories or
dependency versions. `mvn_opts` belongs in that list because
`maven-build-action` places `mvn-opts` on the `mvn` command line, not in
`MAVEN_OPTS`, where a `-D` or `-P` selects dependencies as surely as one
in `mvn_params`. A non-empty `mvn_opts` is forwarded verbatim, so any
`maven.repo.local` it sets applies to both steps. An empty one gives the
build the action's default, which places the local repository at
`/tmp/r`, so the SBOM step passes `-Dmaven.repo.local=/tmp/r` in its
place and reuses what the build downloaded rather than fetching the
graph again into `~/.m2`.

`env_vars` reaches resolution as well: a profile can activate on an
`env.*` property, a POM can read one into a dependency version, and
`MAVEN_OPTS` carries system properties into Maven (a `projectType` set
there retypes the SBOM's root component). The build step exports it
with `vars-to-env-action`, which writes `GITHUB_ENV`, so the SBOM step
later in the same job inherits the same values without exporting them
again. A name that either Maven step sets itself would still differ
between the two, because a step's own `env:` wins over `GITHUB_ENV`:
`sbom-action`'s generate step forces `MAVEN_ARGS` empty, and both steps
set their own inputs as variables. When `sbom_enabled` is set under
`sbom_source: generate`, the build job fails before checkout on any of
those names, on a name that is not an ASCII identifier, and on a value
that is not a JSON object. The ASCII rule closes a bypass: the action
upper-cases with full Unicode case mapping, which maps some non-ASCII
letters onto ASCII ones (`maven_arg` followed by U+017F exports as
`MAVEN_ARGS`), while the guard's `ascii_upcase` leaves them. The name
lists were checked against `sbom-action` v0.9.0 and the pinned
`maven-build-action` release and move with their pins.

`sbom-action` resolves `path_prefix/pom.xml` and rejects `-f`/`--file`
in `maven_args`, because an alternate POM would escape the directory it
validated, so `mvn_pom_file` cannot reach it. When `mvn_pom_file` names
any POM other than `pom.xml` and `sbom_enabled` is set under `generate`,
the build job fails before checkout rather than describe a different
project from the one built under the same name; the caller sets
`path_prefix` to the POM's directory instead, or `sbom_enabled: false`.
Under `build` it passes any POM but one holding a line break. Once the
checkout is there, a second step resolves the merge's reactor POM on
disk, following symlinks and `..` as Maven does, and hands it on
relative to the workspace, since the merge refuses an absolute path; a
POM that is missing or resolves outside the workspace fails before the
build. A warning would still upload the wrong document for Grype
to pass. The SBOM steps run on `!cancelled()`, so they require both
guards to have succeeded by name rather than relying on the implicit
`success()` gate. The Gradle lane fails closed the same way on the
project-selection options in `build_arguments`, which forwards the
property options (`-P`/`-D` and their long forms) and leaves out tasks
and other flags. `maven-build-action` removes its own settings file when
it finishes, so the secret is written again to a private file under
`RUNNER_TEMP`, only when set, and removed on `always()`. One difference
remains: `maven-build-action` expands workspace variables such as
`${GITHUB_WORKSPACE}` in `mvn_opts` and `mvn_params`, and the SBOM path
passes them to Maven unexpanded.

Both Maven workflows accept an empty-by-default `mvn_cache_namespace`
input. A caller must confirm every artifact in the complete resolved
dependency and plugin graph is public; any private dependency or
plugin prohibits opt-in. Fork pull requests may read base-branch
caches, so a namespace partitions and invalidates entries but does not
authorize access or prove artifact provenance. Caching is limited to
the action's default `/tmp/r` repository. Non-empty Maven
arguments, environment/settings, inherited startup overrides, custom `.mvn` files, unsupported events and
unfingerprintable reactors safely fall back to the unchanged online
build. A dedicated runner-temp staging tree is filtered before import
and freshly filtered before save: only remotely tracked release JARs,
POMs and their checksums survive, excluding SNAPSHOTs, local installs,
metadata, failed-download markers and other files. Cache keys include
the namespace, checkout/project, runner, Maven and Java versions, and
the reactor POM fingerprint; fallback keys omit only that fingerprint.
Cold caches and new dependencies still need Maven Central, and
SBOM-only downloads after save are outside this first implementation.

The CBOM steps scan the same built tree, so `cbom-action` resolves
symbols against compiled classes rather than bare source. They cannot
fail the run: `fail_on_error` is pinned `false` and both steps set
`continue-on-error`. That cannot absorb the job timeout, so a budget
step clamps the scan's timeout to what remains of
`build_timeout_minutes` (from a timestamp taken after harden-runner),
less five minutes for the phases outside that window, and skips the
scan with a warning when nothing remains. When `cbom_enabled` is set,
the build job's harden-runner also allows `ghcr.io:443` and
`pkg-containers.githubusercontent.com:443` for the scanner image, so a
narrower `harden_runner_allowlist` does not cost the CBOM.

## No dedicated java-audit-action or java-test-action

Two lanes present in the generic template do not appear as standalone
Java jobs, by deliberate decision:

- **No `audit` job.** For the JVM, dependency-risk auditing is the
  SBOM + Grype chain (already present) plus the separate Sonatype CLM
  lane; there is no separate "audit" step to run. The template's generic
  `audit` job and its `audit_permit_fail` input were removed from the
  Java verify workflows.
- **No dedicated test action.** Maven (`surefire`/`failsafe`) and Gradle
  (`test`) run the tests as part of the build lifecycle. The workflow's
  job is to *surface* results, which `junit-test-report-action` does by
  rendering the JUnit XML the build already produced. A separate
  test-runner action would duplicate the build tool's own contract.

## Merge lane

`maven-merge.yaml` publishes Maven SNAPSHOTs when a change merges. It
replaces the OpenDaylight `compose-maven-merge.yaml` from
`lfit/releng-reusable-workflows`, keeping the behaviour worth keeping
and none of its code.

### Decisions

<!-- markdownlint-disable MD013 -->

| ID  | Question                     | Decision                                                                                 |
| --- | ---------------------------- | ---------------------------------------------------------------------------------------- |
| D-1 | Publish credential           | `credential-load-action`, as the node and docker lanes use; optional GitHub environment  |
| D-2 | What the lane builds         | The branch head when the run starts, as the legacy lane and global-jjb do                |
| D-3 | SBOM, Grype and provenance   | SBOM and Grype for information only; signing and attestation on full releases alone      |
| D-4 | Reactor coordinates          | Maven's own `help:active-profiles`, inside `maven-snapshot-metadata-action`              |
| D-5 | Artifactory                  | Kept for later; no project needs it, so neither lane ships it initially                  |

<!-- markdownlint-enable MD013 -->

### Job graph

```text
validate ─┬─ repository-metadata (informational)
          └─ build ─┬─ publish
                    └─ grype (informational)
```

The shape is build once, publish from the artefact, as the node and
docker merge lanes do: the job that runs the project's code never holds
the write credential, and the job that holds it never runs the code.
`validate` checks the Nexus inputs before anything builds, and derives
the Nexus endpoint and username the later jobs share, and the branch
their checkouts build: `gerrit_branch`, else `ref`, else the triggering
branch. A run whose trigger is not a branch, a tag push or a dispatch
on a tag say, fails there unless `ref` or `gerrit_branch` names one.
The lane builds a branch head, never a change, so it has no Gerrit
change to check.
The SBOM runs at the end of `build`, as in the verify lane, and `grype`
reads it. `repository-metadata` and `grype` both run with
`continue-on-error`, so neither can fail a run whose publish succeeded,
nor turn it into a negative Gerrit vote.

The repository-metadata, build, publish and grype jobs run under
harden-runner, as the verify lane's jobs do. `validate` does without,
like the verify lane's `gerrit-validate`: its shell checks make no
network call, with no checkout, token or credential, and its one
action, `grype-scan-action` in validate-only mode, GitHub fetches with
the workflow; that it makes no network request of its own is the
action's contract, tested in its own repository. The build
and publish jobs each add the `nexus_server` host and port to the
central allow-list: `fetch` reads metadata from it in the build job,
and the publish job writes to it.

### Build job

1. Two guards. The POM guard is the verify lane's, copied verbatim:
   the build must use the POM `sbom-action` resolves. The environment
   guard extends the verify lane's, so `env_vars` must not set a name
   any Maven run here sets itself. The metadata fetch inherits the
   job's environment while the deploy step sets its own names, and a
   profile activated on one would give the two different reactors, so
   the deploy step's names, `MAVEN_ARGS`, and the `SNAPSHOT_METADATA_*`
   variables `maven-snapshot-metadata-action` removes from the fetch
   are refused whether or not the SBOM runs. `sbom-action`'s own names
   are refused when it resolves the graph, under `sbom_source:
   generate`. `tests/test_wiring.py` fails when the POM
   guard drifts from the verify lane's, and tests the environment
   guard on its own, with and without the SBOM.
2. Check out the branch head (D-2) that `validate` resolved, with
   `persist-credentials: false`, and record the commit and branch built
   for the summary. The checkout names the branch, never the triggering
   commit: GitHub does not promise the order in which queued runs start,
   and a run building its triggering commit could publish an older
   commit after a newer one. Each run builds the head as it stands when
   the run starts instead, so the run that starts last publishes the
   newest head, and the head may have moved past the merge that
   triggered the run.
3. `build-metadata-action`, for the Java version, as in the verify lane.
   Under `sbom_source: build` the verify lane's reactor POM resolver,
   copied verbatim, then hands the merge the POM the deploy reads.
4. Set up the JDK and Maven explicitly, with the versions the build
   resolves (`java_version`, `mvn_version`) and the same installers and
   pins `maven-build-action` uses. `fetch` runs Maven before
   `maven-build-action` provisions its own toolchain, and relying on
   the runner's defaults could make `help:active-profiles` fail, or read
   the reactor differently from the deploy, on a self-hosted runner or
   with a pinned Maven. `maven-build-action` then installs the same
   versions, so the toolchain does not change between the two. The
   verify lane's JDK check runs straight after `setup-java`, so nothing
   is fetched or built on a JDK other than the one requested.
5. Export `env_vars` before `fetch` reads the reactor, naming each
   variable as `maven-build-action`'s own export does: a profile can
   activate on an environment variable, and `MAVEN_OPTS` reaches every
   Maven run. That export later skips every name already set here, so
   the build sees the same values.
6. Write the `maven_global_settings` secret, when set, to a private
   file under `RUNNER_TEMP` for `fetch` and the SBOM, which resolve
   through the same mirrors as the deploy; a final `always()` step
   removes it. `maven-build-action` writes and removes its own copy.
7. `maven-snapshot-metadata-action` in `fetch` mode, after a check that
   the checkout holds no `m2repo` of its own: `fetch` refuses existing
   metadata but not existing artefacts, which the deploy would carry
   into the publish. It runs
   `help:active-profiles` once over the reactor, with the deploy's
   profiles, settings, options and parameters, then seeds the
   published `maven-metadata.xml` for every module into the `m2repo`,
   so `maven-deploy-plugin` carries on from the published
   `buildNumber`. It reports the reactor's top-level `group_paths`,
   and records every module it read for `prune` to check the deploy
   against.
   `maven-build-action` expands workspace placeholders such as
   `${GITHUB_WORKSPACE}` in the options and parameters before Maven
   sees them, so a step before `fetch` expands the same ones, with a
   verbatim copy of that action's function, for `fetch` and the SBOM.
   `tests/test_wiring.py` compares the copy with the vendored script.
   `gha-pin-policy` fails when the action pin and the script's recorded
   source commit disagree.
   `fetch` runs Maven as the deploy does: from the workspace root, with
   `-f` naming `<path_prefix>/<pom>`. Maven finds `.mvn` from the POM's
   directory either way, but resolves relative paths inside
   `.mvn/maven.config` (a `-s .mvn/settings.xml`, say) against the
   directory it runs from, checked on Maven 3.9.16 and 4.0.0-rc-7. A
   `fetch` run from `path_prefix` could read a configuration the
   deploy can't.
   `maven-build-action` also passes its inputs to Maven as `MVN_*`
   environment variables that `fetch` never sees, so a profile keyed on
   one of them would change the deploy's reactor alone
   (lfreleng-actions/maven-build-action#169).
   The dependency cache restores before `fetch`, so the metadata
   resolution can reuse eligible public release downloads. After the
   deploy and the `m2repo` pack, a fresh filtered export saves those
   downloads separately; cache code never reads or writes `m2repo`.
   Any custom arguments, settings, environment or Maven startup
   configuration skips caching without changing the fetch or deploy.
8. `maven-build-action` with `mvn-phases: deploy`,
   deploying to its fixed `m2repo` and leaving the seeded metadata in
   place. It leaves out `clean`, which a `maven-clean-plugin` fileset
   could turn on the seeded metadata, and which has nothing to remove:
   the job starts from a fresh checkout, `actions/checkout` removes
   untracked build output from a reused workspace, and the job refuses
   a checkout holding an `m2repo`. The action sets the deploy repository
   after every caller argument and refuses a caller's own naming
   anywhere else, so no input can redirect the deploy. `run-jacoco`
   and `artifact-upload` are off: coverage belongs to the verify lane,
   and the workflow uploads the tree itself. `maven-build-action` runs
   `setup-java` a second time, which can change the JDK, so the JDK
   check runs again after the deploy: nothing built on another JDK is
   packed for the publish.
9. `maven-snapshot-metadata-action` in `prune` mode, removing metadata
   the deploy left unchanged, which would otherwise overwrite newer
   copies a sibling build published meanwhile. Before it removes
   anything, `prune` fails on any SNAPSHOT version or metadata that no
   module `fetch` read owns. A POM can deploy more than the reactor
   lists: `maven-deploy-plugin:deploy-file` bound to `deploy` writes a
   coordinate of its own, often inside the reactor's own group, where
   the group-path check below cannot see it. `fetch` seeded none of
   its metadata, so it would publish from `buildNumber` 1 over the
   published copy. `check_coordinates` is on by default; the lane sets
   it anyway, so a change of default cannot turn it off, and
   `tests/test_wiring.py` holds it on.
10. Check the deploy landed in the `m2repo`. A POM that sets
    `altSnapshotDeploymentRepository` or `altDeploymentRepository` in
    the deploy plugin's `<configuration>` still wins over the command
    line, and the deploy then leaves the `m2repo` holding the seeded
    metadata alone, which `prune` removes. The step fails when nothing
    but metadata and checksums remains, and when any file lies outside
    the reactor's `group_paths`. `prune` has already refused every
    SNAPSHOT coordinate `fetch` did not read, and metadata no recorded
    module owns, inside a known group or out of one. It leaves release
    versions to this step, which refuses them below. The group-path
    check catches any other stray file, and confines the publish to
    those paths.
    Not every module has to appear, since a project may set
    `maven.deploy.skip` on some. The step also fails on an artefact
    outside a `-SNAPSHOT` version directory, so a reactor mixing in a
    release version cannot push it to the snapshot repository. It
    fails, too, on any entry that is neither a regular file nor a
    directory, the `m2repo` itself included: the checks read regular
    files, so a link could carry whatever it names, a release or
    out-of-group tree, past them into the publish. It fails on any
    entry named `.git` as well: the pack skips those at any depth, and
    an artifactId may be `.git`, so that module would drop from the
    publish while its siblings landed. The check cannot see a single
    child POM redirecting its own deploy
    while siblings land: no pinned action reports which modules skip
    the deploy, so that child's SNAPSHOT would go unpublished, with
    its metadata pruned rather than kept in the step summary's counts.
11. Pack the `m2repo` with `build-artifact-action` (`pack`) as the
    `maven-merge-m2repo` artefact: a reproducible tar of the tree and
    a manifest listing every file's path, size and SHA-256. The pack
    skips only entries named `.git`, which step 10 refuses, so hidden
    files travel, since an artifactId or version can begin with a dot.
    The action takes a path relative to the workspace, so a step
    before it derives one from `maven-build-action`'s absolute
    `m2repo_path` and fails on a path outside the workspace. The job
    publishes the artefact's ID
    and the manifest's SHA-256 as `m2repo_artifact_id` and
    `m2repo_digest`, and the lane returns both to its caller. It
    keeps three days, long enough to inspect a failed run
    without carrying a whole reactor's output for the default 90. The
    publish job refuses it in any later attempt, so a failed publish is
    retried with "Re-run all jobs"; see the publish job.
12. Generate the SBOM, or under `sbom_source: build` merge the module
    BOMs the deploy's build wrote, and upload it as
    `sbom-files-maven-merge`, all with `continue-on-error`: the SBOM
    describes the SNAPSHOT and does not gate its publish.
    `continue-on-error` cannot absorb the job's own timeout, and the
    SBOM runs after the deploy, so a slow build and a hung SBOM could
    still time out the job and skip the publish. As the verify lane does
    for its CBOM, a budget step clamps the SBOM's timeout to what
    remains of `build_timeout_minutes`, measured from just after
    harden-runner, less five minutes for the steps after it, and skips
    the SBOM with a warning when nothing remains. The names carry the
    lane because a caller's run shares one artefact namespace across
    every lane it calls, and the verify lane already uploads
    `sbom-files-maven`.

`fetch` takes no credentials. OpenDaylight's `opendaylight.snapshot` and
ONAP's `snapshots` repositories both serve metadata anonymously (checked
against both servers), and passing even a read credential into this job
would expose it to the build. A project with a private snapshot
repository would need a scoped read credential added deliberately, with
that trade-off stated.

### Publish job

The job runs with `permissions: {}`: the unpack reads this
run's artefacts through the runtime token, and nothing here checks out
the repository or calls the API.

1. Refuse an `m2repo` built in an earlier attempt of the run. "Re-run
   failed jobs" reruns the publish alone and reuses the build job's
   outputs and artefact. If another run published in between, that
   older `m2repo` would put its `maven-metadata.xml` back on Nexus and
   move the SNAPSHOT back to an older `buildNumber`. The build job
   records `github.run_attempt`, and the publish fails unless its own
   matches, telling the reader to use "Re-run all jobs", which rebuilds
   the branch head and fetches the metadata afresh.
   `build-artifact-action` refuses a manifest another run wrote, but
   not one from an earlier attempt of this run, so it does not replace
   this check.
2. Unpack the `maven-merge-m2repo` artefact with
   `build-artifact-action` (`unpack`), by the build job's
   `m2repo_artifact_id` and `m2repo_digest`. A name resolves to the
   newest artefact carrying it, which the project code the build job
   runs, holding the runtime token, could have uploaded; the ID names
   the one artefact the pack produced. The action extracts nothing
   unless the manifest hashes to the expected digest, the manifest
   names this run and the artefact, and the tar's members match the
   manifest, so the tree Nexus receives is the tree the build job's
   checks passed. Given no ID the action downloads by name, and given
   no digest it skips the comparison; GitHub drops a job output that
   matches a mask, which the build job's project code can register.
   So a step before the unpack fails unless the ID is numeric and the
   digest is 64 lower-case hex digits, and `merge-check` runs the same
   step. The Grype job checks the SBOM's ID the same way, since a
   download given no ID fetches every artefact in the run.
3. Fail a live run that lacks `OP_SERVICE_ACCOUNT_TOKEN` or
   `VAULT_MAPPING_JSON`. The node lane warns and skips its publish
   instead, but a merge lane that skipped would leave the SNAPSHOT
   behind the branch with every check green. `dry_run` is how a
   self-test runs without them.
4. Load the Nexus password with `credential-load-action`, gated on the
   `CREDENTIAL_LOAD_GRANTS` variable and with `export_env: false`, so the
   secret stays a step output and never enters the job environment. The
   username comes from an input, falling back to the name of the
   repository built, as in the node lane; `validate` derives and checks
   it, and the job passes it as `credential_name`, so the password
   loaded belongs to the same 1Password item. Without it the action
   would load the calling repository's item, which differs for a
   cross-repository call; a name other than the caller's own needs a
   grant in `CREDENTIAL_LOAD_GRANTS`.
5. `nexus-publish-action` in `maven2_upload` mode, run once over the
   whole `m2repo`. The action uploads every file under it by its
   relative path, so one run covers every `groupId` the reactor deploys,
   at the URLs one run per group path would use. The legacy lane's
   per-group runs worked around uploading from the root group's
   directory (legacy finding FUN-07); this lane has no such limit, and
   the build job's landed check confines the tree to `fetch`'s
   `group_paths`. One run keeps a single metadata hold-back across all
   groups: the action retries transient failures, uploads every
   artefact and checksum before any `maven-metadata.xml`, and holds all
   the metadata back when any of those uploads failed. An artefact
   missing from one group therefore leaves no group's metadata
   advertising it, where per-group runs would let an earlier group's
   metadata through. The guarantee stops at the metadata stage: a
   failed metadata upload holds back the files after it, but cannot
   recall metadata already sent. The single run also loads the
   credential once. v1.3.0 classes a file as metadata by its name's
   `maven-metadata.xml` prefix, so an artifactId of `maven-metadata.xml`
   would upload among the metadata
   (lfreleng-actions/nexus-publish-action#184).
6. A step summary with the built commit, branch, group paths, reactor
   modules, metadata seeded, pruned and kept, files in the `m2repo`,
   and files published and failed, or the dry-run count (gap analysis
   G-15).

An optional `publish_environment` input puts this job, and only this
job, in a GitHub environment, for projects that keep the credential
behind environment protection rules. Left empty, the job runs outside
any environment.

The lane needs no `maven-xml-settings-action`: `nexus-publish-action`
uploads over HTTP with the loaded credential, and the publish job runs
no Maven.

### What the lane does not do

- **Signing and attestation (D-3).** SNAPSHOTs are neither signed nor
  attested, as the node lane skips them for snapshots too; that belongs
  to the release lane.
- **Maven Central and Artifactory.** Central is a release target (G-10);
  Artifactory is deferred until a project needs it (D-5).
- **Concurrency.** The caller owns it; see below.

### Caller responsibilities

The caller keeps what depends on the project's own setup:

- **Triggers:** the `gerrit_to_platform` dispatch with its `GERRIT_*`
  inputs, and a daily scheduled rebuild, which the legacy lane runs at
  02:49 UTC, the retired Jenkins slot.
- **Replication:** wait until the merged commit is reachable from the
  mirrored `GERRIT_BRANCH` before calling the lane. Gerrit dispatches on
  merge, possibly before its replication to the GitHub mirror lands,
  and the lane builds the branch head (D-2); without the wait it could
  publish the previous head's SNAPSHOT while reporting on the new
  change. Poll for the commit rather than sleep a fixed time, as the
  legacy caller's 10-second wait does. The merged commit is the
  change's current revision, read from Gerrit's REST API, not
  `GERRIT_PATCHSET_REVISION`: `gerrit_to_platform` sends the reviewed
  patch set, and a project that submits with `REBASE_IF_NECESSARY`,
  as OpenDaylight `infrautils` does, can merge a new commit in its
  place. infrautils change 126120 is one: patch set 1 never reached
  the branch, and the commit Gerrit created at submit did.
- **Results:** report the start and the outcome on the change with
  `gerrit-review-action`, both skipped on scheduled runs. Both post
  with `comment-only`, as the legacy caller's start comment does: the
  change has already merged, and Gerrit refuses to lower a vote on a
  closed change, so a `clear` or a failure vote would fail the job
  rather than report.
- **Secrets by name:** `OP_SERVICE_ACCOUNT_TOKEN` and
  `VAULT_MAPPING_JSON`, since `secrets: inherit` does not cross
  organisations.
- **Concurrency, keyed on the repository:**

  ```yaml
  concurrency:
    group: maven-merge-${{ github.repository }}
    cancel-in-progress: false
    queue: max
  ```

  This departs from the legacy caller, which keys on the branch. Every
  version of an artifact shares one artifact-level `maven-metadata.xml`,
  so lanes for two branches, at `1.1.0-SNAPSHOT` and `1.0.1-SNAPSHOT`
  say, would each add their version and the later publish would drop
  the other's. A running lane is never cancelled, since one stopped
  between fetch and publish would leave the numbering behind.
  `cancel-in-progress: false` protects the running lane alone: by
  default a group holds one pending run, and a newer one cancels it.
  Within one branch that loses nothing, as the newer run builds a later
  head, but a group spanning branches would drop another branch's
  publish and its Gerrit vote. `queue: max` keeps up to 100 pending
  runs, and GitHub rejects it beside `cancel-in-progress: true`. GitHub
  starts queued runs in the order each began waiting on the group, not
  the order the triggers fired, and does not guarantee even that; each
  run builds the branch head when it starts (D-2), so the order does
  not change what a branch ends up publishing.
  That holds within one branch. Across branches the order does matter
  when two publish the same SNAPSHOT coordinate: whichever run starts
  last becomes the newest build Nexus serves, even with older code,
  and no run can see the other branch's version to stop it. So every
  publishing branch needs its own SNAPSHOT version, as on Jenkins,
  where any two jobs deploying one coordinate race the same way;
  a project that cannot keep them apart publishes from one branch.
  A concurrency group covers one GitHub repository and no further;
  publishers in different repositories need disjoint group paths.

### Self-test

The lane runs on merges, but all of it except the live upload can run
on a pull request. `testing.yaml`'s `maven-merge` job calls the lane
through the self-repository reference against `test-maven-project`,
with `nexus_server: https://nexus.onap.org`, `repository_name:
snapshots` and `dry_run: true`. ONAP's snapshot repository serves
metadata anonymously and has never held the fixture's
`org.lfreleng.test` group, so `fetch` takes the first-publish path for
every module. The dry run makes the publish job log each upload with no
credential and no network request, so the run needs no secrets. The
job also sets `env_vars` to `{"MAVEN_OPTS": "-DprojectType=application"}`,
which leaves the fixture's graph and the deploy alone.

`merge-check` then unpacks the `m2repo` artefact by the lane's
`m2repo_artifact_id` and `m2repo_digest` outputs, as the publish job
does, and asserts that
each of the fixture's four artefacts (`test-maven-project`,
`test-maven-parent`, `test-maven-core`, `test-maven-app`) deployed a
timestamped SNAPSHOT at `buildNumber` 1 with its version-level
metadata, that nothing lies outside the fixture's group, and that the
dry-run count equals the number of files in the tree.

`merge-env-check` proves the lane exports `env_vars` itself, before
`fetch` reads the reactor. `maven-build-action` exports the same JSON
again before the deploy, so a mark the value leaves on the build would
survive the lane's own export being skipped. The job therefore reads
the run's jobs from the Actions API and requires the build job's
`Export env_vars` step to have succeeded. It also requires the merge
SBOM's root component to be of type `application`, which shows the
value reached the build.

`merge-prune-check` proves the lane's `prune` refuses a coordinate
`fetch` never read inside the reactor's own group, the shape of a
POM-bound `deploy-file`. A job calling the lane cannot set
`continue-on-error`, so it runs the lane's metadata action itself,
with the lane's pin and `prune` settings, against the fixture's
reactor: `fetch`, then a planted tree holding a fixture module and
`org.lfreleng.test:extra`. `prune` must fail on that tree, and pass
on the same tree once the extra coordinate goes, so the failure is
that coordinate's. `tests/test_wiring.py` fails when the job's pin or
`check_coordinates` drifts from the lane's.

Whether the `buildNumber` carries on from published metadata, and
whether `prune` keeps untouched metadata unpublished, is
`maven-snapshot-metadata-action`'s to prove: its own end-to-end tests
run that sequence on a real Maven deploy, on Maven 3.9 and Maven 4. The
self-test proves the wiring rather than the mechanism.

### Merge-lane pins

The lane pins released versions of the building blocks it depends on:

<!-- markdownlint-disable MD013 -->

| Building block                   | Version | Needed for                                                                     |
| -------------------------------- | ------- | ------------------------------------------------------------------------------ |
| `maven-snapshot-metadata-action` | v0.1.0  | `fetch`, and `prune` refusing coordinates `fetch` did not read                 |
| `nexus-publish-action`           | v1.3.0  | Retries, metadata last and held back; `dry_run`                                |
| `maven-build-action`             | See pin | The tested `m2repo` contract; a deploy path callers cannot override            |
| `credential-load-action`         | v2.0.4  | The publish credential, with `export_env: false`                               |
| `build-artifact-action`          | See pin | The `m2repo` hand-off, packed and unpacked by artefact ID and digest           |

<!-- markdownlint-enable MD013 -->

`maven-xml-settings-action` does not appear: the publish job runs no
Maven, and the build job takes the caller's `maven_global_settings`
secret as the verify lane does.

## Release lane (planned)

The release lane reproduces the stage-then-release flow both target
projects run on Jenkins today. ONAP `cps` (`ci-management`) and
OpenDaylight `infrautils` (`releng/builder`, through the
`odl-maven-jobs-jdk21` group) both use global-jjb's
`gerrit-maven-stage` with `sign-artifacts: true`, and both release by
merging a release file. One lane shape serves both.

### Two workflows

<!-- markdownlint-disable MD013 -->

| Workflow                        | Trigger              | Does                                                         |
| ------------------------------- | -------------------- | ------------------------------------------------------------ |
| `maven-stage.yaml`              | Dispatch or schedule | Build a release candidate, sign it, stage it in Nexus        |
| `maven-build-test-release.yaml` | A release file merge | Validate the file, promote the named staged build, tag it    |

<!-- markdownlint-enable MD013 -->

Staging and releasing stay apart, as on Jenkins: a candidate is staged
and tested first, and a release file later promotes one exact staging
repository, identified by the file's `log_dir`. Rebuilding at release
time would publish something nobody tested.

The release commit travels with the staged build, and two commits are
involved. Jenkins' stage job (global-jjb `maven-patch-release.sh`)
first records the **source** commit, the revision it checked out, in
`taglist.log`. That is not always the branch head: `gerrit-maven-stage`
is comment-triggered and checks out `$GERRIT_REFSPEC`, falling back to
the branch only when none is given, so a stage can build one reviewed
patchset; it then commits the release version and archives that
**release** commit as a git bundle, both beside the build logs under
`log_dir`. The release job checks out the source commit, fast-forwards
it from the bundle to the release commit, and tags the result
(`release-job.sh`). Tagging the recorded source commit directly would
tag the SNAPSHOT code, not what was staged.

The lane keeps that guarantee through a **stage record**: one durable
object per staged build, written by the stage workflow's `record` job
and read by the release workflow. It holds the project and release
version it staged, the Gerrit refspec or branch it was asked to build
and the exact revision it checked out, the staging repository ID, a
manifest of every staged file with its digest, the release commit as a
bundle, references to the provenance attestations made at stage time,
and, where the project publishes to Central, the Central deployment ID. It
must outlive GitHub artefact retention (see below). Where it lives is
the main question the staging model still has to answer.

### Stage workflow

global-jjb's `gerrit-maven-stage` runs, in one job:

```text
versions-plugin -> maven-patch-release -> build -> SBOM
  -> lf-sigul-sign-dir ($WORKSPACE/m2repo) -> lf-maven-stage -> lf-maven-central
```

The lane keeps that order and splits it across jobs, so no job holding a
credential runs project code:

```text
build ─┬─ sign ─┬─ stage ────────────┐
       │        └─ central (optional)┤
       ├─ attest ────────────────────┼─ record
       ├─ (release commit bundle) ───┘
       └─ sbom ─ grype
```

- **build:** set the release version with `maven-stage-prep-action`
  in `versions-plugin` mode, commit it, `clean deploy` to the `m2repo`,
  and upload both the tree and the release commit as artefacts. No
  credentials. The action's default `sed` mode, like the Jenkins
  `maven-patch-release.sh` it ports, strips `-SNAPSHOT` from every
  `*.xml` in the repository and commits the lot, so a test fixture or
  resource that mentions the string would change in the release. The
  versions plugin touches the reactor's POMs alone.
- **sign:** download the `m2repo`, sign every file in it, upload the
  signed tree. Holds the signing credential and nothing else. This is
  where Sigul goes; see below.
- **stage:** download the signed `m2repo` and stage it with
  `nexus-staging-action`, holding the Nexus credential alone.
- **central:** for a project that publishes to Maven Central, a
  separate job downloads the same signed tree and publishes it with
  `central-publish-action`, holding the Central token alone. Neither
  publishing job sees the other's credential.
- **record:** runs once `stage`, `attest` and, where the project
  publishes to Central, `central` have succeeded, and writes the stage
  record from their outputs, a digest of every file in the signed tree,
  and the build's commit bundle. A Central
  branch skipped because the project does not publish there records no
  deployment; one that failed fails the record. Only a complete record
  is published, so the release workflow never reads a partial one.
- **attest:** download the built `m2repo` and generate build
  provenance for its artefacts, holding `id-token: write` and
  `attestations: write` and nothing else. `actions/attest` asks for
  `artifact-metadata: write` as well, but uses it only to write a
  storage record for an image pushed to a registry (`push-to-registry`),
  which file subjects never are. It runs here, in the run that
  built them, because provenance describes the run that makes it:
  `actions/attest`, given no predicate, builds SLSA build provenance
  from the current job's OIDC claims (the commit, ref, workflow and
  run). Run from the later release workflow, it would name the
  release-file merge as the source and the release workflow as the
  builder. Those claims name the commit that triggered the run, though,
  not the one the build checked out: a stage of a Gerrit refspec builds
  a patchset the dispatch never named. The job therefore makes two
  `actions/attest` calls over the same subjects, told apart by
  predicate. The first
  supplies none and gets the default SLSA build provenance, which binds
  the artefacts to this run and workflow; the second passes a
  lane-defined `predicate-type` and `predicate` that record the refspec
  or branch asked for, the source revision checked out and the release
  commit built from it, taken from the build job's outputs. Both carry
  this run's signing identity. The subjects are the unsigned tree:
  signing then adds `.asc` files beside them without changing them, and
  the release workflow verifies those signatures on their own.

The Jenkins job runs signing in the same job as the build, so the
signing credentials sit beside the project's code (gap analysis G-09).
Splitting the job removes that; it is the main change from Jenkins,
and the reason the stage workflow is not a one-job port.

### Signing: Sigul now, the interface fixed

Both projects sign with Sigul, LF's signing bridge, and the lane is
built for it. `sigul-sign-action` is being reworked separately, so the
lane depends only on what each signing point takes and produces, taken
from the global-jjb scripts it replaces. Jenkins signs in three places, the
last of them outside these Maven workflows:

<!-- markdownlint-disable MD013 -->

| Point             | Signs                           | With   | global-jjb source               |
| ----------------- | ------------------------------- | ------ | ------------------------------- |
| Stage, `sign` job | Every file in the `m2repo`      | Sigul  | `sigul-sign-dir.sh`             |
| Release, tag step | The annotated release tag       | Sigul  | `release-job.sh` `tag-git-repo` |
| Container release | Each container image, by digest | cosign | `release-job.sh`                |

<!-- markdownlint-enable MD013 -->

- **Stage artefacts:** a directory in, the built `m2repo`; a detached,
  ASCII-armoured `<file>.asc` beside every file not already `*.asc`,
  the form Nexus staging and Maven Central expect.
- **Release tag:** an annotated tag, signed through Sigul and verified
  against the project's public GPG key before it is pushed. A
  lightweight tag already present blocks the push, as on Jenkins.
- **Container images:** signed by digest with a cosign key pair, not
  keyless. This belongs to a container release lane, not these Maven
  workflows: `cps` stages images in a separate `gerrit-maven-docker-stage`
  job, with its own release file (`distribution_type: container`) and
  its own `log_dir`, and that file names images by tag, not digest. A
  container lane has to record the digests at stage time before cosign
  can sign them. Jenkins downloads cosign from `releases/latest` with no
  pin or checksum; that lane will pin it like every other tool.

Sigul needs the client configuration, key passphrase, NSS PKI bundle
and the bridge's address. On Jenkins these are three managed files
(`sigul-config`, `sigul-password`, `sigul-pki`); here they load through
`credential-load-action` into the signing job alone, never the build.

Each signing job takes an artefact in and hands one on, so what follows
does not care how the signatures were made. Sigstore keyless signing,
if a consumer ever needs it and can reach it, would replace a job, not
reshape the lane. Some Gerrit-mirrored and air-gapped consumers cannot
reach public Sigstore infrastructure, which is why Sigul stays the
default.

### Release workflow

Publication cannot be undone, so everything that can fail runs first.
Jenkins does the opposite: `release-job.sh` promotes to Nexus
(`nexus_release`) and only then tags (`tag-git-repo`), so a tag it
cannot push, such as a lightweight tag already present, leaves a
published release with no tag.

1. `verify-release-schema-action` validates the release file that
   triggered the run. From v1.0.0 it publishes the file's fields as
   outputs (`version`, `log_dir`, `ref`, `git_tag` and the rest), so
   no step re-parses the YAML. The release file and its `log_dir` stay
   the data bus: `log_dir` is what locates the stage record.
2. Read the stage record, and refuse to continue unless its project
   and version match the release file exactly. A stale or mistyped
   `log_dir` would otherwise promote one version and tag another.
   Jenkins checks this by searching the stage job's console log for the
   version string (`release-job.sh` `verify_version_match_release`),
   which a substring can satisfy; the record makes it an exact
   comparison.
3. Verify the staged bytes: authenticate to the closed staging
   repository and download its files. Check each against the record's
   digest manifest, which lists every signed-tree file, `.asc` files
   included; a listed file missing or changed fails the release, as
   does an unlisted one, unless Nexus generated it on close (which
   files it adds is still to be confirmed against a real staging
   repository). Verify both stage-time attestations for the subjects
   they cover, the unsigned artefacts, and that the second names the
   source revision and release commit the record does. No attestation
   covers the signatures, so verify each `.asc` against its file with
   the project's public GPG key. For a project that publishes to
   Central, check the recorded deployment the same way before
   publishing it: the Portal API's status must read `VALIDATED` and
   list the release's coordinates, and each manifest file, fetched from
   that deployment through the Portal's per-deployment download
   endpoint, must match its digest. A stale deployment ID then fails
   here rather than publishing other bytes. Promotion moves files by
   repository ID without looking at them, so this is what binds the
   attested, signed artefacts to the repository being released.
4. In a job of its own, recreate the release commit from the record's
   source revision and bundle, check for a conflicting tag, create the
   annotated tag, sign it through Sigul and verify the signature. Do
   not push it yet. Jobs share no git database, so the job bundles the
   release commit and the signed tag, uploads the bundle as an
   artefact, and outputs the tag object's ID.
5. Only now publish: promote the staging repository with
   `nexus-staging-action`'s `release` mode, under the Nexus credential,
   and, for a project that publishes to Central, publish the deployment
   the record names. The stage uploads with `central-publish-action` in
   its default `USER_MANAGED` mode, which validates without publishing,
   so publication waits for the release; `AUTOMATIC` would publish at
   stage time and break that.
6. Download the tag bundle and fetch the tag from it, check that the
   tag object ID matches step 4's output and its signature still
   verifies, then push the tag. Look up the GitHub release by tag:
   create it when absent, reuse one whose tag names the same commit,
   and fail on any other.

Steps 5 and 6 are the only ones that change anything outside the run,
and each is idempotent: promoting an already-released repository,
pushing the same tag object again, or finding the matching release,
succeeds without change. A Central deployment that an earlier attempt
published reads `PUBLISHING` or `PUBLISHED`; step 3 accepts either in
place of `VALIDATED`, since that attempt matched its files before
publishing them, and step 5 waits for `PUBLISHED` instead of
publishing again. A run that fails after publishing can therefore
simply be re-run.

SBOM and Grype run on both lanes, for information on merges (D-3).
Provenance is part of the release lane, not the merge lane, and is made
at stage time for the reason given above. The release workflow makes no
attestation of its own: it can verify the stage-time attestations
against the staged files before promoting them, since the promotion
moves files by repository ID without downloading them. The Python
release lane attests inside its build job, which holds `id-token:
write` while the project builds; this lane attests in a job of its own
and does not follow it.

### Release-lane prerequisites

`nexus-staging-action` v0.1.1 cannot yet guarantee a complete, closed
candidate, which the release lane depends on:

- **Partial uploads:** stage mode fails only when every upload fails,
  so a staging repository missing files still closes and succeeds.
  Any upload failure must fail the stage.
- **Close is asynchronous:** stage mode requests the close with one
  call to `/finish` and reports success without waiting. Nexus closes
  in the background and runs its staging rules, which can fail; the
  action must poll for the outcome, as its `release` mode already
  checks for the `CLOSED` state before promoting.

Without both, the lane could report a staged candidate and later promote
an incomplete repository, or one whose close failed.

`central-publish-action` v0.1.1 uploads and validates (`USER_MANAGED`)
and reports the `deployment_id`, but has no mode that publishes an
existing deployment by ID, nor one that verifies a deployment's files
before publishing it. The release workflow needs both, or Central
publishing stays out of the first release lane.

### Open questions

- **Nexus2 staging model:** `maven-stage-prep-action` and
  `nexus-staging-action` (`stage`, `close`, `release`, `drop`) exist,
  but the reusable model still needs designing: the staging profile per
  project (OpenDaylight passes `staging-profile-id`), and where the
  stage record lives for the release file's `log_dir` to find. Jenkins
  keeps the equivalent in its log archive; the GitHub equivalent could
  be a release asset or an object store, but not a workflow artefact,
  which expires. A release file picks a staged build whenever the
  project decides to release: `cps` 3.8.1 and 3.8.2 name stage builds
  975 and 978, three builds apart, yet their release files merged seven
  weeks apart.
- **OpenDaylight autorelease:** OpenDaylight also stages and signs
  through its cross-project autorelease and MRI stage jobs. This lane
  covers a single project's stage and release; whether autorelease moves
  onto it is a later decision.

Neither lane ships as a placeholder: each lands complete and functional,
under the filename-prefix convention above.

## Supporting building-block actions

The lanes compose actions from sibling `lfreleng-actions` repos. The
Java-specific enhancements land as separate PRs in those repos before
this repository wires them together:

<!-- markdownlint-disable MD013 -->

| Action                           | Lane           | Role                                                             |
| -------------------------------- | -------------- | ---------------------------------------------------------------- |
| `build-metadata-action`          | All            | Java version + release metadata detection                        |
| `maven-build-action`             | All            | Maven setup + lifecycle build                                    |
| `gradle-build-action`            | Verify         | Gradle setup + build (brought to Maven parity)                   |
| `junit-test-report-action`       | Verify         | JUnit XML rendering + check                                      |
| `sbom-action`                    | All            | CycloneDX SBOM generation (cyclonedx backend, resolved graph)    |
| `grype-scan-action`              | All            | Vulnerability scan over the generated SBOM                       |
| `repository-metadata-action`     | Verify, merge  | Repository metadata; dependency-change signal for the Grype gate |
| `maven-xml-settings-action`      | Merge, release | Nexus `settings.xml` synthesis                                   |
| `maven-snapshot-metadata-action` | Merge          | Seed and prune SNAPSHOT metadata around the deploy               |
| `nexus-publish-action`           | Merge          | Upload the SNAPSHOT `m2repo` to Nexus                            |
| `build-artifact-action`          | Merge          | Hand the `m2repo` from build to publish by ID and digest         |
| `credential-load-action`         | Merge, release | Load a publish or signing credential into one job                |
| `maven-stage-prep-action`        | Release        | Version the reactor for a release build                          |
| `nexus-staging-action`           | Release        | Stage, then promote, in Nexus2                                   |
| `sigul-sign-action`              | Release        | Sigul signing of artefacts and the release tag (in rework)       |
| `verify-release-schema-action`   | Release        | Validate the release file and publish its fields                 |
| `central-publish-action`         | Release        | Maven Central publishing, where a project uses it                |

<!-- markdownlint-enable MD013 -->

The `java-version` input naming was normalised across every build action
before the workflows depended on it, since renaming a consumed input
after the fact would be a breaking change.

## Action pin policy

zizmor's auditor persona rejects `@main`/branch refs (`unpinned-uses`), so
every `uses:` ref is pinned to a full commit SHA with a `# vX.Y.Z` comment
naming the release it targets, matching the template convention. No
building-block action the verify lane composes is consumed from an
unreleased ref: each one had a published release to pin to before the
workflows depended on it.

The pinned versions themselves are not recorded here. Dependabot
maintains them (`.github/dependabot.yml`, weekly, `github-actions`
ecosystem), so a version list in this document would be stale within
days of writing and would put every bump PR in conflict with the
documentation. The `# vX.Y.Z` comment beside each `uses:` ref is the
authoritative record.

The `gha-pin-policy` hook enforces shared pins, the minimum versions in
`.github/pin-policy.yaml`, and the coupling between the Maven build action
pin and its vendored expansion script.

## Java, Maven and Gradle version coverage

`java-maven-versions.yaml` is the one list of Maven and Gradle
releases and Java versions the Java estate tests against. It
publishes JSON outputs: `maven` (objects with `line`, `version` and
`sha512`), `java` (feature-release strings), `gradle` (objects with
`line`, `version`, `sha256` and `max_java`) and `gradle_cells`; a
caller builds its matrix from them with `fromJSON`. This repository's
self-test reads it. The Maven and Gradle actions
(`maven-build-action`, `maven-make-build-action`,
`maven-snapshot-metadata-action`, `maven-stage-prep-action`,
`maven-xml-settings-action` and `gradle-build-action`) are to read it
too, each pinning the workflow by commit, so that a change made there
reaches every repository through the Dependabot bump of that pin. Version strings
in a workflow are invisible to Dependabot; before this list, each
repository's test versions drifted on their own, and Maven 3.10.0
went GA with no test running it. The file name predates Gradle, and
callers pin it by path, so it stays.

- **Maven.** The two lines the Apache Maven project maintains (3.9
  and 3.10), and the newest Maven 4 release, ahead of its GA. Maven
  3.10 moved to the Resolver 2 lineage Maven 4 uses, which is where
  the merge lane's SNAPSHOT metadata handling would show a change
  first. Each entry carries the SHA-512 of its binary archive, taken
  from `downloads.apache.org` and checked against Maven Central's
  copy, for callers that install Maven themselves.
- **Gradle.** The two lines Gradle maintains, 9 and 8, the latter for
  security fixes. Each entry carries the SHA-256 of its distribution,
  from `services.gradle.org` and checked against a download, and
  `max_java`, the newest Java release that Gradle version supports
  running on, from Gradle's compatibility matrix.
- **Java.** 17, the floor Maven 4 and Gradle 9 require, then every
  feature release from 21 to 25, not the LTS versions alone. Projects
  such as OpenDaylight move through the releases between LTS
  versions, and a JDK change that breaks a build shows up first in
  the release that introduced it.

Maven runs on every Java version listed, so Maven matrices take the
cross product of `maven` and `java`. Gradle runs on a bounded range:
Gradle 8.14 stops at Java 24. A cross product would schedule a cell
Gradle itself does not support, and every caller would have to
exclude it, each keeping its own copy of Gradle's compatibility
table. `gradle_cells` holds that rule once: every pair of a Gradle
release and a Java version under test that it runs on, for a matrix
`include`.

The workflow validates every list before publishing it, so a
malformed edit fails where it was made rather than as a matrix error
in every caller; a Gradle release that runs on none of the Java
versions under test fails too.

### Calling a lane more than once in a run

A run has one artifact namespace across every reusable workflow it
calls. `upload-artifact` refuses a name already used within one job,
but uploads from separate jobs coexist under one name, and
`download-artifact` then takes the newest, without an error: run
37857256399 of this repository's self-test kept three artefacts named
`grype-scan-results`, one from each lane's Grype job. Two calls of a
lane in one run, as a version matrix makes, are separate jobs,
so one call's Grype job would scan another's SBOM, and the merge
lane's publish job push another call's `m2repo`. Each lane
therefore takes an `artifact_suffix`, appended to every artefact name
the lane chooses: the ones it uploads, the ones it reads back, and
the names it passes to `maven-build-action` and `grype-scan-action`
(the Gradle lane turns `gradle-build-action`'s own upload off).
`repository-metadata-action` names its own upload with a suffix of
its own, a timestamp and a random part, so it cannot collide and the
lane leaves it alone. An empty suffix, the default, keeps every
existing name, and `tests/test_wiring.py` fails on any lane-chosen name
without the suffix. The Grype job's downloads name nothing: each
fetches one upload by the `artifact-id` a job of the lane published,
and the guard holds such a download to that output, whose upload it
checks in its turn. The merge lane's publish job unpacks its
`m2repo` the same way, by the pack's ID and digest; the name it also
passes is one the action checks against the manifest, not one it
looks up.

A matrix of reusable workflow calls also hands its caller one call's
outputs alone, so per-call evidence has to travel as artefacts. A call
with a suffix uploads a toolchain record, since nothing else the build
produces names the build tool's release. The Maven lanes record
`mvn --version`, run outside the project so its `.mvn` configuration
cannot alter it, and the JDK is recorded twice over, in the record and
in what the build produced (Surefire's `java.specification.version`,
each jar's `Build-Jdk-Spec`). The Gradle lane records
`gradle --version` from the Gradle the build used, the wrapper or the
provisioned `gradle_version`, run inside the project, where its own
JVM settings apply: its launcher JVM is the JDK that ran the build.
That record is the Gradle lane's only JDK evidence, because a project
can compile and test through a Java toolchain of its own, as
`test-gradle-project` does with Java 17. A cell whose setup or build
failed, or whose build ran on a JDK other than the one requested,
publishes no toolchain record, since the build tool on the
runner would then be the image's rather than the one asked for, and
the check reports the record as missing. With a suffix, each per-cell
upload sets `overwrite`, so a re-run replaces a cell's artefacts
rather than adding a second set the check would read beside the first.

The self-test's `compatibility-verify` and `compatibility-merge` jobs
call both Maven lanes once per cell, and `compatibility-check` runs
`.github/scripts/compatibility-check.sh` over every cell's artefacts,
failing a missing cell as well as one that ran the wrong toolchain.
`compatibility-gradle` calls the Gradle lane once per entry of
`gradle_cells`, with `gradle_version` set so `gradle-build-action`
provisions that release rather than the fixture's wrapper, and
`.github/scripts/gradle-compatibility-check.sh` checks those cells.
Both checks go through `.github/scripts/latest-attempt-check.sh`,
which reads each cell's build job from the run's jobs with
`filter=latest` and fails a cell whose latest attempt did not succeed
before reading its artefacts: a re-run that fails before uploading
replaces nothing, so an earlier passing attempt's artefacts remain.
Only cells whose latest build succeeded reach the record checks, one
cell at a time. Reading the jobs takes `actions: read`, which those
two jobs alone hold; the lanes ask for nothing new.
The merge cells apply `.github/scripts/merge-check.sh`, the same
assertions the single `merge-check` call uses. Grype and the CBOM
stay off in these calls: they read the SBOM and the bytecode, which
the toolchain does not change.

## Self-test approach

`testing.yaml` calls the Maven and Gradle verify workflows by
**self-repository path** (`uses: $/.github/workflows/...`), which
resolves this repository at the commit already running. GitHub added
the form in July 2026 and recommends it for a workflow in the same
repository; it replaced the `./` path this brief first recorded, which
resolves identically. Either way the self-test always validates the
current branch. Both self-test jobs
run on **every pull request**.

There is deliberately no `workflow_dispatch` trigger. A manual run
happens on the default branch, which would hand the job a cache token
with write access to the default-branch scope while it builds
third-party code; that code could then poison caches later runs restore
(CWE-349). Pull request runs write only to their own cache scope. This
matches `python-workflows`.

The two Maven compatibility matrices explicitly opt into separate
public-fixture namespaces and each sets `max-parallel: 4`; together
they permit at most eight calls per run, not eight Maven builds
globally. Because the self-test runs only on pull requests, its writes
are scoped to that PR and help later runs of the same PR, not unrelated
new pull requests. There is no default-branch cache-warming job.

The Maven lane builds `lfreleng-actions/test-maven-project` and the
Gradle lane `lfreleng-actions/test-gradle-project`, both under `block`
egress. Each fixture depends only on JUnit, Jackson and (Gradle)
Commons Lang from Maven Central, so its footprint is the allow-listed
toolchain set, and each keeps Grype's gate strict: the fixtures are
ours, so an advisory in them is ours to fix. The Gradle fixture is a
multi-project build with a grandchild module and both DSL dialects. An
`sbom-check` matrix job then asserts, for each lane, that the SBOM
holds one dependency whose version comes from an imported BOM and one
that arrives only transitively, both with real versions
(`jackson-databind` and `jackson-core` in both fixtures). A passing
Grype scan proves nothing about completeness: the fixtures have no
advisories to find, and a near-empty SBOM scans clean. Without that
assertion both lanes would stay green whatever their SBOMs contained.
The check runs whatever the lanes' verdicts, so a Grype failure cannot
hide it.

Both lanes also set `checkout_submodules`, and the Maven lane sets
`mvn_opts` and `env_vars`, to non-default values that leave the
fixture's graph and egress alone. A `pass-through-check` job then
proves each reached both Maven runs. `mvn_opts` sets a marker
property that surefire records in the uploaded JUnit reports, and
`-DincludeBomSerialNumber=false`, which drops the SBOM's serial
number. `env_vars` sets `MAVEN_OPTS` to
`-Dsurefire.reportNameSuffix=env-vars -DprojectType=application`,
which renames the reports and retypes the SBOM's root component.
Remove any wiring and its mark disappears.

`mvn_pom_file` gets a second Maven call, `maven-pom-test`, since the
first call's `./pom.xml` names the same POM as the fallback. It builds
the fixture's `core/pom.xml` with `-DskipTests` and uploads the
packaged output, and a `pom-check` job asserts that output holds the
`test-maven-core` jar and no `test-maven-app` jar, which a root build
would add. The call disables the SBOM, which rejects that POM, and
leaves tests, JaCoCo and the CBOM off, so it uploads none of the
artefact names the first call uploads for the checks to read. The
first call's `./pom.xml` still runs the SBOM guard's accept path live.
The rejection itself runs in `wiring-check`: a job that calls a
reusable workflow cannot set `continue-on-error`, so a live rejection
would fail the run.

Each fixture carries a git submodule pinning `test-maven-project`'s
first commit, which holds a two-line README and no build. Its
`SubmoduleTest` reads that README: it passes when the checkout fetched
the submodule, fails on the wrong content, and skips when the
directory is empty, so a consumer that checks out without submodules
still builds. A `submodule-check` matrix job reads each lane's uploaded
JUnit reports with `.github/scripts/submodule-check.py` and fails
unless the test passed. A skip fails it too, so removing the wiring or
setting `checkout_submodules: false` turns the run red. The Gradle
fixture declares the submodule directory as an input of its `test`
task, so Gradle cannot reuse a result recorded under another checkout.

The Gerrit path needs more than the fixtures show. A `wiring-check`
job, the structural guard beside that behavioural one, runs the
`unittest` suite under `tests/` (`tests/test_wiring.py` and
`tests/test_grype_gate.py`) over this branch's workflows, each rule
also against a copy of the workflow with that one thing wrong, which
it must reject. It extracts the POM, environment and
metadata-location guards and the Grype presets check and runs their
accept and reject paths,
including a line break that must not start a workflow command and
names Unicode case mapping turns into reserved ones. It requires
`checkout_submodules` on every checkout in both lanes, and the
initialisation step after every Gerrit checkout. It also rebuilds, in
local repositories, the Gerrit path's sequence: the base checkout
`actions/checkout` performs, then a switch to a change that adds a
submodule. It asserts that the plain update leaves the submodule empty,
then that the initialisation step fills it. The self-test cannot run
that path live, since it needs a Gerrit change.

Every building-block action is pinned to a published release, and the
toolchain egress (Maven Central, Gradle distribution, Temurin, and the
syft and grype tool downloads) is in the central harden-runner
allow-list as of `.github` v0.7.0.

`testing.yaml` also runs the Maven merge lane as a dry run, described
under the merge lane's own Self-test section. The planned release lane
is out of scope for the self-test until it lands: it needs a signed
semver tag-push context that is neither available nor safe on a pull
request.

## Conventions inherited from the template

- Workflow `name:` prefixed `[R]`.
- All `workflow_call` inputs `required: false`, lowercase snake_case
  (UPPERCASE `GERRIT_*` names reserved for dispatch inputs on callers).
- Top-level `permissions: {}`; minimal per-job grants with explanatory
  comments; `timeout-minutes` on every job. The build and Grype jobs
  take their timeout from an input (`build_timeout_minutes` 45,
  `grype_timeout_minutes` 30), as do the test summary, SBOM and CBOM
  steps inside the build job (`tests_timeout_minutes` 30,
  `sbom_timeout_minutes` 30, `cbom_timeout_minutes` 30), because their
  duration scales with the project; the validation and metadata jobs do
  fixed work and keep literal values. The defaults assume a large
  multi-module reactor on a busy shared runner, where dependency
  resolution, container image pulls and vulnerability database
  downloads all run slower than they do locally. A timeout only bounds
  a hung job, so erring high costs nothing; the previous flat 10
  minutes silently truncated a real ONAP build mid-reactor, and a
  caller could not raise it because a reusable workflow's job timeout
  is not overridable from outside.
- Every `uses:` pinned to a full commit SHA; `persist-credentials: false`
  on every checkout.
- One harden-runner step per job with the egress policy computed
  (block-mode allow-list load, then harden-runner); fail-secure (anything
  other than `audit` means block). The policy is computed rather than
  chosen between two conditional steps because harden-runner declares a
  `pre` entry point and no `pre-if`, so its pre-phase runs regardless of
  a step-level `if:`. Two steps would both engage the agent, the first
  would win, and audit mode would be silently unreachable. The central
  allow-list is pinned in the `harden_runner_allowlist` default.
  Every lane workflow exposes the same five hardening inputs, the set
  rolled out to every `*-workflows` repository: `harden_runner_egress`,
  `harden_runner_allowlist`, `harden_runner_supplemental_allowlist`
  (default empty), `harden_runner_supplemental_unpinned` (boolean,
  default `false`) and `harden_runner_extra_endpoints` (default
  empty). Each `harden-runner-block-action` step passes all of them
  through, setting `supplemental_required` whenever a supplemental list
  is named, so a missing list fails the job at the allow-list step.
  `java-maven-versions.yaml` takes no inputs and loads no allow-list:
  its one job publishes static JSON and runs no project code, so its
  harden-runner step blocks everything but a fixed `github.com:443`.
  The build job additionally honours `build_permit_egress_traffic`
  (boolean, default `false`): when true it runs harden-runner in audit
  for the build job only, which includes the SBOM and CBOM steps — for
  dependency fetches from CDNs impractical to enumerate in the
  allow-list — while every other job stays governed by
  `harden_runner_egress`. This is a first, build-scoped hook; per-job
  egress control can be generalised later if further lanes need it.
- Never interpolate `${{ }}` into `run:` blocks; env-mediate dynamic
  values (zizmor template-injection). `with:`-block interpolation is
  safe.
- Dual checkout switch on `gerrit_refspec`
  (`checkout-gerrit-change-action` when set, `actions/checkout`
  otherwise). `checkout_submodules` (boolean, default `false`) drives
  both paths' `submodules` input in every job that checks out, in both
  lanes: a submodule can carry modules, so the build, SBOM and CBOM
  must see the same tree. The legacy lane cloned submodules
  unconditionally; here it is opt-in. `checkout-gerrit-change-action`
  v1.1.0 initialised submodules on the base branch, then ran a plain
  `git submodule update` after switching to the change, which left a
  submodule the change adds or moves uninitialised; v1.1.1 fixed this
  and v1.1.2 also removes submodules the change drops. An
  "Initialise Gerrit change submodules" step after every Gerrit
  checkout still runs `git submodule sync` and
  `git submodule update --init`. Both are idempotent, so the step is
  harmless on a fixed pin and guards against a pin regression.

## Follow-ups

1. Design and implement the merge/release lanes (signing, Nexus2 staging,
   Model B data bus).
2. Wire the ONAP `cps` Gerrit verify/merge workflows onto these reusable
   workflows.
3. Drop the workflows' "Initialise Gerrit change submodules" steps
   and their `tests/test_wiring.py` rule, now that
   `checkout-gerrit-change-action` v1.1.1 initialises the submodules a
   change adds.
