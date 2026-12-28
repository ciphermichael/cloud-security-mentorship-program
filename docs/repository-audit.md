# Repository audit

This is the Stage 1 audit of the Cloud Security Mentorship Program repository, before its rebuild as the **Cloud Security Engineering Academy by CipherFort Security**. It is for the repository owner and for contributors to the rebuild.

- **Audited commit:** `6905e3a` on `main` (342 tracked files)
- **Audit date:** 28 December 2026
- **Status last updated:** 28 December 2026, after phase 3 of Stage 4
- **Next:** the proposed design is in [target-architecture.md](target-architecture.md), and progress is tracked in [rebuild-progress.md](rebuild-progress.md).

## Summary

The repository covers useful ground, but much of it does not work as documented. From a clean install, 5 of 19 project test suites pass. Two more pass once undeclared dependencies are added, and 12 cannot pass without code changes. The capstone Terraform does not parse. Two incident-response automations isolate systems with no approval step. Several tools report a safe result when they could not check anything.

The audit records 64 findings: 5 Critical, 30 High, 26 Medium and 3 Low.

Four problems matter most:

1. **Unsafe automation** (TEC-01, TEC-02). Instances are quarantined without dry-run, scope, approval or rollback.
2. **Supply-chain exposure** (TEC-03). Workflows that learners are meant to copy run third-party actions from moving references.
3. **False assurance** (TEC-14, TEC-17, TEC-18, TEC-21). Tools show "no activity", "100%", "COMPLIANT" or "ALLOW" when evidence is missing.
4. **Documents, code and tests describe different projects** (STR-01, STR-02, TEC-05).

The following is worth keeping once the findings against it are fixed: the KQL, Athena, CloudWatch and Splunk queries, project 03's check modules, the Falco rules, the forensics timeline, the posture scorer's structure, `shared/utils/`, and most of the theory in weeks 3-19.

## Severity

| Severity | Meaning |
| --- | --- |
| Critical | Could cause harm if used, or a core part of the programme cannot work |
| High | Gives wrong security results, or blocks a learner |
| Medium | Misleads, or fails in some conditions |
| Low | Affects quality or maintenance only |

## Status

| Status | Meaning |
| --- | --- |
| Open | No work has been done |
| In progress | Corrected in the rebuilt material, but other weeks, projects or the copy in `legacy/` still have the fault |
| Fixed | Corrected everywhere and tested |

The descriptions below record what was true at the audited commit.

## Method and limits

Each project was installed in its own Python 3.12.16 environment, using a copy of the repository. Tests ran with fake AWS credentials and moto. Where a finding says "reproduced", the fault was triggered by running the code against moto or a fixture. Other findings come from tool output or from reading the code against vendor documentation.

**No live cloud account was used.** These items were not executed and still need testing:

- Container builds, kind, Gatekeeper, Falco validation and ZAP, because Docker was not available
- KQL, Athena, CloudWatch Logs Insights and Splunk queries, which were only reviewed
- AWS, Azure and GitHub API behaviour beyond what moto and vendor documentation cover

File links point to the audited commit, so they will keep working after files move. Labels such as `08/src/…` mean the project with that current number.

## Findings index

| ID | Severity | Finding |
| --- | --- | --- |
| [TEC-01](#tec-01-instance-quarantine-runs-without-approval-dry-run-or-rollback) | Critical | Instance quarantine runs without approval, dry-run or rollback |
| [TEC-02](#tec-02-the-capstone-workflow-also-isolates-automatically) | Critical | The capstone workflow also isolates automatically |
| [TEC-03](#tec-03-workflows-use-third-party-actions-from-moving-references) | Critical | Workflows use third-party actions from moving references |
| [TEC-04](#tec-04-capstone-terraform-does-not-parse) | Critical | Capstone Terraform does not parse |
| [TEC-05](#tec-05-12-of-19-test-suites-cannot-pass) | Critical | 12 of 19 test suites cannot pass |
| [STR-01](#str-01-readmes-and-steps-files-point-to-about-55-files-that-do-not-exist) | High | READMEs and STEPS files point to about 55 files that do not exist |
| [STR-02](#str-02-three-competing-designs-per-project) | High | Three competing designs per project |
| [STR-03](#str-03-no-ci-runs-in-this-repository) | High | No CI runs in this repository |
| [STR-04](#str-04-imports-work-from-only-one-directory) | High | Imports work from only one directory |
| [CUR-01](#cur-01-no-foundations-phase) | High | No foundations phase |
| [CUR-02](#cur-02-google-cloud-is-not-taught) | High | Google Cloud is not taught |
| [CUR-03](#cur-03-no-assessment-framework) | High | No assessment framework |
| [CUR-04](#cur-04-learner-and-mentor-material-are-mixed) | High | Learner and mentor material are mixed |
| [CUR-05](#cur-05-interview-material-supplies-invented-results) | High | Interview material supplies invented results |
| [TEC-06](#tec-06-capstone-ci-hides-failures) | High | Capstone CI hides failures |
| [TEC-07](#tec-07-project-12s-pipeline-is-invalid-and-its-gates-do-not-work) | High | Project 12's pipeline is invalid and its gates do not work |
| [TEC-08](#tec-08-project-12s-custom-semgrep-rules-mostly-never-match) | High | Project 12's custom Semgrep rules mostly never match |
| [TEC-09](#tec-09-security-group-checks-miss-real-exposure) | High | Security group checks miss real exposure |
| [TEC-10](#tec-10-storage-scanner-crashes-on-the-buckets-it-should-flag) | High | Storage scanner crashes on the buckets it should flag |
| [TEC-12](#tec-12-privilege-escalation-alerts-can-be-lost) | High | Privilege-escalation alerts can be lost |
| [TEC-14](#tec-14-threat-hunts-report-no-activity-when-they-cannot-see-any) | High | Threat hunts report no activity when they cannot see any |
| [TEC-15](#tec-15-several-sentinel-rules-are-invalid-or-detect-the-wrong-thing) | High | Several Sentinel rules are invalid or detect the wrong thing |
| [TEC-17](#tec-17-compliance-score-is-100-when-nothing-was-checked) | High | Compliance score is 100% when nothing was checked |
| [TEC-18](#tec-18-iso-assessor-treats-missing-evidence-as-compliance) | High | ISO assessor treats missing evidence as compliance |
| [TEC-19](#tec-19-capstone-detection-engine-ignores-thresholds) | High | Capstone detection engine ignores thresholds |
| [TEC-21](#tec-21-zero-trust-validator-fails-open) | High | Zero Trust validator fails open |
| [TEC-22](#tec-22-password-rotation-can-lock-out-the-database) | High | Password rotation can lock out the database |
| [TEC-25](#tec-25-waf-monitor-misses-attacks-in-the-query-string) | High | WAF monitor misses attacks in the query string |
| [TEC-28](#tec-28-dashboard-shows-demo-data-as-if-it-were-real) | High | Dashboard shows demo data as if it were real |
| [TEC-29](#tec-29-learners-are-told-to-expose-cloud-keys-and-findings-publicly) | High | Learners are told to expose cloud keys and findings publicly |
| [TEC-30](#tec-30-shared-html-report-allows-script-injection) | High | Shared HTML report allows script injection |
| [TEC-35](#tec-35-weekly-guides-contain-commands-and-policies-that-fail-or-do-harm) | High | Weekly guides contain commands and policies that fail or do harm |
| [LRN-01](#lrn-01-cleanup-guidance-is-rare-and-incomplete) | High | Cleanup guidance is rare and incomplete |
| [LRN-02](#lrn-02-costs-and-permissions-are-not-stated) | High | Costs and permissions are not stated |
| [LRN-03](#lrn-03-labs-lack-expected-output-and-troubleshooting) | High | Labs lack expected output and troubleshooting |
| [STR-05](#str-05-55-gitkeep-files-stand-in-for-content) | Medium | 55 `.gitkeep` files stand in for content |
| [STR-06](#str-06-week-and-project-numbers-do-not-line-up) | Medium | Week and project numbers do not line up |
| [STR-07](#str-07-root-governance-and-onboarding-files-are-missing) | Medium | Root governance and onboarding files are missing |
| [CUR-06](#cur-06-weekly-depth-is-uneven) | Medium | Weekly depth is uneven |
| [CUR-07](#cur-07-framework-edition-is-out-of-date-and-there-is-no-certification-roadmap) | Medium | Framework edition is out of date and there is no certification roadmap |
| [CUR-08](#cur-08-sentinel-labs-use-a-portal-that-is-being-withdrawn) | Medium | Sentinel labs use a portal that is being withdrawn |
| [CUR-09](#cur-09-retired-attck-techniques-are-taught) | Medium | Retired ATT&CK techniques are taught |
| [TEC-11](#tec-11-iam-analyser-ignores-its-own-check-modules) | Medium | IAM analyser ignores its own check modules |
| [TEC-13](#tec-13-escalation-coverage-is-overstated) | Medium | Escalation coverage is overstated |
| [TEC-16](#tec-16-github-monitor-misreports-errors-and-advertises-a-check-it-lacks) | Medium | GitHub monitor misreports errors and advertises a check it lacks |
| [TEC-20](#tec-20-threat-intelligence-lookups-fail-to-clean) | Medium | Threat intelligence lookups fail to CLEAN |
| [TEC-23](#tec-23-vault-lab-exposes-a-root-token) | Medium | Vault lab exposes a root token |
| [TEC-24](#tec-24-vault-audit-analyser-crashes-on-normal-log-entries) | Medium | Vault audit analyser crashes on normal log entries |
| [TEC-26](#tec-26-insider-threat-engine-does-not-raise-time-based-alerts-on-raw-events) | Medium | Insider-threat engine does not raise time-based alerts on raw events |
| [TEC-27](#tec-27-risk-scores-move-the-wrong-way) | Medium | Risk scores move the wrong way |
| [TEC-31](#tec-31-forensics-commands-do-nothing) | Medium | Forensics commands do nothing |
| [TEC-32](#tec-32-other-documented-commands-fail) | Medium | Other documented commands fail |
| [TEC-33](#tec-33-kubernetes-policies-cannot-be-installed-as-described) | Medium | Kubernetes policies cannot be installed as described |
| [TEC-34](#tec-34-container-project-describes-images-that-do-not-exist) | Medium | Container project describes images that do not exist |
| [TEC-36](#tec-36-guides-pipe-remote-scripts-to-a-shell-and-use-retired-tools) | Medium | Guides pipe remote scripts to a shell and use retired tools |
| [TEC-37](#tec-37-dependencies-are-missing-unpinned-or-vulnerable) | Medium | Dependencies are missing, unpinned or vulnerable |
| [TEC-38](#tec-38-shared-detection-queries-have-errors) | Medium | Shared detection queries have errors |
| [LRN-04](#lrn-04-no-setup-or-prerequisites-path) | Medium | No setup or prerequisites path |
| [LRN-05](#lrn-05-no-accessible-local-first-option) | Medium | No accessible, local-first option |
| [LRN-06](#lrn-06-projects-have-no-maturity-label-or-stated-limits) | Medium | Projects have no maturity label or stated limits |
| [LRN-07](#lrn-07-authorisation-boundaries-are-not-stated) | Medium | Authorisation boundaries are not stated |
| [STR-08](#str-08-twenty-one-duplicate-gitignore-files) | Low | Twenty-one duplicate `.gitignore` files |
| [STR-09](#str-09-inconsistent-names-and-markdown-style) | Low | Inconsistent names and Markdown style |
| [TEC-39](#tec-39-code-quality-warnings) | Low | Code quality warnings |

## A. Structural findings

### STR-01 READMEs and STEPS files point to about 55 files that do not exist

- **Severity:** High
- **Status:** In progress. CI now fails on a missing path outside `legacy/`.
- **Affected:** [`01/README.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/01-network-security-auditor/README.md), [`08/README.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/08-automated-incident-response/README.md), [`15/README.md:43`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/README.md#L43), [`19/STEPS.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/19-zero-trust-implementation/STEPS.md), [`20/STEPS.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/20-cloud-security-posture-scoring/STEPS.md)
- **Description:** A path check of every project document found about 55 references to missing files. Examples: `sg_checker.py` (01), `bucket_checker.py` (02), `hunter.py` (05), `src/lambdas/*.py` (08), `cis_checker.py` (09), `k8s_auditor.py` (11), `dashboard/app.py` and `api/app.py` (15), `correlator.py` and `mitre_mapper.py` (18), `jit_access.py` (19), `collectors/*` (20).
- **Why it matters:** A learner following the instructions stops at the first missing file, and a reviewer concludes the project was never run.
- **Correction:** Rewrite each project's documents from the code that exists. Add a CI check that fails on references to missing paths.

### STR-02 Three competing designs per project

- **Severity:** High
- **Status:** In progress. Project 02 has one design.
- **Affected:** [`04/tests`](https://github.com/ciphermichael/cloud-security-mentorship-program/tree/6905e3adeb801360c7268998b658250e15a4d5c3/projects/04-iam-privilege-escalation-detector/tests), [`05/tests`](https://github.com/ciphermichael/cloud-security-mentorship-program/tree/6905e3adeb801360c7268998b658250e15a4d5c3/projects/05-cloudtrail-threat-hunting/tests), [`07/tests`](https://github.com/ciphermichael/cloud-security-mentorship-program/tree/6905e3adeb801360c7268998b658250e15a4d5c3/projects/07-github-security-monitoring/tests), [`14/tests`](https://github.com/ciphermichael/cloud-security-mentorship-program/tree/6905e3adeb801360c7268998b658250e15a4d5c3/projects/14-insider-threat-detection/tests), [`04/STEPS.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/04-iam-privilege-escalation-detector/STEPS.md)
- **Description:** The `src/` code, the STEPS guide and the tests describe different modules and class names. Tests were written against the reference code in the weekly guides, not against `src/`. For example, project 05 tests import `ThreatHunter` and project 14 tests import `UEBAEngine`; neither class exists.
- **Why it matters:** This is the root cause of most test failures, and it means no single description of a project can be trusted.
- **Correction:** Choose one implementation per project, delete the rest and derive tests and documents from it.

### STR-03 No CI runs in this repository

- **Severity:** High
- **Status:** Fixed. Quality checks run on every pull request.
- **Affected:** [`12/.github/workflows/devsecops_pipeline.yml`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/12-devsecops-pipeline/.github/workflows/devsecops_pipeline.yml), [`15/.github/workflows/ci_cd.yml`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/.github/workflows/ci_cd.yml), [`10/ci_cd/security-gate.yml`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/10-container-security-framework/ci_cd/security-gate.yml)
- **Description:** There is no `.github/` directory at the root. The workflow files sit inside project folders, where GitHub does not run them.
- **Why it matters:** Nothing has ever checked the code automatically, which is how 14 of 19 suites came to fail from a clean install.
- **Correction:** Add root workflows for lint, tests, Terraform validation, secret scanning, Markdown and links. Label project workflows as templates.

### STR-04 Imports work from only one directory

- **Severity:** High
- **Status:** In progress. `shared/python` is an installable package, and CI rejects `sys.path` edits.
- **Affected:** [`01/src/auditor.py:12`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/01-network-security-auditor/src/auditor.py#L12), [`02/src/scanner.py:13`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/02-storage-security-scanner/src/scanner.py#L13), [`03/src/reporter.py:11`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/03-iam-security-analyser/src/reporter.py#L11), [`03/src/analyser.py:14`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/03-iam-security-analyser/src/analyser.py#L14), [`04/src/detection_engine.py:16`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/04-iam-privilege-escalation-detector/src/detection_engine.py#L16), [`05/src/threat_hunter.py:9`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/05-cloudtrail-threat-hunting/src/threat_hunter.py#L9), [`09/src/audit_engine.py:9`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/09-cloud-compliance-audit/src/audit_engine.py#L9), [`15/ingestion/cloudtrail_ingestor.py:4`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/ingestion/cloudtrail_ingestor.py#L4), [`15/compliance/iso27001_assessor.py:3`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/compliance/iso27001_assessor.py#L3)
- **Description:** Twelve source files edit `sys.path` to reach `shared/`, mostly with paths relative to the current directory. `03/src/reporter.py` resolves to the wrong folder and always fails with `No module named 'utils'`. The project 01 auditor fails when run from `src/`.
- **Why it matters:** The same command works or fails depending on where the learner stands, and the code cannot be packaged for Lambda.
- **Correction:** Turn `shared/` into one installable package under `shared/python/` and remove every `sys.path` edit.

### STR-05 55 `.gitkeep` files stand in for content

- **Severity:** Medium
- **Status:** In progress. None remain outside `legacy/`.
- **Affected:** [`10/secure_dockerfiles/nginx/.gitkeep`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/10-container-security-framework/secure_dockerfiles/nginx/.gitkeep), [`10/secure_dockerfiles/node_app/.gitkeep`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/10-container-security-framework/secure_dockerfiles/node_app/.gitkeep), [`06/workbooks/.gitkeep`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/06-azure-sentinel-detection/workbooks/.gitkeep)
- **Description:** 55 of 342 tracked files are `.gitkeep`, and some sit in directories that already contain files. Several mark features the README describes as present.
- **Why it matters:** Empty directories make the repository look more complete than it is.
- **Correction:** Remove them. Create a directory only when it has content.

### STR-06 Week and project numbers do not line up

- **Severity:** Medium
- **Status:** In progress. Project 02 and week 5 use the new mapping.
- **Affected:** [`CURRICULUM.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/CURRICULUM.md), [`02/src/scanner.py`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/02-storage-security-scanner/src/scanner.py), [`02/STEPS.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/02-storage-security-scanner/STEPS.md), [`05/STEPS.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/05-cloudtrail-threat-hunting/STEPS.md), [`07/README.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/07-github-security-monitoring/README.md)
- **Description:** Project 07 says Week 8 but belongs to week 7. Project 02 says Week 3 in source and Week 2 in STEPS. Projects 16, 17 and 20 map to no week, and weeks 14 and 19 have no project.
- **Why it matters:** Learners cannot tell which project supports which week.
- **Correction:** Adopt the mapping in `docs/target-architecture.md` and generate the index from one source.

### STR-07 Root governance and onboarding files are missing

- **Severity:** Medium
- **Status:** Fixed. The policies, templates and onboarding documents exist.
- **Affected:** [`README.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/README.md), [`CONTRIBUTING.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/CONTRIBUTING.md)
- **Description:** There is no `SECURITY.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`, issue or pull request template, or `docs/` directory.
- **Why it matters:** A security training repository needs a disclosure route and a safe-use policy, and new learners need a starting point.
- **Correction:** Add these files and the onboarding documents in Stages 2-3.

### STR-08 Twenty-one duplicate `.gitignore` files

- **Severity:** Low
- **Status:** In progress. One root file serves all rebuilt material.
- **Affected:** [`.gitignore`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/.gitignore), [`01/.gitignore`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/01-network-security-auditor/.gitignore)
- **Description:** The root and every project carry their own `.gitignore`, with largely repeated rules.
- **Why it matters:** Changes must be made 21 times, and gaps are easy to miss.
- **Correction:** Keep one root file.

### STR-09 Inconsistent names and Markdown style

- **Severity:** Low
- **Status:** In progress. Rebuilt pages pass the linter.
- **Affected:** [`README.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/README.md), [`CURRICULUM.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/CURRICULUM.md)
- **Description:** The text mixes Program and Programme, and Azure AD and Entra ID. The Markdown linter reports 775 long lines, 210 heading-spacing, 165 code-fence-spacing, 101 list-spacing and 55 unlabelled code-block warnings.
- **Why it matters:** It reads as unedited, and old product names do not match what learners see in the portal.
- **Correction:** Use British English and Entra ID throughout, and enforce an agreed Markdown configuration in CI.

## B. Curriculum findings

### CUR-01 No foundations phase

- **Severity:** High
- **Status:** Fixed. Weeks 1 to 4 teach Linux, Git, networking, Python and cloud models.
- **Affected:** [`week-01`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-01/README.md), [`week-02`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-02/README.md), [`week-03`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-03/README.md)
- **Description:** Week 1 opens with VPC design and boto3. No week teaches Linux, networking, Python or Git.
- **Why it matters:** The programme cannot take a beginner to a junior role if the first exercise assumes the skills.
- **Correction:** Add weeks 1-4 as specified in the target architecture.

### CUR-02 Google Cloud is not taught

- **Severity:** High
- **Status:** In progress. Weeks 4 to 9 compare Google Cloud with AWS and Azure.
- **Affected:** [`CURRICULUM.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/CURRICULUM.md), [`13/src/models/finding.py:14`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/13-multi-cloud-dashboard/src/models/finding.py#L14)
- **Description:** GCP appears only as a label in project 13's finding model. No week, lab or collector covers it.
- **Why it matters:** The brief promises AWS, Azure and GCP coverage.
- **Correction:** Cover GCP in weeks 4, 5, 6 and 9 and say plainly where depth is lower than for AWS and Azure.

### CUR-03 No assessment framework

- **Severity:** High
- **Status:** In progress. The framework is published, and weeks 1 to 20 have rubrics and knowledge checks.
- **Affected:** [`CURRICULUM.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/CURRICULUM.md), [`week-01`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-01/README.md), [`week-24`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-24/README.md)
- **Description:** No weekly guide contains a rubric, knowledge check or marking weight.
- **Why it matters:** Mentors cannot mark consistently and learners cannot tell what a pass looks like.
- **Correction:** Add a rubric and knowledge check to every week, using the 30/25/20/10/15 weighting from the brief.

### CUR-04 Learner and mentor material are mixed

- **Severity:** High
- **Status:** In progress. Weeks 1 to 20 have separate teaching guides, and assignment solutions are in a private repository.
- **Affected:** [`week-03`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-03/README.md), [`week-12`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-12/README.md), [`week-24`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-24/README.md)
- **Description:** 23 of 24 weekly guides combine learner tasks with mentor notes, and several include full reference implementations.
- **Why it matters:** Learners see answers before trying the exercise.
- **Correction:** Split into the eight-file template. Put teaching guides in `instructor/` and assignment solutions in the private repository.

### CUR-05 Interview material supplies invented results

- **Severity:** High
- **Status:** In progress. The portfolio guide explains how to report measured results.
- **Affected:** [`02/README.md:29`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/02-storage-security-scanner/README.md#L29), [`05/README.md:55`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/05-cloudtrail-threat-hunting/README.md#L55), [`09/README.md:35`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/09-cloud-compliance-audit/README.md#L35), [`12/README.md:32`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/12-devsecops-pipeline/README.md#L32), [`CURRICULUM.md:155`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/CURRICULUM.md#L155), [`CURRICULUM.md:493`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/CURRICULUM.md#L493), [`week-06:189`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-06/README.md#L189), [`week-24:169`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-24/README.md#L169), [`week-24:174`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-24/README.md#L174), [`week-24:268`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-24/README.md#L268)
- **Description:** Talking points give learners outcomes such as MTTR falling from hours to minutes and a vulnerability escape rate falling from 30% to under 5%. Nothing in the repository measured them. Week 24 also shows a hardcoded 78% coverage badge.
- **Why it matters:** A learner who repeats these in an interview is making a false claim, which could cost them the job and damage the programme's name.
- **Correction:** Replace them with prompts that make learners record their own measured results.

### CUR-06 Weekly depth is uneven

- **Severity:** Medium
- **Status:** In progress. Weeks 1 to 20 use one template, and CI checks it.
- **Affected:** [`week-01`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-01/README.md), [`week-02`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-02/README.md), [`week-16`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-16/README.md), [`week-22`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-22/README.md)
- **Description:** Guides range from 79 lines (week 2) to 615 (week 22). The two shortest are the first two a learner meets.
- **Why it matters:** Learners get the least help when they need it most.
- **Correction:** Apply one template and a minimum content checklist to every week.

### CUR-07 Framework edition is out of date and there is no certification roadmap

- **Severity:** Medium
- **Status:** In progress. The certification roadmap is published and dated.
- **Affected:** [`week-10:41`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-10/README.md#L41), [`week-24:391`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-24/README.md#L391)
- **Description:** Week 10 cites 114 ISO 27001 Annex A controls, which is the 2013 edition; the 2022 edition has 93. SC-200 in week 24 is the only certification named. A roadmap must reflect that [AZ-500 retired on 31 August 2026](https://learn.microsoft.com/en-us/credentials/certifications/azure-security-engineer/) and that the AWS specialty exam is now [SCS-C03](https://aws.amazon.com/certification/certified-security-specialty/).
- **Why it matters:** Learners would work from a superseded standard and, without a dated roadmap, could prepare for an exam they can no longer sit.
- **Correction:** Target SC-500 and SCS-C03, use ISO 27001:2022, and date every certification statement.

### CUR-08 Sentinel labs use a portal that is being withdrawn

- **Severity:** Medium
- **Status:** In progress. Week 10 uses the Defender portal and gives the withdrawal date.
- **Affected:** [`week-06`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-06/README.md), [`06/STEPS.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/06-azure-sentinel-detection/STEPS.md)
- **Description:** The verification steps send learners to the Azure portal. Microsoft states that Sentinel [is not supported there after 31 March 2027](https://learn.microsoft.com/en-us/azure/sentinel/overview).
- **Why it matters:** The instructions will stop working about three months after this audit.
- **Correction:** Write the labs for the Microsoft Defender portal.

### CUR-09 Retired ATT&CK techniques are taught

- **Severity:** Medium
- **Status:** In progress. Week 11 uses ATT&CK v20.2, and its checker rejects the retired technique IDs that it knows.
- **Affected:** [`week-11:264`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-11/README.md#L264), [`week-11:322`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-11/README.md#L322), [`10/falco_rules/custom_container_rules.yaml`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/10-container-security-framework/falco_rules/custom_container_rules.yaml)
- **Description:** T1043 is deprecated and T1215 now redirects to T1547.006.
- **Why it matters:** Detection mappings built on retired IDs do not appear in current ATT&CK coverage tools.
- **Correction:** Map to current IDs and record the ATT&CK version used.

## C. Technical findings

### TEC-01 Instance quarantine runs without approval, dry-run or rollback

- **Severity:** Critical
- **Status:** Open
- **Affected:** [`08/src/playbooks/ec2_compromise.py:77`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/08-automated-incident-response/src/playbooks/ec2_compromise.py#L77), [`08/src/playbooks/ec2_compromise.py:256`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/08-automated-incident-response/src/playbooks/ec2_compromise.py#L256), [`08/src/playbooks/ec2_compromise.py:271`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/08-automated-incident-response/src/playbooks/ec2_compromise.py#L271)
- **Description:** The Lambda replaces an instance's security groups for any finding with severity 7.0 or higher. There is no dry-run mode, account or tag scope, approval step, idempotency check or rollback procedure. Isolation happens before evidence is preserved, and errors return `statusCode: 500`, which an asynchronous Lambda invocation treats as success, so failures are not retried.
- **Why it matters:** One false positive can take a production service offline. The brief forbids automatic isolation without controls.
- **Correction:** Fix this project first in Stage 5: dry-run by default, an explicit allow-list, an approval gate, saved original security groups, a restore command, audit logging and raised errors.

### TEC-02 The capstone workflow also isolates automatically

- **Severity:** Critical
- **Status:** Open
- **Affected:** [`15/soar/step_functions/ir_workflow.json:3`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/soar/step_functions/ir_workflow.json#L3), [`15/soar/step_functions/ir_workflow.json:11`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/soar/step_functions/ir_workflow.json#L11), [`15/soar/step_functions/ir_workflow.json:16`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/soar/step_functions/ir_workflow.json#L16)
- **Description:** `QuarantineInstance` runs with no approval state. `WaitForAcknowledgement` always escalates, the state name `AssessSevertiy` is misspelt, and the Lambda functions it calls are not deployed by the Terraform.
- **Why it matters:** The flagship project teaches the unsafe pattern that the programme should warn against.
- **Correction:** Redesign with a task-token approval gate, dry-run and recovery path, then test it with Step Functions Local or mocked integrations.

### TEC-03 Workflows use third-party actions from moving references

- **Severity:** Critical
- **Status:** In progress. All root workflows are pinned, and CI enforces it.
- **Affected:** [`10/ci_cd/security-gate.yml:33`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/10-container-security-framework/ci_cd/security-gate.yml#L33), [`10/ci_cd/security-gate.yml:43`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/10-container-security-framework/ci_cd/security-gate.yml#L43), [`12/.github/workflows/devsecops_pipeline.yml:80`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/12-devsecops-pipeline/.github/workflows/devsecops_pipeline.yml#L80), [`12/.github/workflows/devsecops_pipeline.yml:159`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/12-devsecops-pipeline/.github/workflows/devsecops_pipeline.yml#L159), [`12/.github/workflows/devsecops_pipeline.yml:185`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/12-devsecops-pipeline/.github/workflows/devsecops_pipeline.yml#L185), [`12/.github/workflows/devsecops_pipeline.yml:216`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/12-devsecops-pipeline/.github/workflows/devsecops_pipeline.yml#L216), [`15/.github/workflows/ci_cd.yml:27`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/.github/workflows/ci_cd.yml#L27), [`week-11:365`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-11/README.md#L365), [`week-13:294`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-13/README.md#L294), [`week-13:328`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-13/README.md#L328), [`week-07:92`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-07/README.md#L92)
- **Description:** None of the 77 `uses:` references is pinned to a commit SHA. Ten use `trivy-action@master` and two use `checkov-action@master`. Week 7 tells learners that `checkout@v4` is pinned to a SHA, which is wrong. In March 2026 attackers [hijacked trivy-action tags and released a malicious Trivy version](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23).
- **Why it matters:** Anyone copying these workflows gives a third party's latest code access to their repository and secrets.
- **Correction:** Pin every action to a full commit SHA with a version comment, set least-privilege `permissions`, and enforce it with a CI check.

### TEC-04 Capstone Terraform does not parse

- **Severity:** Critical
- **Status:** Open
- **Affected:** [`15/infrastructure/terraform/main.tf:36`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/infrastructure/terraform/main.tf#L36), [`15/infrastructure/terraform/main.tf:198`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/infrastructure/terraform/main.tf#L198), [`15/infrastructure/terraform/variables.tf:1`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/infrastructure/terraform/variables.tf#L1)
- **Description:** `terraform init`, `validate` and `fmt` all fail on syntax. Reading past the errors, the design also lacks a CloudTrail bucket policy, a KMS key policy, the `ir_handler.zip` artefact, a Lambda invoke permission and any permissions on its IAM roles. It hardcodes a backend bucket and defaults `environment` to production.
- **Why it matters:** The final project cannot be deployed. Scanners also assessed no resources in it, so a clean scan result means nothing.
- **Correction:** Rebuild it as modules on the new project 10 baseline, default to a development environment, and require `fmt`, `validate` and a policy scan in CI.

### TEC-05 12 of 19 test suites cannot pass

- **Severity:** Critical
- **Status:** In progress. Project 02 and `shared/python` have passing suites.
- **Affected:** [`01/tests`](https://github.com/ciphermichael/cloud-security-mentorship-program/tree/6905e3adeb801360c7268998b658250e15a4d5c3/projects/01-network-security-auditor/tests), [`02/tests`](https://github.com/ciphermichael/cloud-security-mentorship-program/tree/6905e3adeb801360c7268998b658250e15a4d5c3/projects/02-storage-security-scanner/tests), [`03/tests`](https://github.com/ciphermichael/cloud-security-mentorship-program/tree/6905e3adeb801360c7268998b658250e15a4d5c3/projects/03-iam-security-analyser/tests), [`04/tests`](https://github.com/ciphermichael/cloud-security-mentorship-program/tree/6905e3adeb801360c7268998b658250e15a4d5c3/projects/04-iam-privilege-escalation-detector/tests), [`05/tests`](https://github.com/ciphermichael/cloud-security-mentorship-program/tree/6905e3adeb801360c7268998b658250e15a4d5c3/projects/05-cloudtrail-threat-hunting/tests), [`07/tests`](https://github.com/ciphermichael/cloud-security-mentorship-program/tree/6905e3adeb801360c7268998b658250e15a4d5c3/projects/07-github-security-monitoring/tests), [`08/tests`](https://github.com/ciphermichael/cloud-security-mentorship-program/tree/6905e3adeb801360c7268998b658250e15a4d5c3/projects/08-automated-incident-response/tests), [`09/tests`](https://github.com/ciphermichael/cloud-security-mentorship-program/tree/6905e3adeb801360c7268998b658250e15a4d5c3/projects/09-cloud-compliance-audit/tests), [`14/tests`](https://github.com/ciphermichael/cloud-security-mentorship-program/tree/6905e3adeb801360c7268998b658250e15a4d5c3/projects/14-insider-threat-detection/tests), [`15/tests`](https://github.com/ciphermichael/cloud-security-mentorship-program/tree/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/tests), [`16/tests`](https://github.com/ciphermichael/cloud-security-mentorship-program/tree/6905e3adeb801360c7268998b658250e15a4d5c3/projects/16-cloud-waf-security-monitor/tests), [`19/tests`](https://github.com/ciphermichael/cloud-security-mentorship-program/tree/6905e3adeb801360c7268998b658250e15a4d5c3/projects/19-zero-trust-implementation/tests)
- **Description:** These suites fail even with every undeclared dependency added. The causes are removed moto 4 decorators such as `mock_ec2` and `mock_s3`, and imports of classes and functions that do not exist. See [Test results](#test-results).
- **Why it matters:** The READMEs present tested projects, and the tests prove the opposite.
- **Correction:** Rewrite the suites against the real code with moto 5's `mock_aws`, and gate merges on them.

### TEC-06 Capstone CI hides failures

- **Severity:** High
- **Status:** Open
- **Affected:** [`15/.github/workflows/ci_cd.yml:21`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/.github/workflows/ci_cd.yml#L21), [`15/.github/workflows/ci_cd.yml:25`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/.github/workflows/ci_cd.yml#L25), [`15/.github/workflows/ci_cd.yml:48`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/.github/workflows/ci_cd.yml#L48), [`15/.github/workflows/ci_cd.yml:72`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/.github/workflows/ci_cd.yml#L72), [`15/.github/workflows/ci_cd.yml:83`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/.github/workflows/ci_cd.yml#L83)
- **Description:** Bandit runs with `--exit-zero`, Trivy with `exit-code: 0`, and pip-audit, Semgrep and the unit tests with `|| true`. The deployment jobs only print text, and the production job can never run.
- **Why it matters:** The pipeline would report success for broken or vulnerable code.
- **Correction:** Make the gates block, and implement or remove the deployment jobs.

### TEC-07 Project 12's pipeline is invalid and its gates do not work

- **Severity:** High
- **Status:** Open
- **Affected:** [`12/.github/workflows/devsecops_pipeline.yml:208`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/12-devsecops-pipeline/.github/workflows/devsecops_pipeline.yml#L208), [`12/STEPS.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/12-devsecops-pipeline/STEPS.md), [`12/sample_app`](https://github.com/ciphermichael/cloud-security-mentorship-program/tree/6905e3adeb801360c7268998b658250e15a4d5c3/projects/12-devsecops-pipeline/sample_app)
- **Description:** actionlint rejects the file because `hashFiles` is not available in a job-level `if`. The pip-audit gate reads fields that its output does not contain, and DAST depends on a Compose file that is missing. The sample app also cannot start from its own requirements: `ImportError: cannot import name 'url_quote' from 'werkzeug.urls'`.
- **Why it matters:** The project that teaches security gates has none that work, and DAST has no target.
- **Correction:** Rebuild the workflow, make the vulnerable app start, and add tests proving that each gate fails on a seeded defect.

### TEC-08 Project 12's custom Semgrep rules mostly never match

- **Severity:** High
- **Status:** Open
- **Affected:** [`12/src/semgrep_rules/custom-security-rules.yaml`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/12-devsecops-pipeline/src/semgrep_rules/custom-security-rules.yaml)
- **Description:** The file is invalid because one rule uses an unbound `$VALUE`. Only 2 of the 7 rules fire on the project's own vulnerable app. The SQL injection, `shell=True`, MD5 and secret rules list alternatives under `patterns`, which requires all of them to match.
- **Why it matters:** The scanner reports clean code where known vulnerabilities exist.
- **Correction:** Use `pattern-either`, and add positive and negative Semgrep test cases for each rule.

### TEC-09 Security group checks miss real exposure

- **Severity:** High
- **Status:** Open
- **Affected:** [`01/src/checks/security_groups.py:47`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/01-network-security-auditor/src/checks/security_groups.py#L47), [`01/src/checks/security_groups.py:93`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/01-network-security-auditor/src/checks/security_groups.py#L93)
- **Description:** Reproduced with moto: a rule opening ports 20-30 to `0.0.0.0/0` is not reported as open SSH, and SSH open to `::/0` is not reported at all.
- **Why it matters:** False negatives in an audit tool are worse than having no tool.
- **Correction:** Test for port-range overlap and treat IPv4 and IPv6 the same way.

### TEC-10 Storage scanner crashes on the buckets it should flag

- **Severity:** High
- **Status:** Open
- **Affected:** [`02/src/scanner.py:92`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/02-storage-security-scanner/src/scanner.py#L92), [`02/src/scanner.py:144`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/02-storage-security-scanner/src/scanner.py#L144)
- **Description:** Reproduced with moto: a bucket without Public Access Block raises `AttributeError`, because boto3 does not model `NoSuchPublicAccessBlockConfiguration` as a client exception. The encryption check uses the same pattern. The tool also ignores bucket policies and reads only the first 20 objects.
- **Why it matters:** The riskiest buckets are the ones that stop the scan.
- **Correction:** Catch `ClientError` and inspect the error code, evaluate bucket policies, and report sampling limits.

### TEC-11 IAM analyser ignores its own check modules

- **Severity:** Medium
- **Status:** Fixed. Project 02 has one set of checks with unique IDs, and all of them run.
- **Affected:** [`03/src/analyser.py:58`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/03-iam-security-analyser/src/analyser.py#L58), [`03/src/checks`](https://github.com/ciphermichael/cloud-security-mentorship-program/tree/6905e3adeb801360c7268998b658250e15a4d5c3/projects/03-iam-security-analyser/src/checks)
- **Description:** `analyser.py` never imports `src/checks/`. Both define `IAM-00x` IDs, with different meanings.
- **Why it matters:** The better checks never run, and a finding ID is ambiguous.
- **Correction:** Make the analyser run the check modules and give each check one unique ID.

### TEC-12 Privilege-escalation alerts can be lost

- **Severity:** High
- **Status:** Open
- **Affected:** [`04/src/lambda/alert_handler.py:46`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/04-iam-privilege-escalation-detector/src/lambda/alert_handler.py#L46), [`04/src/lambda/alert_handler.py:53`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/04-iam-privilege-escalation-detector/src/lambda/alert_handler.py#L53), [`04/src/lambda/alert_handler.py:111`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/04-iam-privilege-escalation-detector/src/lambda/alert_handler.py#L111), [`04/src/lambda/alert_handler.py:116`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/04-iam-privilege-escalation-detector/src/lambda/alert_handler.py#L116), [`04/src/detection_engine.py:185`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/04-iam-privilege-escalation-detector/src/detection_engine.py#L185)
- **Description:** Three faults were reproduced. A null `requestParameters` crashes the parser. `AttachGroupPolicy`, `PutRolePolicy` and `CreateFunction20150331` are in the event pattern but have no handler. An SSO role ARN produces a 133-character subject, and SNS [allows fewer than 100](https://docs.aws.amazon.com/sns/latest/api/API_Publish.html); the handler catches the exception, so the alert disappears.
- **Why it matters:** An attacker's escalation would go unreported with no sign of failure.
- **Correction:** Handle null fields, cover every listed event, shorten the subject, and raise errors to a dead-letter queue.

### TEC-13 Escalation coverage is overstated

- **Severity:** Medium
- **Status:** Open
- **Affected:** [`04/src/detection_engine.py:6`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/04-iam-privilege-escalation-detector/src/detection_engine.py#L6), [`04/src/detection_engine.py:43`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/04-iam-privilege-escalation-detector/src/detection_engine.py#L43), [`04/STEPS.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/04-iam-privilege-escalation-detector/STEPS.md), [`week-05`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-05/README.md)
- **Description:** The code claims 15+ paths and implements 8; week 5 claims 15 and maps 12. One Athena query joins on `PassRole`, which [CloudTrail never logs](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html). EP-002 relies on `InvokeFunction`, a data event that `LookupEvents` does not return.
- **Why it matters:** Users believe they are covered for paths that are not detected.
- **Correction:** Publish a coverage table generated from the rules, and detect role passing through the service call that receives the role.

### TEC-14 Threat hunts report no activity when they cannot see any

- **Severity:** High
- **Status:** In progress. The week 11 checker refuses 'nothing found' when a source has a gap.
- **Affected:** [`05/src/threat_hunter.py:29`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/05-cloudtrail-threat-hunting/src/threat_hunter.py#L29), [`05/src/threat_hunter.py:74`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/05-cloudtrail-threat-hunting/src/threat_hunter.py#L74), [`05/src/threat_hunter.py:126`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/05-cloudtrail-threat-hunting/src/threat_hunter.py#L126)
- **Description:** The exfiltration hunt looks for S3 `GetObject` through `LookupEvents`, which [does not return data events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html). Query errors are logged at debug level, and the phase still prints a green tick with 'No activity'.
- **Why it matters:** An analyst would close an investigation on false evidence.
- **Correction:** Query data events through Athena or CloudTrail Lake, and show 'not assessed' for errors and missing sources.

### TEC-15 Several Sentinel rules are invalid or detect the wrong thing

- **Severity:** High
- **Status:** In progress. Week 10 has new rules with sample data. CI checks their syntax with Microsoft's parser.
- **Affected:** [`06/detection_rules/exfiltration/09-mass-mailbox-forward.kql`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/06-azure-sentinel-detection/detection_rules/exfiltration/09-mass-mailbox-forward.kql), [`06/detection_rules/defence_evasion/16-audit-log-disabled.kql`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/06-azure-sentinel-detection/detection_rules/defence_evasion/16-audit-log-disabled.kql), [`06/detection_rules/lateral_movement/13-dormant-account-awakened.kql:9`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/06-azure-sentinel-detection/detection_rules/lateral_movement/13-dormant-account-awakened.kql#L9), [`06/detection_rules/identity/02-mfa-fatigue.kql`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/06-azure-sentinel-detection/detection_rules/identity/02-mfa-fatigue.kql), [`06/STEPS.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/06-azure-sentinel-detection/STEPS.md), [`06/README.md:5`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/06-azure-sentinel-detection/README.md#L5)
- **Description:** Rules 09 and 16 pipe a scalar through table operators. Rule 13 looks back 365 days, although scheduled rules [allow at most 14](https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview), and it flags users who are still active. Rule 02 looks for MFA prompts in non-interactive sign-ins. STEPS sets a 30-day lookback for rule 5. The README calls the library production-ready. These were reviewed against documentation, not executed.
- **Why it matters:** Rules will fail to save or will generate misleading alerts.
- **Correction:** Correct each rule, add sample data and expected results, and validate syntax in CI.

### TEC-16 GitHub monitor misreports errors and advertises a check it lacks

- **Severity:** Medium
- **Status:** Open
- **Affected:** [`07/src/monitor.py:20`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/07-github-security-monitoring/src/monitor.py#L20), [`07/src/monitor.py:45`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/07-github-security-monitoring/src/monitor.py#L45), [`07/src/monitor.py:105`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/07-github-security-monitoring/src/monitor.py#L105), [`07/src/monitor.py:150`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/07-github-security-monitoring/src/monitor.py#L150)
- **Description:** `SECRET_PATTERNS` is never used. Any HTTP error on branch protection, including 403, is reported as no protection. The audit-log call pages with `page`, but that endpoint [uses cursors](https://docs.github.com/en/enterprise-cloud@latest/rest/orgs/orgs), so 100 or more events risk an endless loop.
- **Why it matters:** A missing token scope looks like a security finding, and secret scanning is implied but absent.
- **Correction:** Separate 'denied' from 'not configured', follow `Link` headers, and implement or remove secret scanning.

### TEC-17 Compliance score is 100% when nothing was checked

- **Severity:** High
- **Status:** In progress. The week 17 lab replaces the score. What nobody could check is shown beside it, and a checker tests this. The old project is not rebuilt yet.
- **Affected:** [`09/src/audit_engine.py:128`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/09-cloud-compliance-audit/src/audit_engine.py#L128), [`09/src/audit_engine.py:194`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/09-cloud-compliance-audit/src/audit_engine.py#L194), [`09/src/audit_engine.py:199`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/09-cloud-compliance-audit/src/audit_engine.py#L199), [`09/README.md:35`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/09-cloud-compliance-audit/README.md#L35)
- **Description:** Reproduced: when every check raises `AccessDenied`, the tool reports 0 findings and 100.0%. Once any unrelated metric filter exists, CIS 3.3, 3.4 and 3.10 also pass wrongly because an empty string matches. The README equates 100% with all CIS controls, but only 8 checks exist.
- **Why it matters:** The tool can certify an account it could not read.
- **Correction:** Record pass, fail, error and not assessed for each control, exclude the last two from the score and show coverage beside it.

### TEC-18 ISO assessor treats missing evidence as compliance

- **Severity:** High
- **Status:** In progress. In week 17, a control without evidence is 'not assessed'. The old capstone is not rebuilt yet.
- **Affected:** [`15/compliance/iso27001_assessor.py:53`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/compliance/iso27001_assessor.py#L53)
- **Description:** A control with no findings is marked `COMPLIANT`, even if no check maps to it.
- **Why it matters:** An audit report built on this would be misleading.
- **Correction:** Require positive evidence for compliance and default to not assessed.

### TEC-19 Capstone detection engine ignores thresholds

- **Severity:** High
- **Status:** Open
- **Affected:** [`15/detection_engine/rule_evaluator.py:30`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/detection_engine/rule_evaluator.py#L30), [`15/detection_engine/rule_evaluator.py:59`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/detection_engine/rule_evaluator.py#L59), [`15/detection_engine/rule_evaluator.py:63`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/detection_engine/rule_evaluator.py#L63), [`15/detection_engine/rule_evaluator.py:98`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/detection_engine/rule_evaluator.py#L98)
- **Description:** `threshold` and `window_minutes` are loaded and never applied. `not_equals` and `not_in` return false when a field is missing. Rules load from a path relative to the current directory. Five rules exist, against a claim of more than 20.
- **Why it matters:** Threshold rules fire on single events, while exclusion rules miss events silently.
- **Correction:** Add windowed state, define missing-field behaviour, and test every operator.

### TEC-20 Threat intelligence lookups fail to CLEAN

- **Severity:** Medium
- **Status:** In progress. The week 20 lab says 'unknown' when a feed does not answer, and a test guards it. The old capstone is not rebuilt yet.
- **Affected:** [`15/threat_intelligence/ioc_enricher.py:36`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/threat_intelligence/ioc_enricher.py#L36), [`15/ingestion/cloudtrail_ingestor.py`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/ingestion/cloudtrail_ingestor.py), [`15/.env.example`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/.env.example)
- **Description:** A failed lookup returns `CLEAN`, and the CloudTrail ingestor swallows exceptions. VirusTotal is documented but not implemented.
- **Why it matters:** An expired API key would mark every indicator as safe.
- **Correction:** Return `UNKNOWN` on failure, surface errors and remove unimplemented sources from the documents.

### TEC-21 Zero Trust validator fails open

- **Severity:** High
- **Status:** In progress. The week 18 lab denies access when evidence is missing, and it reads the sign-in method, the device and the age of the session.
- **Affected:** [`19/src/zt_validator.py:24`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/19-zero-trust-implementation/src/zt_validator.py#L24), [`19/src/zt_validator.py:27`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/19-zero-trust-implementation/src/zt_validator.py#L27), [`19/src/zt_validator.py:79`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/19-zero-trust-implementation/src/zt_validator.py#L79), [`19/src/zt_validator.py:174`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/19-zero-trust-implementation/src/zt_validator.py#L174)
- **Description:** Reproduced: a session with `mfaAuthenticated=false` passes the MFA check, because only `creationDate` is read. With no session context, the check is skipped and access can still be allowed. `approved_ip_ranges` and `max_session_age_seconds` are never enforced.
- **Why it matters:** It contradicts the principle the project teaches: access is granted when evidence is missing.
- **Correction:** Deny on missing evidence, read the MFA flag, and enforce or remove each policy setting.

### TEC-22 Password rotation can lock out the database

- **Severity:** High
- **Status:** In progress. The week 7 lab replaces it. The new secret is saved first, and a checker fails each step in turn.
- **Affected:** [`17/src/rotator.py:18`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/17-secrets-management-vault/src/rotator.py#L18), [`17/src/rotator.py:47`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/17-secrets-management-vault/src/rotator.py#L47), [`17/src/rotator.py:57`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/17-secrets-management-vault/src/rotator.py#L57)
- **Description:** The code changes the RDS password before saving it to Vault, so a failed Vault write loses the password. It is described as atomic. The alphabet includes `@`, which [RDS rejects](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBInstance.html), so by calculation about 37% of generated 32-character passwords will be refused. If reading the current secret fails, the other fields in it are overwritten.
- **Why it matters:** Running it could cause an outage with no way to recover the credential.
- **Correction:** Write a pending version first, change RDS, verify, then promote. Use an allowed alphabet and add a dry-run mode.

### TEC-23 Vault lab exposes a root token

- **Severity:** Medium
- **Status:** In progress. The week 7 lab does not run a Vault server.
- **Affected:** [`17/docker-compose.yml:9`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/17-secrets-management-vault/docker-compose.yml#L9), [`17/docker-compose.yml:11`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/17-secrets-management-vault/docker-compose.yml#L11), [`17/vault-config/config.hcl:27`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/17-secrets-management-vault/vault-config/config.hcl#L27), [`17/STEPS.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/17-secrets-management-vault/STEPS.md)
- **Description:** Compose publishes Vault on all interfaces with the fixed root token `dev-root-token`. The configuration labelled production disables TLS. STEPS enables `kv` at `secret/`, which dev mode has already mounted.
- **Why it matters:** Anyone on the same network, such as a café or office, has root access to the learner's Vault.
- **Correction:** Bind to `127.0.0.1`, generate a token for each run, and provide a TLS example.

### TEC-24 Vault audit analyser crashes on normal log entries

- **Severity:** Medium
- **Status:** In progress. The week 7 lab does not use this analyser.
- **Affected:** [`17/src/audit_analyser.py:74`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/17-secrets-management-vault/src/audit_analyser.py#L74)
- **Description:** Reproduced: an entry containing `auth: null` raises `AttributeError`.
- **Why it matters:** One such line stops the whole analysis.
- **Correction:** Use `entry.get('auth') or {}` and add a fixture from a real Vault log.

### TEC-25 WAF monitor misses attacks in the query string

- **Severity:** High
- **Status:** In progress. The week 6 lab reads the documented WAF fields.
- **Affected:** [`16/src/log_parser.py:85`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/16-cloud-waf-security-monitor/src/log_parser.py#L85), [`16/src/log_parser.py:94`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/16-cloud-waf-security-monitor/src/log_parser.py#L94), [`16/src/log_parser.py:105`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/16-cloud-waf-security-monitor/src/log_parser.py#L105), [`16/src/log_parser.py:164`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/16-cloud-waf-security-monitor/src/log_parser.py#L164)
- **Description:** The parser reads `queryString`, but [WAF logs use `args`](https://docs.aws.amazon.com/waf/latest/developerguide/logging-fields.html). A SQL injection in a correctly shaped log record was not classified. The terminating rule is read from a field that is filled only for SQL injection and XSS matches, `host` holds the HTTP version, and the 'recent' S3 fetch returns the oldest objects.
- **Why it matters:** The most common web attacks are invisible, and the tests hide it because their fixtures use the wrong field too.
- **Correction:** Parse the documented schema and use fixtures taken from AWS examples.

### TEC-26 Insider-threat engine does not raise time-based alerts on raw events

- **Severity:** Medium
- **Status:** Open
- **Affected:** [`14/src/ueba/detection_engine.py:23`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/14-insider-threat-detection/src/ueba/detection_engine.py#L23), [`14/src/ueba/detection_engine.py:68`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/14-insider-threat-detection/src/ueba/detection_engine.py#L68), [`14/src/ueba/detection_engine.py:135`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/14-insider-threat-detection/src/ueba/detection_engine.py#L135), [`14/README.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/14-insider-threat-detection/README.md)
- **Description:** Hour and weekday are added only while building the baseline. The same event produced 0 alerts raw and 1 when pre-annotated. Four of the ten declared indicators are not implemented, and 'production mode' only runs the demo. The README also recommends suspending accounts on a CRITICAL score.
- **Why it matters:** It works in the demo and fails on real logs. Suspending staff on this score would be unsafe.
- **Correction:** Normalise events in one place, implement or remove indicators, and require human review.

### TEC-27 Risk scores move the wrong way

- **Severity:** Medium
- **Status:** Open
- **Affected:** [`13/src/app.py:188`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/13-multi-cloud-dashboard/src/app.py#L188), [`13/src/models/finding.py:52`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/13-multi-cloud-dashboard/src/models/finding.py#L52), [`20/src/scorer.py:132`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/20-cloud-security-posture-scoring/src/scorer.py#L132), [`20/src/dashboard.py`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/20-cloud-security-posture-scoring/src/dashboard.py)
- **Description:** In project 13, one CRITICAL finding still scores 90 (grade A) while 100 LOW findings score 0, and two formulas disagree. In project 20, a category with one CRITICAL falls from 100 to 16.8 when 50 LOW findings are added. The dashboard legend also uses different thresholds from the scorer.
- **Why it matters:** Leaders would see risk fall as more problems are found.
- **Correction:** Use one documented model in which added findings never lower the risk, and test that property.

### TEC-28 Dashboard shows demo data as if it were real

- **Severity:** High
- **Status:** Open
- **Affected:** [`13/src/app.py:81`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/13-multi-cloud-dashboard/src/app.py#L81), [`13/src/app.py:89`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/13-multi-cloud-dashboard/src/app.py#L89)
- **Description:** When Prowler fails or returns nothing, the app loads generated findings and labels them as Prowler output.
- **Why it matters:** A user could report fictional results, or miss that their scan failed.
- **Correction:** Show the error, and offer demo data only behind an explicit, clearly labelled switch.

### TEC-29 Learners are told to expose cloud keys and findings publicly

- **Severity:** High
- **Status:** In progress. No rebuilt week asks for a public dashboard or for cloud keys in another service. Week 17 uses invented data. The old project is not rebuilt yet.
- **Affected:** [`13/STEPS.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/13-multi-cloud-dashboard/STEPS.md), [`week-15:116`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-15/README.md#L116), [`week-15:121`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-15/README.md#L121), [`week-15:340`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-15/README.md#L340)
- **Description:** STEPS tells learners to store AWS keys in Streamlit Community Cloud, and week 15 has them publish live account findings on a public dashboard.
- **Why it matters:** It teaches long-lived key use on a third-party service and gives attackers a list of the learner's weaknesses.
- **Correction:** Use local or synthetic data for public demos and short-lived credentials for live scans.

### TEC-30 Shared HTML report allows script injection

- **Severity:** High
- **Status:** In progress. The replacement escapes every value and has regression tests.
- **Affected:** [`shared/utils/report_generator.py:83`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/shared/utils/report_generator.py#L83), [`shared/utils/report_generator.py:93`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/shared/utils/report_generator.py#L93)
- **Description:** Reproduced: a finding whose description contains `<script>` reaches the report unescaped, as does an `<img onerror>` in the resource field.
- **Why it matters:** Resource names and tags can be set by an attacker, so opening a report could run their code in the analyst's browser.
- **Correction:** Escape every value with `html.escape` and add a regression test.

### TEC-31 Forensics commands do nothing

- **Severity:** Medium
- **Status:** In progress. The week 20 lab replaces the collector. Its checker tests the start and finish times, the checksums and what is missing.
- **Affected:** [`18/STEPS.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/18-cloud-forensics-timeline/STEPS.md), [`18/src/evidence_collector.py:126`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/18-cloud-forensics-timeline/src/evidence_collector.py#L126), [`18/src/timeline_builder.py`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/18-cloud-forensics-timeline/src/timeline_builder.py)
- **Description:** `python -m src.timeline_builder` and `python -m src.evidence_collector` exit with 0 and print nothing, because no command-line interface exists. `src.main` is missing. `collection_started` is recorded when saving rather than when collection starts.
- **Why it matters:** Learners think they collected evidence, and the chain-of-custody record has the wrong time.
- **Correction:** Add the commands, record both start and finish times, and hash each artefact.

### TEC-32 Other documented commands fail

- **Severity:** Medium
- **Status:** Open
- **Affected:** [`16/src/dashboard.py`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/16-cloud-waf-security-monitor/src/dashboard.py), [`20/src/dashboard.py`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/20-cloud-security-posture-scoring/src/dashboard.py), [`20/STEPS.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/20-cloud-security-posture-scoring/STEPS.md), [`15/README.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/README.md), [`19/STEPS.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/19-zero-trust-implementation/STEPS.md)
- **Description:** The dashboards in 16 and 20 fail on import when run as documented. The `--demo` flag in 20 does not exist. The capstone quick start runs a missing file. STEPS in 19 passes an argument the function does not accept.
- **Why it matters:** The first thing a visitor tries does not work.
- **Correction:** Run every documented command in CI as a smoke test.

### TEC-33 Kubernetes policies cannot be installed as described

- **Severity:** Medium
- **Status:** In progress. Week 16 has policies in current Rego and an admission policy. CI tests them with good and bad cases, also in a kind cluster.
- **Affected:** [`11/opa_policies`](https://github.com/ciphermichael/cloud-security-mentorship-program/tree/6905e3adeb801360c7268998b658250e15a4d5c3/projects/11-kubernetes-threat-detection/opa_policies), [`11/README.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/11-kubernetes-threat-detection/README.md), [`11/requirements.txt`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/11-kubernetes-threat-detection/requirements.txt)
- **Description:** The README applies `.rego` files with `kubectl`, but Gatekeeper needs ConstraintTemplate manifests. OPA 1.23.3 reports 14 parse errors, and the files pass only in v0 compatibility mode. The Falco rule syntax in this project was not validated.
- **Why it matters:** No admission policy would be active in the learner's cluster.
- **Correction:** Write v1 Rego with `opa test` cases, wrap it in ConstraintTemplates, and test on kind in CI.

### TEC-34 Container project describes images that do not exist

- **Severity:** Medium
- **Status:** Open
- **Affected:** [`10/README.md:13`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/10-container-security-framework/README.md#L13), [`10/README.md:14`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/10-container-security-framework/README.md#L14), [`10/falco_rules/custom_container_rules.yaml`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/10-container-security-framework/falco_rules/custom_container_rules.yaml)
- **Description:** The README presents hardened `node_app/` and `nginx/` Dockerfiles, but both directories hold only `.gitkeep`. It also names `custom_rules.yaml`, while the file is `custom_container_rules.yaml`.
- **Why it matters:** Two of the three advertised examples are missing.
- **Correction:** Write and scan the images, or remove the claim.

### TEC-35 Weekly guides contain commands and policies that fail or do harm

- **Severity:** High
- **Status:** In progress. The items on IAM, on CloudTrail bucket policies, on region restrictions and on evidence before containment are corrected in weeks 5, 8 and 12, and the items on scanners, containers and Kubernetes in weeks 13 to 16, and those on compliance, Zero Trust and forensics in weeks 17 to 20. The rest wait for their weeks.
- **Affected:** [`week-03:132`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-03/README.md#L132), [`week-04:186`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-04/README.md#L186), [`week-05:133`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-05/README.md#L133), [`week-05:166`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-05/README.md#L166), [`week-05:230`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-05/README.md#L230), [`week-08:99`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-08/README.md#L99), [`week-09:76`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-09/README.md#L76), [`week-09:266`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-09/README.md#L266), [`week-13:245`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-13/README.md#L245), [`week-14:259`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-14/README.md#L259), [`week-17:114`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-17/README.md#L114), [`week-19:271`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-19/README.md#L271), [`week-22:375`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-22/README.md#L375), [`week-22:460`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-22/README.md#L460), [`week-23:48`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-23/README.md#L48), [`week-23:241`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-23/README.md#L241)
- **Description:** Examples: `s3:ListBuckets` is not an IAM action (week 5); the region-deny policy has no exemption for global services (week 8); incident steps terminate an instance that a later step needs (week 9); `--exit-zero=false` is not a valid flag (week 13); Terraform references undefined resources and variables (weeks 14 and 22); a JSON policy contains `//` comments (week 17). The full list is in [Weekly guide corrections](#weekly-guide-corrections).
- **Why it matters:** Learners lose hours to our mistakes. The region-deny policy could lock them out of IAM.
- **Correction:** Correct each item while migrating its week, and test every command block.

### TEC-36 Guides pipe remote scripts to a shell and use retired tools

- **Severity:** Medium
- **Status:** In progress. Weeks 14 to 16 use current tools in fixed versions. CI verifies the checksums of downloaded programs.
- **Affected:** [`week-11:138`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-11/README.md#L138), [`week-11:153`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-11/README.md#L153), [`week-12:143`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-12/README.md#L143), [`week-12:169`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-12/README.md#L169), [`week-13:157`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-13/README.md#L157), [`week-13:231`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-13/README.md#L231), [`week-13:309`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-13/README.md#L309)
- **Description:** Week 11 runs `curl | sh` from a main branch, and week 12 applies kube-bench from main. The guides also use `safety check`, tfsec, `returntocorp/semgrep-action`, `--security-checks` and Gatekeeper 3.14.
- **Why it matters:** It teaches the supply-chain habit that week 7 warns against.
- **Correction:** Install pinned releases with checksum verification and use current tools.

### TEC-37 Dependencies are missing, unpinned or vulnerable

- **Severity:** Medium
- **Status:** In progress. Rebuilt material uses hash-locked packages, and CI runs pip-audit.
- **Affected:** [`10/requirements.txt`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/10-container-security-framework/requirements.txt), [`11/requirements.txt`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/11-kubernetes-threat-detection/requirements.txt), [`13/requirements.txt`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/13-multi-cloud-dashboard/requirements.txt), [`16/requirements.txt`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/16-cloud-waf-security-monitor/requirements.txt), [`19/requirements.txt`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/19-zero-trust-implementation/requirements.txt), [`20/requirements.txt`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/20-cloud-security-posture-scoring/requirements.txt)
- **Description:** Requirements for 10 and 11 contain only comments. pytest and moto are undeclared in most projects, as are flask and the Azure SDK in 13. Projects 01-15 pin no versions. Known advisories affect pinned versions in 16 and 20 (streamlit 1.32.2, pillow 10.4.0, protobuf 4.25.9) and 19 (cryptography 42.0.5). See [Scanner results](#scanner-results).
- **Why it matters:** Installs are not repeatable, and a security programme should not ship known-vulnerable packages by accident.
- **Correction:** Lock dependencies per project, enable automated updates and run pip-audit in CI. Keep the vulnerable sample app separate and labelled.

### TEC-38 Shared detection queries have errors

- **Severity:** Medium
- **Status:** Open
- **Affected:** [`shared/detection-queries/athena/cloudtrail_hunting_queries.sql:73`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/shared/detection-queries/athena/cloudtrail_hunting_queries.sql#L73), [`shared/detection-queries/splunk/splunk_threat_queries.spl`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/shared/detection-queries/splunk/splunk_threat_queries.spl), [`shared/detection-queries/cloudwatch/cloudwatch_security_queries.cw`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/shared/detection-queries/cloudwatch/cloudwatch_security_queries.cw), [`16/queries`](https://github.com/ciphermichael/cloud-security-mentorship-program/tree/6905e3adeb801360c7268998b658250e15a4d5c3/projects/16-cloud-waf-security-monitor/queries)
- **Description:** Athena query 1 uses column aliases in `HAVING`, which Trino generally rejects. The Splunk file mixes header text with searches. One WAF Athena query mixes `AND` and `OR` without brackets. The wildcard use in the CloudWatch file needs a live check. None of these was executed.
- **Why it matters:** Learners will paste them into a console and get an error or wrong results.
- **Correction:** Correct them, document the table schema, and run the SQL against sample data where a local engine allows.

### TEC-39 Code quality warnings

- **Severity:** Low
- **Status:** Open
- **Affected:** [`01/src`](https://github.com/ciphermichael/cloud-security-mentorship-program/tree/6905e3adeb801360c7268998b658250e15a4d5c3/projects/01-network-security-auditor/src), [`07/src`](https://github.com/ciphermichael/cloud-security-mentorship-program/tree/6905e3adeb801360c7268998b658250e15a4d5c3/projects/07-github-security-monitoring/src), [`15/ingestion`](https://github.com/ciphermichael/cloud-security-mentorship-program/tree/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/ingestion)
- **Description:** Ruff reports 549 issues, including 117 unused imports and 7 unused variables. Bandit's two High results are in the deliberately vulnerable sample app; it also reports four `try/except/pass` blocks.
- **Why it matters:** Noise hides real defects, and swallowed exceptions caused several of the findings above.
- **Correction:** Apply one Ruff configuration and justify each suppression.

## D. Learning experience findings

### LRN-01 Cleanup guidance is rare and incomplete

- **Severity:** High
- **Status:** In progress. Weeks 1 to 20 include cleanup where a lab creates something.
- **Affected:** [`week-05`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-05/README.md), [`week-07`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-07/README.md), [`week-09`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-09/README.md), [`week-18`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-18/README.md), [`week-23`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-23/README.md), [`week-24`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-24/README.md)
- **Description:** Only five of 24 weeks (5, 7, 9, 18 and 23) mention cleanup or teardown at all. Week 24 deploys to production and never mentions destroying it.
- **Why it matters:** Learners pay for forgotten resources and leave deliberately weak ones exposed.
- **Correction:** Every lab needs tested cleanup steps and a command that proves nothing is left.

### LRN-02 Costs and permissions are not stated

- **Severity:** High
- **Status:** In progress. Weeks 1 to 20 state both.
- **Affected:** [`week-04`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-04/README.md), [`week-08`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-08/README.md), [`week-16`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-16/README.md), [`week-22`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-22/README.md)
- **Description:** Only five weeks mention cost (4, 8, 14, 16 and 21), and labs do not list the permissions they need.
- **Why it matters:** Learners use administrator credentials by default and may receive unexpected bills.
- **Correction:** Start every lab with an estimated cost, a budget alert and a least-privilege policy.

### LRN-03 Labs lack expected output and troubleshooting

- **Severity:** High
- **Status:** In progress. Weeks 1 to 20 have both.
- **Affected:** [`week-01`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-01/README.md), [`week-02`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-02/README.md), [`week-12`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-12/README.md)
- **Description:** No week or project has a troubleshooting section, and only three documents in the repository mention an expected result.
- **Why it matters:** Self-paced learners cannot tell whether a step worked.
- **Correction:** Add validation after each step and a troubleshooting file based on failures seen in testing.

### LRN-04 No setup or prerequisites path

- **Severity:** Medium
- **Status:** In progress. The guides are published. The Windows route is untested.
- **Affected:** [`README.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/README.md), [`week-01`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-01/README.md)
- **Description:** Nothing explains how to install tools, create safe cloud accounts, enable MFA or set budgets.
- **Why it matters:** Beginners are blocked before week 1.
- **Correction:** Write the setup guide, tested on macOS, Linux and Windows with WSL.

### LRN-05 No accessible, local-first option

- **Severity:** Medium
- **Status:** In progress. The required work in weeks 1 to 20 needs no account.
- **Affected:** [`week-04`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-04/README.md), [`week-06`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-06/README.md), [`week-12`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-12/README.md)
- **Description:** Most labs need a live cloud account. The guides do not say which could run on moto, kind or sample data.
- **Why it matters:** Learners without a payment card are excluded.
- **Correction:** Give each lab a local route where possible and say clearly when a cloud account is required.

### LRN-06 Projects have no maturity label or stated limits

- **Severity:** Medium
- **Status:** In progress. Project 02 is labelled, and CI requires a label.
- **Affected:** [`README.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/README.md), [`06/README.md:5`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/06-azure-sentinel-detection/README.md#L5), [`08/README.md:5`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/08-automated-incident-response/README.md#L5), [`15/README.md:5`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/15-capstone-cloud-secops-platform/README.md#L5)
- **Description:** Projects are called production-ready or production-grade with no definition or evidence.
- **Why it matters:** Learners cannot tell a teaching example from something safe to deploy.
- **Correction:** Label each project as prototype, demonstration, reference or production-ready, and list its known limits.

### LRN-07 Authorisation boundaries are not stated

- **Severity:** Medium
- **Status:** In progress. A safe-use policy is published. Week 15 starts with written permission, and its scanner refuses every address except the learner's own computer. The old project is not rebuilt yet.
- **Affected:** [`12/STEPS.md`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/projects/12-devsecops-pipeline/STEPS.md), [`week-23:199`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-23/README.md#L199), [`week-13`](https://github.com/ciphermichael/cloud-security-mentorship-program/blob/6905e3adeb801360c7268998b658250e15a4d5c3/weeks/week-13/README.md)
- **Description:** The DAST and load-testing material does not tell learners to test only systems they own or are authorised to test.
- **Why it matters:** Unauthorised scanning can be a criminal offence.
- **Correction:** Add a safe-use policy, and point every offensive exercise at a supplied local target.

## Test results

Each suite ran three times: with the project's own requirements plus pytest, then with the dependencies named in test docstrings added, then with `shared/` also on the import path. The third run changed no result.

| Project | Own requirements | Extra dependencies added | Main cause of failure |
| --- | --- | --- | --- |
| 01 Network auditor | 2 collection errors | Same | `mock_ec2` removed in moto 5 |
| 02 Storage scanner | 1 collection error | Same | `mock_s3` removed in moto 5 |
| 03 IAM analyser | 1 collection error | Same | `mock_iam` removed in moto 5 |
| 04 Privilege escalation | 19 failed | Same | No `analyze_event` in the code |
| 05 Threat hunting | 12 failed | Same | No `ThreatHunter` in the code |
| 06 Sentinel | No tests | No tests | Not applicable |
| 07 GitHub monitoring | 9 failed | Same | No `GitHubSecurityMonitor` in the code |
| 08 Incident response | 1 collection error | Same | `mock_ec2` removed in moto 5 |
| 09 Compliance audit | 1 collection error | Same | `mock_iam` removed in moto 5 |
| 10 Container security | 1 collection error | 4 passed, 7 skipped | Undeclared dependencies |
| 11 Kubernetes | 8 failed | 8 passed | Undeclared `kubernetes` package |
| 12 DevSecOps pipeline | 17 passed | 17 passed | Tests only check that text and files exist |
| 13 Multi-cloud dashboard | 15 passed | 15 passed | None |
| 14 Insider threat | 1 collection error | 14 failed | No `UEBAEngine` in the code |
| 15 Capstone | 1 collection error | Same | `mock_dynamodb` removed in moto 5 |
| 16 WAF monitor | 1 collection error | Same | `build_alert_payload` imported from the wrong module |
| 17 Vault | 12 passed | 12 passed | None |
| 18 Forensics | 20 passed | 20 passed | None |
| 19 Zero Trust | 1 collection error | Same | `mock_iam` removed in moto 5 |
| 20 Posture scoring | 23 passed | 23 passed | None |

A passing suite does not clear a project. Projects 12, 13, 17, 18 and 20 all pass and all have findings above.

## Scanner results

| Tool | Scope | Result |
| --- | --- | --- |
| Gitleaks | All 7 commits | No leaks |
| Terraform | Capstone | `init`, `validate` and `fmt` fail; 3 parse errors |
| Checkov 3.4.18 | Terraform | 2 files unparsable, 0 resources assessed |
| Checkov 3.4.18 | Kubernetes, Dockerfile, Actions | 33, 77 and 238 checks passed; 2 Actions checks failed for missing top-level permissions |
| Trivy 0.77.0 | Configuration | 1 Medium (KSV-0048, project 11 RBAC); skipped the unparsable Terraform without warning |
| actionlint | 3 workflow files | 1 error, project 12 line 208 |
| OPA 1.23.3 | 3 Rego files | 14 parse errors as v1; passes with `--v0-compatible` |
| Semgrep 1.149.0 | Registry Python and Actions packs | 33 mutable action tags, 6 credential-logging warnings, 1 shell injection; the rest are in the intentional sample app |
| Semgrep 1.149.0 | Project 12's own rules | Configuration invalid; 2 of 7 rules match |
| Ruff | All Python | 549 issues |
| Bandit | All Python | 2 High, in the intentional sample app |
| External links | 39 checked | 28 returned 200. The OWASP Cloud Security Testing Guide link (`owasp.org/www-project-cloud-security-testing-guide/`) returned 404. The rest are placeholders or API endpoints that need a path or key |

pip-audit found these known vulnerabilities on the audit date. Unpinned projects resolve to the newest versions, so their results will change.

| Project | Package (number of advisories) |
| --- | --- |
| 12 | mcp 1.29.0 (5), wcmatch 8.5.2 (2) |
| 12 sample app, intentional | cryptography (22), urllib3 (12), requests (8), flask (4), idna (4), pyyaml (2) |
| 13, 15 and `shared/` | pillow 13.0.0 (1) |
| 16 and 20 | pillow 10.4.0 (70), streamlit 1.32.2 (6), protobuf 4.25.9 (2), pytest 8.1.1 (2) |
| 17 and 18 | pytest (2) |
| 19 | cryptography 42.0.5 (11), pytest (2) |

## Weekly guide corrections

These are the details behind TEC-35 and TEC-36. Each must be fixed when its week is migrated.

| Week | Line | Correction needed |
| --- | --- | --- |
| 3 | 132 | `grep ",false,"` matches any false column, not only MFA |
| 4 | 186 | The metric filter watches a log group the trail does not write to; the bucket policy lacks `aws:SourceArn`; query 9 has an `AND`/`OR` precedence error |
| 5 | 133 | `s3:ListBuckets` is not an IAM action; use `s3:ListAllMyBuckets` |
| 5 | 166 | A default policy version cannot be deleted; set another default first |
| 5 | 230 | Compares a boolean `setAsDefault` with the string `'true'` |
| 6 | 91 | `.show table` is a management command that Log Analytics does not accept |
| 7 | 92, 325 | `checkout@v4` is not a SHA pin; the PyGithub method does not exist and a broad `except` hides the error |
| 8 | 99, 133 | Region deny needs exemptions for global services; review the `aws:PrincipalAccount` condition |
| 9 | 76, 86, 266 | Termination contradicts evidence preservation; isolation and snapshots run in parallel |
| 10 | 41, 84, 137 | 114 controls is the 2013 edition; the CIS 4.14 mapping is wrong; `aws-config-role` is never created |
| 11 | 138, 153, 264, 322, 365, 380 | Remote script piped to a shell; retired Trivy flag; retired ATT&CK IDs; unpinned actions |
| 12 | 143, 169 | kube-bench applied from main; old Gatekeeper; default-deny policy blocks DNS |
| 13 | 157, 231, 245, 276, 309 | Retired `safety check`, semgrep-action and tfsec; invalid `--exit-zero=false` |
| 14 | 259, 283, 286, 287, 297 | Undefined references; a random password is described as coming from Secrets Manager; 7-day retention fails the guide's own rule |
| 15 | 116, 121, 340, 342, 364, 369 | Publishes live findings to a public dashboard |
| 16 | 453 | `avg(count())` is not a valid nested aggregate |
| 17 | 114 | Comment inside JSON; `aws:TokenIssueTime` misused as a duration |
| 18 | 68 | GuardDuty finding type lacks its suffix |
| 19 | 147, 271, 291 | MD5 used; boto3 returns capitalised keys; automatic blocking without approval |
| 22 | 80, 375, 460 | `get_recent` ignores its hours argument; invalid one-line HCL block; `var.region` is not declared; three detection rules where eight are claimed |
| 23 | 48, 199, 207, 241 | AWS call at import time; load test uses a path that Lambda does not serve; invalid `--prefix`; comments after line continuations |
| 24 | - | Production deployment has no teardown |

## Items still to verify

These looked wrong but were not proved, so they are not counted as findings on their own:

- GitHub audit-log `created:>` filter with a millisecond timestamp (project 07)
- Operation-name spacing in Sentinel rule 06
- Falco condition syntax `fd.sip in (…)` and `x not in (…)` (project 11)
- CloudWatch `like "Describe%"` wildcard behaviour
- Trino's handling of the aliases in Athena query 1

Three early suspicions were checked and dropped: the order of Falco macros and rules, non-ASCII characters in SNS subjects, and the `Succeeded` status value in Sentinel rule 17.

## File coverage

This list names all 342 files tracked at the audited commit. Weekly guides, project documents, source, queries, policies and configuration were read. Test files were executed and read in part. `.gitkeep` and empty `__init__.py` files were only counted.

<details>
<summary>Repository root (5 files)</summary>

- `.gitignore`
- `CONTRIBUTING.md`
- `CURRICULUM.md`
- `LICENSE`
- `README.md`

</details>

<details>
<summary>projects/01-network-security-auditor (16 files)</summary>

- `.gitignore`
- `README.md`
- `STEPS.md`
- `docs/.gitkeep`
- `reports/.gitkeep`
- `requirements.txt`
- `src/__init__.py`
- `src/auditor.py`
- `src/checks/__init__.py`
- `src/checks/flow_logs.py`
- `src/checks/nacls.py`
- `src/checks/public_exposure.py`
- `src/checks/security_groups.py`
- `tests/__init__.py`
- `tests/test_flow_logs.py`
- `tests/test_security_groups.py`

</details>

<details>
<summary>projects/02-storage-security-scanner (13 files)</summary>

- `.gitignore`
- `README.md`
- `STEPS.md`
- `docs/.gitkeep`
- `reports/.gitkeep`
- `requirements.txt`
- `sample_output/.gitkeep`
- `src/__init__.py`
- `src/modules/__init__.py`
- `src/rules/__init__.py`
- `src/scanner.py`
- `tests/__init__.py`
- `tests/test_scanner.py`

</details>

<details>
<summary>projects/03-iam-security-analyser (17 files)</summary>

- `.gitignore`
- `README.md`
- `STEPS.md`
- `docs/.gitkeep`
- `policies/.gitkeep`
- `queries/cloudwatch_iam_queries.cw`
- `reports/.gitkeep`
- `requirements.txt`
- `src/__init__.py`
- `src/analyser.py`
- `src/checks/__init__.py`
- `src/checks/credential_report.py`
- `src/checks/over_privilege.py`
- `src/checks/stale_identities.py`
- `src/reporter.py`
- `tests/__init__.py`
- `tests/test_analyser.py`

</details>

<details>
<summary>projects/04-iam-privilege-escalation-detector (15 files)</summary>

- `.gitignore`
- `README.md`
- `STEPS.md`
- `docs/.gitkeep`
- `playbooks/.gitkeep`
- `queries/athena_escalation_hunting.sql`
- `reports/.gitkeep`
- `requirements.txt`
- `src/__init__.py`
- `src/detection_engine.py`
- `src/escalation_paths/__init__.py`
- `src/lambda/__init__.py`
- `src/lambda/alert_handler.py`
- `tests/__init__.py`
- `tests/test_detector.py`

</details>

<details>
<summary>projects/05-cloudtrail-threat-hunting (16 files)</summary>

- `.gitignore`
- `README.md`
- `STEPS.md`
- `docs/.gitkeep`
- `queries/athena/cloudtrail_hunting_queries.sql`
- `queries/cloudwatch_insights_hunting.cw`
- `reports/.gitkeep`
- `requirements.txt`
- `src/__init__.py`
- `src/hunters/__init__.py`
- `src/hunters/iam_hunter.py`
- `src/parsers/__init__.py`
- `src/parsers/log_parser.py`
- `src/threat_hunter.py`
- `tests/__init__.py`
- `tests/test_hunter.py`

</details>

<details>
<summary>projects/06-azure-sentinel-detection (28 files)</summary>

- `.gitignore`
- `README.md`
- `STEPS.md`
- `detection_rules/defence_evasion/.gitkeep`
- `detection_rules/defence_evasion/15-conditional-access-policy-change.kql`
- `detection_rules/defence_evasion/16-audit-log-disabled.kql`
- `detection_rules/defence_evasion/17-azure-resource-deletion-spike.kql`
- `detection_rules/defence_evasion/18-security-contact-changed.kql`
- `detection_rules/exfiltration/09-mass-mailbox-forward.kql`
- `detection_rules/exfiltration/10-sharepoint-mass-download.kql`
- `detection_rules/exfiltration/11-azure-storage-mass-delete.kql`
- `detection_rules/exfiltration/19-external-collab-enabled.kql`
- `detection_rules/identity/01-impossible-travel.kql`
- `detection_rules/identity/02-mfa-fatigue.kql`
- `detection_rules/identity/03-password-spray.kql`
- `detection_rules/identity/04-global-admin-escalation.kql`
- `detection_rules/identity/05-legacy-auth.kql`
- `detection_rules/identity/20-signin-azure-portal-anomaly.kql`
- `detection_rules/lateral_movement/.gitkeep`
- `detection_rules/lateral_movement/12-service-principal-new-country.kql`
- `detection_rules/lateral_movement/13-dormant-account-awakened.kql`
- `detection_rules/lateral_movement/14-privileged-role-outside-hours.kql`
- `detection_rules/persistence/06-service-principal-secret-added.kql`
- `detection_rules/persistence/07-bulk-user-creation.kql`
- `detection_rules/persistence/08-oauth-app-consent.kql`
- `reports/.gitkeep`
- `requirements.txt`
- `workbooks/.gitkeep`

</details>

<details>
<summary>projects/07-github-security-monitoring (13 files)</summary>

- `.gitignore`
- `README.md`
- `STEPS.md`
- `docs/.gitkeep`
- `patterns/.gitkeep`
- `reports/.gitkeep`
- `requirements.txt`
- `src/__init__.py`
- `src/detectors/__init__.py`
- `src/monitor.py`
- `src/response/__init__.py`
- `tests/__init__.py`
- `tests/test_monitor.py`

</details>

<details>
<summary>projects/08-automated-incident-response (12 files)</summary>

- `.gitignore`
- `README.md`
- `STEPS.md`
- `docs/.gitkeep`
- `lambda_functions/.gitkeep`
- `reports/.gitkeep`
- `requirements.txt`
- `src/__init__.py`
- `src/playbooks/__init__.py`
- `src/playbooks/ec2_compromise.py`
- `tests/__init__.py`
- `tests/test_playbooks.py`

</details>

<details>
<summary>projects/09-cloud-compliance-audit (14 files)</summary>

- `.gitignore`
- `README.md`
- `STEPS.md`
- `docs/.gitkeep`
- `remediation_scripts/.gitkeep`
- `report_templates/.gitkeep`
- `reports/.gitkeep`
- `requirements.txt`
- `src/__init__.py`
- `src/audit_engine.py`
- `src/checks/__init__.py`
- `src/frameworks/__init__.py`
- `tests/__init__.py`
- `tests/test_cis_checks.py`

</details>

<details>
<summary>projects/10-container-security-framework (19 files)</summary>

- `.gitignore`
- `README.md`
- `STEPS.md`
- `ci_cd/.gitkeep`
- `ci_cd/security-gate.yml`
- `docs/.gitkeep`
- `falco_rules/.gitkeep`
- `falco_rules/custom_container_rules.yaml`
- `reports/.gitkeep`
- `requirements.txt`
- `secure_dockerfiles/nginx/.gitkeep`
- `secure_dockerfiles/node_app/.gitkeep`
- `secure_dockerfiles/python_app/Dockerfile`
- `src/__init__.py`
- `src/runtime/__init__.py`
- `src/scanning/__init__.py`
- `src/scanning/image_scanner.py`
- `tests/__init__.py`
- `tests/test_scanner.py`

</details>

<details>
<summary>projects/11-kubernetes-threat-detection (17 files)</summary>

- `.gitignore`
- `README.md`
- `STEPS.md`
- `docs/.gitkeep`
- `falco/custom_rules.yaml`
- `network_policies/default_deny.yaml`
- `opa_policies/no_host_network.rego`
- `opa_policies/no_privileged_containers.rego`
- `opa_policies/require_non_root.rego`
- `rbac/.gitkeep`
- `rbac/least-privilege-roles.yaml`
- `reports/.gitkeep`
- `requirements.txt`
- `src/__init__.py`
- `src/cluster_auditor.py`
- `tests/__init__.py`
- `tests/test_cluster_auditor.py`

</details>

<details>
<summary>projects/12-devsecops-pipeline (18 files)</summary>

- `.github/workflows/devsecops_pipeline.yml`
- `.gitignore`
- `README.md`
- `STEPS.md`
- `docs/.gitkeep`
- `reports/.gitkeep`
- `requirements.txt`
- `sample_app/.gitkeep`
- `sample_app/app.py`
- `sample_app/requirements.txt`
- `src/__init__.py`
- `src/checkov_policies/.gitkeep`
- `src/checkov_policies/__init__.py`
- `src/semgrep_rules/.gitkeep`
- `src/semgrep_rules/__init__.py`
- `src/semgrep_rules/custom-security-rules.yaml`
- `tests/__init__.py`
- `tests/test_pipeline_gates.py`

</details>

<details>
<summary>projects/13-multi-cloud-dashboard (16 files)</summary>

- `.gitignore`
- `README.md`
- `STEPS.md`
- `docs/.gitkeep`
- `reports/.gitkeep`
- `requirements.txt`
- `src/__init__.py`
- `src/app.py`
- `src/collectors/__init__.py`
- `src/collectors/aws_collector.py`
- `src/collectors/azure_collector.py`
- `src/models/__init__.py`
- `src/models/finding.py`
- `src/pages/__init__.py`
- `tests/__init__.py`
- `tests/test_dashboard.py`

</details>

<details>
<summary>projects/14-insider-threat-detection (13 files)</summary>

- `.gitignore`
- `README.md`
- `STEPS.md`
- `data_generator/.gitkeep`
- `docs/.gitkeep`
- `reports/.gitkeep`
- `requirements.txt`
- `src/__init__.py`
- `src/detection_queries/__init__.py`
- `src/ueba/__init__.py`
- `src/ueba/detection_engine.py`
- `tests/__init__.py`
- `tests/test_ueba.py`

</details>

<details>
<summary>projects/15-capstone-cloud-secops-platform (24 files)</summary>

- `.env.example`
- `.github/workflows/ci_cd.yml`
- `.gitignore`
- `README.md`
- `STEPS.md`
- `api/__init__.py`
- `compliance/iso27001_assessor.py`
- `dashboard/pages/__init__.py`
- `detection_engine/rule_evaluator.py`
- `detection_engine/rules/iam_escalation.yaml`
- `docs/.gitkeep`
- `infrastructure/terraform/main.tf`
- `infrastructure/terraform/outputs.tf`
- `infrastructure/terraform/variables.tf`
- `ingestion/cloudtrail_ingestor.py`
- `reporting/weekly_report_generator.py`
- `reports/.gitkeep`
- `requirements.txt`
- `soar/step_functions/ir_workflow.json`
- `tests/__init__.py`
- `tests/integration/.gitkeep`
- `tests/test_detection_engine.py`
- `tests/unit/.gitkeep`
- `threat_intelligence/ioc_enricher.py`

</details>

<details>
<summary>projects/16-cloud-waf-security-monitor (12 files)</summary>

- `.gitignore`
- `README.md`
- `STEPS.md`
- `queries/waf_athena_queries.sql`
- `reports/.gitkeep`
- `requirements.txt`
- `src/__init__.py`
- `src/alerter.py`
- `src/dashboard.py`
- `src/log_parser.py`
- `tests/__init__.py`
- `tests/test_log_parser.py`

</details>

<details>
<summary>projects/17-secrets-management-vault (13 files)</summary>

- `.gitignore`
- `README.md`
- `STEPS.md`
- `docker-compose.yml`
- `reports/.gitkeep`
- `requirements.txt`
- `src/__init__.py`
- `src/audit_analyser.py`
- `src/rotator.py`
- `src/vault_client.py`
- `tests/__init__.py`
- `tests/test_vault_client.py`
- `vault-config/config.hcl`

</details>

<details>
<summary>projects/18-cloud-forensics-timeline (11 files)</summary>

- `.gitignore`
- `README.md`
- `STEPS.md`
- `reports/.gitkeep`
- `requirements.txt`
- `scripts/generate_incident.py`
- `src/__init__.py`
- `src/evidence_collector.py`
- `src/timeline_builder.py`
- `tests/__init__.py`
- `tests/test_timeline.py`

</details>

<details>
<summary>projects/19-zero-trust-implementation (9 files)</summary>

- `.gitignore`
- `README.md`
- `STEPS.md`
- `reports/.gitkeep`
- `requirements.txt`
- `src/__init__.py`
- `src/zt_validator.py`
- `tests/__init__.py`
- `tests/test_zt_validator.py`

</details>

<details>
<summary>projects/20-cloud-security-posture-scoring (10 files)</summary>

- `.gitignore`
- `README.md`
- `STEPS.md`
- `reports/.gitkeep`
- `requirements.txt`
- `src/__init__.py`
- `src/dashboard.py`
- `src/scorer.py`
- `tests/__init__.py`
- `tests/test_scorer.py`

</details>

<details>
<summary>shared (7 files)</summary>

- `detection-queries/athena/cloudtrail_hunting_queries.sql`
- `detection-queries/cloudwatch/cloudwatch_security_queries.cw`
- `detection-queries/kql/sentinel_detection_rules.kql`
- `detection-queries/splunk/splunk_threat_queries.spl`
- `requirements.txt`
- `utils/aws_helpers.py`
- `utils/report_generator.py`

</details>

<details>
<summary>weeks (24 files)</summary>

- `week-01/README.md`
- `week-02/README.md`
- `week-03/README.md`
- `week-04/README.md`
- `week-05/README.md`
- `week-06/README.md`
- `week-07/README.md`
- `week-08/README.md`
- `week-09/README.md`
- `week-10/README.md`
- `week-11/README.md`
- `week-12/README.md`
- `week-13/README.md`
- `week-14/README.md`
- `week-15/README.md`
- `week-16/README.md`
- `week-17/README.md`
- `week-18/README.md`
- `week-19/README.md`
- `week-20/README.md`
- `week-21/README.md`
- `week-22/README.md`
- `week-23/README.md`
- `week-24/README.md`

</details>
