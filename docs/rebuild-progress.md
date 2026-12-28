# Rebuild progress

This tracks the rebuild for the repository owner and contributors. An item is ticked only when it has been done and checked. Each milestone needs the owner's approval before it starts.

| Milestone | Scope | Status |
| --- | --- | --- |
| Stage 1 | Audit and target architecture | Approved |
| Stages 2-3 | Objectives, onboarding, templates, CI and pilot | Approved |
| Stage 4 | Weekly content | Phase 1 approved, phase 2 awaiting review |
| Stage 5 | Portfolio projects | Not started |
| Stage 6 | Capstone | Not started |
| Stage 7 | Quality assurance | Not started |
| Stage 8 | Release | Not started |

## Stage 1: audit and design

- [x] Create branch `rebuild/academy-v2`
- [x] Run all project tests, scanners and documented commands that work without a live cloud account or Docker
- [x] Write [repository-audit.md](repository-audit.md)
- [x] Write [target-architecture.md](target-architecture.md)
- [x] Owner approves the audit and the design

## Stages 2-3: foundations and pilot

- [x] Learning objectives for all 24 weeks
- [x] New README and onboarding documents
- [x] `SECURITY.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`, and issue and pull request templates
- [x] Week, lab, project and report templates
- [x] Root CI with pinned actions
- [x] `shared/python` package with escaped HTML output (TEC-30)
- [x] Pilot: week 5 and project 02
- [x] Owner approves the pilot as the quality bar

Not tested in this stage:

- Lab part 4 in a live AWS account
- Setup on Windows with WSL
- The week with real learners, including its time estimate

## Stage 4: weekly content

- [x] Private solutions repository
- [x] Phase 1, weeks 1-4
- [x] Owner approves phase 1
- [x] Phase 2, weeks 5-8
- [ ] Owner approves phase 2
- [ ] Phase 3, weeks 9-12
- [ ] Phase 4, weeks 13-16
- [ ] Phase 5, weeks 17-20
- [ ] Phase 6, weeks 21-24

Each batch includes rubrics, knowledge checks, troubleshooting, instructor guides and the corrections listed in the audit.

Not tested for phase 1:

- The optional cloud account parts of weeks 1 and 4
- The weeks with real learners, including their time estimates
- Windows with WSL

Not tested for phase 2:

- The optional cloud account parts of weeks 5, 6 and 8. The Terraform is tested only with a mock provider.
- The weeks with real learners, including their time estimates
- Windows with WSL

## Stage 5: portfolio projects

- [ ] Project 08 safety fixes first (TEC-01)
- [ ] Projects 01-04
- [ ] Projects 05-08
- [ ] Projects 09-12
- [ ] Projects 13-16
- [ ] Projects 17-19

## Stage 6: capstone

- [ ] Terraform that validates (TEC-04)
- [ ] Response workflow with approval and rollback (TEC-02)
- [ ] Detection, compliance and dashboard components with passing tests
- [ ] Assessment and presentation pack

## Stage 7: quality assurance

- [ ] All six quality gates from the brief
- [ ] Every audit finding closed, or accepted by the owner with a reason
- [ ] Items the audit could not test are either tested or labelled

## Stage 8: release

- [ ] Changelog and release notes
- [ ] Final owner review
- [ ] Merge to `main`

## Findings by status

| Severity | Open | In progress | Fixed | Accepted |
| --- | --- | --- | --- | --- |
| Critical | 3 | 2 | 0 | 0 |
| High | 14 | 14 | 2 | 0 |
| Medium | 13 | 11 | 2 | 0 |
| Low | 1 | 2 | 0 | 0 |
