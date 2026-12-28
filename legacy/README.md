# Legacy material

This folder holds content from before the rebuild that has not been migrated yet. **Do not follow it as course material or deploy anything from it.** The [repository audit](../docs/repository-audit.md) lists its known faults.

In particular:

- `projects/08-automated-incident-response` isolates servers without approval.
- `projects/15-capstone-cloud-secops-platform` does the same, and its Terraform does not parse.
- Workflow files here use unpinned third-party actions. Do not copy them.
- `projects/12-devsecops-pipeline/sample_app` is vulnerable on purpose.

Folder numbers here are the **old** week and project numbers. The [target architecture](../docs/target-architecture.md) shows where each one is going. Files leave this folder as they are rebuilt, and the folder will be gone by release.

CI does not test this folder. It is only scanned for secrets.
