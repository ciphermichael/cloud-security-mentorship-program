# Resources

Links were checked on 28 December 2026. Start with the entries marked **Core**.

## Command line and Linux

- **Core:** [Bash reference manual](https://www.gnu.org/software/bash/manual/bash.html). Read the sections on quoting and pipelines.
- **Core:** [GNU Coreutils: opening the software toolbox](https://www.gnu.org/software/coreutils/manual/html_node/Opening-the-software-toolbox.html), a short explanation of why small tools are combined
- [ShellCheck](https://www.shellcheck.net/), which finds common mistakes in scripts. Do not paste scripts that contain private data.
- [OverTheWire: Bandit](https://overthewire.org/wargames/bandit/), a free practice game that its owners invite you to play

## Git

- **Core:** [Pro Git](https://git-scm.com/book/en/v2), chapters 1 to 3
- **Core:** [Removing sensitive data from a repository](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository)
- [About commit signature verification](https://docs.github.com/en/authentication/managing-commit-signature-verification/about-commit-signature-verification)

## Cloud account safety

- [Root user best practices for your AWS account](https://docs.aws.amazon.com/IAM/latest/UserGuide/root-user-best-practices.html)
- [AWS Free Tier](https://aws.amazon.com/free/)

## Attack techniques in this week's lab

- [MITRE ATT&CK T1110: brute force](https://attack.mitre.org/techniques/T1110/)
- [MITRE ATT&CK T1098.004: SSH authorized keys](https://attack.mitre.org/techniques/T1098/004/)
- [MITRE ATT&CK T1552.001: credentials in files](https://attack.mitre.org/techniques/T1552/001/)

## Going further

- Read `check_audit.py` in the [lab folder](../../labs/week-01-linux/check_audit.py) and add a case of your own.
- Run ShellCheck on your `audit.sh` and explain each warning before you fix it.
