# Secret scan examples

Install Gitleaks 8.30.1 and run `git config --local core.hooksPath examples/git-hooks`
from a clone to scan staged changes before commit. A missing scanner blocks the hook.

To use the CI example, copy `secret-scan.yml` to `.github/workflows/`. It scans the
pull request or push range. A manual run or first branch push scans history reachable
from the selected commit. Require the scan check in branch protection if desired.
