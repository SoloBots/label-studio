# What this fork changes

This is [HumanSignal/label-studio](https://github.com/HumanSignal/label-studio) with a few additions:

| Change | Where |
| --- | --- |
| Login through Keycloak, or any other OpenID Connect provider | `label_studio/oidc_login/` ([README](label_studio/oidc_login/README.md)), plus the last lines of `core/settings/label_studio.py` and `core/urls.py` |
| An organization for each Keycloak group, and a check that nobody opens projects of other organizations | `label_studio/oidc_login/`, `projects/mixins.py` (`has_permission`), `organizations/middleware.py`, `templates/base.html`, `Menubar.jsx` |
| Search field on the projects page, projects sorted by title | `Projects.jsx`, `Projects.prefix.css`, `projects/api.py` |
| More room for tracks in video annotation | `Frames.prefix.css` |
| Own workflow that builds the image, upstream workflows and Dependabot removed | `.github/` |

## Updating from upstream
We rebase, so our commits always stay on top of upstream's:
```bash
git remote add upstream https://github.com/HumanSignal/label-studio.git   # only once
git fetch origin && git fetch --no-tags upstream develop
git switch --no-track -c chore/upstream-update origin/develop
git rebase upstream/develop
```
Git reports a conflict for every workflow that upstream changed, because they are deleted here. Delete them again and
go on:
```bash
git rm <the workflow>
git rebase --continue
```
Upstream can also add new workflows without a conflict. Only `image.yml` should be left:
```bash
git ls-files .github/workflows .github/dependabot.yml
```
Check that our changes are still the same, and look at what upstream changed in the code that `oidc_login/` uses
(`users/step_up.py`, `users/functions/`, `organizations/`). Git doesn't report a conflict when only a function that we
call has changed.
```bash
git range-diff upstream/develop origin/develop HEAD
```
Run the tests from `.github/workflows/image.yml`. Then keep the old state as a backup and replace `develop`. A pull
request doesn't work here, because the rebase rewrites our commits:
```bash
git push origin origin/develop:refs/heads/backup/develop-$(date +%F)
git push --force-with-lease origin HEAD:develop
```
This runs the login tests and builds the image. Back up the database before you roll out an update, because its
migrations can't be undone easily. Other clones need `git fetch && git reset --hard origin/develop`.
