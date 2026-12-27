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
```bash
git remote add upstream https://github.com/HumanSignal/label-studio.git   # only once
git fetch upstream
git switch -c chore/upstream-update origin/develop
git merge upstream/develop
```
Git reports a conflict for every workflow that upstream changed, because they are deleted here. Delete them again:
```bash
git rm -r --ignore-unmatch .github/workflows .github/dependabot.yml
git checkout origin/develop -- .github/workflows/image.yml
```
Then open a pull request: it runs the login tests and builds the image. Back up the database before you roll out an
update, because its migrations can't be undone easily.
