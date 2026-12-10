# ci.yml.ready — the CI workflow, waiting for the token's workflow scope

`.github/workflows/ci.yml` is written and tested in the tree, but pushing it needs a token
with the `workflow` scope, and the token this session holds does not carry it. GitHub refused
the push; this file was moved aside so everything else lands.

To activate it:

    mv deploy/ci.yml.ready .github/workflows/ci.yml
    git add .github/workflows/ci.yml
    git commit -m "activate CI"
    git push

Or regenerate the fine-grained token with the **Workflows** permission set to read/write and
push; the file is ready as it stands.
