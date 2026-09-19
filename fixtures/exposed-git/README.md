# How this fake repo was built (reproducible notes)
#
#   git init
#   git branch -M master
#   # add secret-config.txt with API_KEY=dummy-not-real-12345
#   git commit -m "Add dummy secret-config for exposed-.git fixture"
#   mv .git git-dir
#
# `git-dir/` is the complete Git metadata directory. It is named git-dir (not
# .git) only because the parent colonia repository cannot track a path
# component literally named ".git" (git rejects it as an invalid path).
#
# At runtime, docker-compose mounts git-dir -> /usr/share/nginx/html/.git so
# HTTP clients see the classic unprotected /.git/HEAD fingerprint.
#
# To inspect locally without Docker:
#   GIT_DIR=fixtures/exposed-git/git-dir GIT_WORK_TREE=fixtures/exposed-git git log
