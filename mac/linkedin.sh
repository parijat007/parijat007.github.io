#!/bin/zsh
# Run the LinkedIn agent through the common runner (settings, Keychain keys and model order: digest/run.py).
#   ./mac/linkedin.sh draft --from note
#   ./mac/linkedin.sh publish <id>
set -e
cd "${0:A:h:h}"
exec .venv/bin/python -m digest.run "${WF_RUN_JOB:-linkedin}" "$@"
