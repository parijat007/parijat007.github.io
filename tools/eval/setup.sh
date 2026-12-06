#!/bin/zsh
# PR 2c evaluation kit: clones the candidate tools at pinned commits into ~/watchfloor-eval (outside the repo),
# installs nothing globally and runs no install scripts. Remove everything with: rm -rf ~/watchfloor-eval
set -euo pipefail
EVAL=~/watchfloor-eval
mkdir -p $EVAL && cd $EVAL
pin() {  # repo commit dir
  [[ -d $3/.git ]] || git clone -q https://github.com/$1 $3
  git -C $3 fetch -q --depth 1 origin $2 && git -C $3 -c advice.detachedHead=false checkout -q $2
  echo "$3 @ $(git -C $3 rev-parse HEAD)"
}
pin swadhinbiswas/opengrammar 73cdc6db9851972f32866a6fd99e48cd46d63850 opengrammar
pin codextde/textchecker      7b66d78e74379f9fc909f6d4a2d984cb50a5d088 textchecker
pin multica-ai/andrej-karpathy-skills 2c606141936f1eeef17fa3043a72095b4765b9c2 karpathy-skills
pin obra/superpowers          22f0b463e7a5e579904dd6211a520321035526f7 superpowers
# OpenGrammar's lockfile resolves 54 packages from a third-party mirror (registry.npmmirror.com) and pins versions
# with known high-severity advisories: resolve fresh from registry.npmjs.org instead, runtime deps only, no scripts.
cd $EVAL/opengrammar/opengrammar/backend
rm -f package-lock.json bun.lock
npm install --registry=https://registry.npmjs.org --ignore-scripts --no-fund --omit=dev --legacy-peer-deps
npm install --registry=https://registry.npmjs.org --ignore-scripts --no-fund --no-save --legacy-peer-deps tsx@4.21.0
npm audit --omit=dev --registry=https://registry.npmjs.org || true
echo "Kit ready in $EVAL. Nothing was installed globally; ~/watchfloor is untouched."
