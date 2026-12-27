#!/usr/bin/env bash
# Seeds the run workspace with the second-factor-app fixture.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cp -R "$here/../_fixtures/second-factor-app/." .
