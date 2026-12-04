#!/bin/sh
# Example for an action that calls an HTTP API. The broker sets API_URL from
# the action file and API_TOKEN from its secret store. The token goes to curl
# through standard input, so it does not show in the list of processes.
set -eu
printf 'header = "Authorization: Bearer %s"\n' "$API_TOKEN" |
    curl --silent --show-error --fail --max-time 30 --config - -- "$API_URL$1"
