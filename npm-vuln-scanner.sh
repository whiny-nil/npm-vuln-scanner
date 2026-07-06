#!/usr/bin/env bash

# npm-vuln-scanner
#
# Checks a project's dependency tree against packages compromised in the
# September 2025 npm supply-chain attack, and scans node_modules for the
# known malware signatures.
#
# Acknowledgements:
#   The compromised-package watchlist and the indicators of compromise
#   (e.g. the "_0x112fa8" / "checkethereumw" payload markers) come from the
#   security community's response to the attack. This script assembles and
#   automates that public work; it is not original threat research.
#
# Sources / further reading:
#   https://www.aikido.dev/blog/npm-debug-and-chalk-packages-compromised
#   https://news.ycombinator.com/item?id=45169794
#   https://x.com/P3b7_/status/1965094840959410230
#   https://news.ycombinator.com/item?id=45169657

# NOTE: Requires `jq` and `rg`
# Both can be installed with brew:
# `brew install jq`
# `brew install rg`

set -euo pipefail
[[ "${DEBUG:-0}" == "1" ]] && set -x

TOOL="${TOOL:-npm}"

# Watchlist lines can be: "name" or "name<tab/space>compromised_version"
WATCHLIST="$(cat <<'EOF'
@actbase/css-to-react-native-transform 1.0.3 
@actbase/node-server 1.1.19 
@actbase/react-absolute 0.8.3 
@actbase/react-daum-postcode 1.0.5 
@actbase/react-kakaosdk 0.9.27 
@actbase/react-native-actionsheet 1.0.3 
@actbase/react-native-devtools 0.1.3 
@actbase/react-native-fast-image 8.5.13 
@actbase/react-native-kakao-channel 1.0.2 
@actbase/react-native-kakao-navi 2.0.4 
@actbase/react-native-less-transformer 1.0.6 
@actbase/react-native-naver-login 1.0.1 
@actbase/react-native-simple-video 1.0.13 
@actbase/react-native-tiktok 1.1.3 
@alaan/s2s-auth 2.0.3
@aryanhussain/my-angular-lib 0.0.23 
@asyncapi/avro-schema-parser 3.0.25 
@asyncapi/avro-schema-parser 3.0.26 
@asyncapi/bundler 0.6.5 
@asyncapi/bundler 0.6.6 
@asyncapi/cli 4.1.2 
@asyncapi/converter 1.6.3 
@asyncapi/diff 0.5.1 
@asyncapi/diff 0.5.2 
@asyncapi/dotnet-rabbitmq-template 1.0.1 
@asyncapi/dotnet-rabbitmq-template 1.0.2 
@asyncapi/edavisualiser 1.2.1 
@asyncapi/edavisualiser 1.2.2 
@asyncapi/generator 2.8.5 
@asyncapi/generator-components 0.3.2 
@asyncapi/generator-helpers 0.2.1 
@asyncapi/generator-helpers 0.2.2 
@asyncapi/generator-react-sdk 1.1.4 
@asyncapi/generator-react-sdk 1.1.5 
@asyncapi/go-watermill-template 0.2.76 
@asyncapi/go-watermill-template 0.2.77 
@asyncapi/html-template 3.3.2 
@asyncapi/html-template 3.3.3 
@asyncapi/java-spring-cloud-stream-template 0.13.5 
@asyncapi/java-spring-cloud-stream-template 0.13.6 
@asyncapi/java-spring-template 1.6.1 
@asyncapi/java-spring-template 1.6.2 
@asyncapi/java-template 0.3.5 
@asyncapi/java-template 0.3.6 
@asyncapi/keeper 0.0.2 
@asyncapi/keeper 0.0.3 
@asyncapi/markdown-template 1.6.8 
@asyncapi/markdown-template 1.6.9 
@asyncapi/modelina 5.10.2 
@asyncapi/modelina 5.10.3 
@asyncapi/modelina-cli 5.10.2 
@asyncapi/modelina-cli 5.10.3 
@asyncapi/multi-parser 2.2.1 
@asyncapi/multi-parser 2.2.2 
@asyncapi/nodejs-template 3.0.5 
@asyncapi/nodejs-ws-template 0.10.1 
@asyncapi/nodejs-ws-template 0.10.2 
@asyncapi/nunjucks-filters 2.1.1 
@asyncapi/nunjucks-filters 2.1.2 
@asyncapi/openapi-schema-parser 3.0.25 
@asyncapi/optimizer 1.0.5 
@asyncapi/optimizer 1.0.6 
@asyncapi/parser 3.4.1 
@asyncapi/parser 3.4.2 
@asyncapi/php-template 0.1.1 
@asyncapi/problem 1.0.1 
@asyncapi/problem 1.0.2 
@asyncapi/protobuf-schema-parser 3.5.3 
@asyncapi/protobuf-schema-parser 3.6.1 
@asyncapi/python-paho-template 0.2.14 
@asyncapi/python-paho-template 0.2.15 
@asyncapi/react-component 2.6.6 
@asyncapi/server-api 0.16.25 
@asyncapi/specs 6.10.1 
@asyncapi/specs 6.8.2 
@asyncapi/specs 6.8.3 
@asyncapi/specs 6.9.1 
@asyncapi/web-component 2.6.6 
@asyncapi/web-component 2.6.7 
@caretive/caret-cli 0.0.2 
@ctrl/deluge 7.2.2
@ctrl/golang-template 1.4.3
@ctrl/magnet-link 4.0.4
@ctrl/ngx-codemirror 7.0.2
@ctrl/ngx-csv 6.0.2
@ctrl/ngx-emoji-mart 9.2.2
@ctrl/ngx-rightclick 4.0.2
@ctrl/qbittorrent 9.7.2
@ctrl/react-adsense 2.0.2
@ctrl/shared-torrent 6.3.2
@ctrl/tinycolor 4.1.1
@ctrl/tinycolor 4.1.2
@ctrl/torrent-file 4.1.2
@ctrl/transmission 7.3.1
@ctrl/ts-base32 4.0.2
@ensdomains/address-encoder 1.1.5 
@ensdomains/blacklist 1.0.1 
@ensdomains/buffer 0.1.2 
@ensdomains/ccip-read-dns-gateway 0.1.1 
@ensdomains/ccip-read-router 0.0.7 
@ensdomains/ccip-read-worker-viem 0.0.4 
@ensdomains/content-hash 3.0.1 
@ensdomains/curvearithmetics 1.0.1 
@ensdomains/cypress-metamask 1.2.1 
@ensdomains/dnsprovejs 0.5.3 
@ensdomains/dnssec-oracle-anchors 0.0.2 
@ensdomains/dnssecoraclejs 0.2.9 
@ensdomains/durin-middleware 0.0.2 
@ensdomains/ens-archived-contracts 0.0.3 
@ensdomains/ens-avatar 1.0.4 
@ensdomains/ens-validation 0.1.1 
@ensdomains/eth-ens-namehash 2.0.16 
@ensdomains/hackathon-registrar 1.0.5 
@ensdomains/hardhat-chai-matchers-viem 0.1.15 
@ensdomains/hardhat-toolbox-viem-extended 0.0.6 
@ensdomains/mock 2.1.52 
@ensdomains/name-wrapper 1.0.1 
@ensdomains/offchain-resolver-contracts 0.2.2 
@ensdomains/react-ens-address 0.0.32 
@ensdomains/renewal 0.0.13 
@ensdomains/renewal-widget 0.1.10 
@ensdomains/reverse-records 1.0.1 
@ensdomains/server-analytics 0.0.2 
@ensdomains/solsha1 0.0.4 
@ensdomains/subdomain-registrar 0.2.4 
@ensdomains/test-utils 1.3.1 
@ensdomains/thorin 0.6.51 
@ensdomains/ui 3.4.6 
@ensdomains/unicode-confusables 0.1.1 
@ensdomains/unruggable-gateways 0.0.3 
@ensdomains/vite-plugin-i18next-loader 4.0.4 
@ensdomains/web3modal 1.10.2 
@kvytech/cli 0.0.7 
@kvytech/components 0.0.2 
@kvytech/medusa-plugin-announcement 0.0.8 
@kvytech/medusa-plugin-management 0.0.5 
@kvytech/medusa-plugin-newsletter 0.0.5 
@kvytech/medusa-plugin-product-reviews 0.0.9 
@kvytech/web 0.0.2 
@louisle2/cortex-js 0.1.6 
@markvivanco/app-version-checker 1.0.1 
@markvivanco/app-version-checker 1.0.2 
@mcp-use/cli 2.2.6 
@mcp-use/inspector 0.6.2 
@mcp-use/inspector 0.6.3 
@mcp-use/mcp-use 1.0.1 
@mparpaillon/connector-parse 1.0.1 
@mparpaillon/imagesloaded 4.1.2 
@mparpaillon/page 1.0.1 
@nativescript-community/gesturehandler 2.0.35
@nativescript-community/sentry 4.6.43
@nativescript-community/text 1.6.13
@nativescript-community/ui-collectionview 6.0.6
@nativescript-community/ui-drawer 0.1.30
@nativescript-community/ui-image 4.5.6
@nativescript-community/ui-material-bottomsheet 7.2.72
@nativescript-community/ui-material-core 7.2.76
@nativescript-community/ui-material-core-tabs 7.2.76
@orbitgtbelgium/mapbox-gl-draw-scale-rotate-mode 1.1.1 
@orbitgtbelgium/orbit-components 1.2.9 
@orbitgtbelgium/time-slider 1.0.187 
@posthog/agent 1.24.1 
@posthog/ai 7.1.2 
@posthog/automatic-cohorts-plugin 0.0.8 
@posthog/cli 0.5.15 
@posthog/currency-normalization-plugin 0.0.8 
@posthog/customerio-plugin 0.0.8 
@posthog/databricks-plugin 0.0.8 
@posthog/event-sequence-timer-plugin 0.0.8 
@posthog/first-time-event-tracker 0.0.8 
@posthog/geoip-plugin 0.0.8 
@posthog/github-release-tracking-plugin 0.0.8 
@posthog/gitub-star-sync-plugin 0.0.8 
@posthog/hedgehog-mode 0.0.42 
@posthog/ingestion-alert-plugin 0.0.8 
@posthog/kinesis-plugin 0.0.8 
@posthog/maxmind-plugin 0.1.6 
@posthog/nextjs 0.0.3 
@posthog/nextjs-config 1.5.1 
@posthog/nuxt 1.2.9 
@posthog/pagerduty-plugin 0.0.8 
@posthog/piscina 3.2.1 
@posthog/plugin-contrib 0.0.6 
@posthog/plugin-unduplicates 0.0.8 
@posthog/react-rrweb-player 1.1.4 
@posthog/rrdom 0.0.31 
@posthog/rrweb 0.0.31 
@posthog/rrweb-player 0.0.31 
@posthog/rrweb-record 0.0.31 
@posthog/rrweb-snapshot 0.0.31 
@posthog/rrweb-utils 0.0.31 
@posthog/sendgrid-plugin 0.0.8 
@posthog/siphash 1.1.2 
@posthog/snowflake-export-plugin 0.0.8 
@posthog/taxonomy-plugin 0.0.8 
@posthog/twilio-plugin 0.0.8 
@posthog/twitter-followers-plugin 0.0.8 
@posthog/url-normalizer-plugin 0.0.8 
@posthog/variance-plugin 0.0.8 
@posthog/web-dev-server 1.0.5 
@posthog/wizard 1.18.1 
@postman/aether-icons 2.23.2 
@postman/aether-icons 2.23.4 
@postman/csv-parse 4.0.3 
@postman/csv-parse 4.0.4 
@postman/csv-parse 4.0.5 
@postman/final-node-keytar 7.9.1 
@postman/final-node-keytar 7.9.2 
@postman/mcp-ui-client 5.5.1 
@postman/mcp-ui-client 5.5.2 
@postman/node-keytar 7.9.4 
@postman/node-keytar 7.9.5 
@postman/node-keytar 7.9.6 
@postman/pm-bin-linux-x64 1.24.3 
@postman/pm-bin-linux-x64 1.24.4 
@postman/pm-bin-linux-x64 1.24.5 
@postman/pm-bin-macos-arm64 1.24.3 
@postman/pm-bin-macos-arm64 1.24.4 
@postman/pm-bin-macos-arm64 1.24.5 
@postman/pm-bin-macos-x64 1.24.3 
@postman/pm-bin-macos-x64 1.24.5 
@postman/pm-bin-windows-x64 1.24.4 
@postman/pm-bin-windows-x64 1.24.5 
@postman/postman-collection-fork 4.3.3 
@postman/postman-collection-fork 4.3.4 
@postman/postman-collection-fork 4.3.5 
@postman/postman-mcp-cli 1.0.4 
@postman/postman-mcp-cli 1.0.5 
@postman/postman-mcp-server 2.4.10 
@postman/postman-mcp-server 2.4.11 
@postman/pretty-ms 6.1.1 
@postman/pretty-ms 6.1.2 
@postman/pretty-ms 6.1.3 
@postman/secret-scanner-wasm 2.1.2 
@postman/secret-scanner-wasm 2.1.3 
@postman/secret-scanner-wasm 2.1.4 
@postman/tunnel-agent 0.6.5 
@postman/tunnel-agent 0.6.6 
@postman/wdio-allure-reporter 0.0.9 
@postman/wdio-junit-reporter 0.0.4 
@postman/wdio-junit-reporter 0.0.6 
@quick-start-soft/quick-document-translator 1.4.2511142126 
@quick-start-soft/quick-git-clean-markdown 1.4.2511142126 
@quick-start-soft/quick-markdown 1.4.2511142126 
@quick-start-soft/quick-markdown-compose 1.4.2506300029 
@quick-start-soft/quick-markdown-image 1.4.2511142126 
@quick-start-soft/quick-task-refine 1.4.2511142126 
@seung-ju/next 0.0.2 
@seung-ju/openapi-generator 0.0.4 
@seung-ju/react-hooks 0.0.2 
@seung-ju/react-native-action-sheet 0.2.1 
@strapbuild/react-native-date-time-picker 2.0.4 
@strapbuild/react-native-perspective-image-cropper 0.4.15 
@strapbuild/react-native-perspective-image-cropper-2 0.4.7 
@strapbuild/react-native-perspective-image-cropper-poojan31 0.4.6 
@trigo/atrix 7.0.1 
@trigo/atrix-acl 4.0.2 
@trigo/atrix-elasticsearch 2.0.1 
@trigo/atrix-mongoose 1.0.2 
@trigo/atrix-orientdb 1.0.2 
@trigo/atrix-postgres 1.0.3 
@trigo/atrix-pubsub 4.0.3 
@trigo/atrix-redis 1.0.2 
@trigo/atrix-soap 1.0.2 
@trigo/bool-expressions 4.1.3 
@trigo/eslint-config-trigo 3.3.1 
@trigo/fsm 3.4.2 
@trigo/hapi-auth-signedlink 1.3.1 
@trigo/jsdt 0.2.1 
@trigo/keycloak-api 1.3.1 
@trigo/node-soap 0.5.4 
@trigo/pathfinder-ui-css 0.1.1 
@trigo/trigo-hapijs 5.0.1 
@zapier/ai-actions 0.1.18 
@zapier/ai-actions 0.1.19 
@zapier/ai-actions 0.1.20 
@zapier/ai-actions-react 0.1.13 
@zapier/ai-actions-react 0.1.14 
@zapier/babel-preset-zapier 6.4.1 
@zapier/babel-preset-zapier 6.4.3 
@zapier/browserslist-config-zapier 1.0.3 
@zapier/browserslist-config-zapier 1.0.5 
@zapier/eslint-plugin-zapier 11.0.3 
@zapier/eslint-plugin-zapier 11.0.4 
@zapier/eslint-plugin-zapier 11.0.5 
@zapier/mcp-integration 3.0.1 
@zapier/mcp-integration 3.0.3 
@zapier/secret-scrubber 1.1.3 
@zapier/secret-scrubber 1.1.4 
@zapier/secret-scrubber 1.1.5 
@zapier/spectral-api-ruleset 1.9.1 
@zapier/spectral-api-ruleset 1.9.2 
@zapier/spectral-api-ruleset 1.9.3 
@zapier/stubtree 0.1.3 
@zapier/zapier-sdk 0.15.5 
@zapier/zapier-sdk 0.15.7@posthog/core 1.5.6 
angulartics2 14.1.2
ansi-regex	6.2.1
ansi-styles	6.2.2
asyncapi-preview 1.0.1 
asyncapi-preview 1.0.2 
atrix 1.0.1 
atrix-mongoose 1.0.1 
axios-builder 1.2.1 
backslash	0.2.1
bool-expressions 0.1.2 
bytecode-checker-cli 1.0.10 
bytecode-checker-cli 1.0.8 
bytecode-checker-cli 1.0.9 
calc-loan-interest 1.0.4 
capacitor-plugin-apptrackingios 0.0.21 
capacitor-plugin-purchase 0.1.1 
capacitor-plugin-scgssigninwithgoogle 0.0.5 
capacitor-purchase-history 0.0.10 
capacitor-voice-recorder-wav 6.0.3 
chalk	5.6.1
chalk-template	1.1.1
claude-token-updater 1.0.3 
color	5.0.1
color-convert	3.1.1
color-name	2.0.1
color-string	2.1.1
cpu-instructions 0.0.14 
create-glee-app 0.2.3 
create-hardhat3-app 1.1.1 
create-hardhat3-app 1.1.2 
create-mcp-use-app 0.5.3 
create-mcp-use-app 0.5.4 
crypto-addr-codec 0.1.9 
debug	4.4.2
devstart-cli 1.0.6 
discord-bot-server 0.1.2 
dotnet-template 0.0.4 
encounter-playground 0.0.5
error-ex	1.3.3
esbuild-plugin-eta 0.1.1 
esbuild-plugin-httpfile 0.4.1 
eslint-config-trigo 22.0.2 
eslint-config-zeallat-base 1.0.4 
ethereum-ens 0.8.1 
evm-checkcode-cli 1.0.12 
evm-checkcode-cli 1.0.13 
evm-checkcode-cli 1.0.14 
exact-ticker 0.3.5 
expo-audio-session 0.2.1 
gate-evm-check-code2 2.0.3 
gate-evm-check-code2 2.0.4 
gate-evm-check-code2 2.0.5 
gate-evm-tools-test 1.0.5 
gate-evm-tools-test 1.0.6 
gate-evm-tools-test 1.0.7 
github-action-for-generator 2.1.28 
go-template 0.1.8 
has-ansi	6.0.1
iron-shield-miniapp 0.0.2 
is-arrayish	0.3.3
jan-browser 0.13.1 
json-rules-engine-simplified 0.2.1
json-rules-engine-simplified 0.2.4
koa2-swagger-ui 5.11.1
koa2-swagger-ui 5.11.2
korea-administrative-area-geo-json-util 1.0.7 
lite-serper-mcp-server 0.2.2 
manual-billing-system-miniapp-api 1.3.1 
mcp-use 1.4.2 
mcp-use 1.4.3 
medusa-plugin-announcement 0.0.3 
medusa-plugin-momo 0.0.68 
medusa-plugin-product-reviews-kvy 0.0.4 
medusa-plugin-zalopay 0.0.40 
n8n-nodes-tmdb 0.5.1 
ngx-color 10.0.2
ngx-toastr 19.0.2
ngx-trend 8.0.1
open2internet 0.1.1 
orbit-boxicons 2.1.3 
orbit-nebula-draw-tools 1.0.10 
orbit-nebula-editor 1.0.2 
orbit-soap 0.43.13 
poper-react-sdk 0.1.2 
posthog-docusaurus 2.0.6 
posthog-node 4.18.1 
posthog-node 5.11.3 
posthog-node 5.13.3 
posthog-plugin-hello-world 1.0.1 
posthog-react-native 4.11.1 
posthog-react-native 4.12.5 
posthog-react-native-session-replay 1.2.2 
react-complaint-image 0.0.35
react-element-prompt-inspector 0.1.18 
react-jsonschema-form-conditionals 0.3.21
react-jsonschema-form-extras 1.0.4
react-library-setup 0.0.6 
react-native-use-modal 1.0.3 
react-native-worklet-functions 3.3.3 
redux-forge 2.5.3 
redux-router-kit 1.2.2 
redux-router-kit 1.2.3 
redux-router-kit 1.2.4 
rollup-plugin-httpfile 0.2.1 
rxnt-authentication 0.0.6
rxnt-healthchecks-nestjs 1.0.5
rxnt-kue 1.0.7
scgs-capacitor-subscribe 1.0.11 
scgsffcreator 1.0.5 
shinhan-limit-scrap 1.0.3 
simple-swizzle	0.2.3
skills-use 0.1.2 
slice-ansi	7.1.1
strip-ansi	7.1.1
supports-color	10.2.1
supports-hyperlinks	4.1.1
swc-plugin-component-annotate 1.9.2
test-foundry-app 1.0.3 
test-hardhat-app 1.0.3 
token.js-fork 0.7.32 
trigo-react-app 4.1.2 
ts-gaussian 3.0.6
typeorm-orbit 0.2.27 
vite-plugin-httpfile 0.2.1 
web-types-lit 0.1.1 
wrap-ansi	9.0.1
zapier-async-storage 1.0.1 
zapier-async-storage 1.0.2 
zapier-async-storage 1.0.3 
zapier-platform-cli 18.0.3 
zapier-platform-core 18.0.2 
zapier-platform-core 18.0.3 
zapier-platform-legacy-scripting-runner 4.0.3 
zapier-platform-legacy-scripting-runner 4.0.4 
zapier-platform-schema 18.0.2 
zapier-scripts 7.8.3 
zapier-scripts 7.8.4 
zuper-cli 1.0.1 
zuper-stream 2.0.9 
EOF
)"

command -v jq >/dev/null || { echo "[x] jq not found"; exit 1; }
[[ -f package.json ]] || { echo "[x] No package.json here"; exit 1; }

TMPDIR="$(mktemp -d)"
DEPS_JSON="$TMPDIR/deps.json"
MAP_JSON="$TMPDIR/name_map.json"

echo "[*] Collecting dependency tree."

if [[ "$TOOL" == "bun" ]]; then
  bun pm ls --json > "$DEPS_JSON"
else
  npm ls --all --json > "$DEPS_JSON" || true
fi

echo "[*] Building name→{versions,roots} map…"
jq '
  def walkdeps(root):
    (.dependencies // {}) | to_entries[] as $e
    | ($e.value | {name:$e.key, version:(.version // ""), root:(root // $e.key)})
    , ($e.value | walkdeps(root // $e.key));

  reduce (walkdeps(null)) as $n
    ({}; 
      if ($n.version|type)=="string" and ($n.version|length)>0 then
        .[$n.name] |= ( . // {versions:[], roots:[]} ) |
        .[$n.name].versions += [$n.version] |
        .[$n.name].roots    += [$n.root]
      else . end
    )
  | with_entries(
      .value.versions |= (unique|sort) |
      .value.roots    |= (unique|sort)
    )
' "$DEPS_JSON" > "$MAP_JSON"

if [[ "$(jq 'length' "$MAP_JSON")" -eq 0 ]]; then
  echo "[!] Dependency map is empty. Did you run npm/bun install?"
fi

echo "[*] Checking watchlist (any version)…"

# Collect all table data first to calculate column widths
declare -a table_data=()
declare -a col1_data=() col2_data=() col3_data=() col4_data=() col5_data=()

# Add header row
col1_data+=("package")
col2_data+=("compromised version")
col3_data+=("present?")
col4_data+=("versions found")
col5_data+=("matches compromised?")

found_any=false

while IFS= read -r line; do
  [[ -z "$line" ]] && continue
  # name = first field, compromised = second field if present
  name="$(awk '{print $1}' <<<"$line")"
  compromised="$(awk 'NF>1{print $2}' <<<"$line")"
  [[ -z "${compromised:-}" ]] && compromised="-"

  has=$(jq -r --arg n "$name" 'has($n)' "$MAP_JSON")

  if [[ "$has" == "true" ]]; then
    versions_csv=$(jq -r --arg n "$name" '.[$n].versions | join(", ")' "$MAP_JSON")
    match="-"
    if [[ "$compromised" != "-" ]]; then
      # exact version match?
      matched=$(jq -r --arg n "$name" --arg v "$compromised" '
        (.[$n].versions // []) | index($v) | if .==null then "no" else "yes" end
      ' "$MAP_JSON")
      match="$matched"
    fi
    col1_data+=("$name")
    col2_data+=("$compromised")
    col3_data+=("yes")
    col4_data+=("$versions_csv")
    col5_data+=("$match")
    found_any=true
  else
    col1_data+=("$name")
    col2_data+=("$compromised")
    col3_data+=("no")
    col4_data+=("-")
    col5_data+=("-")
  fi
done <<< "$WATCHLIST"

# Calculate maximum width for each column
max_col1=0; max_col2=0; max_col3=0; max_col4=0; max_col5=0

for i in "${!col1_data[@]}"; do
  [[ ${#col1_data[i]} -gt $max_col1 ]] && max_col1=${#col1_data[i]}
  [[ ${#col2_data[i]} -gt $max_col2 ]] && max_col2=${#col2_data[i]}
  [[ ${#col3_data[i]} -gt $max_col3 ]] && max_col3=${#col3_data[i]}
  [[ ${#col4_data[i]} -gt $max_col4 ]] && max_col4=${#col4_data[i]}
  [[ ${#col5_data[i]} -gt $max_col5 ]] && max_col5=${#col5_data[i]}
done

# Print the formatted table
echo
for i in "${!col1_data[@]}"; do
  printf "| %-*s | %-*s | %-*s | %-*s | %-*s |\n" \
    $max_col1 "${col1_data[i]}" \
    $max_col2 "${col2_data[i]}" \
    $max_col3 "${col3_data[i]}" \
    $max_col4 "${col4_data[i]}" \
    $max_col5 "${col5_data[i]}"
  
  # Print separator line after header
  if [[ $i -eq 0 ]]; then
    printf "|"
    printf "%*s" $((max_col1 + 2)) "" | tr ' ' '-'
    printf "|"
    printf "%*s" $((max_col2 + 2)) "" | tr ' ' '-'
    printf "|"
    printf "%*s" $((max_col3 + 2)) "" | tr ' ' '-'
    printf "|"
    printf "%*s" $((max_col4 + 2)) "" | tr ' ' '-'
    printf "|"
    printf "%*s" $((max_col5 + 2)) "" | tr ' ' '-'
    printf "|\n"
  fi
done

if [[ "$found_any" == false ]]; then
  echo -e "\n[!] None of the watchlist packages were found in your dependency tree."
else
  echo -e "\n[*] Done. See table above."
fi

echo
echo "[*] Scanning for malicious code patterns..."

# Check if ripgrep is available
if command -v rg >/dev/null 2>&1; then
  echo "[*] Using ripgrep to scan for obfuscated malware patterns..."
  
  # Patterns from the NPM supply chain attack
  # Focus on unique obfuscated malware signatures to avoid false positives
  malicious_patterns=(
    "_0x112fa8"
    "checkethereumw"
  )
  
  malware_found=false
  
  # Search in node_modules for suspicious patterns
  if [[ -d "node_modules" ]]; then
    for pattern in "${malicious_patterns[@]}"; do
      echo "[*] Scanning for pattern: $pattern"
      
      # Use ripgrep with options to search through node_modules
      # -u: don't respect .gitignore (search node_modules)
      # --max-columns=80: limit output width
      # -n: show line numbers
      # -H: show filenames
      # -i: case insensitive
      matches=$(rg -u --max-columns=80 -n -H -i "$pattern" node_modules/ 2>/dev/null || true)
      
      if [[ -n "$matches" ]]; then
        echo "[!] MALICIOUS CODE DETECTED - Pattern '$pattern' found:"
        echo "$matches" | head -10  # Show first 10 matches to avoid overwhelming output
        [[ $(echo "$matches" | wc -l) -gt 10 ]] && echo "... (showing first 10 matches, more found)"
        echo
        malware_found=true
      fi
    done
    
    if [[ "$malware_found" == true ]]; then
      echo "[!] ⚠️  SECURITY ALERT: Potential malicious code detected in dependencies!"
      echo "[!] Please review the matches above and consider:"
      echo "[!] 1. Removing affected packages immediately"
      echo "[!] 2. Checking package-lock.json for compromised versions"
      echo "[!] 3. Using package.json overrides to pin to safe versions"
      echo "[!] 4. Running a full security audit"
    else
      echo "[✓] No malicious code patterns detected in node_modules"
    fi
  else
    echo "[!] node_modules directory not found. Run npm/bun install first."
  fi
else
  echo "[!] ripgrep (rg) not found. Install with: brew install ripgrep"
  echo "[!] Skipping malicious code pattern scanning."
fi

echo "[i] Debug JSON kept at: $TMPDIR"