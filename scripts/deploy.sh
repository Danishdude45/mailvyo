#!/bin/sh
# Uploads src/worker.js to an existing Worker (default "mailvyo"), keeping all its bindings and secrets.
# Needs CF_ACCOUNT_ID and CF_API_TOKEN (Workers Scripts Write). Most people should use the Deploy button or `npx wrangler deploy` instead.
set -e
printf '{"main_module":"worker.js","compatibility_date":"2025-09-01","keep_bindings":["secret_text","plain_text","d1","kv_namespace","service"]}' > /tmp/mv-meta.json
curl -sS -X PUT "https://api.cloudflare.com/client/v4/accounts/$CF_ACCOUNT_ID/workers/scripts/${WORKER:-mailvyo}" \
  -H "Authorization: Bearer $CF_API_TOKEN" \
  -F "metadata=@/tmp/mv-meta.json;type=application/json" \
  -F "worker.js=@src/worker.js;type=application/javascript+module" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const d=JSON.parse(s);console.log(d.success?"deployed":"failed", JSON.stringify(d.errors||[]))})'
rm -f /tmp/mv-meta.json
