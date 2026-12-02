#!/bin/bash
# 測試：nestedA 每個 Agent 上的 workload 取得的 JWT-SVID，
#       能否被 nestedA 的每一個 Agent（包含自己）驗證。
# 用法：在 nested-spire 目錄下執行 bash scripts/test-nestedA.sh

set -u

PARENT_DIR="$(dirname "$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )")"
SOCKET=/opt/spire/sockets/workload_api.sock
AUDIENCE=nested-test
AGENTS=(1 2 3 4 5 6 7)

dc() {
  docker compose -f "${PARENT_DIR}"/docker-compose.yaml "$@"
}

pass=0
fail=0

# 表頭：橫列 = 取得 token 的 Agent，直行 = 驗證 token 的 Agent
printf "%-14s" "fetch\\validate"
for b in "${AGENTS[@]}"; do printf "%-8s" "agent$b"; done
echo

for a in "${AGENTS[@]}"; do
  printf "%-14s" "agent$a"

  # 1. 在 nestedA-agent$a 上以 uid 1001（workload）取得 JWT-SVID
  token=$(dc exec -u 1001 -T nestedA-agent$a \
    /opt/spire/bin/spire-agent api fetch jwt -audience "$AUDIENCE" \
    -socketPath "$SOCKET" 2>/dev/null | sed -n '2p' | tr -d '[:space:]')

  if [ -z "$token" ]; then
    echo "取得 token 失敗"
    fail=$((fail + ${#AGENTS[@]}))
    continue
  fi

  # 2. 交給每一個 nestedA Agent 驗證
  for b in "${AGENTS[@]}"; do
    result=$(dc exec -u 1001 -T nestedA-agent$b \
      /opt/spire/bin/spire-agent api validate jwt -audience "$AUDIENCE" \
      -svid "$token" -socketPath "$SOCKET" 2>&1 | head -1)

    if [ "$result" = "SVID is valid." ]; then
      printf "%-8s" "OK"
      pass=$((pass + 1))
    else
      printf "%-8s" "FAIL"
      fail=$((fail + 1))
    fi
  done
  echo
done

echo
echo "通過：$pass　失敗：$fail"
