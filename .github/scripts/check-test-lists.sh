#!/usr/bin/env bash
# 断言一个包的每个顶层测试（Test/Fuzz/Example）在各名单中恰好出现一次。
#
# 用法：check-test-lists.sh <package> <LIST_VARIABLE>...（在当前目录所属模块内执行）
# 名单以环境变量名传入，其值按空白分词为测试名；报告以变量名指明所在名单。
#
# 依次断言：
#   1. go test -list 成功（编译错误由 go 写到 stderr，直接可见）；
#   2. 列表不为空（防静默绿；-list 的输出另含 ok 行与基准测试，不计入）；
#   3. 没有未归类的测试（包内有，名单都没有）；
#   4. 没有重复的名字（同一名单内或名单之间）；
#   5. 没有失效的名字（包内已无此名）。
# 3 至 5 全部检查完才退出，同时出现的问题一并报告。
# 行为由 tests/cigate 验证。
set -euo pipefail

if [ "$#" -lt 2 ]; then
  echo "usage: check-test-lists.sh <package> <LIST_VARIABLE>..." >&2
  exit 2
fi

pkg="$1"
shift

if ! output="$(go test -list . "$pkg")"; then
  printf '%s\n' "$output"
  echo "go test -list failed for $pkg"
  exit 1
fi
mapfile -t found < <(sed -nE '/^(Test|Fuzz|Example)/p' <<<"$output")
if [ "${#found[@]}" -eq 0 ]; then
  printf '%s\n' "$output"
  echo "no tests listed in $pkg; failing loudly"
  exit 1
fi

declare -A in_package=() lists=() count=()
for name in "${found[@]}"; do
  in_package[$name]=1
done
names=()
for list in "$@"; do
  for name in ${!list}; do
    if [ -z "${count[$name]-}" ]; then
      names+=("$name")
    fi
    count[$name]=$(( ${count[$name]-0} + 1 ))
    lists[$name]+=" $list"
  done
done

failed=0
for name in "${found[@]}"; do
  if [ -z "${count[$name]-}" ]; then
    echo "unlisted: $name (run it in a fresh clone without the evidence repository first: add it to an executed list if it passes there, to E2E_EXCLUDED_TESTS if it fails only for lack of the evidence repository)"
    failed=1
  fi
done
for name in "${names[@]}"; do
  if [ "${count[$name]}" -gt 1 ]; then
    echo "duplicate: $name (in:${lists[$name]})"
    failed=1
  fi
  if [ -z "${in_package[$name]-}" ]; then
    echo "stale: $name (not in $pkg; in:${lists[$name]})"
    failed=1
  fi
done
if [ "$failed" -eq 0 ]; then
  echo "all ${#found[@]} tests in $pkg are listed exactly once"
fi
exit "$failed"
