#!/usr/bin/env bash
# 按名执行一个包中的 Go 测试，名单内任一测试未通过或有任何层级的跳过即失败。
#
# 用法：run-named-tests.sh <package> <TestName>...（在当前目录所属模块内执行）
#
# 依次断言：
#   1. 名单内每个测试都存在（防改名后静默绿：-run 无匹配时退出码仍为 0）；
#   2. go test 以 0 退出（pipefail 保证失败不被 tee 吞掉）；
#   3. 每个测试都有顶层 PASS 行（防测试被跳过或未执行）；
#   4. 日志没有任何层级的 SKIP 行（防子测试跳过：此时父测试仍输出顶层 PASS）。
# 2 至 4 全部检查完才退出，同时出现的问题一并报告。
# 行为由 tests/cigate 验证。
set -euo pipefail

if [ "$#" -lt 2 ]; then
  echo "usage: run-named-tests.sh <package> <TestName>..." >&2
  exit 2
fi

pkg="$1"
shift
tests=("$@")

for name in "${tests[@]}"; do
  # 编译错误由 go 写到 stderr，直接可见；与名字不存在分开报告。
  if ! listed="$(go test -list "^${name}\$" "$pkg")"; then
    printf '%s\n' "$listed"
    echo "go test -list failed for $pkg"
    exit 1
  fi
  if ! grep -Fx -- "$name" <<<"$listed"; then
    echo "test not found in $pkg: $name"
    exit 1
  fi
done

log="$(mktemp)"
trap 'rm -f "$log"' EXIT

pattern="$(IFS='|'; echo "${tests[*]}")"
status=0
go test -v -count=1 -run "^(${pattern})\$" "$pkg" 2>&1 | tee "$log" || status=$?

failed=0
if [ "$status" -ne 0 ]; then
  echo "go test failed with exit status $status"
  failed=1
fi

missing=()
for name in "${tests[@]}"; do
  if ! grep -aq "^--- PASS: ${name} (" "$log"; then
    missing+=("$name")
  fi
done
if [ "${#missing[@]}" -ne 0 ]; then
  echo "tests did not PASS (failed, skipped or not run):"
  printf '  %s\n' "${missing[@]}"
  failed=1
fi

# 不锚定行首：子测试行有缩进，无换行的 stdout 也可能粘在行前。
# 测试名不含空格；LC_ALL=C 使日志含非法 UTF-8 时仍能匹配。
skipped="$(LC_ALL=C sed -n 's/.*--- SKIP: \([^ ]*\) (.*/  \1/p' "$log")"
if [ -n "$skipped" ]; then
  echo "tests were SKIPPED (at any level):"
  printf '%s\n' "$skipped"
  failed=1
fi

exit "$failed"
