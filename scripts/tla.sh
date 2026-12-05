#!/bin/bash
# Model-check the commit protocol (tla/Commit.tla) twice: without the wait before "it never arrived"
# releases money (TLC must find the counterexample) and with it (TLC must find none).
# Needs Java and tla2tools.jar v1.7.4 (TLA_JAR, default ~/.local/share/tla/tla2tools.jar).
set -euo pipefail
cd "$(dirname "$0")/../tla"
JAR=${TLA_JAR:-$HOME/.local/share/tla/tla2tools.jar}
run() { java -XX:+UseParallelGC -cp "$JAR" tlc2.TLC -workers auto -deadlock -metadir "$(mktemp -d)" -config "Commit_$1.cfg" Commit.tla; }
if run FALSE > ../results/tla_without_wait.txt 2>&1; then echo "TLC found no race without the wait: the model no longer shows it"; exit 1; fi
grep -q "NoPaymentWithoutEscrow is violated" ../results/tla_without_wait.txt
echo "without the wait: TLC finds the race (results/tla_without_wait.txt)"
run TRUE > ../results/tla_with_wait.txt 2>&1
grep -q "No error has been found" ../results/tla_with_wait.txt
echo "with the wait: $(grep 'distinct states' ../results/tla_with_wait.txt | tail -1)"
