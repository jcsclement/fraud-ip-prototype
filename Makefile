# Convenience targets (Linux, macOS, Git Bash/WSL on Windows). Plain docker compose works too.
.PHONY: env up up-b down load verify scan bench test ralph logs
env:      ; @sh scripts/init-env.sh
up: env   ; docker compose up -d --build --wait
up-b: env ; docker compose --profile option-b up -d --build --wait
down:     ; docker compose --profile option-b --profile load down -v
load:     ; docker compose --profile load run --rm --no-deps k6
verify:   ; bash scripts/verify.sh
scan:     ; bash scripts/scan.sh
test:     ; go test ./...
bench:    ; BENCH_FLAT=1 go test -run x -bench . -benchtime 2000000x ./internal/fraudset
logs:     ; docker compose logs -f detector generator
WO ?= specs/work-orders/001-fraud-ip-detection.md
ralph:    ; bash ralph/ralph.sh $(WO)
