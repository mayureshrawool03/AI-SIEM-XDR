.PHONY: up down test
up:
	./scripts/up.sh
down:
	./scripts/down.sh
test:
	./scripts/ci.sh static
	./scripts/test_python.sh
	cd backend/api && npm test
	cd frontend && npm test
