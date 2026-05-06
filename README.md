# SLAID

SLAID is the intended system in this repository.

The active architecture is:

- `central/` — FastAPI central server, async queues, rule engine, ML engine, RBAC, WebSocket updates
- `agent/` — config-driven host agent with micro-batching, HMAC signing, heartbeat, and Docker hardening
- `executor/` — localhost-only signed command executor
- `dashboard/admin/` — isolated admin React/Vite/TypeScript build
- `dashboard/security/` — isolated security-user React/Vite/TypeScript build
- `scripts/` — setup, launch, and demo helpers for the new architecture

The old `backend/` and `frontend/` trees remain only as temporary legacy reference. They are no longer the default run path.

## Model Assets

By default the new central server loads its ML assets from:

`/home/amare/assist-main/ai model`

Expected files:

- `ae.keras`
- `gbm.pkl`
- `scaler.pkl`
- `encoders.pkl`
- `stats.json`

Override with:

```bash
export SLAID_MODEL_DIR="/some/other/model-dir"
```

## Default Run Path

Run the new architecture with:

```bash
./scripts/start_stack.sh
```

That starts:

- central server on `http://127.0.0.1:8443`
- admin dashboard on `http://127.0.0.1:5174`
- security dashboard on `http://127.0.0.1:5175`
- local agent using the new `agent/` implementation

## Individual Services

Start only the new central server:

```bash
./scripts/start_backend.sh
```

Start the new admin dashboard:

```bash
./scripts/start_admin_dashboard.sh
```

Start the new security dashboard:

```bash
./scripts/start_security_dashboard.sh
```

Start the new agent:

```bash
./scripts/run_agent.sh
```

The default launcher uses `demo-logs/` so the new architecture is easy to validate.
If you want strict real-host-only logs instead:

```bash
SLAID_USE_DEMO_LOGS=false ./scripts/run_agent.sh
```

## Dependencies

Python side:

- Use pinned runtime dependencies from:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.slaid.txt
```

Frontend side:

```bash
cd dashboard/admin && npm install
cd dashboard/security && npm install
```

Both dashboard apps already include `package-lock.json` and should be installed from lockfiles.

## TLS and Signing

Generate mTLS assets:

```bash
./scripts/setup_mtls.sh
```

Generate GPG signing assets for the agent:

```bash
./scripts/setup_gpg.sh
```

## Demo Attack Script

Run the attack simulator:

```bash
python3 scripts/attack_simulator.py all
```

Or run a specific phase:

```bash
python3 scripts/attack_simulator.py 1
python3 scripts/attack_simulator.py 2
python3 scripts/attack_simulator.py 3
python3 scripts/attack_simulator.py 4
```

## Docker Compose

The root compose file now targets the new architecture:

```bash
docker compose up --build
```

## Legacy Note

These paths are legacy reference only:

- `backend/`
- `frontend/`

Do not use them as the primary runtime path for SLAID.
