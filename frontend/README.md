# SLAIDPS Frontend

React dashboard for the SLAIDPS small-scale demo.

## Run

```bash
npm install
npm run dev
```

In dev, the frontend proxies API requests to `http://127.0.0.1:8000` by default. Set `VITE_API_BASE` if the backend lives somewhere else.

For the full demo workflow, use the repo-level guide in the root [README](/home/amare/SLAIDPS/README.md).

The sidebar now exposes:

- overview dashboard
- live logs
- alerts
- blocked IPs
- agent and command operations
