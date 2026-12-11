---
"@cloudflare/computerd": minor
---

computerd no longer serves its HTTP surface to anyone when RPC_CLIENT_SECRET is unset. Every route except /health, including the /api upgrade that carries shell exec and the workspace, now answers 401 until a secret is configured. A local run or harness that wants the surface open without a token has to say so with RPC_ALLOW_ANONYMOUS=1, which is ignored whenever a secret is set. The Cloudflare container backend already sets a secret and is unaffected.
