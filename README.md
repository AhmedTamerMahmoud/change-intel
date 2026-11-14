# Security Change Intelligence Engine

AppSec AI Hackathon 2026 entry. Reads each merge/pull request, explains its security impact and risk,
and selects the security tests to run on top of the mandatory baseline scans. **The AI can only add
tests or raise risk; it never removes a mandatory check.**

- Team context, status and how to run everything: [CLAUDE.md](CLAUDE.md)
- Engine usage: [change-intel/README.md](change-intel/README.md)
- Contract between the parts: [change-intel/SPEC.md](change-intel/SPEC.md)

```bash
cd change-intel
uv sync
uv run pytest
```
