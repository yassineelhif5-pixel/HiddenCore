# Contributing

Thanks for helping improve HIDDEN CORE.

1. Open an issue describing the problem or proposed capability.
2. Keep changes focused and document security assumptions.
3. Add positive and negative tests for authorization behavior.
4. Never include secrets, customer documents, tokens, or production endpoints.

Development:

```bash
cd backend
pip install -e '.[dev]'
pytest
```

Pull requests should include motivation, design trade-offs, tests performed, operational impact, and security implications.
