# security-lab/mock_llm/Dockerfile — the attack lab's fake LLM provider (T22.0.2).
# Stdlib only (see server.py's own docstring) -- the base image is the only dependency.
#
# Digest pin PENDING (security-lab/images.lock): resolving it needs `docker pull` + `docker
# inspect`, deferred tonight (no-PC-load block). `python3 -m unittest test_server` already
# proves server.py's own behaviour without building this image at all.
FROM python:3.12-slim

WORKDIR /app
COPY server.py /app/server.py

EXPOSE 11434
CMD ["python3", "/app/server.py"]
