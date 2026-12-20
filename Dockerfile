# Dockerfile - v0.4: build an image that runs the reviewer API.

FROM python:3.13-slim
# start from an official, small Linux image that already has Python 3.13

WORKDIR /app
# all following commands run in the folder /app inside the image

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
# install the pinned packages first (Docker caches this step, so rebuilds after code changes are fast)

COPY fortigate_parser.py checks.py explain.py api.py ./
# copy ONLY the code the API needs: no configs, no reports, nothing from private/

RUN useradd --create-home appuser
USER appuser
# run as a normal user, not root: if the API is ever exploited, the attacker has fewer rights

ENV OLLAMA_URL=http://host.docker.internal:11434/api/generate
# inside the container, 127.0.0.1 is the container itself: reach Ollama on Windows via host.docker.internal

EXPOSE 8000
# document that the API listens on port 8000

CMD ["uvicorn", "api:app", "--host", "0.0.0.0", "--port", "8000"]
# start the web server: uvicorn runs the FastAPI app defined in api.py, listening on port 8000
