# syntax=docker/dockerfile:1
FROM python:3.11.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app/src

WORKDIR /app

# Couche de dépendances séparée : reconstruite seulement si requirements.txt change.
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY src/ ./src/

# Utilisateur non root
RUN useradd --create-home --uid 1000 app && mkdir -p /app/sorties && chown -R app:app /app
USER app

ENTRYPOINT ["python", "-m", "i6_b11"]
# Par défaut : chaîne complète (la collecte réutilise la copie locale data/raw/ si elle existe).
CMD ["pipeline"]
