# Stage 1: Build React frontend
FROM node:22-alpine AS frontend-build

WORKDIR /frontend

COPY frontend/package*.json ./
RUN npm ci

COPY frontend/ ./
RUN npm run build


# Stage 2: Run FastAPI backend
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV PIP_NO_CACHE_DIR=1
ENV MODEL_PATH=/app/backend/models/best_model.joblib
ENV DB_PATH=/app/backend/safelink.db

WORKDIR /app

COPY backend/requirements-prod.txt ./requirements-prod.txt

RUN pip install --upgrade pip && \
    pip install -r requirements-prod.txt

COPY backend/app ./backend/app
COPY backend/data ./backend/data
COPY backend/models ./backend/models

COPY --from=frontend-build /frontend/dist ./frontend/dist

WORKDIR /app/backend

EXPOSE 8000

CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
