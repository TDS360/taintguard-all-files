# Stage 1: build the dashboard
FROM node:22-alpine AS web
WORKDIR /web
COPY frontend/package*.json ./
RUN npm install
COPY frontend/ ./
RUN npm run build

# Stage 2: run the API, which also serves the dashboard
FROM python:3.12-slim
WORKDIR /app/backend
COPY backend/ ./
RUN pip install --no-cache-dir .
COPY --from=web /web/out /app/frontend/out
ENV PYTHONPATH=/app/backend/src PORT=8000 MOCK_LLM=true TG_DESKTOP_NOTIFY=0
EXPOSE 8000
<<<<<<< HEAD
CMD ["sh", "-c", "uvicorn taintguard.api.main:app --host 0.0.0.0 --port ${PORT}"]
=======
CMD ["sh", "-c", "uvicorn taintguard.api.main:app --host 0.0.0.0 --port ${PORT}"]
>>>>>>> b3445856f1b64b26557a170f730e6a93de587509
