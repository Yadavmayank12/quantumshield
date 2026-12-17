FROM python:3.11-slim

WORKDIR /app
COPY . /app

RUN pip install --no-cache-dir -e .

ENV PORT=7860
EXPOSE 7860

CMD ["sh", "-c", "python -m quantumshield ui --host 0.0.0.0 --port ${PORT} --no-browser"]
