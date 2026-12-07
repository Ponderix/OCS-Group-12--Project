# Minimal image for the emulator. Standard library only - no pip installs.
FROM python:3.12-slim
WORKDIR /app
COPY system/ system/
COPY client/ client/
COPY attacks/ attacks/
COPY run_demo.py ./
ENTRYPOINT ["python3", "-u"]
CMD ["run_demo.py"]
