FROM python:3.11-slim

LABEL maintainer="Dominic Taylor <taylordom20@gmail.com>"
LABEL description="SSH Honeypot with Threat Logger - Educational Security Tool"

WORKDIR /app

# Install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application
COPY . .

# Generate SSH host keys if not present
RUN python keys/generate_keys.py

# Expose honeypot port and dashboard port
EXPOSE 2222 5000

# Default: run the honeypot
CMD ["python", "-m", "honeypot.ssh_honeypot", "--port", "2222"]
