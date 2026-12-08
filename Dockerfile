FROM python:3.12-slim

# Install Nmap and network utilities for Upgrade #1 (Network Discovery)
RUN apt-get update && \
    apt-get install -y --no-install-recommends nmap net-tools iputils-ping && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy project source
COPY . .

# Ensure data and reports directories exist
RUN mkdir -p /app/data /app/reports

EXPOSE 5000 8000

CMD ["python", "run.py", "backend"]
