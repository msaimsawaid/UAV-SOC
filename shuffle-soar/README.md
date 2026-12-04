# Shuffle SOAR – UAV SOC

This directory contains the Shuffle SOAR deployment configuration
for the UAV Security Operations Center project.

## Purpose

Shuffle is used as the SOAR layer to automate the response workflow
for detected UAV Denial-of-Service (DoS) attacks.

## Architecture

1. UAV detection engine identifies a potential DoS attack.
2. Detection alerts are forwarded to the Wazuh SIEM.
3. Wazuh generates an alert.
4. Shuffle receives the alert and executes the configured response workflow.

## Deployment

- Platform: Ubuntu Server
- Container runtime: Docker
- Orchestration: Docker Compose
- SOAR platform: Shuffle
- OpenSearch: Shuffle database backend

## Configuration

1. Install Docker and Docker Compose.
2. Copy `.env.example` to `.env`.
3. Configure the required environment variables and credentials.
4. Review `docker-compose.yml`.
5. Start the deployment with:

   `docker compose up -d`

Never upload `.env`, passwords, API keys, or other secrets to GitHub.

## Resource Optimization

The OpenSearch Java heap was configured to 1 GB for the
resource-constrained virtual machine.

## DoS Response Workflow

See `DoS-Response-Playbook.md`.

## Note

This repository contains project-specific deployment documentation
and configuration. Shuffle itself is maintained by its upstream
developers.
