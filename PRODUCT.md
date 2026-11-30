# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

React, TypeScript and Vite with a local FastAPI and SQLite backend.

## Users

Employees inspect text before a cloud drafting request. Security reviewers approve or reject other users' sanitized requests. Auditors inspect the ledger, policies, benchmarks and telemetry.

## Product Purpose

KAVACH AI is a local-first outbound text gateway. It inspects supported sensitive data, applies deterministic policy, requires authenticated human approval for cloud transmission, and records signed audit events.

## Capabilities and Constraints

No raw prompt is persisted. The browser never calls the model providers directly. Every cloud-bound request requires reviewer approval and separation of duties. Model and network failures must be visible; no response, measurement, or signature may be fabricated. The release is a security-evaluation candidate, not a certification.

## Brand Commitments

Use the name KAVACH AI and the dark navy, teal, amber, and crimson operations-console design specified in the PRD. The full product and interface contract is in PRD_KAVACH_AI.md.

## Evidence on Hand

The preserved prototype and controlled test evidence are under `legacy/`. They are historical controlled results, not live v2.0 benchmarks.

## Product Principles

- Intelligence may be probabilistic; authorization is deterministic.
- Show actual system state, measured timings, and signed records.
- Keep sensitive text and provider credentials inside their intended boundaries.
- Make approval, failure and audit integrity clear to each role.
