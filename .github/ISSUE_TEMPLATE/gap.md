---
name: Gap or performance item
about: One shippable outcome in the house format ([GAP-xxxx] or [PERF-xxxx])
title: "[GAP-xxxx] "
labels: parity-gap
---

<!-- gap-key: <area>/<journey>/<outcome> -->
<!-- Next free number: highest [GAP-]/[PERF-] in open and closed titles, plus one.
     Dedupe first: open, closed and closed-as-not-planned issues with the same outcome.
     Write "N/A: <reason>" in a section that does not apply. Keep every heading. -->

## What

One outcome. Current behavior with path and commit. Scope. Acceptance rows.
Priority, effort range, confidence, blocked by (#n).

## Why

User or operator impact, with evidence: a log, a measurement, a spec or a reference client path at a pinned commit.

## 80% of the way to

Entry points, files, types and tests to change. Compatibility, migration and rollback. What discovery must confirm.

## ASD-STE100

Requirements as numbered steps. Active voice. One instruction per sentence. 20 words or fewer per step.

## Diagrams

Mermaid component or sequence diagram, or N/A.

## Images

Public reference links or a verified screenshot, or N/A.

## Prompt

A self-contained task: scope, file pointers, acceptance rows and the local gate commands from CONTRIBUTING.md.

## Workflow

Actor, trigger, success path and recovery step.

## Loop

Retry, poll or recurrence, with its termination condition, or N/A.

## Graph

Mermaid state diagram with the terminal states, or N/A.

## Layout

CLI output, RPC shape or page layout that changes, or N/A.

## Flow

Mermaid flowchart of decision order, error paths and fallback, or N/A.

## Summary

Three lines: gap, fix, evidence that closes the issue.
