"""Fenrir stage 2 - deep checks behind a thin adapter.

The package never implements its own allowlist. Every check receives a Scope
whose `authorize` callback is the deployed guard.Guard.authorize, and asks it
again for every host it touches.
"""
