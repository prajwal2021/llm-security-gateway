"""Synchronous detector for the LLM Security Gateway.

Mechanism only: returns scores and spans, never a block decision. Thresholds
and actions are tenant policy and live in the gateway.
"""

__version__ = "0.1.0"
