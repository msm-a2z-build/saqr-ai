"""Fahd AI core: scope, policy, egress, engine, evidence, memory.

The one rule this package exists to enforce: a tool call cannot run without a
policy decision, and the policy is derived from a signed scope, never from
anything the model said.
"""
__version__ = "0.1.0"
