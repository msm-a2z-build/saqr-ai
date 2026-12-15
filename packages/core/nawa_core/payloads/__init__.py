"""Payloads: the adaptive battery. Aim comes from the situation, not a list.

Three layers, each with one job:

  * `families` holds the real technique strings and the signal that proves each
    landed — the ordered probes per family, per backend, per context;
  * `mutate` is the warp layer: operators that re-shape a payload to survive a
    specific wall, every variant naming the operator that made it;
  * `generator` is the aim: it reads the situation (code map, WAF profile,
    parameter place and context) and composes the two layers into one ordered
    battery per family the target actually calls for.

The battery is sent only through the scope gate, and only at what the run's
scope names. A payload without a gate is not a payload — it is text.
"""
from .families import Payload, FamilyPlan, FAMILY_NAMES, BACKENDS, PLACES
from .generator import generate, for_codemap, aimed_battery
from .mutate import mutate, compose, Mutation, WAF_STRATEGIES

__all__ = ["Payload", "FamilyPlan", "FAMILY_NAMES", "BACKENDS", "PLACES",
           "generate", "for_codemap", "aimed_battery", "mutate", "compose",
           "Mutation", "WAF_STRATEGIES"]
