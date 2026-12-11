"""The chain: a long methodology walk, one step feeding the next.

The person hands the run an authorized target. The chain answers with a
methodology of hundreds of steps — code understanding first, then recon, then
every vulnerability family the evidence says applies — each step a prompt that
carries what the steps before it learned, executed against the run's own
policy, egress, and evidence rules.

Nothing here invents facts. A step runs a model through the run's router; the
answer is parsed as a structured record; flags and findings land in the chain
context only when the model names them, and the context is what later steps
see. A step that needs an account stops the chain and says exactly what it
needs; a person provides it, and the chain continues from the same step. A
cancel lands between steps. A scope refusal stops the chain — the chain never
argues with the policy.
"""
from .models import (ChainStep, ChainContext, StepRecord, ChainRunState,
                     StepOutcome, ChainError, FLAG_VOCABULARY)
from .catalog import Catalog, load_catalog, CatalogError
from .engine import ChainRunner
from .executor import ModelStepExecutor, ScriptedExecutor, StepExecutor
from .registry import ChainRegistry, chain_registry

__all__ = [
    "ChainStep", "ChainContext", "StepRecord", "ChainRunState", "StepOutcome",
    "ChainError", "FLAG_VOCABULARY",
    "Catalog", "load_catalog", "CatalogError",
    "ChainRunner", "StepExecutor", "ModelStepExecutor", "ScriptedExecutor",
    "ChainRegistry", "chain_registry",
]
