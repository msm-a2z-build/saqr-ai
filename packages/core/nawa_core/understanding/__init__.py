"""Understanding: the engine reads the target's code before it touches the target.

The engagement order is fixed: understand first, then test. A probe aimed without a
reading of the code behind it is noise; one aimed from a reading is a question the
response can actually answer. This module is the reading.

What it will not do:

  * it will not execute target code — every analyzer is static, structural, and
    provenance-stamped (file, line), so a claim can be checked against the source;
  * it will not invent a finding the pattern did not name. A sink without a
    reachable source is recorded as a sink, not as a vulnerability — the verdict
    belongs to the response, not to the reader.
"""
from .engine import understand
from .model import CodeMap, Endpoint, Sink, Source, TechStack

__all__ = ["understand", "CodeMap", "Endpoint", "Sink", "Source", "TechStack"]
