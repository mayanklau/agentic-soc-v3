"""
Memory Module
=============

Multi-tier memory architecture for the SOC platform with the proprietary
Bead Memory system for attack chain correlation.

Memory Tiers:
    - Working Memory: Active investigation context (Redis)
    - Episodic Memory: Historical events and patterns (PostgreSQL)
    - Semantic Memory: Entity relationships and knowledge (Qdrant vectors)
    - Bead Memory: Attack chain correlation across time

Features:
    - Automatic memory consolidation
    - Cross-agent memory sharing
    - Temporal correlation of events
    - Attack pattern recognition
"""

from .bead_memory import BeadMemory, BeadChain, AttackBead
from .working_memory import WorkingMemory
from .episodic_memory import EpisodicMemory
from .semantic_memory import SemanticMemory
from .memory_manager import MemoryManager

__all__ = [
    "BeadMemory",
    "BeadChain",
    "AttackBead",
    "WorkingMemory",
    "EpisodicMemory",
    "SemanticMemory",
    "MemoryManager",
]
