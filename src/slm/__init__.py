"""
SLM (Small Language Model) Module
==================================

Custom Small Language Model integration optimized for security operations.

Components:
    - inference: Multi-provider LLM inference engine
    - tokenizer: Security-domain tokenizer with cyber vocabulary
    - prompts: Specialized prompts for security tasks
    - fine_tuning: Model fine-tuning utilities

Supported Providers:
    - Local models (vLLM, llama.cpp)
    - OpenAI API
    - Anthropic Claude
    - Azure OpenAI
    - AWS Bedrock

Security-Optimized Features:
    - Cyber-domain tokenization
    - Security context injection
    - Threat-aware response generation
    - Attack pattern explanation
"""

from .inference import SLMInference, InferenceEngine
from .tokenizer import SecurityTokenizer
from .prompts import PromptManager, SecurityPrompts

__all__ = [
    "SLMInference",
    "InferenceEngine",
    "SecurityTokenizer",
    "PromptManager",
    "SecurityPrompts",
]
