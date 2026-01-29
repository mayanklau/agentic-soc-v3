"""
Custom Small Language Model (SLM) Architecture for SOC Agents
=============================================================
Implements specialized SLMs for each agent type with:
- Custom security tokenizers
- Agent-specific model configurations
- Fine-tuning pipelines
- Inference engines with caching
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple, Union, Callable
import asyncio
import hashlib
import json
import logging
import os
import re
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.utils.data import Dataset, DataLoader

logger = logging.getLogger(__name__)


# =============================================================================
# SECURITY TOKENIZER
# =============================================================================

class SecurityTokenizerConfig:
    """Configuration for security-specific tokenizer"""
    
    # Special tokens for security domain
    SPECIAL_TOKENS = {
        "[PAD]": 0,
        "[UNK]": 1,
        "[CLS]": 2,
        "[SEP]": 3,
        "[MASK]": 4,
        # Security-specific tokens
        "[IP]": 5,
        "[PORT]": 6,
        "[HASH]": 7,
        "[URL]": 8,
        "[DOMAIN]": 9,
        "[PATH]": 10,
        "[USER]": 11,
        "[HOSTNAME]": 12,
        "[TIMESTAMP]": 13,
        "[CVE]": 14,
        "[MITRE]": 15,
        "[SEVERITY]": 16,
        "[ALERT]": 17,
        "[IOC]": 18,
        "[PROCESS]": 19,
        "[REGISTRY]": 20,
    }
    
    # Regex patterns for security entities
    ENTITY_PATTERNS = {
        "ip": r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b',
        "ipv6": r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b',
        "port": r'\b(?:6553[0-5]|655[0-2][0-9]|65[0-4][0-9]{2}|6[0-4][0-9]{3}|[1-5][0-9]{4}|[1-9][0-9]{0,3})\b',
        "md5": r'\b[a-fA-F0-9]{32}\b',
        "sha1": r'\b[a-fA-F0-9]{40}\b',
        "sha256": r'\b[a-fA-F0-9]{64}\b',
        "url": r'https?://[^\s<>"{}|\\^`\[\]]+',
        "domain": r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b',
        "path_unix": r'(?:/[a-zA-Z0-9._-]+)+',
        "path_windows": r'[a-zA-Z]:\\(?:[^\\/:*?"<>|\r\n]+\\)*[^\\/:*?"<>|\r\n]*',
        "cve": r'CVE-\d{4}-\d{4,7}',
        "mitre": r'T\d{4}(?:\.\d{3})?',
        "registry": r'(?:HKEY_[A-Z_]+|HK[A-Z]{2})\\[^\s]+',
    }


class SecurityTokenizer:
    """
    Custom tokenizer optimized for security log data.
    Handles IP addresses, hashes, paths, and other security-specific entities.
    """
    
    def __init__(
        self,
        vocab_size: int = 32000,
        max_length: int = 512,
        config: Optional[SecurityTokenizerConfig] = None,
    ):
        self.vocab_size = vocab_size
        self.max_length = max_length
        self.config = config or SecurityTokenizerConfig()
        
        # Initialize vocabulary with special tokens
        self.token_to_id: Dict[str, int] = dict(self.config.SPECIAL_TOKENS)
        self.id_to_token: Dict[int, str] = {v: k for k, v in self.token_to_id.items()}
        
        # Security vocabulary
        self._init_security_vocab()
        
        # Compiled regex patterns
        self.entity_patterns = {
            k: re.compile(v) for k, v in self.config.ENTITY_PATTERNS.items()
        }
    
    def _init_security_vocab(self):
        """Initialize security-specific vocabulary"""
        # Common security terms
        security_terms = [
            # Protocols
            "tcp", "udp", "icmp", "http", "https", "ssh", "ftp", "smtp", "dns", "dhcp",
            "rdp", "smb", "ldap", "kerberos", "ntlm", "ssl", "tls",
            # Actions
            "allow", "deny", "block", "accept", "reject", "drop", "forward",
            "established", "new", "related", "invalid",
            # Severities
            "critical", "high", "medium", "low", "info", "debug",
            # Event types
            "login", "logout", "failed", "success", "attempt", "brute", "force",
            "scan", "probe", "exploit", "injection", "overflow", "traversal",
            "execution", "persistence", "privilege", "escalation", "lateral",
            "exfiltration", "command", "control", "c2", "beacon",
            # MITRE Tactics
            "reconnaissance", "resource_development", "initial_access",
            "execution", "persistence", "privilege_escalation", "defense_evasion",
            "credential_access", "discovery", "lateral_movement", "collection",
            "exfiltration", "impact",
            # Common processes
            "cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe",
            "rundll32.exe", "regsvr32.exe", "svchost.exe", "explorer.exe",
            "bash", "python", "perl", "ruby", "java", "node",
            # Log sources
            "firewall", "ids", "ips", "edr", "siem", "waf", "proxy", "vpn",
            "antivirus", "endpoint", "network", "cloud", "email",
        ]
        
        current_id = len(self.token_to_id)
        for term in security_terms:
            if term not in self.token_to_id:
                self.token_to_id[term] = current_id
                self.id_to_token[current_id] = term
                current_id += 1
    
    def add_tokens(self, tokens: List[str]) -> int:
        """Add new tokens to vocabulary"""
        added = 0
        current_id = len(self.token_to_id)
        
        for token in tokens:
            if token not in self.token_to_id and current_id < self.vocab_size:
                self.token_to_id[token] = current_id
                self.id_to_token[current_id] = token
                current_id += 1
                added += 1
        
        return added
    
    def _extract_entities(self, text: str) -> List[Tuple[str, str, int, int]]:
        """Extract security entities from text"""
        entities = []
        
        for entity_type, pattern in self.entity_patterns.items():
            for match in pattern.finditer(text):
                entities.append((
                    entity_type,
                    match.group(),
                    match.start(),
                    match.end()
                ))
        
        # Sort by position
        entities.sort(key=lambda x: x[2])
        return entities
    
    def _replace_entities(self, text: str) -> Tuple[str, Dict[str, List[str]]]:
        """Replace entities with special tokens"""
        entities = self._extract_entities(text)
        extracted = {
            "ips": [], "hashes": [], "urls": [], "domains": [],
            "paths": [], "cves": [], "mitre_ids": []
        }
        
        # Process in reverse order to maintain positions
        for entity_type, value, start, end in reversed(entities):
            if entity_type in ["ip", "ipv6"]:
                text = text[:start] + "[IP]" + text[end:]
                extracted["ips"].append(value)
            elif entity_type in ["md5", "sha1", "sha256"]:
                text = text[:start] + "[HASH]" + text[end:]
                extracted["hashes"].append(value)
            elif entity_type == "url":
                text = text[:start] + "[URL]" + text[end:]
                extracted["urls"].append(value)
            elif entity_type == "domain":
                text = text[:start] + "[DOMAIN]" + text[end:]
                extracted["domains"].append(value)
            elif entity_type in ["path_unix", "path_windows"]:
                text = text[:start] + "[PATH]" + text[end:]
                extracted["paths"].append(value)
            elif entity_type == "cve":
                text = text[:start] + "[CVE]" + text[end:]
                extracted["cves"].append(value)
            elif entity_type == "mitre":
                text = text[:start] + "[MITRE]" + text[end:]
                extracted["mitre_ids"].append(value)
        
        return text, extracted
    
    def tokenize(self, text: str) -> List[str]:
        """Tokenize text into tokens"""
        # Replace entities with special tokens
        processed_text, _ = self._replace_entities(text.lower())
        
        # Simple word tokenization (can be enhanced with BPE)
        tokens = []
        for word in processed_text.split():
            # Check if it's a special token
            if word in self.token_to_id:
                tokens.append(word)
            else:
                # Subword tokenization (simple character-level fallback)
                tokens.extend(list(word))
        
        return tokens
    
    def encode(
        self,
        text: str,
        add_special_tokens: bool = True,
        max_length: Optional[int] = None,
        padding: bool = True,
        truncation: bool = True,
        return_tensors: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Encode text to token IDs"""
        max_length = max_length or self.max_length
        tokens = self.tokenize(text)
        
        if add_special_tokens:
            tokens = ["[CLS]"] + tokens + ["[SEP]"]
        
        # Convert to IDs
        input_ids = [
            self.token_to_id.get(t, self.token_to_id["[UNK]"])
            for t in tokens
        ]
        
        # Truncation
        if truncation and len(input_ids) > max_length:
            input_ids = input_ids[:max_length]
        
        # Attention mask
        attention_mask = [1] * len(input_ids)
        
        # Padding
        if padding and len(input_ids) < max_length:
            pad_length = max_length - len(input_ids)
            input_ids += [self.token_to_id["[PAD]"]] * pad_length
            attention_mask += [0] * pad_length
        
        result = {
            "input_ids": input_ids,
            "attention_mask": attention_mask,
        }
        
        if return_tensors == "pt":
            result = {
                k: torch.tensor([v]) for k, v in result.items()
            }
        
        return result
    
    def decode(
        self,
        token_ids: Union[List[int], torch.Tensor],
        skip_special_tokens: bool = True,
    ) -> str:
        """Decode token IDs back to text"""
        if isinstance(token_ids, torch.Tensor):
            token_ids = token_ids.tolist()
        
        if isinstance(token_ids[0], list):
            token_ids = token_ids[0]
        
        tokens = []
        for tid in token_ids:
            token = self.id_to_token.get(tid, "[UNK]")
            if skip_special_tokens and token.startswith("[") and token.endswith("]"):
                continue
            tokens.append(token)
        
        return " ".join(tokens)
    
    def save(self, path: str):
        """Save tokenizer to disk"""
        data = {
            "vocab_size": self.vocab_size,
            "max_length": self.max_length,
            "token_to_id": self.token_to_id,
        }
        with open(path, "w") as f:
            json.dump(data, f, indent=2)
    
    @classmethod
    def load(cls, path: str) -> "SecurityTokenizer":
        """Load tokenizer from disk"""
        with open(path, "r") as f:
            data = json.load(f)
        
        tokenizer = cls(
            vocab_size=data["vocab_size"],
            max_length=data["max_length"],
        )
        tokenizer.token_to_id = data["token_to_id"]
        tokenizer.id_to_token = {int(k): v for k, v in data.get("id_to_token", {}).items()}
        if not tokenizer.id_to_token:
            tokenizer.id_to_token = {v: k for k, v in tokenizer.token_to_id.items()}
        
        return tokenizer


# =============================================================================
# SLM MODEL ARCHITECTURES
# =============================================================================

class AgentType(str, Enum):
    """Types of SOC agents"""
    DETECTION = "detection"
    TRIAGE = "triage"
    THREAT_INTEL = "threat_intel"
    INVESTIGATION = "investigation"
    RESPONSE = "response"
    HUNTING = "hunting"
    FORENSICS = "forensics"
    COMPLIANCE = "compliance"
    ORCHESTRATOR = "orchestrator"


@dataclass
class SLMConfig:
    """Configuration for Small Language Model"""
    model_name: str
    agent_type: AgentType
    vocab_size: int = 32000
    hidden_size: int = 768
    num_hidden_layers: int = 6
    num_attention_heads: int = 12
    intermediate_size: int = 3072
    max_position_embeddings: int = 512
    hidden_dropout_prob: float = 0.1
    attention_probs_dropout_prob: float = 0.1
    layer_norm_eps: float = 1e-12
    num_labels: int = 2  # For classification tasks
    
    # Agent-specific parameters
    task_type: str = "classification"  # classification, sequence_labeling, generation
    output_hidden_states: bool = False
    output_attentions: bool = False


# Pre-configured SLM configs for each agent type
AGENT_SLM_CONFIGS = {
    AgentType.DETECTION: SLMConfig(
        model_name="soc-detection-slm",
        agent_type=AgentType.DETECTION,
        hidden_size=512,
        num_hidden_layers=6,
        num_attention_heads=8,
        intermediate_size=2048,
        num_labels=5,  # Severity levels
        task_type="classification",
    ),
    AgentType.TRIAGE: SLMConfig(
        model_name="soc-triage-slm",
        agent_type=AgentType.TRIAGE,
        hidden_size=384,
        num_hidden_layers=4,
        num_attention_heads=6,
        intermediate_size=1536,
        num_labels=4,  # Priority levels
        task_type="classification",
    ),
    AgentType.THREAT_INTEL: SLMConfig(
        model_name="soc-threatintel-slm",
        agent_type=AgentType.THREAT_INTEL,
        hidden_size=768,
        num_hidden_layers=8,
        num_attention_heads=12,
        intermediate_size=3072,
        num_labels=10,  # Threat categories
        task_type="classification",
    ),
    AgentType.INVESTIGATION: SLMConfig(
        model_name="soc-investigation-slm",
        agent_type=AgentType.INVESTIGATION,
        hidden_size=768,
        num_hidden_layers=8,
        num_attention_heads=12,
        intermediate_size=3072,
        num_labels=0,  # Generation task
        task_type="generation",
    ),
    AgentType.RESPONSE: SLMConfig(
        model_name="soc-response-slm",
        agent_type=AgentType.RESPONSE,
        hidden_size=512,
        num_hidden_layers=6,
        num_attention_heads=8,
        intermediate_size=2048,
        num_labels=8,  # Response actions
        task_type="classification",
    ),
    AgentType.HUNTING: SLMConfig(
        model_name="soc-hunting-slm",
        agent_type=AgentType.HUNTING,
        hidden_size=768,
        num_hidden_layers=8,
        num_attention_heads=12,
        intermediate_size=3072,
        num_labels=0,  # Generation task
        task_type="generation",
    ),
    AgentType.FORENSICS: SLMConfig(
        model_name="soc-forensics-slm",
        agent_type=AgentType.FORENSICS,
        hidden_size=768,
        num_hidden_layers=8,
        num_attention_heads=12,
        intermediate_size=3072,
        num_labels=6,  # Evidence types
        task_type="sequence_labeling",
    ),
    AgentType.COMPLIANCE: SLMConfig(
        model_name="soc-compliance-slm",
        agent_type=AgentType.COMPLIANCE,
        hidden_size=512,
        num_hidden_layers=6,
        num_attention_heads=8,
        intermediate_size=2048,
        num_labels=3,  # Compliant, non-compliant, needs_review
        task_type="classification",
    ),
    AgentType.ORCHESTRATOR: SLMConfig(
        model_name="soc-orchestrator-slm",
        agent_type=AgentType.ORCHESTRATOR,
        hidden_size=768,
        num_hidden_layers=8,
        num_attention_heads=12,
        intermediate_size=3072,
        num_labels=len(AgentType),  # Route to agents
        task_type="classification",
    ),
}


class MultiHeadAttention(nn.Module):
    """Multi-head self-attention mechanism"""
    
    def __init__(self, config: SLMConfig):
        super().__init__()
        self.num_attention_heads = config.num_attention_heads
        self.attention_head_size = config.hidden_size // config.num_attention_heads
        self.all_head_size = self.num_attention_heads * self.attention_head_size
        
        self.query = nn.Linear(config.hidden_size, self.all_head_size)
        self.key = nn.Linear(config.hidden_size, self.all_head_size)
        self.value = nn.Linear(config.hidden_size, self.all_head_size)
        
        self.dropout = nn.Dropout(config.attention_probs_dropout_prob)
        self.dense = nn.Linear(config.hidden_size, config.hidden_size)
    
    def transpose_for_scores(self, x: torch.Tensor) -> torch.Tensor:
        new_shape = x.size()[:-1] + (self.num_attention_heads, self.attention_head_size)
        x = x.view(*new_shape)
        return x.permute(0, 2, 1, 3)
    
    def forward(
        self,
        hidden_states: torch.Tensor,
        attention_mask: Optional[torch.Tensor] = None,
    ) -> Tuple[torch.Tensor, torch.Tensor]:
        query_layer = self.transpose_for_scores(self.query(hidden_states))
        key_layer = self.transpose_for_scores(self.key(hidden_states))
        value_layer = self.transpose_for_scores(self.value(hidden_states))
        
        attention_scores = torch.matmul(query_layer, key_layer.transpose(-1, -2))
        attention_scores = attention_scores / np.sqrt(self.attention_head_size)
        
        if attention_mask is not None:
            attention_scores = attention_scores + attention_mask
        
        attention_probs = F.softmax(attention_scores, dim=-1)
        attention_probs = self.dropout(attention_probs)
        
        context_layer = torch.matmul(attention_probs, value_layer)
        context_layer = context_layer.permute(0, 2, 1, 3).contiguous()
        new_shape = context_layer.size()[:-2] + (self.all_head_size,)
        context_layer = context_layer.view(*new_shape)
        
        output = self.dense(context_layer)
        return output, attention_probs


class TransformerBlock(nn.Module):
    """Transformer encoder block"""
    
    def __init__(self, config: SLMConfig):
        super().__init__()
        self.attention = MultiHeadAttention(config)
        self.layer_norm1 = nn.LayerNorm(config.hidden_size, eps=config.layer_norm_eps)
        
        self.intermediate = nn.Linear(config.hidden_size, config.intermediate_size)
        self.output = nn.Linear(config.intermediate_size, config.hidden_size)
        self.layer_norm2 = nn.LayerNorm(config.hidden_size, eps=config.layer_norm_eps)
        
        self.dropout = nn.Dropout(config.hidden_dropout_prob)
    
    def forward(
        self,
        hidden_states: torch.Tensor,
        attention_mask: Optional[torch.Tensor] = None,
    ) -> Tuple[torch.Tensor, torch.Tensor]:
        # Self-attention with residual connection
        attention_output, attention_probs = self.attention(hidden_states, attention_mask)
        hidden_states = self.layer_norm1(hidden_states + self.dropout(attention_output))
        
        # Feed-forward with residual connection
        intermediate_output = F.gelu(self.intermediate(hidden_states))
        layer_output = self.output(intermediate_output)
        hidden_states = self.layer_norm2(hidden_states + self.dropout(layer_output))
        
        return hidden_states, attention_probs


class SecuritySLM(nn.Module):
    """
    Base Small Language Model for security tasks.
    Optimized for SOC operations with agent-specific configurations.
    """
    
    def __init__(self, config: SLMConfig):
        super().__init__()
        self.config = config
        
        # Embeddings
        self.word_embeddings = nn.Embedding(config.vocab_size, config.hidden_size)
        self.position_embeddings = nn.Embedding(
            config.max_position_embeddings, config.hidden_size
        )
        self.layer_norm = nn.LayerNorm(config.hidden_size, eps=config.layer_norm_eps)
        self.dropout = nn.Dropout(config.hidden_dropout_prob)
        
        # Transformer layers
        self.encoder_layers = nn.ModuleList([
            TransformerBlock(config) for _ in range(config.num_hidden_layers)
        ])
        
        # Task-specific head
        if config.task_type == "classification":
            self.classifier = nn.Sequential(
                nn.Linear(config.hidden_size, config.hidden_size),
                nn.Tanh(),
                nn.Dropout(config.hidden_dropout_prob),
                nn.Linear(config.hidden_size, config.num_labels),
            )
        elif config.task_type == "sequence_labeling":
            self.classifier = nn.Linear(config.hidden_size, config.num_labels)
        elif config.task_type == "generation":
            self.lm_head = nn.Linear(config.hidden_size, config.vocab_size, bias=False)
        
        self._init_weights()
    
    def _init_weights(self):
        """Initialize weights"""
        for module in self.modules():
            if isinstance(module, nn.Linear):
                module.weight.data.normal_(mean=0.0, std=0.02)
                if module.bias is not None:
                    module.bias.data.zero_()
            elif isinstance(module, nn.Embedding):
                module.weight.data.normal_(mean=0.0, std=0.02)
            elif isinstance(module, nn.LayerNorm):
                module.bias.data.zero_()
                module.weight.data.fill_(1.0)
    
    def get_extended_attention_mask(
        self,
        attention_mask: torch.Tensor,
    ) -> torch.Tensor:
        """Create extended attention mask for transformer"""
        extended_mask = attention_mask.unsqueeze(1).unsqueeze(2)
        extended_mask = (1.0 - extended_mask) * -10000.0
        return extended_mask
    
    def forward(
        self,
        input_ids: torch.Tensor,
        attention_mask: Optional[torch.Tensor] = None,
        labels: Optional[torch.Tensor] = None,
    ) -> Dict[str, torch.Tensor]:
        batch_size, seq_length = input_ids.shape
        
        if attention_mask is None:
            attention_mask = torch.ones(batch_size, seq_length, device=input_ids.device)
        
        # Create position IDs
        position_ids = torch.arange(seq_length, device=input_ids.device)
        position_ids = position_ids.unsqueeze(0).expand(batch_size, -1)
        
        # Embeddings
        word_embeds = self.word_embeddings(input_ids)
        position_embeds = self.position_embeddings(position_ids)
        embeddings = word_embeds + position_embeds
        embeddings = self.layer_norm(embeddings)
        embeddings = self.dropout(embeddings)
        
        # Extended attention mask
        extended_attention_mask = self.get_extended_attention_mask(attention_mask)
        
        # Transformer encoding
        hidden_states = embeddings
        all_attentions = []
        
        for layer in self.encoder_layers:
            hidden_states, attention_probs = layer(hidden_states, extended_attention_mask)
            if self.config.output_attentions:
                all_attentions.append(attention_probs)
        
        # Task-specific output
        outputs = {"hidden_states": hidden_states}
        
        if self.config.task_type == "classification":
            # Use [CLS] token representation
            pooled_output = hidden_states[:, 0]
            logits = self.classifier(pooled_output)
            outputs["logits"] = logits
            
            if labels is not None:
                loss_fn = nn.CrossEntropyLoss()
                outputs["loss"] = loss_fn(logits, labels)
        
        elif self.config.task_type == "sequence_labeling":
            logits = self.classifier(hidden_states)
            outputs["logits"] = logits
            
            if labels is not None:
                loss_fn = nn.CrossEntropyLoss()
                active_loss = attention_mask.view(-1) == 1
                active_logits = logits.view(-1, self.config.num_labels)[active_loss]
                active_labels = labels.view(-1)[active_loss]
                outputs["loss"] = loss_fn(active_logits, active_labels)
        
        elif self.config.task_type == "generation":
            lm_logits = self.lm_head(hidden_states)
            outputs["logits"] = lm_logits
            
            if labels is not None:
                shift_logits = lm_logits[:, :-1, :].contiguous()
                shift_labels = labels[:, 1:].contiguous()
                loss_fn = nn.CrossEntropyLoss()
                outputs["loss"] = loss_fn(
                    shift_logits.view(-1, self.config.vocab_size),
                    shift_labels.view(-1)
                )
        
        if self.config.output_attentions:
            outputs["attentions"] = all_attentions
        
        return outputs
    
    def save_pretrained(self, path: str):
        """Save model to disk"""
        os.makedirs(path, exist_ok=True)
        
        # Save config
        config_dict = {
            "model_name": self.config.model_name,
            "agent_type": self.config.agent_type.value,
            "vocab_size": self.config.vocab_size,
            "hidden_size": self.config.hidden_size,
            "num_hidden_layers": self.config.num_hidden_layers,
            "num_attention_heads": self.config.num_attention_heads,
            "intermediate_size": self.config.intermediate_size,
            "max_position_embeddings": self.config.max_position_embeddings,
            "hidden_dropout_prob": self.config.hidden_dropout_prob,
            "attention_probs_dropout_prob": self.config.attention_probs_dropout_prob,
            "layer_norm_eps": self.config.layer_norm_eps,
            "num_labels": self.config.num_labels,
            "task_type": self.config.task_type,
        }
        
        with open(os.path.join(path, "config.json"), "w") as f:
            json.dump(config_dict, f, indent=2)
        
        # Save weights
        torch.save(self.state_dict(), os.path.join(path, "model.pt"))
    
    @classmethod
    def from_pretrained(cls, path: str) -> "SecuritySLM":
        """Load model from disk"""
        with open(os.path.join(path, "config.json"), "r") as f:
            config_dict = json.load(f)
        
        config = SLMConfig(
            model_name=config_dict["model_name"],
            agent_type=AgentType(config_dict["agent_type"]),
            vocab_size=config_dict["vocab_size"],
            hidden_size=config_dict["hidden_size"],
            num_hidden_layers=config_dict["num_hidden_layers"],
            num_attention_heads=config_dict["num_attention_heads"],
            intermediate_size=config_dict["intermediate_size"],
            max_position_embeddings=config_dict["max_position_embeddings"],
            hidden_dropout_prob=config_dict["hidden_dropout_prob"],
            attention_probs_dropout_prob=config_dict["attention_probs_dropout_prob"],
            layer_norm_eps=config_dict["layer_norm_eps"],
            num_labels=config_dict["num_labels"],
            task_type=config_dict["task_type"],
        )
        
        model = cls(config)
        model.load_state_dict(torch.load(os.path.join(path, "model.pt")))
        return model


# =============================================================================
# INFERENCE ENGINE
# =============================================================================

class SLMInferenceEngine:
    """
    Optimized inference engine for SLM models.
    Supports batching, caching, and async inference.
    """
    
    def __init__(
        self,
        model: SecuritySLM,
        tokenizer: SecurityTokenizer,
        device: str = "cuda" if torch.cuda.is_available() else "cpu",
        max_batch_size: int = 32,
        cache_size: int = 1000,
    ):
        self.model = model.to(device)
        self.model.eval()
        self.tokenizer = tokenizer
        self.device = device
        self.max_batch_size = max_batch_size
        
        # Response cache
        self.cache: Dict[str, Any] = {}
        self.cache_size = cache_size
        self._cache_hits = 0
        self._cache_misses = 0
        
        logger.info(f"SLM Inference Engine initialized on {device}")
    
    def _get_cache_key(self, text: str) -> str:
        """Generate cache key for input"""
        return hashlib.md5(text.encode()).hexdigest()
    
    @torch.no_grad()
    def predict(
        self,
        text: str,
        use_cache: bool = True,
    ) -> Dict[str, Any]:
        """Run inference on single text"""
        cache_key = self._get_cache_key(text)
        
        if use_cache and cache_key in self.cache:
            self._cache_hits += 1
            return self.cache[cache_key]
        
        self._cache_misses += 1
        
        # Tokenize
        inputs = self.tokenizer.encode(text, return_tensors="pt")
        inputs = {k: v.to(self.device) for k, v in inputs.items()}
        
        # Inference
        outputs = self.model(**inputs)
        
        # Process outputs based on task type
        if self.model.config.task_type == "classification":
            logits = outputs["logits"]
            probs = F.softmax(logits, dim=-1)
            predicted_class = torch.argmax(probs, dim=-1).item()
            confidence = probs[0, predicted_class].item()
            
            result = {
                "predicted_class": predicted_class,
                "confidence": confidence,
                "probabilities": probs[0].cpu().numpy().tolist(),
            }
        
        elif self.model.config.task_type == "sequence_labeling":
            logits = outputs["logits"]
            predictions = torch.argmax(logits, dim=-1)
            
            result = {
                "predictions": predictions[0].cpu().numpy().tolist(),
            }
        
        elif self.model.config.task_type == "generation":
            # For generation, return hidden states for further processing
            result = {
                "logits": outputs["logits"][0].cpu().numpy(),
            }
        
        else:
            result = {"hidden_states": outputs["hidden_states"][0].cpu().numpy()}
        
        # Update cache
        if use_cache and len(self.cache) < self.cache_size:
            self.cache[cache_key] = result
        
        return result
    
    @torch.no_grad()
    def predict_batch(
        self,
        texts: List[str],
    ) -> List[Dict[str, Any]]:
        """Run inference on batch of texts"""
        results = []
        
        for i in range(0, len(texts), self.max_batch_size):
            batch_texts = texts[i:i + self.max_batch_size]
            
            # Tokenize batch
            batch_inputs = [
                self.tokenizer.encode(text, return_tensors="pt")
                for text in batch_texts
            ]
            
            # Pad to max length in batch
            max_len = max(inputs["input_ids"].shape[1] for inputs in batch_inputs)
            
            input_ids = torch.zeros(len(batch_texts), max_len, dtype=torch.long)
            attention_mask = torch.zeros(len(batch_texts), max_len, dtype=torch.long)
            
            for j, inputs in enumerate(batch_inputs):
                seq_len = inputs["input_ids"].shape[1]
                input_ids[j, :seq_len] = inputs["input_ids"]
                attention_mask[j, :seq_len] = inputs["attention_mask"]
            
            # Move to device
            input_ids = input_ids.to(self.device)
            attention_mask = attention_mask.to(self.device)
            
            # Inference
            outputs = self.model(input_ids=input_ids, attention_mask=attention_mask)
            
            # Process outputs
            if self.model.config.task_type == "classification":
                logits = outputs["logits"]
                probs = F.softmax(logits, dim=-1)
                predicted_classes = torch.argmax(probs, dim=-1)
                
                for j in range(len(batch_texts)):
                    pred_class = predicted_classes[j].item()
                    results.append({
                        "predicted_class": pred_class,
                        "confidence": probs[j, pred_class].item(),
                        "probabilities": probs[j].cpu().numpy().tolist(),
                    })
            else:
                for j in range(len(batch_texts)):
                    results.append({
                        "logits": outputs["logits"][j].cpu().numpy(),
                    })
        
        return results
    
    def get_cache_stats(self) -> Dict[str, Any]:
        """Get cache statistics"""
        total = self._cache_hits + self._cache_misses
        hit_rate = self._cache_hits / total if total > 0 else 0
        return {
            "cache_size": len(self.cache),
            "cache_hits": self._cache_hits,
            "cache_misses": self._cache_misses,
            "hit_rate": hit_rate,
        }
    
    def clear_cache(self):
        """Clear inference cache"""
        self.cache.clear()
        self._cache_hits = 0
        self._cache_misses = 0


# =============================================================================
# SLM REGISTRY AND FACTORY
# =============================================================================

class SLMRegistry:
    """
    Registry for managing multiple agent SLMs.
    Provides lazy loading and centralized access.
    """
    
    _instance = None
    
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance
    
    def __init__(self):
        if self._initialized:
            return
        
        self.models: Dict[AgentType, SecuritySLM] = {}
        self.engines: Dict[AgentType, SLMInferenceEngine] = {}
        self.tokenizers: Dict[AgentType, SecurityTokenizer] = {}
        self.model_paths: Dict[AgentType, str] = {}
        self._initialized = True
    
    def register_model(
        self,
        agent_type: AgentType,
        model: SecuritySLM,
        tokenizer: SecurityTokenizer,
    ):
        """Register a model for an agent type"""
        self.models[agent_type] = model
        self.tokenizers[agent_type] = tokenizer
    
    def register_model_path(self, agent_type: AgentType, path: str):
        """Register a model path for lazy loading"""
        self.model_paths[agent_type] = path
    
    def get_model(self, agent_type: AgentType) -> SecuritySLM:
        """Get model for agent type, loading if necessary"""
        if agent_type not in self.models:
            if agent_type in self.model_paths:
                self.models[agent_type] = SecuritySLM.from_pretrained(
                    self.model_paths[agent_type]
                )
            else:
                # Create new model with default config
                config = AGENT_SLM_CONFIGS.get(agent_type)
                if config:
                    self.models[agent_type] = SecuritySLM(config)
                else:
                    raise ValueError(f"No config found for agent type: {agent_type}")
        
        return self.models[agent_type]
    
    def get_tokenizer(self, agent_type: AgentType) -> SecurityTokenizer:
        """Get tokenizer for agent type"""
        if agent_type not in self.tokenizers:
            self.tokenizers[agent_type] = SecurityTokenizer()
        return self.tokenizers[agent_type]
    
    def get_engine(self, agent_type: AgentType) -> SLMInferenceEngine:
        """Get inference engine for agent type"""
        if agent_type not in self.engines:
            model = self.get_model(agent_type)
            tokenizer = self.get_tokenizer(agent_type)
            self.engines[agent_type] = SLMInferenceEngine(model, tokenizer)
        return self.engines[agent_type]
    
    def list_registered(self) -> Dict[str, List[str]]:
        """List all registered models"""
        return {
            "loaded_models": [at.value for at in self.models.keys()],
            "registered_paths": [at.value for at in self.model_paths.keys()],
            "engines": [at.value for at in self.engines.keys()],
        }


def create_slm_for_agent(
    agent_type: AgentType,
    custom_config: Optional[Dict[str, Any]] = None,
) -> Tuple[SecuritySLM, SecurityTokenizer]:
    """
    Factory function to create SLM and tokenizer for an agent type.
    """
    # Get base config
    base_config = AGENT_SLM_CONFIGS.get(agent_type)
    if base_config is None:
        raise ValueError(f"Unknown agent type: {agent_type}")
    
    # Apply custom config overrides
    if custom_config:
        config_dict = {
            "model_name": base_config.model_name,
            "agent_type": base_config.agent_type,
            "vocab_size": custom_config.get("vocab_size", base_config.vocab_size),
            "hidden_size": custom_config.get("hidden_size", base_config.hidden_size),
            "num_hidden_layers": custom_config.get("num_hidden_layers", base_config.num_hidden_layers),
            "num_attention_heads": custom_config.get("num_attention_heads", base_config.num_attention_heads),
            "intermediate_size": custom_config.get("intermediate_size", base_config.intermediate_size),
            "max_position_embeddings": custom_config.get("max_position_embeddings", base_config.max_position_embeddings),
            "num_labels": custom_config.get("num_labels", base_config.num_labels),
            "task_type": custom_config.get("task_type", base_config.task_type),
        }
        config = SLMConfig(**config_dict)
    else:
        config = base_config
    
    # Create model and tokenizer
    model = SecuritySLM(config)
    tokenizer = SecurityTokenizer(vocab_size=config.vocab_size)
    
    logger.info(f"Created SLM for {agent_type.value}: {config.model_name}")
    logger.info(f"  - Hidden size: {config.hidden_size}")
    logger.info(f"  - Layers: {config.num_hidden_layers}")
    logger.info(f"  - Parameters: {sum(p.numel() for p in model.parameters()):,}")
    
    return model, tokenizer
