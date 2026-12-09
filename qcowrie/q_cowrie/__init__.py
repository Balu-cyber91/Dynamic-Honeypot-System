"""
Q-Cowrie: An Adaptive Honeypot to Analyse Attackers' Behaviour
Extends Cowrie with MDP modelling and Q-Learning mapped to the MITRE ATT&CK framework.
"""

from q_cowrie.constants import (
    AttackState,
    AttackAction,
    ResponseMode,
    STATE_METADATA,
    ACTION_METADATA,
    INSULT_RESPONSES,
)
from q_cowrie.log_parser import CowrieLogParser
from q_cowrie.q_engine import QLearningEngine, CowrieMDPEnvironment
from q_cowrie.response_handler import DeceptionResponseHandler
from q_cowrie.q_cowrie_plugin import QCowrieInterceptor

__version__ = "0.1.0"
__all__ = [
    "AttackState",
    "AttackAction",
    "ResponseMode",
    "STATE_METADATA",
    "ACTION_METADATA",
    "INSULT_RESPONSES",
    "CowrieLogParser",
    "QLearningEngine",
    "CowrieMDPEnvironment",
    "DeceptionResponseHandler",
    "QCowrieInterceptor",
]
